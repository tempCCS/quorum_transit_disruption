// End-host transport for the regional quorum experiment, using the official
// SCION daemon client, SCIONNetwork, dataplane path and reverse-path APIs.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/daemon/types"
	sp "github.com/scionproto/scion/pkg/slayers/path/scion"
	"github.com/scionproto/scion/pkg/snet"
)

type config struct {
	Role     string              `json:"role"`
	Daemon   string              `json:"daemon"`
	Listen   string              `json:"listen"`
	Peers    map[string]string   `json:"peers"`
	Transits map[string]string   `json:"transits"`
	Ingress  map[uint16]string   `json:"ingress"`
	Routes   map[string][]string `json:"routes"`
}
type label struct {
	Collector string `json:"collector"`
	Signer    string `json:"signer"`
	Nonce     string `json:"nonce"`
	Round     string `json:"round"`
	Route     string `json:"route"`
}
type applicationPacket struct {
	label
	Signature string `json:"signature"`
}
type command struct {
	Dst    string          `json:"dst"`
	Via    string          `json:"via"`
	Packet json.RawMessage `json:"packet"`
}
type delivery struct {
	Src    string          `json:"src"`
	Via    string          `json:"via"`
	Packet json.RawMessage `json:"packet"`
}
type hop struct {
	In      uint16 `json:"cons_ingress"`
	Out     uint16 `json:"cons_egress"`
	ConsDir bool   `json:"cons_dir"`
}
type wire struct {
	Hops        []hop  `json:"hop_fields,omitempty"`
	Ingress     uint16 `json:"ingress_if,omitempty"`
	PathType    uint8  `json:"path_type,omitempty"`
	LastHopPort int    `json:"underlay_last_hop_port,omitempty"`
}

// ReadFrom uses the official default reply pather after we capture the
// unmodified inbound hop fields. There is exactly one reader per snet.Conn.
type capturePather struct{ observed wire }

func (c *capturePather) ReplyPath(raw snet.RawPath) (snet.DataplanePath, error) {
	if raw.PathType != sp.PathType {
		return nil, fmt.Errorf("unexpected SCION dataplane type %d", raw.PathType)
	}
	var dec sp.Decoded
	if err := dec.DecodeFromBytes(raw.Raw); err != nil {
		return nil, err
	}
	c.observed = wire{PathType: uint8(raw.PathType)}
	idx := 0
	for seg, info := range dec.InfoFields {
		for n := 0; n < int(dec.PathMeta.SegLen[seg]); n++ {
			h := dec.HopFields[idx]
			c.observed.Hops = append(c.observed.Hops, hop{h.ConsIngress, h.ConsEgress, info.ConsDir})
			idx++
		}
	}
	if idx == 0 || int(dec.PathMeta.CurrHF) != idx-1 {
		return nil, errors.New("inbound path has no terminal hop")
	}
	last := c.observed.Hops[idx-1]
	c.observed.Ingress = last.In
	if !last.ConsDir {
		c.observed.Ingress = last.Out
	}
	if c.observed.Ingress == 0 {
		return nil, errors.New("terminal hop has no ingress interface")
	}
	// Detach from the read buffer before storing a reverse path across retries.
	raw.Raw = append([]byte(nil), raw.Raw...)
	return (snet.DefaultReplyPather{}).ReplyPath(raw)
}

type ignoreSCMP struct{}

func (ignoreSCMP) Handle(*snet.Packet) error { return nil }

type routeKey struct{ peer, via string }
type destination struct {
	addr        *snet.UDPAddr
	interfaces  []string
	fingerprint string
	expiry      time.Time
}
type evidence struct {
	Event string    `json:"event"`
	UTC   time.Time `json:"utc"`
	Role  string    `json:"role"`
	Peer  string    `json:"peer"`
	Via   string    `json:"via"`
	label
	Reply      bool     `json:"reply"`
	FP         string   `json:"fingerprint,omitempty"`
	Interfaces []string `json:"interfaces,omitempty"`
	wire
}
type transport struct {
	cfg      config
	conn     *snet.Conn
	dc       daemon.Connector
	local    addr.IA
	cap      *capturePather
	socket   *net.UDPConn
	app      *net.UDPAddr
	peers    map[string]*snet.UDPAddr
	byIA     map[addr.IA]string
	transits map[string]addr.IA
	mu       sync.Mutex
	selected map[routeKey]destination
	reverse  map[label]destination
	out      *json.Encoder
	logMu    sync.Mutex
}

func (t *transport) record(row evidence) {
	row.UTC = time.Now().UTC()
	row.Role = t.cfg.Role
	t.logMu.Lock()
	defer t.logMu.Unlock()
	if err := t.out.Encode(row); err != nil {
		log.Fatalf("write evidence: %v", err)
	}
}
func (t *transport) ingressVia(ifid uint16) string {
	if len(t.cfg.Ingress) > 0 {
		return t.cfg.Ingress[ifid]
	}
	switch ifid {
	case 0:
		return ""
	case 1:
		return "r1"
	case 2:
		return "r2"
	default:
		return "direct"
	}
}
func (t *transport) pathVia(interfaces []snet.PathInterface, remote addr.IA) string {
	if len(interfaces) < 2 || interfaces[0].IA != t.local || interfaces[len(interfaces)-1].IA != remote {
		return ""
	}
	if len(interfaces) == 2 {
		return "direct"
	}
	if len(interfaces) != 4 || interfaces[1].IA != interfaces[2].IA {
		return ""
	}
	for via, ia := range t.transits {
		if interfaces[1].IA == ia {
			return via
		}
	}
	return ""
}

func (t *transport) refresh() bool {
	candidate := map[routeKey]destination{}
	now := time.Now()
	complete := true
	for peer, routes := range t.cfg.Routes {
		r := t.peers[peer]
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		paths, err := t.dc.Paths(ctx, r.IA, t.local, types.PathReqFlags{})
		cancel()
		if err != nil {
			log.Printf("daemon lookup %s: %v", peer, err)
		}
		for _, p := range paths {
			m := p.Metadata()
			if m == nil || m.Expiry.Before(now.Add(2*time.Second)) {
				continue
			}
			via := t.pathVia(m.Interfaces, r.IA)
			if via == "" {
				continue
			}
			key := routeKey{peer, via}
			fp := m.Fingerprint().String()
			if prev, ok := candidate[key]; ok && prev.fingerprint <= fp {
				continue
			}
			address := *r
			address.Path = p.Dataplane()
			address.NextHop = p.UnderlayNextHop()
			ids := make([]string, len(m.Interfaces))
			for i, v := range m.Interfaces {
				ids[i] = v.String()
			}
			candidate[key] = destination{&address, ids, fp, m.Expiry}
		}
		for _, via := range routes {
			if _, ok := candidate[routeKey{peer, via}]; !ok {
				complete = false
			}
		}
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for k, d := range candidate {
		old, ok := t.selected[k]
		t.selected[k] = d
		if !ok || old.fingerprint != d.fingerprint {
			t.record(evidence{Event: "path", Peer: k.peer, Via: k.via, FP: d.fingerprint, Interfaces: d.interfaces})
		}
	}
	for k, d := range t.selected {
		if !d.expiry.After(now) {
			delete(t.selected, k)
		}
	}
	for k, d := range t.reverse {
		if !d.expiry.After(now) {
			delete(t.reverse, k)
		}
	}
	return complete
}
func valid(p applicationPacket) bool {
	return len(p.Nonce) == 32 && p.Round != "" && p.Collector != "" && p.Signer != "" && p.Route != ""
}
func (t *transport) readNative() error {
	buf := make([]byte, 3000)
	for {
		n, source, err := t.conn.ReadFrom(buf)
		if err != nil {
			log.Printf("native receive: %v", err)
			continue
		}
		remote, ok := source.(*snet.UDPAddr)
		if !ok {
			continue
		}
		peer := t.byIA[remote.IA]
		if peer == "" || remote.Host.String() != t.peers[peer].Host.String() {
			continue
		}
		var p applicationPacket
		if json.Unmarshal(buf[:n], &p) != nil || !valid(p) {
			continue
		}
		reply := p.Signature != ""
		if reply && (p.Signer != peer || p.Collector != t.cfg.Role) || !reply && (p.Collector != peer || p.Signer != t.cfg.Role) {
			continue
		}
		raw := t.cap.observed
		if remote.NextHop != nil {
			raw.LastHopPort = remote.NextHop.Port
		}
		via := t.ingressVia(raw.Ingress)
		t.record(evidence{Event: "rx", Peer: peer, Via: via, label: p.label, Reply: reply, wire: raw})
		if via == "" || via != p.Route {
			continue
		}
		if !reply {
			t.mu.Lock()
			t.reverse[p.label] = destination{addr: remote, expiry: time.Now().Add(4 * time.Second)}
			t.mu.Unlock()
		}
		body, err := json.Marshal(delivery{Src: peer, Via: via, Packet: buf[:n]})
		if err != nil {
			return err
		}
		if _, err = t.socket.WriteToUDP(body, t.app); err != nil {
			return err
		}
	}
}
func (t *transport) writeNative() error {
	buf := make([]byte, 4000)
	for {
		n, src, err := t.socket.ReadFromUDP(buf)
		if err != nil {
			return err
		}
		if !src.IP.IsLoopback() || src.Port != t.app.Port {
			continue
		}
		var cmd command
		var p applicationPacket
		if json.Unmarshal(buf[:n], &cmd) != nil || json.Unmarshal(cmd.Packet, &p) != nil || !valid(p) || cmd.Via != p.Route {
			continue
		}
		reply := p.Signature != ""
		if reply && (p.Collector != cmd.Dst || p.Signer != t.cfg.Role) || !reply && (p.Signer != cmd.Dst || p.Collector != t.cfg.Role) {
			continue
		}
		t.mu.Lock()
		d, ok := t.selected[routeKey{cmd.Dst, cmd.Via}]
		if reply {
			d, ok = t.reverse[p.label]
			delete(t.reverse, p.label)
		}
		t.mu.Unlock()
		if !ok || !d.expiry.After(time.Now()) {
			t.record(evidence{Event: "missing-path", Peer: cmd.Dst, Via: cmd.Via, label: p.label, Reply: reply})
			continue
		}
		if _, err := t.conn.WriteTo(cmd.Packet, d.addr); err != nil {
			t.record(evidence{Event: "write-error", Peer: cmd.Dst, Via: cmd.Via, label: p.label, Reply: reply})
			log.Printf("native send: %v", err)
			continue
		}
		t.record(evidence{Event: "tx", Peer: cmd.Dst, Via: cmd.Via, label: p.label, Reply: reply, FP: d.fingerprint, Interfaces: d.interfaces})
	}
}
func run() error {
	conf := flag.String("config", "transport.json", "transport configuration")
	evidenceFile := flag.String("log", "native-paths.jsonl", "append-only path evidence")
	readyFile := flag.String("ready-file", "", "marker created when all requested paths have been seen")
	flag.Parse()
	var cfg config
	data, err := os.ReadFile(*conf)
	if err != nil {
		return err
	}
	if err = json.Unmarshal(data, &cfg); err != nil {
		return err
	}
	if cfg.Role == "" || len(cfg.Peers) == 0 {
		return errors.New("missing role or peers")
	}
	if cfg.Daemon == "" {
		cfg.Daemon = "127.0.0.1:30255"
	}
	if cfg.Listen == "" {
		cfg.Listen = "127.0.0.1:31023"
	}
	if cfg.Transits == nil {
		cfg.Transits = map[string]string{"r1": "1-ff00:0:110", "r2": "1-ff00:0:111"}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	dc, err := daemon.NewAutoConnector(ctx, daemon.WithDaemon(cfg.Daemon))
	if err != nil {
		return err
	}
	defer dc.Close()
	top, err := daemon.LoadTopology(ctx, dc)
	if err != nil {
		return err
	}
	pather := new(capturePather)
	network := snet.SCIONNetwork{Topology: top, SCMPHandler: ignoreSCMP{}, ReplyPather: pather}
	addrUDP, err := net.ResolveUDPAddr("udp", cfg.Listen)
	if err != nil {
		return err
	}
	conn, err := network.Listen(ctx, "udp", addrUDP)
	if err != nil {
		return err
	}
	defer conn.Close()
	control, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 24901})
	if err != nil {
		return err
	}
	defer control.Close()
	out, err := os.OpenFile(*evidenceFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0600)
	if err != nil {
		return err
	}
	defer out.Close()
	t := &transport{cfg: cfg, conn: conn, dc: dc, local: top.LocalIA, cap: pather, socket: control, app: &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 24902}, peers: map[string]*snet.UDPAddr{}, byIA: map[addr.IA]string{}, transits: map[string]addr.IA{}, selected: map[routeKey]destination{}, reverse: map[label]destination{}, out: json.NewEncoder(out)}
	for role, s := range cfg.Peers {
		r, err := snet.ParseUDPAddr(s)
		if err != nil {
			return err
		}
		if t.byIA[r.IA] != "" || r.IA == top.LocalIA {
			return errors.New("ambiguous peer IA")
		}
		t.peers[role] = r
		t.byIA[r.IA] = role
	}
	for via, s := range cfg.Transits {
		ia, err := addr.ParseIA(s)
		if err != nil {
			return err
		}
		t.transits[via] = ia
	}
	if t.cfg.Routes == nil && strings.HasPrefix(cfg.Role, "c") {
		t.cfg.Routes = map[string][]string{}
		for s := range cfg.Peers {
			first := "direct"
			if s == "s2" || s == "s3" {
				first = "r1"
			}
			t.cfg.Routes[s] = []string{first, "r2"}
		}
	}
	for peer := range t.cfg.Routes {
		if t.peers[peer] == nil {
			return fmt.Errorf("unknown route peer %s", peer)
		}
	}
	if *readyFile != "" {
		if err = os.Remove(*readyFile); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	go func() {
		seenAll := false
		for {
			complete := t.refresh()
			if complete && !seenAll {
				seenAll = true
				if *readyFile != "" {
					if err := os.WriteFile(*readyFile, []byte("ready\n"), 0600); err != nil {
						log.Fatal(err)
					}
				}
				log.Printf("ready: all required native paths available")
			}
			if !complete {
				time.Sleep(time.Second)
			} else {
				time.Sleep(10 * time.Second)
			}
		}
	}()
	errorsC := make(chan error, 2)
	go func() { errorsC <- t.readNative() }()
	go func() { errorsC <- t.writeNative() }()
	return <-errorsC
}
func main() {
	if err := run(); err != nil {
		log.Fatal(err)
	}
}
