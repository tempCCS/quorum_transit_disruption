// SCION/UDP pilot endpoint. Keys are public deterministic lab fixtures.
package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/daemon"
	"github.com/scionproto/scion/pkg/daemon/types"
	"github.com/scionproto/scion/pkg/snet"
)

const phase = "scion-grants/v1/vote"

// The challenge identifies the common proposal for this synthetic voting round.
// Route and signer identify the request attempt and are covered by the reply signature.
type request struct {
	Phase string `json:"phase"`
	Nonce string `json:"nonce"`
	Round int    `json:"round"`
	Peer  string `json:"peer"`
	Route string `json:"route"`
}

type reply struct {
	Vote      request `json:"vote"`
	Signature []byte  `json:"signature"`
}

func fixtureKey(id string) ed25519.PrivateKey {
	seed := sha256.Sum256([]byte("scion-grants/public-test-key/" + id))
	return ed25519.NewKeyFromSeed(seed[:])
}

type timeoutOnly struct{}

func (timeoutOnly) Handle(*snet.Packet) error { return nil }

func open(daemonAddress, listen string) (daemon.Connector, *snet.Conn, addr.IA, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	dc, err := daemon.NewAutoConnector(ctx, daemon.WithDaemon(daemonAddress))
	if err != nil {
		return nil, nil, 0, err
	}
	topo, err := daemon.LoadTopology(ctx, dc)
	if err != nil {
		dc.Close()
		return nil, nil, 0, err
	}
	local, err := net.ResolveUDPAddr("udp", listen)
	if err != nil {
		dc.Close()
		return nil, nil, 0, err
	}
	network := snet.SCIONNetwork{Topology: topo, SCMPHandler: timeoutOnly{}}
	conn, err := network.Listen(ctx, "udp", local)
	if err != nil {
		dc.Close()
		return nil, nil, 0, err
	}
	return dc, conn, topo.LocalIA, nil
}

func ready(file string) error {
	if file == "" {
		return nil
	}
	return os.WriteFile(file, []byte("ready\n"), 0600)
}

func serve(args []string) error {
	f := flag.NewFlagSet("serve", flag.ContinueOnError)
	d := f.String("daemon", "", "SCION daemon host:port")
	addr := f.String("listen", "", "local IP:port")
	id := f.String("id", "", "fixture voter ID")
	marker := f.String("ready-file", "", "write after listening")
	if err := f.Parse(args); err != nil {
		return err
	}
	if *d == "" || *addr == "" || *id == "" {
		return errors.New("serve requires -daemon, -listen and -id")
	}
	dc, conn, _, err := open(*d, *addr)
	if err != nil {
		return err
	}
	defer dc.Close()
	defer conn.Close()
	key := fixtureKey(*id)
	if err := ready(*marker); err != nil {
		return err
	}
	buf := make([]byte, 2048)
	for {
		n, src, err := conn.ReadFrom(buf)
		if err != nil {
			return err
		}
		var req request
		if json.Unmarshal(buf[:n], &req) != nil || req.Peer != *id || req.Phase != phase || len(req.Nonce) != 32 || req.Round <= 0 || req.Route == "" {
			continue
		}
		msg, err := json.Marshal(req)
		if err != nil {
			return err
		}
		payload, err := json.Marshal(reply{Vote: req, Signature: ed25519.Sign(key, msg)})
		if err != nil {
			return err
		}
		// snet constructs src with the incoming packet's reverse forwarding path.
		if _, err = conn.WriteTo(payload, src); err != nil {
			return err
		}
	}
}

type route struct {
	ID  string `json:"id"`
	Via string `json:"via"`
}
type peer struct {
	ID     string  `json:"id"`
	Weight int     `json:"weight"`
	Remote string  `json:"remote"`
	Routes []route `json:"routes"`
}
type config struct {
	Daemon     string `json:"daemon"`
	Listen     string `json:"listen"`
	Self       string `json:"self"`
	SelfWeight int    `json:"self_weight"`
	Threshold  int    `json:"threshold"`
	DeadlineMS int    `json:"deadline_ms"`
	RetryMS    int    `json:"retry_ms"`
	ObserveMS  int    `json:"observe_ms"`
	Rounds     int    `json:"rounds"`
	Ready      string `json:"ready_file"`
	Start      string `json:"start_file"`
	Peers      []peer `json:"peers"`
}

func (cfg config) validate() error {
	if cfg.Daemon == "" || cfg.Listen == "" || cfg.Self == "" || cfg.SelfWeight < 0 || cfg.Threshold <= 0 || cfg.Rounds <= 0 || cfg.DeadlineMS <= 0 || cfg.ObserveMS < cfg.DeadlineMS || cfg.RetryMS <= 0 || cfg.RetryMS >= cfg.ObserveMS {
		return errors.New("invalid socket, weights, rounds, retry or observation times")
	}
	ids := map[string]bool{cfg.Self: true}
	total := cfg.SelfWeight
	for _, p := range cfg.Peers {
		if p.ID == "" || ids[p.ID] || p.Weight <= 0 || p.Remote == "" || len(p.Routes) < 1 || len(p.Routes) > 2 {
			return fmt.Errorf("invalid or duplicate peer %q", p.ID)
		}
		ids[p.ID] = true
		total += p.Weight
		for _, r := range p.Routes {
			if r.ID == "" || r.Via == "" {
				return fmt.Errorf("empty route for %s", p.ID)
			}
		}
		if len(p.Routes) == 2 && (p.Routes[0].ID == p.Routes[1].ID || p.Routes[0].Via == p.Routes[1].Via) {
			return fmt.Errorf("repeated path for %s", p.ID)
		}
	}
	if cfg.Threshold > total {
		return errors.New("threshold exceeds committee weight")
	}
	return nil
}

type resolved struct {
	route
	address     snet.UDPAddr
	fingerprint string
	interfaces  []string
	expiry      time.Time
}

func resolve(dc daemon.Connector, local addr.IA, remote *snet.UDPAddr, r route) (resolved, error) {
	via, err := addr.ParseIA(r.Via)
	if err != nil {
		return resolved{}, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
	defer cancel()
	for {
		paths, err := dc.Paths(ctx, remote.IA, local, types.PathReqFlags{})
		if err != nil {
			return resolved{}, err
		}
		var best snet.Path
		for _, p := range paths {
			m := p.Metadata()
			if m == nil || len(m.Interfaces) != 4 || !m.Expiry.After(time.Now()) {
				continue
			}
			// A two-link path has interfaces [source, transit-in, transit-out, destination].
			a := m.Interfaces
			if a[0].IA != local || a[1].IA != via || a[2].IA != via || a[3].IA != remote.IA {
				continue
			}
			if best == nil || m.Fingerprint().String() < best.Metadata().Fingerprint().String() {
				best = p
			}
		}
		if best != nil {
			m := best.Metadata()
			dest := *remote
			dest.Path = best.Dataplane()
			dest.NextHop = best.UnderlayNextHop()
			path := resolved{route: r, address: dest, fingerprint: m.Fingerprint().String(), expiry: m.Expiry}
			for _, intf := range m.Interfaces {
				path.interfaces = append(path.interfaces, intf.String())
			}
			return path, nil
		}
		select {
		case <-ctx.Done():
			return resolved{}, fmt.Errorf("no path %s via %s to %s: %w", local, via, remote.IA, ctx.Err())
		case <-time.After(200 * time.Millisecond):
		}
	}
}

type voter struct {
	peer
	key   ed25519.PublicKey
	paths []resolved
}
type attempt struct {
	Peer        string    `json:"peer"`
	Route       string    `json:"route"`
	Via         string    `json:"via"`
	Fingerprint string    `json:"fingerprint"`
	Interfaces  []string  `json:"interfaces"`
	Expiry      time.Time `json:"expiry"`
	ElapsedMS   float64   `json:"elapsed_ms"`
	Bytes       int       `json:"bytes"`
}
type receipt struct {
	Peer        string  `json:"peer"`
	Route       string  `json:"route"`
	ElapsedMS   float64 `json:"elapsed_ms"`
	Bytes       int     `json:"bytes"`
	SignedReply []byte  `json:"signed_reply"`
}
type result struct {
	Round            int       `json:"round"`
	Nonce            string    `json:"nonce"`
	Phase            string    `json:"phase"`
	DeadlineMS       int       `json:"deadline_ms"`
	Attempts         []attempt `json:"attempts"`
	Receipts         []receipt `json:"receipts"`
	DuplicateReplies int       `json:"duplicate_replies"`
	ReplyBytes       int       `json:"reply_bytes"`
	TimelyWeight     int       `json:"timely_weight"`
	QuorumMS         *float64  `json:"quorum_ms"`
}

func elapsed(start time.Time) float64 { return float64(time.Since(start)) / float64(time.Millisecond) }

func runRound(conn *snet.Conn, cfg config, voters []voter, round int) (result, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return result{}, err
	}
	out := result{Round: round, Phase: phase, Nonce: hex.EncodeToString(random[:]), DeadlineMS: cfg.DeadlineMS, Receipts: []receipt{}, TimelyWeight: cfg.SelfWeight}
	received := make(map[string]bool)
	sent := make(map[request]*voter)
	total := cfg.SelfWeight
	if total >= cfg.Threshold {
		zero := 0.
		out.QuorumMS = &zero
	}
	start := time.Now()
	end := start.Add(time.Duration(cfg.ObserveMS) * time.Millisecond)
	retry := start.Add(time.Duration(cfg.RetryMS) * time.Millisecond)
	send := func(index int) error {
		for i := range voters {
			p := &voters[i]
			if received[p.ID] || index >= len(p.paths) {
				continue
			}
			r := p.paths[index]
			if !r.expiry.After(end) {
				return fmt.Errorf("path %s expires before observation ends", r.ID)
			}
			req := request{phase, out.Nonce, round, p.ID, r.ID}
			payload, err := json.Marshal(req)
			if err != nil {
				return err
			}
			t := elapsed(start)
			n, err := conn.WriteTo(payload, &r.address)
			if err != nil {
				return fmt.Errorf("send %s/%s: %w", p.ID, r.ID, err)
			}
			sent[req] = p
			out.Attempts = append(out.Attempts, attempt{p.ID, r.ID, r.Via, r.fingerprint, r.interfaces, r.expiry, t, n})
		}
		return nil
	}
	if err := send(0); err != nil {
		return out, err
	}
	buf := make([]byte, 2048)
	retried := false
	for time.Now().Before(end) {
		if !retried && !time.Now().Before(retry) {
			if err := send(1); err != nil {
				return out, err
			}
			retried = true
		}
		until := end
		if !retried {
			until = retry
		}
		if err := conn.SetReadDeadline(until); err != nil {
			return out, err
		}
		n, src, err := conn.ReadFrom(buf)
		if errors.Is(err, os.ErrDeadlineExceeded) {
			continue
		}
		if err != nil {
			return out, err
		}
		var rep reply
		if json.Unmarshal(buf[:n], &rep) != nil {
			continue
		}
		p := sent[rep.Vote]
		if p == nil {
			continue
		}
		remote := p.paths[0].address
		from, ok := src.(*snet.UDPAddr)
		if !ok || remote.IA != from.IA || remote.Host.String() != from.Host.String() {
			continue
		}
		body, err := json.Marshal(rep.Vote)
		if err != nil {
			return out, err
		}
		if !ed25519.Verify(p.key, body, rep.Signature) {
			continue
		}
		t := elapsed(start)
		if t > float64(cfg.ObserveMS) {
			break
		}
		out.ReplyBytes += n
		if received[p.ID] {
			out.DuplicateReplies++
			continue
		}
		received[p.ID] = true
		out.Receipts = append(out.Receipts, receipt{p.ID, rep.Vote.Route, t, n, append([]byte(nil), buf[:n]...)})
		total += p.Weight
		if t <= float64(cfg.DeadlineMS) {
			out.TimelyWeight += p.Weight
		}
		if total >= cfg.Threshold && out.QuorumMS == nil {
			out.QuorumMS = &t
		}
	}
	return out, nil
}

func collect(args []string) error {
	flags := flag.NewFlagSet("collect", flag.ContinueOnError)
	file := flags.String("config", "", "collector configuration")
	if err := flags.Parse(args); err != nil {
		return err
	}
	f, err := os.Open(*file)
	if err != nil {
		return err
	}
	defer f.Close()
	var cfg config
	decoder := json.NewDecoder(f)
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return err
	}
	if err := cfg.validate(); err != nil {
		return err
	}
	dc, conn, local, err := open(cfg.Daemon, cfg.Listen)
	if err != nil {
		return err
	}
	defer dc.Close()
	defer conn.Close()
	var voters []voter
	for _, p := range cfg.Peers {
		remote, err := snet.ParseUDPAddr(p.Remote)
		if err != nil {
			return err
		}
		v := voter{peer: p, key: fixtureKey(p.ID).Public().(ed25519.PublicKey)}
		for _, r := range p.Routes {
			selected, err := resolve(dc, local, remote, r)
			if err != nil {
				return err
			}
			v.paths = append(v.paths, selected)
		}
		voters = append(voters, v)
	}
	if err := ready(cfg.Ready); err != nil {
		return err
	}
	gateDeadline := time.Now().Add(120 * time.Second)
	for cfg.Start != "" {
		_, err = os.Stat(cfg.Start)
		if err == nil {
			break
		}
		if !errors.Is(err, os.ErrNotExist) {
			return err
		}
		if time.Now().After(gateDeadline) {
			return errors.New("timed out waiting for controller start file")
		}
		time.Sleep(2 * time.Millisecond)
	}
	enc := json.NewEncoder(os.Stdout)
	for i := 1; i <= cfg.Rounds; i++ {
		r, err := runRound(conn, cfg, voters, i)
		if err != nil {
			return err
		}
		if err := enc.Encode(r); err != nil {
			return err
		}
	}
	return nil
}

func main() {
	var err error
	switch {
	case len(os.Args) > 1 && os.Args[1] == "serve":
		err = serve(os.Args[2:])
	case len(os.Args) > 1 && os.Args[1] == "collect":
		err = collect(os.Args[2:])
	default:
		err = errors.New("usage: vote serve [flags] | vote collect -config FILE")
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
