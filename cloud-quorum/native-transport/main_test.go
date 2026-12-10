package main

import (
	"bytes"
	"testing"

	"github.com/scionproto/scion/pkg/addr"
	"github.com/scionproto/scion/pkg/slayers/path"
	sp "github.com/scionproto/scion/pkg/slayers/path/scion"
	"github.com/scionproto/scion/pkg/snet"
)

// Incoming segments can run in either construction direction. The observed
// interface must agree in both cases, and copying the socket read buffer for
// the next packet must leave the previous packet's cached reply path intact.
func TestReceivedIngressAndReplyPath(t *testing.T) {
	for _, forward := range []bool{false, true} {
		last := path.HopField{ConsEgress: 2}
		if forward {
			last = path.HopField{ConsIngress: 2}
		}
		dec := sp.Decoded{
			Base: sp.Base{
				PathMeta: sp.MetaHdr{CurrHF: 1, SegLen: [3]uint8{2}},
				NumINF:   1, NumHops: 2,
			},
			InfoFields: []path.InfoField{{ConsDir: forward}},
			HopFields:  []path.HopField{{ConsEgress: 8}, last},
		}
		raw := make([]byte, dec.Len())
		if err := dec.SerializeTo(raw); err != nil {
			t.Fatal(err)
		}
		before := bytes.Clone(raw)
		var p capturePather
		reply, err := p.ReplyPath(snet.RawPath{PathType: sp.PathType, Raw: raw})
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(raw, before) || p.observed.Ingress != 2 || len(p.observed.Hops) != 2 {
			t.Fatalf("unexpected wire evidence: %+v", p.observed)
		}
		clear(raw)
		returnPath := reply.(snet.RawReplyPath).Path
		back := make([]byte, returnPath.Len())
		if err := returnPath.SerializeTo(back); err != nil {
			t.Fatal(err)
		}
		var result sp.Decoded
		if err := result.DecodeFromBytes(back); err != nil {
			t.Fatal(err)
		}
		if result.PathMeta.CurrHF != 0 || result.NumHops != 2 || result.HopFields[0] != last ||
			result.InfoFields[0].ConsDir == forward {
			t.Fatalf("invalid reversed path: %+v", result)
		}
	}
}

func TestPathCatalogueExcludesBothTransitPaths(t *testing.T) {
	local := addr.MustParseIA("1-ff00:0:301")
	remote := addr.MustParseIA("1-ff00:0:201")
	r1 := addr.MustParseIA("1-ff00:0:110")
	r2 := addr.MustParseIA("1-ff00:0:111")
	node := transport{local: local, transits: map[string]addr.IA{"r1": r1, "r2": r2}}
	for _, test := range []struct {
		ases []addr.IA
		want string
	}{
		{[]addr.IA{local, remote}, "direct"},
		{[]addr.IA{local, r1, r1, remote}, "r1"},
		{[]addr.IA{local, r2, r2, remote}, "r2"},
		{[]addr.IA{local, r1, r1, r2, r2, remote}, ""},
		{[]addr.IA{local, r1, r2, remote}, ""},
		{[]addr.IA{remote, local}, ""},
	} {
		interfaces := make([]snet.PathInterface, len(test.ases))
		for i, ia := range test.ases {
			interfaces[i] = snet.PathInterface{IA: ia}
		}
		if got := node.pathVia(interfaces, remote); got != test.want {
			t.Errorf("%v: got %q, want %q", test.ases, got, test.want)
		}
	}
}
