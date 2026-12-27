package packet

import (
	"encoding/binary"
	"net/netip"
	"testing"
)

func sampleLink() Link {
	return Link{Local: netip.MustParseAddr("10.250.0.2"), Remote: netip.MustParseAddr("10.20.0.31"), Targets: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
}
func TestTranslateTCP(t *testing.T) {
	l := sampleLink()
	peer := [4]byte{192, 0, 2, 17}
	for _, out := range []bool{true, false} {
		src, dst := l.Local.As4(), peer
		if !out {
			src, dst = peer, l.Remote.As4()
		}
		b := ipv4(src, dst, 6, make([]byte, 35))
		b[32] = 5 << 4
		binary.BigEndian.PutUint16(b[36:], tcpChecksum(b[12:16], b[16:20], b[20:]))
		if !l.Translate(b, out) {
			t.Fatal("allowed TCP refused")
		}
		if checksum(b[:20]) != 0 || tcpChecksum(b[12:16], b[16:20], b[20:]) != 0 {
			t.Fatal("bad translated checksum")
		}
		if out && [4]byte(b[12:16]) != l.Remote.As4() || !out && [4]byte(b[16:20]) != l.Local.As4() {
			t.Fatal("bad mapping")
		}
	}
}
func TestIsolatedCIDRs(t *testing.T) {
	l := sampleLink()
	peer := [4]byte{192, 0, 2, 17}
	other := [4]byte{203, 0, 113, 1}
	for _, test := range []struct {
		src, dst [4]byte
		out      bool
	}{
		{l.Local.As4(), other, true}, {other, peer, true}, {other, l.Remote.As4(), false}, {peer, other, false},
	} {
		if l.Translate(ipv4(test.src, test.dst, 17, make([]byte, 40)), test.out) {
			t.Fatal("foreign flow accepted")
		}
	}
	a := ipv4(l.Local.As4(), peer, 17, make([]byte, 40))
	if !l.Translate(a, true) || binary.BigEndian.Uint16(a[26:]) != 0 {
		t.Fatal("UDP with disabled checksum")
	}
	if l.Translate(a[:17], false) || l.Translate(a[:30], true) {
		t.Fatal("truncated packet")
	}
}
