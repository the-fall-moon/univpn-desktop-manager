package packet

import (
	"encoding/binary"
	"net/netip"
)

// Link maps a distinct Windows /32 to the VIP that this gateway assigned.
// Gateways can independently allocate the same VIP to concurrent profiles.
type Link struct {
	Local, Remote netip.Addr
	Targets       []netip.Prefix
}

func (l Link) allowed(ip netip.Addr) bool {
	if !ip.Is4() || !ip.IsGlobalUnicast() || ip == l.Local {
		return false
	}
	for _, n := range l.Targets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// Translate changes only the tunnel end of the packet. The Wintun adapter is
// not a default route. Recheck the peer even when the OS chose this interface.
func (l Link) Translate(p []byte, outbound bool) bool {
	if len(p) < 20 || p[0]>>4 != 4 || int(binary.BigEndian.Uint16(p[2:])) != len(p) {
		return false
	}
	h := int(p[0]&15) * 4
	if h < 20 || h > len(p) {
		return false
	}
	src, dst := netip.AddrFrom4([4]byte(p[12:16])), netip.AddrFrom4([4]byte(p[16:20]))
	idx, from, to, other := 12, l.Local, l.Remote, dst
	if !outbound {
		idx, from, to, other = 16, l.Remote, l.Local, src
	}
	if netip.AddrFrom4([4]byte(p[idx:idx+4])) != from || !l.allowed(other) {
		return false
	}
	offset := int(binary.BigEndian.Uint16(p[6:])&0x1fff) * 8
	payload := p[h:]
	check := -1
	switch p[9] {
	case protoTCP:
		check = 16
	case protoUDP:
		check = 6
	case protoICMP:
		if offset == 0 && (len(payload) < 8 || (outbound && payload[0] != 8) || (!outbound && payload[0] != 0)) {
			return false
		}
	default:
		return false
	}
	if offset == 0 && len(payload) < 8 {
		return false
	}
	old, newAddr := from.As4(), to.As4()
	// RFC 1624 incremental checksum adjustment also works with fragments.
	if check >= offset && check-offset+2 <= len(payload) {
		field := payload[check-offset:]
		if p[9] != protoUDP || binary.BigEndian.Uint16(field) != 0 {
			v := replaceAddr(binary.BigEndian.Uint16(field), old, newAddr)
			if p[9] == protoUDP && v == 0 {
				v = 0xffff
			}
			binary.BigEndian.PutUint16(field, v)
		}
	}
	copy(p[idx:], newAddr[:])
	binary.BigEndian.PutUint16(p[10:], replaceAddr(binary.BigEndian.Uint16(p[10:]), old, newAddr))
	return true
}

func replaceAddr(v uint16, old, next [4]byte) uint16 {
	sum := uint32(^v)
	for i := 0; i < 4; i += 2 {
		sum += uint32(^binary.BigEndian.Uint16(old[i:])) + uint32(binary.BigEndian.Uint16(next[i:]))
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}
