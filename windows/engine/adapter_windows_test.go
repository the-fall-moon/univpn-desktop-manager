package main

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// This opt-in test exercises Wintun with two documentation-only /32 routes.
// The reply is injected in memory. No VPN, DNS or public server is contacted.
func TestTwoLocalAdapters(t *testing.T) {
	if os.Getenv("UVPN_TEST_WINTUN") != "1" {
		t.Skip("opt in from an elevated Windows test terminal")
	}
	if err := checkAdmin(); err != nil {
		t.Fatal(err)
	}
	makeAdapter := func(number int) *adapter {
		t.Helper()
		p := profile{
			Name:    fmt.Sprintf("offline%d", number),
			ID:      fmt.Sprintf("b3c041d5bf8045baca5f7ac549b2880%d", number),
			Client:  netip.MustParseAddr(fmt.Sprintf("10.250.223.%d", number)),
			Targets: []netip.Prefix{netip.MustParsePrefix(fmt.Sprintf("192.0.2.%d/32", 190+number))},
		}
		a, err := createAdapter(p)
		if err != nil {
			t.Fatal(err)
		}
		a.link.Remote = netip.MustParseAddr("10.19.41.7")
		if err := a.ensureRoutes(); err != nil {
			a.close()
			t.Fatal(err)
		}
		return a
	}
	first := makeAdapter(1)
	defer func() {
		if first != nil {
			first.close()
		}
	}()
	second := makeAdapter(2)
	defer second.close()
	localEcho(t, first)
	localEcho(t, second)
	first.close()
	first = nil
	localEcho(t, second)
}

func localEcho(t *testing.T, a *adapter) {
	t.Helper()
	target := a.link.Targets[0]
	if !a.routeOK(target) {
		t.Fatal("route does not belong to test adapter")
	}
	ip := net.IP(target.Addr().AsSlice())
	c, err := net.DialUDP("udp4", &net.UDPAddr{IP: a.link.Local.AsSlice()}, &net.UDPAddr{IP: ip, Port: 42018})
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	const msg = "isolated_wintun_echo_datagram"
	if _, err = c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
	defer cancel()
	for {
		p, err := a.receive(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if len(p) != 28+len(msg) || p[9] != 17 || binary.BigEndian.Uint16(p[22:]) != 42018 {
			continue
		}
		if [4]byte(p[12:16]) != a.link.Remote.As4() {
			t.Fatal("unexpected source")
		}
		// Exchange addresses and ports; one's complement sums are invariant.
		for i := range 4 {
			p[12+i], p[16+i] = p[16+i], p[12+i]
		}
		for i := range 2 {
			p[20+i], p[22+i] = p[22+i], p[20+i]
		}
		if err = a.inject(p); err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 100)
		n, err := c.Read(buf)
		if err != nil || string(buf[:n]) != msg {
			t.Fatalf("echo: %v", err)
		}
		break
	}
}
func TestEventsIsolateProfiles(t *testing.T) {
	p := profile{ID: strings.Repeat("3", 32)}
	e, err := createEvents(p)
	if err != nil {
		t.Fatal(err)
	}
	defer e.close()
	if dup, err := createEvents(p); err == nil {
		dup.close()
		t.Fatal("duplicate login allowed")
	}
	other, err := createEvents(profile{ID: strings.Repeat("7", 32)})
	if err != nil {
		t.Fatal(err)
	}
	defer other.close()
	if err := windows.SetEvent(e["stop"]); err != nil {
		t.Fatal(err)
	}
	v, err := windows.WaitForSingleObject(other["stop"], 0)
	if err != nil || v == 0 {
		t.Fatalf("independent stop: %d %v", v, err)
	}
}
func TestCredentialIdentity(t *testing.T) {
	p := profile{Name: "demo", ID: strings.Repeat("0", 32), Gateway: "VPN.EXAMPLE.ORG", Port: 443}
	if p.vaultTarget() != "UniVPN Desktop 2/demo/0c0d7bad20663941203c56f4e74d3563023f34d2a90888edbbc59970f3647c13" {
		t.Fatal("vault target mismatch")
	}
	pass, err := passwordBytes([]byte{65, 0, 66, 0})
	if err != nil || string(pass) != "AB" {
		t.Fatal("password decoding")
	}
	if _, err = passwordBytes([]byte{65, 0, 0, 0}); err == nil {
		t.Fatal("invalid password")
	}
}
