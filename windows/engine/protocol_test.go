package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"univpn.local/desktop/internal/vpn"
	"univpn.local/desktop/internal/wire"
)

// Standalone, loopback-only TLS fixtures. No user config, credential store or real gateways.
type step func(net.Conn) error

func localGateway(t *testing.T, steps ...step) (vpn.TLSOptions, func()) {
	t.Helper()
	base := httptest.NewTLSServer(nil)
	cert := base.TLS.Certificates[0]
	base.Close()
	l, err := tls.Listen("tcp4", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	done := make(chan error, 1)
	go func() {
		for i, step := range steps {
			c, err := l.Accept()
			if err != nil {
				done <- err
				return
			}
			c.SetDeadline(time.Now().Add(5 * time.Second))
			err = step(c)
			c.Close()
			if err != nil {
				done <- fmt.Errorf("step %d: %w", i+1, err)
				return
			}
		}
		done <- nil
	}()
	sum := sha256.Sum256(cert.Certificate[0])
	return vpn.TLSOptions{Gateway: l.Addr().String(), PinSHA256: hex.EncodeToString(sum[:])}, func() {
		t.Helper()
		select {
		case err := <-done:
			if err != nil {
				t.Fatal(err)
			}
		case <-time.After(6 * time.Second):
			t.Fatal("gateway timeout")
		}
	}
}

func mockFrame(cmd uint16, body []byte) []byte {
	out := make([]byte, 16+len(body))
	copy(out, legacyPrefix)
	binary.BigEndian.PutUint16(out[12:], cmd)
	binary.BigEndian.PutUint16(out[14:], uint16(len(body)))
	copy(out[16:], body)
	return out
}

func discovery(v string) step {
	return func(c net.Conn) error {
		var hello [340]byte
		if _, err := io.ReadFull(c, hello[:]); err != nil {
			return err
		}
		if !bytes.Equal(hello[:8], legacyPrefix) {
			return errors.New("bad hello")
		}
		if v == legacy {
			return wire.WriteAll(c, mockFrame(29, make([]byte, 776)))
		}
		return wire.Write(c, 0, make([]byte, 4))
	}
}

func record(challenge bool) []byte {
	b := make([]byte, 145)
	binary.BigEndian.PutUint32(b, 0xf0f0f0f0)
	binary.BigEndian.PutUint32(b[8:], 91)
	binary.BigEndian.PutUint32(b[12:], 320)
	binary.BigEndian.PutUint32(b[44:], 34)
	copy(b[88:], "mock-cookie")
	if challenge {
		binary.BigEndian.PutUint32(b[4:], 0xffffff9c)
		binary.BigEndian.PutUint16(b[54:], 1)
	}
	return b
}

func primary(c net.Conn) error {
	request, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil {
		return errors.New("malformed auth request")
	}
	q := request.URL.Query()
	if request.URL.Path != "/netextension/netextensionlogin.html" || q.Get("UserName") != "fixture" || q.Get("Password") != " p+?&" || request.Header.Get("Cookie") != "" {
		return errors.New("bad primary request")
	}
	return wire.WriteAll(c, record(true))
}

func secondary(reject bool) step {
	return func(c net.Conn) error {
		request, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			return errors.New("malformed verification request")
		}
		q := request.URL.Query()
		if request.URL.Path != "/checkrdsverificationcode.html" || q.Get("VTID") != "91" || q.Get("UserID") != "34" || q.Get("SessionID") != "320" || q.Get("SMSCode") != "11&+23" || q.Has("Password") || q.Has("UserName") || request.Header.Get("Cookie") != "SVN_SessionID=mock-cookie" {
			return errors.New("bad challenge binding")
		}
		body := record(reject)
		if _, err = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n", len(body)); err != nil {
			return err
		}
		return wire.WriteAll(c, body)
	}
}

func logout(c net.Conn) error {
	r, err := http.ReadRequest(bufio.NewReader(c))
	if err != nil || r.URL.Path != "/logout.html" || r.URL.Query().Has("SMSCode") || r.URL.Query().Has("Password") {
		return errors.New("invalid logout")
	}
	return nil
}

func dataSession(c net.Conn) error {
	var msg [20]byte
	if _, err := io.ReadFull(c, msg[:]); err != nil {
		return err
	}
	if binary.BigEndian.Uint32(msg[8:]) != 34 || msg[13] != 6 || binary.BigEndian.Uint32(msg[16:]) != 0 {
		return errors.New("ACL error")
	}
	reply := mockFrame(6, make([]byte, 20))
	reply[14], reply[15] = 20, 0
	if err := wire.WriteAll(c, reply); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, msg[:16]); err != nil || msg[13] != 3 {
		return errors.New("missing VIP request")
	}
	cfg := make([]byte, 952)
	copy(cfg, []byte{10, 18, 7, 23, 255, 255, 255, 255})
	if err := wire.WriteAll(c, mockFrame(3, cfg)); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, msg[:19]); err != nil || msg[13] != 2 || string(msg[16:19]) != "out" {
		return errors.New("missing packet")
	}
	if err := wire.WriteAll(c, mockFrame(2, []byte("in"))); err != nil {
		return err
	}
	io.Copy(io.Discard, c)
	return nil
}

func TestLegacySMSOverTLS(t *testing.T) {
	for _, reject := range []bool{false, true} {
		t.Run(fmt.Sprint("reject=", reject), func(t *testing.T) {
			steps := []step{discovery(legacy), primary, secondary(reject)}
			if !reject {
				steps = append(steps, dataSession)
			}
			steps = append(steps, logout)
			opts, wait := localGateway(t, steps...)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			kind, err := identify(ctx, &opts)
			if err != nil || kind != legacy {
				t.Fatalf("discovery: %v", err)
			}
			calls := 0
			s, vip, err := openSession(ctx, kind, vpn.Options{TLS: opts, Username: "fixture", Password: []byte(" p+?&"), OTP: func(context.Context) ([]byte, error) { calls++; return []byte("11&+23"), nil }})
			if calls != 1 {
				t.Fatalf("expected one OTP challenge, got %d, err %v", calls, err)
			}
			if reject {
				if err == nil || s != nil || !strings.Contains(err.Error(), "未通过") {
					t.Fatalf("unexpected authentication result: %v", err)
				}
			} else {
				if err != nil {
					t.Fatal(err)
				}
				if vip != netip.MustParseAddr("10.18.7.23") {
					t.Fatal("incorrect address")
				}
				once := false
				received := make(chan string, 1)
				_ = s.Run(ctx, func(b []byte) error { received <- string(b); cancel(); return nil }, func(ctx context.Context) ([]byte, error) {
					if !once {
						once = true
						return []byte("out"), nil
					}
					<-ctx.Done()
					return nil, ctx.Err()
				})
				s.Close()
				select {
				case got := <-received:
					if got != "in" {
						t.Fatal("wrong packet")
					}
				default:
					t.Fatal("no data")
				}
			}
			wait()
		})
	}
}

func TestGatewayDiscoveryV1(t *testing.T) {
	opt, wait := localGateway(t, discovery(v1))
	version, err := identify(context.Background(), &opt)
	if err != nil || version != v1 {
		t.Fatalf("v1: %v", err)
	}
	wait()
}

func TestLegacyRejectUnsafeOrPartial(t *testing.T) {
	badCookie, hostID, negative, badFlag := record(true), record(true), record(false), record(false)
	badCookie[88] = '\n'
	binary.BigEndian.PutUint32(hostID[28:], 1)
	binary.BigEndian.PutUint32(negative[4:], 0xffffff9c)
	binary.BigEndian.PutUint16(badFlag[54:], 2)
	for _, b := range [][]byte{nil, record(true)[:87], record(false)[:94], badCookie, hostID, negative, badFlag} {
		if _, err := parseAuthRecord(b); err == nil || strings.Contains(err.Error(), "mock-cookie") {
			t.Fatal("unsafe authentication record")
		}
	}
}

func TestLegacyCancelDoesNotResend(t *testing.T) {
	opt, wait := localGateway(t, primary, logout)
	_, err := authenticateLegacy(context.Background(), vpn.Options{TLS: opt, Username: "fixture", Password: []byte(" p+?&"), OTP: func(context.Context) ([]byte, error) { return nil, context.Canceled }})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancellation: %v", err)
	}
	wait()
}

func TestLegacyUnconfirmedSMSStopsAfterOneSubmission(t *testing.T) {
	// An HTTP response with login text is not an authorization to start
	// a tunnel or repeat either step. Only the pending session is released.
	respond := func(c net.Conn) error {
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil || r.URL.Path != "/checkrdsverificationcode.html" || r.URL.Query().Get("SMSCode") != "mock-otp" {
			return errors.New("expected one SMS confirmation")
		}
		_, err = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 40\r\n\r\n%-40s", "login mock-private-value")
		return err
	}
	tlsOpts, wait := localGateway(t, primary, respond, logout)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	inputs := 0
	s, vip, err := openSession(ctx, legacy, vpn.Options{
		TLS: tlsOpts, Username: "fixture", Password: []byte(" p+?&"),
		OTP: func(context.Context) ([]byte, error) {
			inputs++
			return []byte("mock-otp"), nil
		},
	})
	var failure *responseError
	if !errors.As(err, &failure) || failure.code != 29 || s != nil || vip.IsValid() || inputs != 1 {
		t.Fatalf("expected one unresolved SMS challenge, got %d prompts, %v", inputs, err)
	}
	if strings.Contains(err.Error(), "mock-") {
		t.Fatal("sensitive response or verification input in diagnostic")
	}
	wait()
}

// The native Windows gateway uses the bare IPv4 host even on a non-default
// port. A zero numeric SessionID selects a different request, not SessionID=0.
// Both cases use a new verified TLS socket and exactly one OTP submission.
func TestLegacyWindowsSMSFormats(t *testing.T) {
	for _, tc := range []struct {
		name        string
		session     uint32
		ids, cookie string
	}{
		{"combined-cookie", 0, "VTID=91&", "UserID=34&SVN_SessionID=mock-cookie;"},
		{"session-id", 320, "VTID=91&UserID=34&SessionID=320&", "SVN_SessionID=mock-cookie"},
		{"signed-session-id", 0x80000001, "VTID=91&UserID=34&SessionID=-2147483647&", "SVN_SessionID=mock-cookie"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var wrong []string
			check := func(c net.Conn, phase string) (*http.Request, error) {
				req, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					return nil, errors.New("could not parse request")
				}
				if req.Method != "GET" || req.Host != "127.0.0.1" {
					wrong = append(wrong, phase+" host")
				}
				if req.Header.Get("Accept-Language") != "zh-cn" || !strings.HasSuffix(req.UserAgent(), ")OS=Windows64") {
					wrong = append(wrong, phase+" Windows client marker")
				}
				if phase != "login" {
					if len(req.Header.Values("Cookie")) != 1 || req.Header.Get("Cookie") != tc.cookie {
						wrong = append(wrong, phase+" cookie")
					}
					want := tc.ids
					if phase == "sms" {
						want += "SMSCode=01%2B%26&"
					}
					if req.URL.RawQuery != want+"SelectLanguage=2&" {
						wrong = append(wrong, phase+" parameters")
					}
				}
				return req, nil
			}
			reply := func(prompt bool) []byte {
				b := record(prompt)
				binary.BigEndian.PutUint32(b[12:], tc.session)
				return b
			}
			login := func(c net.Conn) error {
				r, err := check(c, "login")
				if err != nil || r.URL.Path != "/netextension/netextensionlogin.html" || r.Header.Get("Cookie") != "" {
					return errors.New("unexpected primary request")
				}
				return wire.WriteAll(c, reply(true))
			}
			verify := func(c net.Conn) error {
				r, err := check(c, "sms")
				if err != nil || r.URL.Path != "/checkrdsverificationcode.html" {
					return errors.New("unexpected verification request")
				}
				if len(wrong) > 0 {
					// Model the observed failure with synthetic text, not a captured page.
					_, err = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 40\r\n\r\n%-40s", "login mock-private-value")
					return err
				}
				return wire.WriteAll(c, reply(false))
			}
			release := func(c net.Conn) error {
				r, err := check(c, "logout")
				if err != nil || r.URL.Path != "/logout.html" {
					return errors.New("unexpected logout")
				}
				return nil
			}
			opts, wait := localGateway(t, login, verify, release)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			prompts := 0
			result, err := authenticateLegacy(ctx, vpn.Options{TLS: opts, Username: "fixture", Password: []byte("mock"), OTP: func(context.Context) ([]byte, error) {
				prompts++
				return []byte("01+&"), nil
			}})
			if err == nil {
				result.logout(opts)
			}
			wait()
			if len(wrong) > 0 || err != nil || prompts != 1 || result.sms || result.uid != 34 || result.session != tc.session {
				t.Fatalf("contract mismatches %v, prompts %d, result %v", wrong, prompts, err)
			}
		})
	}
}
