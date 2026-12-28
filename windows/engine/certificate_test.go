package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"net"
	"strings"
	"testing"
	"time"
)

func TestGatewayTrustReview(t *testing.T) {
	// A failed handshake must not proceed to the application hello or
	// silently re-dial. Only the independently checked pin gets a second dial.
	denied := func(c net.Conn) error {
		var b [1]byte
		if n, err := c.Read(b[:]); n != 0 || err == nil {
			return errors.New("untrusted connection sent application data")
		}
		return nil
	}
	opt, wait := localGateway(t, denied, denied, discovery(legacy))
	fingerprint := opt.PinSHA256
	opt.PinSHA256 = ""
	kind, err := identify(context.Background(), &opt)
	var review *certificateReview
	if kind != "" || opt.PinSHA256 != "" || !errors.As(err, &review) || review.fingerprint != fingerprint {
		t.Fatalf("missing review for untrusted CA: %v", err)
	}
	if !strings.Contains(err.Error(), "SHA-256") || !strings.Contains(err.Error(), "证书") {
		t.Fatal("missing terminal recovery instructions")
	}
	opt.PinSHA256 = strings.Repeat("0", 64)
	kind, err = identify(context.Background(), &opt)
	var failure *responseError
	if kind != "" || !errors.As(err, &failure) || failure.code != 31 || errors.As(err, &review) || opt.PinSHA256 != strings.Repeat("0", 64) {
		t.Fatalf("unexpected pin mismatch handling: %v", err)
	}
	opt.PinSHA256 = fingerprint
	kind, err = identify(context.Background(), &opt)
	if err != nil || kind != legacy || opt.PinSHA256 != fingerprint {
		t.Fatal("verified pin failed", err)
	}
	wait()
}

func TestOnlyValidUntrustedLeafCanBeReviewed(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name     string
		from, to time.Duration
		cause    error
		code     int
	}{
		{"expired", -2 * time.Hour, -time.Hour, x509.UnknownAuthorityError{}, 32},
		{"future", time.Hour, 2 * time.Hour, x509.UnknownAuthorityError{}, 32},
		{"hostname", -time.Hour, time.Hour, x509.HostnameError{}, 33},
		{"invalid chain", -time.Hour, time.Hour, x509.CertificateInvalidError{Reason: x509.Expired}, 32},
		{"policy", -time.Hour, time.Hour, x509.CertificateInvalidError{Reason: x509.IncompatibleUsage}, 34},
	} {
		t.Run(tc.name, func(t *testing.T) {
			leaf := &x509.Certificate{Raw: []byte("leaf"), NotBefore: now.Add(tc.from), NotAfter: now.Add(tc.to)}
			err := explainCertificate(&tls.CertificateVerificationError{UnverifiedCertificates: []*x509.Certificate{leaf}, Err: tc.cause}, false)
			var failure *responseError
			if !errors.As(err, &failure) || failure.code != tc.code {
				t.Fatal("expected hard failure")
			}
		})
	}
	other := errors.New("network unavailable")
	if explainCertificate(other, false) != other {
		t.Fatal("masked a non-TLS error")
	}
}
