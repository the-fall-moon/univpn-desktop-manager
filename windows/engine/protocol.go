// The V1 implementation is the pinned univpn-cli engine (see windows/licenses).
// Legacy frame identification rules are adapted from UniSpoke (MIT).
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"time"

	"univpn.local/desktop/internal/vpn"
	"univpn.local/desktop/internal/wire"
)

const v1 = "V1"
const legacy = "Legacy"
const timeout = 15 * time.Second

var legacyPrefix = []byte{0xfe, 0xfc, 0xef, 0xbe, 0xc1, 0x92, 0xa4, 0xd6}

// Detect only after checking the certificate, before reading credentials.
// Unknown responses never trigger a login or a fallback authentication.
func identify(ctx context.Context, opt *vpn.TLSOptions) (string, error) {
	host, _, err := net.SplitHostPort(opt.Gateway)
	if err != nil {
		return "", err
	}
	conn, err := vpn.DialTLS(ctx, *opt)
	if err != nil {
		return "", explainCertificate(err, opt.PinSHA256 != "")
	}
	defer conn.Close()
	// The discovery connection used system PKI or a previously approved pin.
	// Require the same leaf on every TLS channel in this login attempt.
	sum := sha256.Sum256(conn.ConnectionState().PeerCertificates[0].Raw)
	opt.PinSHA256 = hex.EncodeToString(sum[:])
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	hello, err := wire.Hello(host)
	if err != nil {
		return "", err
	}
	conn.SetDeadline(time.Now().Add(timeout))
	if err = wire.WriteAll(conn, hello); err != nil {
		return "", err
	}
	var head [8]byte
	if _, err = io.ReadFull(conn, head[:]); err != nil {
		return "", err
	}
	if bytes.Equal(head[:], legacyPrefix) {
		var rest [8]byte
		if _, err := io.ReadFull(conn, rest[:]); err != nil {
			return "", err
		}
		if binary.BigEndian.Uint16(rest[4:]) != 29 || binary.BigEndian.Uint16(rest[6:]) != 776 {
			return "", errors.New("不支持的 Legacy 握手，未提交登录")
		}
		if _, err := io.CopyN(io.Discard, conn, 776); err != nil {
			return "", err
		}
		return legacy, nil
	}
	if bytes.Equal(head[:4], legacyPrefix[4:]) && head[4] == 1 {
		body, err := wire.Expect(io.MultiReader(bytes.NewReader(head[:]), conn), wire.FirstConnect)
		if err == nil && len(body) >= 4 && binary.BigEndian.Uint32(body) == 0 {
			return v1, nil
		}
		return "", errors.New("网关未接受 UniVPN v1 握手")
	}
	return "", errors.New("未知的 VPN 网关协议，未提交登录")
}

type tunnel interface {
	Close()
	Run(context.Context, func([]byte) error, func(context.Context) ([]byte, error)) error
}

func openSession(ctx context.Context, kind string, opt vpn.Options) (tunnel, netip.Addr, error) {
	switch kind {
	case v1:
		s, err := vpn.Login(ctx, opt)
		if err != nil {
			return nil, netip.Addr{}, err
		}
		return s, s.VIP, nil
	case legacy:
		return loginLegacy(ctx, opt)
	}
	return nil, netip.Addr{}, errors.New("未知的 VPN 协议，未发起登录")
}
