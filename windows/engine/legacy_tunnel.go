// Legacy TLS transport. Always honor the gateway's authentication decision.
// No session resumption, background login or alternate unauthenticated path.
package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"sync"
	"time"

	"univpn.local/desktop/internal/vpn"
	"univpn.local/desktop/internal/wire"
)

type legacySession struct {
	net.Conn
	tls     vpn.TLSOptions
	auth    legacyAuth
	writeMu sync.Mutex
	once    sync.Once
}

func (s *legacySession) Close() {
	s.once.Do(func() {
		s.Conn.Close()
		s.auth.logout(s.tls)
	})
}

func (s *legacySession) write(cmd uint16, packet []byte) error {
	if len(packet) > 65535 {
		return errors.New("oversized Legacy packet")
	}
	frame := make([]byte, 16+len(packet))
	copy(frame, legacyPrefix)
	binary.BigEndian.PutUint32(frame[8:], s.auth.uid)
	binary.BigEndian.PutUint16(frame[12:], cmd)
	binary.BigEndian.PutUint16(frame[14:], uint16(len(packet)))
	copy(frame[16:], packet)
	s.writeMu.Lock()
	defer s.writeMu.Unlock()
	s.SetWriteDeadline(time.Now().Add(timeout))
	return wire.WriteAll(s.Conn, frame)
}

func (s *legacySession) read(d time.Duration) (uint16, []byte, error) {
	s.SetReadDeadline(time.Now().Add(d))
	var header [16]byte
	if _, err := io.ReadFull(s.Conn, header[:]); err != nil {
		return 0, nil, err
	}
	if !bytes.Equal(header[:8], legacyPrefix) {
		return 0, nil, errors.New("invalid Legacy frame")
	}
	cmd := binary.BigEndian.Uint16(header[12:])
	size := binary.BigEndian.Uint16(header[14:])
	// Documented gateway quirk: this one ACL reply uses little-endian length.
	if cmd == 6 && size == 0x1400 {
		size = 20
	}
	b := make([]byte, int(size))
	_, err := io.ReadFull(s.Conn, b)
	if cmd == 8 {
		return 0, nil, vpn.ErrSessionRevoked
	}
	return cmd, b, err
}

func (s *legacySession) request(cmd uint16, payload []byte) ([]byte, error) {
	if err := s.write(cmd, payload); err != nil {
		return nil, err
	}
	for range 8 {
		op, b, err := s.read(timeout)
		if err != nil {
			return nil, err
		}
		if op == cmd {
			return b, nil
		}
		if op != 7 {
			return nil, errors.New("未知的 Legacy 控制消息，未开启转发")
		}
	}
	return nil, errors.New("Legacy control timeout")
}

func loginLegacy(ctx context.Context, opt vpn.Options) (tunnel, netip.Addr, error) {
	var empty netip.Addr
	auth, err := authenticateLegacy(ctx, opt)
	if err != nil {
		return nil, empty, err
	}
	conn, err := vpn.DialTLS(ctx, opt.TLS)
	if err != nil {
		auth.logout(opt.TLS)
		return nil, empty, err
	}
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()
	s := &legacySession{Conn: conn, tls: opt.TLS, auth: auth}
	if _, err = s.request(6, make([]byte, 4)); err != nil {
		s.Close()
		return nil, empty, fmt.Errorf("Legacy ACL: %w", err)
	}
	cfg, err := s.request(3, nil)
	if err != nil {
		s.Close()
		return nil, empty, fmt.Errorf("Legacy 虚拟地址: %w", err)
	}
	if len(cfg) < 8 {
		s.Close()
		return nil, empty, errors.New("Legacy 网关未分配 IPv4 地址")
	}
	vip := netip.AddrFrom4([4]byte(cfg[:4]))
	if !vip.IsGlobalUnicast() {
		s.Close()
		return nil, empty, errors.New("Legacy 虚拟地址无效")
	}
	return s, vip, nil
}

func (s *legacySession) Run(parent context.Context, send func([]byte) error, recv func(context.Context) ([]byte, error)) error {
	ctx, cancel := context.WithCancel(parent)
	defer cancel()
	done := make(chan error, 3)
	go func() {
		for {
			op, p, err := s.read(70 * time.Second)
			if err != nil {
				done <- err
				return
			}
			switch op {
			case 2:
				if len(p) >= 22 && p[0]>>4 != 4 && p[2]>>4 == 4 {
					p = p[2:]
				}
				if err = send(p); err != nil {
					done <- err
					return
				}
			case 7:
			default:
				done <- errors.New("未知的 Legacy 通道状态，停止本次会话")
				return
			}
		}
	}()
	go func() {
		for {
			p, err := recv(ctx)
			if err == nil {
				err = s.write(2, p)
			}
			if err != nil {
				done <- err
				return
			}
		}
	}()
	go func() {
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				done <- ctx.Err()
				return
			case <-ticker.C:
				if err := s.write(7, nil); err != nil {
					done <- err
					return
				}
			}
		}
	}()
	var err error
	remaining := 3
	select {
	case err = <-done:
		remaining--
	case <-ctx.Done():
		err = ctx.Err()
	}
	cancel()
	s.Conn.Close()
	for range remaining {
		<-done
	}
	return err
}
