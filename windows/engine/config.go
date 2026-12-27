package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"univpn.local/desktop/internal/vpn"
)

var nameRE = regexp.MustCompile("^[a-z][a-z0-9-]{0,23}$")
var hostRE = regexp.MustCompile("^[a-zA-Z0-9.-]{1,253}$")
var idRE = regexp.MustCompile("^[0-9a-f]{32}$")

type profile struct {
	Name     string
	ID       string
	Gateway  string
	Port     int
	Pin      string
	Protocol string
	Client   netip.Addr
	Targets  []netip.Prefix
}

func (p profile) tlsConfig() vpn.TLSOptions {
	return vpn.TLSOptions{Gateway: net.JoinHostPort(p.Gateway, strconv.Itoa(p.Port)), PinSHA256: p.Pin}
}

// The Python UI creates the same target without putting credentials in a file.
func (p profile) vaultTarget() string {
	scope := fmt.Sprintf("%s\n%d\n%s\n%s", strings.ToLower(p.Gateway), p.Port, strings.ToLower(p.Pin), p.ID)
	return fmt.Sprintf("UniVPN Desktop 2/%s/%x", p.Name, sha256.Sum256([]byte(scope)))
}

func (p profile) validate() error {
	if !nameRE.MatchString(p.Name) || !idRE.MatchString(p.ID) || !hostRE.MatchString(p.Gateway) || p.Port < 1 || p.Port > 65535 {
		return errors.New("连接名称、网关或标识无效")
	}
	if p.Pin != "" {
		if raw, err := hex.DecodeString(p.Pin); err != nil || len(raw) != sha256.Size {
			return errors.New("网关证书指纹格式不正确")
		}
	}
	if !p.Client.Is4() || !p.Client.IsPrivate() || len(p.Targets) == 0 {
		return errors.New("本机虚拟网卡地址或目标列表无效")
	}
	for i, n := range p.Targets {
		if !n.Addr().Is4() || n.Bits() < 1 || n.Masked() != n || n.Contains(p.Client) || n.Addr().IsLoopback() || n.Addr().IsMulticast() || n.Addr().IsLinkLocalUnicast() {
			return errors.New("目标必须为明确的 IPv4 地址或网段，不能覆盖本机隧道地址")
		}
		for _, other := range p.Targets[:i] {
			if n.Overlaps(other) {
				return errors.New("同一连接的目标范围重复或重叠")
			}
		}
	}
	return nil
}

func loadProfile(name string) (profile, error) {
	var p profile
	if !nameRE.MatchString(name) {
		return p, errors.New("无效实例名")
	}
	root, err := windows.KnownFolderPath(windows.FOLDERID_LocalAppData, 0)
	if err != nil {
		return p, err
	}
	path := filepath.Join(root, "UniVPN Desktop 2", "profiles", name, "profile.json")
	file, err := os.Open(path)
	if err != nil {
		return p, errors.New("无法读取当前用户的配置。请用同一账户确认 UAC 提示")
	}
	defer file.Close()
	stat, err := file.Stat()
	if err != nil || !stat.Mode().IsRegular() || stat.Size() > 65536 {
		return p, errors.New("连接配置不是有效的本地文件")
	}
	data := make([]byte, int(stat.Size()))
	if _, err := io.ReadFull(file, data); err != nil {
		return p, errors.New("无法读取连接配置")
	}
	if json.Unmarshal(data, &p) != nil || p.Name != name {
		return p, errors.New("连接配置无效")
	}
	return p, p.validate()
}

func (p profile) checkGateway(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	addrs, err := net.DefaultResolver.LookupNetIP(ctx, "ip4", p.Gateway)
	if err != nil || len(addrs) == 0 {
		return errors.New("无法解析网关 IPv4 地址")
	}
	for _, a := range addrs {
		for _, n := range p.Targets {
			if n.Contains(a.Unmap()) {
				return errors.New("目标范围包含 VPN 网关，可能造成路由循环")
			}
		}
	}
	return nil
}
