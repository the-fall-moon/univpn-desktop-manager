package main

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/sys/windows"
	"golang.zx2c4.com/wintun"
	"golang.zx2c4.com/wireguard/windows/tunnel/winipcfg"
	"univpn.local/desktop/internal/packet"
)

const dllHash = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

type adapter struct {
	device *wintun.Adapter
	ring   wintun.Session
	luid   winipcfg.LUID
	index  uint32
	link   packet.Link
}

func verifyDriver() error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	data, err := os.ReadFile(filepath.Join(filepath.Dir(exe), "wintun.dll"))
	if err != nil || fmt.Sprintf("%x", sha256.Sum256(data)) != dllHash {
		return errors.New("缺少已验证的 Wintun 驱动，请重新安装")
	}
	return nil
}

func checkConflicts(p profile) error {
	addresses, err := winipcfg.GetUnicastIPAddressTable(windows.AF_INET)
	if err != nil {
		return err
	}
	for _, entry := range addresses {
		if entry.Address.Addr() == p.Client {
			return errors.New("本机隧道 IP 已被占用，请检查其他连接")
		}
	}
	routes, err := winipcfg.GetIPForwardTable2(windows.AF_INET)
	if err != nil {
		return err
	}
	for _, route := range routes {
		prefix := route.DestinationPrefix.Prefix()
		if prefix.Bits() <= 0 {
			continue
		}
		for _, n := range p.Targets {
			if !prefix.Overlaps(n) {
				continue
			}
			iface, err := route.InterfaceLUID.Interface()
			if err != nil {
				return err
			}
			alias := iface.Alias()
			if strings.HasPrefix(alias, "UV2-") || (prefix == n && !strings.EqualFold(alias, "univpn-"+p.Name)) {
				return fmt.Errorf("目标 %s 已由 %s 使用，未更改它的路由", n, alias)
			}
		}
	}
	return nil
}

func createAdapter(p profile) (*adapter, error) {
	if err := verifyDriver(); err != nil {
		return nil, err
	}
	if err := checkConflicts(p); err != nil {
		return nil, err
	}
	guid, err := windows.GUIDFromString(fmt.Sprintf("{%s-%s-%s-%s-%s}", p.ID[:8], p.ID[8:12], p.ID[12:16], p.ID[16:20], p.ID[20:]))
	if err != nil {
		return nil, err
	}
	dev, err := wintun.CreateAdapter("UV2-"+p.Name, "UniVPN Desktop", &guid)
	if err != nil {
		return nil, fmt.Errorf("创建 Wintun 网卡失败: %w", err)
	}
	a := &adapter{device: dev, luid: winipcfg.LUID(dev.LUID()), link: packet.Link{Local: p.Client, Targets: p.Targets}}
	ok := false
	defer func() {
		if !ok {
			a.close()
		}
	}()
	a.ring, err = dev.StartSession(0x400000)
	if err != nil {
		return nil, err
	}
	var row *winipcfg.MibIPInterfaceRow
	for range 40 {
		row, err = a.luid.IPInterface(windows.AF_INET)
		if err == nil {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	if err != nil {
		return nil, err
	}
	a.index = row.InterfaceIndex
	row.NLMTU = 1280
	row.UseAutomaticMetric = false
	row.Metric = 1
	row.DadTransmits = 0
	row.ForwardingEnabled = false
	if err = row.Set(); err != nil {
		return nil, fmt.Errorf("设置虚拟网卡参数失败: %w", err)
	}
	if err = a.luid.AddIPAddress(netip.PrefixFrom(p.Client, 32)); err != nil {
		return nil, fmt.Errorf("配置本机隧道 IP 失败: %w", err)
	}
	ok = true
	return a, nil
}

func (a *adapter) close() {
	if a.ring != (wintun.Session{}) {
		a.ring.End()
	}
	a.device.Close() // Wintun removes only this temporary adapter and its routes.
}

func (a *adapter) routeOK(n netip.Prefix) bool {
	if _, err := a.luid.Route(n, netip.IPv4Unspecified()); err != nil {
		return false
	}
	addr := n.Addr()
	if n.Bits() < 31 {
		addr = addr.Next()
	}
	var index uint32
	err := windows.GetBestInterfaceEx(&windows.SockaddrInet4{Addr: addr.As4()}, &index)
	return err == nil && index == a.index
}

func (a *adapter) ensureRoutes() error {
	for _, n := range a.link.Targets {
		if _, err := a.luid.Route(n, netip.IPv4Unspecified()); err != nil {
			if err = a.luid.AddRoute(n, netip.IPv4Unspecified(), 0); err != nil {
				return fmt.Errorf("添加 %s 路由失败: %w", n, err)
			}
		}
		ready := false
		for range 25 {
			if a.routeOK(n) {
				ready = true
				break
			}
			time.Sleep(100 * time.Millisecond)
		}
		if !ready {
			return fmt.Errorf("%s 没有选中本实例的网卡，请检查其他 VPN 或路由冲突", n)
		}
	}
	return nil
}

// Copy outgoing packets before releasing the Wintun ring to the driver.
func (a *adapter) receive(ctx context.Context) ([]byte, error) {
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		raw, err := a.ring.ReceivePacket()
		if errors.Is(err, windows.ERROR_NO_MORE_ITEMS) {
			if _, err = windows.WaitForSingleObject(a.ring.ReadWaitEvent(), 200); err != nil {
				return nil, err
			}
			continue
		}
		if err != nil {
			return nil, err
		}
		b := append([]byte(nil), raw...)
		a.ring.ReleaseReceivePacket(raw)
		if a.link.Translate(b, true) {
			return packet.Pad(b), nil
		}
	}
}

func (a *adapter) inject(p []byte) error {
	if !a.link.Translate(p, false) {
		return nil
	}
	b, err := a.ring.AllocateSendPacket(len(p))
	if errors.Is(err, windows.ERROR_BUFFER_OVERFLOW) {
		return nil
	}
	if err != nil {
		return err
	}
	copy(b, p)
	a.ring.SendPacket(b)
	return nil
}
