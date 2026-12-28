// Windows-only foreground interactive login and per-profile background tunnel.
package main

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/signal"
	"strings"
	"time"
	"unicode/utf16"
	"unsafe"

	"github.com/danieljoos/wincred"
	"golang.org/x/sys/windows"
	"golang.org/x/term"
	"univpn.local/desktop/internal/vpn"
)

// Named events carry no user data. Only the current Windows user may observe
// this profile or request a stop. GUI controls run at medium integrity.
type events map[string]windows.Handle

func createEvents(p profile) (events, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	sid := user.User.Sid.String()
	e := events{}
	for _, phase := range []string{"live", "otp", "logged", "ready", "stop", "repair"} {
		access := "0x00100000" // SYNCHRONIZE only
		if phase == "stop" || phase == "repair" {
			access = "0x00100002"
		}
		sd, err := windows.SecurityDescriptorFromString("D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;" + access + ";;;" + sid + ")S:(ML;;NW;;;ME)")
		if err != nil {
			e.close()
			return nil, err
		}
		sa := windows.SecurityAttributes{SecurityDescriptor: sd}
		sa.Length = uint32(unsafe.Sizeof(sa))
		name := windows.StringToUTF16Ptr("Local\\UniVPNDesktop2-" + p.ID + "-" + phase)
		h, err := windows.CreateEvent(&sa, 1, 0, name)
		if err != nil {
			if h != 0 {
				windows.CloseHandle(h)
			}
			e.close()
			if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
				return nil, errors.New("此连接已在运行，未重复登录")
			}
			return nil, err
		}
		e[phase] = h
	}
	windows.SetEvent(e["live"])
	return e, nil
}
func (e events) close() {
	for _, h := range e {
		windows.CloseHandle(h)
	}
}

func (e events) monitor(ctx context.Context, cancel context.CancelFunc, done chan struct{}) {
	defer close(done)
	for ctx.Err() == nil {
		r, err := windows.WaitForSingleObject(e["stop"], 200)
		if err != nil || r == windows.WAIT_OBJECT_0 {
			cancel()
			return
		}
	}
}

func readSecret(ctx context.Context, label string) ([]byte, error) {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return nil, errors.New("请使用交互式终端输入")
	}
	fmt.Print(label)
	type result struct {
		input []byte
		err   error
	}
	ch := make(chan result, 1)
	go func() { b, err := term.ReadPassword(fd); ch <- result{b, err} }()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case r := <-ch:
		fmt.Println()
		if r.err != nil || len(r.input) == 0 {
			return nil, errors.New("已取消输入")
		}
		return r.input, nil
	}
}

func passwordBytes(blob []byte) ([]byte, error) {
	if len(blob) == 0 || len(blob)%2 != 0 {
		return nil, errors.New("请重新保存密码")
	}
	units := make([]uint16, len(blob)/2)
	defer clear(units)
	for i := range units {
		units[i] = binary.LittleEndian.Uint16(blob[i*2:])
		if units[i] == 0 {
			return nil, errors.New("密码格式无效，请重新保存")
		}
	}
	return []byte(string(utf16.Decode(units))), nil
}

func loginOptions(ctx context.Context, p profile, e events) (vpn.Options, error) {
	opts := vpn.Options{TLS: p.tlsConfig(), OTP: func(challenge context.Context) ([]byte, error) {
		windows.SetEvent(e["otp"])
		defer windows.ResetEvent(e["otp"])
		fmt.Println("网关已请求短信验证。请在 2 分钟内完成输入，过期不会重发。")
		return readSecret(challenge, "请输入短信验证码（输入不回显，回车确认）：")
	}}
	cred, err := wincred.GetGenericCredential(p.vaultTarget())
	if errors.Is(err, wincred.ErrElementNotFound) {
		user, err := readSecret(ctx, "VPN 账号（输入不回显）：")
		if err != nil {
			return opts, err
		}
		opts.Username = strings.TrimSpace(string(user))
		clear(user)
		opts.Password, err = readSecret(ctx, "VPN 密码（输入不回显）：")
		return opts, err
	}
	if err != nil {
		return opts, errors.New("无法读取本机登录凭据")
	}
	defer clear(cred.CredentialBlob)
	opts.Username = cred.UserName
	opts.Password, err = passwordBytes(cred.CredentialBlob)
	if err == nil {
		fmt.Println("使用本机已保存的登录信息。")
	}
	return opts, err
}

func checkAdmin() error {
	if !windows.GetCurrentProcessToken().IsElevated() {
		return errors.New("请在本机授权创建专用虚拟网卡")
	}
	return nil
}

func connect(parent context.Context, p profile) error {
	if err := checkAdmin(); err != nil {
		return err
	}
	busy, err := windows.CreateMutex(nil, false, windows.StringToUTF16Ptr("Local\\UniVPNDesktop2Engine"))
	if err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	defer windows.CloseHandle(busy)
	e, err := createEvents(p)
	if err != nil {
		return err
	}
	defer e.close()
	ctx, cancel := context.WithCancel(parent)
	done := make(chan struct{})
	go e.monitor(ctx, cancel, done)
	defer func() { cancel(); <-done }()
	fmt.Printf("UniVPN Desktop 2 · %s\n正在检查网关认证方式和证书…\n", p.Name)
	if err = p.checkGateway(ctx); err != nil {
		return err
	}
	tlsOpts := p.tlsConfig()
	kind, err := identify(ctx, &tlsOpts)
	if err != nil {
		return err
	}
	if p.Protocol != kind {
		return errors.New("网关协议发生变化，请先检查网关。未提交账号密码")
	}
	fmt.Println("证书验证通过，协议：", kind)
	fmt.Println("正在准备本机专用网卡…")
	link, err := createAdapter(p)
	if err != nil {
		return err
	}
	defer link.close()
	if ctx.Err() != nil {
		return ctx.Err()
	}
	opts, err := loginOptions(ctx, p, e)
	if err != nil {
		return err
	}
	defer clear(opts.Password)
	fmt.Println("正在登录，请等待网关响应…")
	opts.TLS = tlsOpts
	s, vip, err := openSession(ctx, kind, opts)
	clear(opts.Password)
	if err != nil {
		return err
	}
	defer s.Close()
	if !vip.IsGlobalUnicast() {
		return errors.New("VPN 虚拟地址无效")
	}
	link.link.Remote = vip
	windows.SetEvent(e["logged"])
	fmt.Println("已登录，正在核对 Windows 路由…")
	if err = link.ensureRoutes(); err != nil {
		return err
	}
	windows.SetEvent(e["ready"])
	// Detach only this program's own console once its session is ready.
	windows.NewLazySystemDLL("kernel32.dll").NewProc("FreeConsole").Call()
	running := make(chan error, 1)
	go func() { running <- s.Run(ctx, link.inject, link.receive) }()
	ticker := time.NewTicker(2 * time.Second)
	lastCheck := time.Now()
	defer ticker.Stop()
	for {
		select {
		case err := <-running:
			windows.ResetEvent(e["ready"])
			windows.ResetEvent(e["logged"])
			if ctx.Err() != nil {
				return nil
			}
			return err
		case <-ticker.C:
			if time.Since(lastCheck) >= time.Minute {
				for _, n := range p.Targets {
					if !link.routeOK(n) {
						windows.ResetEvent(e["ready"])
						break
					}
				}
				lastCheck = time.Now()
			}
			if r, _ := windows.WaitForSingleObject(e["repair"], 0); r == windows.WAIT_OBJECT_0 {
				windows.ResetEvent(e["repair"])
				if err := link.ensureRoutes(); err == nil {
					windows.SetEvent(e["ready"])
				}
			}
		}
	}
}

func run() error {
	if len(os.Args) == 2 && os.Args[1] == "--self-test" {
		return verifyDriver()
	}
	if len(os.Args) != 3 && !(len(os.Args) == 4 && os.Args[1] == "probe") {
		return errors.New("请通过 UniVPN 连接管理器打开")
	}
	p, err := loadProfile(os.Args[2])
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	switch os.Args[1] {
	case "probe":
		// Test a user-supplied fingerprint before the GUI persists it. A
		// probe cannot replace an existing pin or enter the login path.
		if len(os.Args) == 4 {
			if p.Pin != "" || os.Args[3] == "" {
				return errors.New("无法替换已有证书指纹或使用空指纹")
			}
			p.Pin = os.Args[3]
			if err := p.validate(); err != nil {
				return err
			}
		}
		if err = p.checkGateway(ctx); err != nil {
			return err
		}
		tlsOpts := p.tlsConfig()
		version, err := identify(ctx, &tlsOpts)
		if err == nil {
			fmt.Println(version)
		}
		return err
	case "connect":
		windows.NewLazySystemDLL("kernel32.dll").NewProc("SetConsoleTitleW").Call(
			uintptr(unsafe.Pointer(windows.StringToUTF16Ptr("UniVPN Desktop 2 · " + p.Name + " · 登录"))))
		return connect(ctx, p)
	}
	return errors.New("未知操作")
}

func main() {
	log.SetOutput(io.Discard)
	if err := run(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) {
			// A console read may still be pending. Exit without starting a
			// second read, and let the desktop app show the timeout instead.
			fmt.Fprintln(os.Stderr, "等待超时，已结束本次登录。")
			os.Exit(20)
		}
		code := 1
		var review *certificateReview
		if errors.As(err, &review) {
			code = 30
			if os.Args[1] == "probe" {
				fmt.Println(review.fingerprint)
			}
		}
		var detail *responseError
		if errors.As(err, &detail) {
			code = detail.code
		}
		if errors.Is(err, context.Canceled) {
			code = 21
		}
		if !errors.Is(err, context.Canceled) {
			fmt.Fprintln(os.Stderr, "UniVPN:", err)
			if len(os.Args) > 1 && os.Args[1] == "connect" && term.IsTerminal(int(os.Stdin.Fd())) {
				fmt.Println("本次操作已结束，未自动重试。按回车关闭。")
				var input [1]byte
				os.Stdin.Read(input[:])
			}
		}
		os.Exit(code)
	}
}
