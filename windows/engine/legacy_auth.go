// Legacy TLS network-extension interoperability. Protocol references:
// https://github.com/sxysxy/SSLRay/blob/2b8aadf/docs/HWNEM.md
// https://github.com/NixaVulpi/UniSpoke/blob/8386e2f/docs/protocol.md
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"univpn.local/desktop/internal/vpn"
	"univpn.local/desktop/internal/wire"
)

// Session fields are confined to this worker. No raw response, request URL,
// token, credential or verification code is sent to the UI or a log.
type legacyAuth struct {
	status             int32
	sms                bool
	vtid, uid, session uint32
	cookie             []byte
}

func parseAuthRecord(record []byte) (legacyAuth, error) {
	var a legacyAuth
	if len(record) < 8 || len(record) > 1024 || binary.BigEndian.Uint32(record) != 0xf0f0f0f0 {
		return a, errors.New("Legacy 认证响应格式不受支持")
	}
	body := record[4:]
	a.status = int32(binary.BigEndian.Uint32(body))
	if len(body) < 84 {
		if a.status < 0 {
			return a, fmt.Errorf("Legacy 认证未通过（%d），没有重试", a.status)
		}
		return a, errors.New("Legacy 认证响应不完整")
	}
	if binary.BigEndian.Uint32(body[24:]) == 1 {
		return a, errors.New("网关要求额外设备认证，本次连接已停止")
	}
	flag := binary.BigEndian.Uint16(body[50:])
	if flag > 1 {
		return a, errors.New("网关要求不受支持的其他认证方式")
	}
	a.sms = flag == 1
	// A negative first-factor result can be a request for SMS. It cannot
	// authorize a tunnel until a separate successful response has arrived.
	if a.status < 0 && !a.sms {
		return a, fmt.Errorf("Legacy 认证未通过（%d），没有重试", a.status)
	}
	a.vtid = binary.BigEndian.Uint32(body[4:])
	a.session = binary.BigEndian.Uint32(body[8:])
	a.uid = binary.BigEndian.Uint32(body[40:])
	if a.uid == 0 || a.uid == 0xffffffff {
		return a, errors.New("未获得有效的 Legacy 会话")
	}
	cookie := body[84:min(len(body), 148)]
	if i := bytes.IndexByte(cookie, 0); i >= 0 {
		cookie = cookie[:i]
	} else if len(cookie) != 0 && len(cookie) != 64 {
		return a, errors.New("Legacy 会话记录不完整")
	}
	for _, c := range cookie {
		if c < '!' || c > '~' || c == '"' || c == ';' || c == '\\' || c == ',' {
			return a, errors.New("Legacy 会话字段格式异常")
		}
	}
	a.cookie = bytes.Clone(cookie)
	return a, nil
}

func readAuthRecord(c net.Conn, challenge *legacyAuth) (legacyAuth, error) {
	var a legacyAuth
	var head [4]byte
	if _, err := io.ReadFull(c, head[:]); err != nil {
		return a, errors.New("未收到 Legacy 认证结果")
	}
	if string(head[:]) == "HTTP" {
		return parseLegacyHTTP(io.MultiReader(bytes.NewReader(head[:]), c), challenge)
	}
	if binary.BigEndian.Uint32(head[:]) != 0xf0f0f0f0 {
		return a, errors.New("未知 Legacy 认证格式")
	}
	var buf [1024]byte
	defer clear(buf[:])
	copy(buf[:4], head[:])
	if _, err := io.ReadFull(c, buf[4:8]); err != nil {
		return a, errors.New("Legacy 响应过短")
	}
	n := 8
	for n < len(buf) {
		if n >= 88 || int32(binary.BigEndian.Uint32(buf[4:])) < 0 {
			c.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		}
		count, err := c.Read(buf[n:])
		n += count
		if err != nil {
			var ne net.Error
			if err == io.EOF || errors.As(err, &ne) && ne.Timeout() {
				break
			}
			return a, errors.New("Legacy 响应读取中断")
		}
	}
	return parseAuthRecord(buf[:n])
}

func escapeQuery(dst, src []byte) []byte {
	const digits = "0123456789ABCDEF"
	for _, b := range src {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '-' || b == '_' || b == '.' || b == '~' {
			dst = append(dst, b)
		} else {
			dst = append(dst, '%', digits[b>>4], digits[b&15])
		}
	}
	return dst
}

func (a legacyAuth) sessionPath(path string) []byte {
	// Native Windows requests render each 32-bit ID as signed decimal.
	// Keep the original bits for the binary records and data frames.
	b := fmt.Appendf(make([]byte, 0, 512), "%s?VTID=%d&", path, int32(a.vtid))
	if a.session != 0 {
		b = fmt.Appendf(b, "UserID=%d&SessionID=%d&", int32(a.uid), int32(a.session))
	}
	return b
}

// The gateway chooses one of two formats on the first response. A zero
// SessionID puts UserID in a single compound cookie instead of the URL.
// Select once, before sending any OTP. Logout must use the same convention.
func (a legacyAuth) appendCookie(dst []byte) []byte {
	dst = append(dst, "Cookie: "...)
	if a.session == 0 {
		dst = fmt.Appendf(dst, "UserID=%d&", int32(a.uid))
	}
	dst = append(dst, "SVN_SessionID="...)
	dst = append(dst, a.cookie...)
	if a.session == 0 {
		dst = append(dst, ';')
	}
	return append(dst, '\r', '\n')
}

// The native gateway expects a GET inside the pinned TLS stream. Use a
// single direct connection per request. No HTTP redirects, proxy or retries.
func exchange(ctx context.Context, t vpn.TLSOptions, path []byte, challenge *legacyAuth, logout bool) (legacyAuth, error) {
	defer clear(path)
	var empty legacyAuth
	// Legacy IPv4 virtual gateways select the realm by the bare address.
	// Keep the configured port for the actual TLS dial and certificate check.
	host := t.Gateway
	if ip, _, err := net.SplitHostPort(t.Gateway); err == nil && net.ParseIP(ip).To4() != nil {
		host = ip
	}
	c, err := vpn.DialTLS(ctx, t)
	if err != nil {
		return empty, err
	}
	defer c.Close()
	stop := context.AfterFunc(ctx, func() { c.Close() })
	defer stop()
	c.SetDeadline(time.Now().Add(timeout))
	buf := make([]byte, 0, len(path)+len(t.Gateway)+640)
	buf = append(buf, "GET "...)
	buf = append(buf, path...)
	// Keep the Windows OS marker on the User-Agent line. The native
	// Legacy layout places Host immediately before the session cookie.
	buf = fmt.Appendf(buf, " HTTP/1.1\r\nAccept: */*\r\nAccept-Language: zh-cn\r\n"+
		"Accept-Encoding: identity\r\nUser-Agent: UniVPN-Desktop/2.0 (Win64; x64)OS=Windows64\r\nHost: %s\r\n", host)
	if challenge != nil {
		buf = challenge.appendCookie(buf)
	}
	buf = append(buf, "\r\n"...)
	defer clear(buf)
	if err = wire.WriteAll(c, buf); err != nil {
		return empty, err
	}
	if logout {
		return empty, nil
	}
	return readAuthRecord(c, challenge)
}

func (a legacyAuth) logout(t vpn.TLSOptions) {
	defer clear(a.cookie)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	path := append(a.sessionPath("/logout.html"), "SelectLanguage=2&"...)
	_, _ = exchange(ctx, t, path, &a, true)
}

func authenticateLegacy(ctx context.Context, opt vpn.Options) (legacyAuth, error) {
	var empty legacyAuth
	if len(opt.Username) == 0 || len(opt.Username) > 256 || len(opt.Password) == 0 || len(opt.Password) > 128 || bytes.IndexByte(opt.Password, 0) >= 0 || bytes.IndexByte([]byte(opt.Username), 0) >= 0 {
		return empty, errors.New("账号或密码格式不正确")
	}
	mac := sha256.Sum256([]byte(opt.Username + "|" + opt.TLS.Gateway))
	mac[0] = (mac[0] | 2) & 0xfe
	path := append(make([]byte, 0, 1536), "/netextension/netextensionlogin.html?SelectLanguage=0&UserName="...)
	path = escapeQuery(path, []byte(opt.Username))
	path = escapeQuery(append(path, "&Password="...), opt.Password)
	path = fmt.Appendf(path, "&MacAddress=%X-%X-%X&SVN_Seco_AaA=1&", mac[:2], mac[2:4], mac[4:6])
	pending, err := exchange(ctx, opt.TLS, path, nil, false)
	clear(opt.Password)
	if err != nil || !pending.sms {
		return pending, err
	}
	completed := false
	defer func() {
		if !completed {
			pending.logout(opt.TLS)
		}
		clear(pending.cookie)
	}()
	if opt.OTP == nil {
		return empty, errors.New("需要在登录窗口输入短信验证码")
	}
	challenge, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	code, err := opt.OTP(challenge)
	defer clear(code)
	if err != nil {
		return empty, err
	}
	if len(code) < 1 || len(code) > 31 || bytes.IndexByte(code, 0) >= 0 {
		return empty, errors.New("短信验证码格式无效")
	}
	verify := pending.sessionPath("/checkrdsverificationcode.html")
	verify = escapeQuery(append(verify, "SMSCode="...), code)
	verify = append(verify, "&SelectLanguage=2&"...)
	result, err := exchange(challenge, opt.TLS, verify, &pending, false)
	if err != nil {
		mode := "会话编号"
		if pending.session == 0 {
			mode = "组合 Cookie"
		}
		return empty, fmt.Errorf("短信确认阶段（%s）：%w", mode, err)
	}
	if result.sms {
		clear(result.cookie)
		return empty, errors.New("短信验证码未通过，本次登录结束，不会重复发送")
	}
	completed = true
	return result, nil
}
