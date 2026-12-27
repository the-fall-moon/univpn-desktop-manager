// Legacy gateways may return either native records or a wrapped HTTP result.
// The latter is never followed and never accepted on HTTP success alone.
package main

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
)

type responseError struct {
	code    int
	message string
}

func (err *responseError) Error() string { return err.message }

func parseLegacyHTTP(input io.Reader, challenge *legacyAuth) (legacyAuth, error) {
	var empty legacyAuth
	resp, err := http.ReadResponse(bufio.NewReader(io.LimitReader(input, 98304)), nil)
	if err != nil {
		return empty, errors.New("Legacy HTTP 响应头无效")
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusFound && resp.StatusCode != http.StatusSeeOther {
		return empty, fmt.Errorf("Legacy HTTP 状态 %d，未完成登录", resp.StatusCode)
	}
	if encoding := resp.Header.Get("Content-Encoding"); encoding != "" && !strings.EqualFold(encoding, "identity") {
		return empty, errors.New("Legacy HTTP 返回不支持的压缩格式")
	}
	if len(resp.Header.Values("Location")) > 1 {
		return empty, errors.New("Legacy 认证返回不一致的状态")
	}
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		return empty, errors.New("Legacy 认证响应中的跳转地址无效")
	}
	if loc.Path == "/relogin.html" || loc.Path == "/rdsverificationcode.html" {
		return empty, &responseError{22, "网关未接受当前认证或要求重新验证，本次连接已结束"}
	}
	// Only an explicit completion response bound to this challenge can be
	// consumed. An arbitrary redirect, HTML page or cookie is not a login.
	if challenge != nil && !loc.IsAbs() && loc.Host == "" && (loc.Path == "/main.html" || loc.Path == "/vpnclient/index.html") {
		return completedChallenge(resp, loc, *challenge)
	}
	if resp.StatusCode != 200 || loc.String() != "" {
		return empty, errors.New("Legacy 返回未识别的跳转，已停止")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 65537))
	defer clear(body)
	if err != nil {
		return empty, errors.New("Legacy HTTP 认证内容不完整")
	}
	if len(body) >= 4 && bytes.Equal(body[:4], []byte{240, 240, 240, 240}) {
		if len(body) > 1024 {
			return empty, &responseError{24, fmt.Sprintf("Legacy 二进制认证记录过长（%d 字节）", len(body))}
		}
		return parseAuthRecord(body)
	}
	if challenge != nil && len(body) < 4096 {
		if auth, recognized, err := readFields(body, *challenge); recognized {
			return auth, err
		}
	}
	// Report only bounded, fixed vocabulary. Never include the received
	// strings, cookies, request path or user-provided secrets in errors.
	kind, code := "其他内容", 25
	text := bytes.TrimSpace(body)
	switch {
	case len(text) == 0:
		kind, code = "空响应", 26
	case text[0] == '<':
		kind, code = "网页或 XML", 27
	case text[0] == '{' || text[0] == '[':
		kind, code = "JSON", 28
	case challenge != nil && bytes.Contains(bytes.ToLower(text), []byte("login")):
		return empty, &responseError{29, fmt.Sprintf("网关返回登录相关文本，未确认短信验证通过（Legacy HTTP %d · %d 字节 · %s）。没有建立隧道", resp.StatusCode, len(body), safeSummary(resp.Header.Get("Content-Type"), body))}
	}
	return empty, &responseError{code, fmt.Sprintf("Legacy HTTP %d · %s · %d 字节 · %s。未获得可确认的登录结果", resp.StatusCode, kind, len(body), safeSummary(resp.Header.Get("Content-Type"), body))}
}

func completedChallenge(resp *http.Response, loc *url.URL, challenge legacyAuth) (legacyAuth, error) {
	var empty legacyAuth
	fail := errors.New("Legacy 短信完成响应缺少匹配的会话信息")
	query, err := url.ParseQuery(loc.RawQuery)
	if err != nil || !challenge.sms || len(query["UserID"]) != 1 || query.Has("ReloginCause") ||
		query.Has("SessionID") && query.Has("RandomID") {
		return empty, fail
	}
	uid, err := strconv.ParseUint(query.Get("UserID"), 10, 32)
	if err != nil || uint32(uid) != challenge.uid || uid == 0 || uid == 0xffffffff {
		return empty, fail
	}
	var cookie string
	for _, header := range resp.Header.Values("Set-Cookie") {
		first, _, _ := strings.Cut(header, ";")
		for _, item := range strings.Split(first, "&") {
			name, value, _ := strings.Cut(item, "=")
			switch name {
			case "UserID":
				if value != query.Get("UserID") {
					return empty, fail
				}
			case "SVN_SessionID":
				if cookie != "" || value == "" || len(value) > 256 {
					return empty, fail
				}
				for _, b := range []byte(value) {
					if b < '!' || b > '~' || b == '"' || b == ',' || b == '\\' {
						return empty, fail
					}
				}
				cookie = value
			}
		}
	}
	if cookie == "" || cookie == string(challenge.cookie) {
		return empty, fail
	}
	for _, key := range []string{"SessionID", "RandomID", "VTID"} {
		if !query.Has(key) {
			continue
		}
		id, err := strconv.ParseUint(query.Get(key), 10, 32)
		if err != nil || len(query[key]) != 1 {
			return empty, fail
		}
		if key == "VTID" {
			if uint32(id) != challenge.vtid {
				return empty, fail
			}
		} else {
			challenge.session = uint32(id)
		}
	}
	challenge.status = 0
	challenge.sms = false
	challenge.cookie = []byte(cookie)
	return challenge, nil
}
