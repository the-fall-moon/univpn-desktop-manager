// Interpret only explicit, documented result fields on the verified response
// to a pending SMS challenge. Size, HTTP 200 or a cookie alone never suffice.
package main

import (
	"bytes"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var resultField = regexp.MustCompile(`(?i)^(?:var[ \t]+)?(ulResult|ulErrorCode|UserID|VTID|SessionID)[ \t]*=[ \t]*(?:"([a-zA-Z0-9_-]+)"|'([a-zA-Z0-9_-]+)'|([a-zA-Z0-9_-]+))$`)

func readFields(text []byte, a legacyAuth) (legacyAuth, bool, error) {
	var empty legacyAuth
	if !bytes.Contains(bytes.ToLower(text), []byte("ulresult")) {
		return empty, false, nil
	}
	raw := strings.TrimSpace(strings.TrimSuffix(string(text), "\x00"))
	fields := map[string]string{}
	for _, entry := range strings.FieldsFunc(raw, func(r rune) bool { return r == '&' || r == ';' || r == '\r' || r == '\n' }) {
		if strings.TrimSpace(entry) == "" {
			continue
		}
		pair := resultField.FindStringSubmatch(strings.TrimSpace(entry))
		if pair == nil {
			return empty, false, nil
		}
		key := strings.ToLower(pair[1])
		if _, exists := fields[key]; exists {
			return empty, true, errors.New("网关返回重复的短信状态字段")
		}
		fields[key] = pair[2] + pair[3] + pair[4]
	}
	if fields["ulresult"] != "OK" || fields["ulerrorcode"] != "" && fields["ulerrorcode"] != "0" {
		return empty, true, &responseError{22, "网关未确认短信验证成功，不会自动重试"}
	}
	if !a.sms || a.uid == 0 || a.uid == 0xffffffff {
		return empty, true, errors.New("没有对应的短信挑战")
	}
	for name, expected := range map[string]uint32{"userid": a.uid, "vtid": a.vtid, "sessionid": a.session} {
		if fields[name] == "" {
			return empty, true, errors.New("短信完成响应缺少本次会话的确认字段")
		}
		value, err := strconv.ParseUint(fields[name], 10, 32)
		if err != nil || uint32(value) != expected {
			return empty, true, errors.New("短信结果与本次挑战不匹配")
		}
	}
	// Valid only on this challenge's verified OTP channel. The tunnel still
	// requires independent acceptance by the gateway's ACL and VIP operations.
	a.cookie = bytes.Clone(a.cookie)
	a.status = 0
	a.sms = false
	return a, true, nil
}

// These labels are constants, not values copied out of the response.
func safeSummary(contentType string, b []byte) string {
	format := "未知类型"
	media, _, _ := strings.Cut(strings.ToLower(contentType), ";")
	switch strings.TrimSpace(media) {
	case "text/html", "text/plain", "application/json", "application/octet-stream", "application/xml", "text/xml", "application/x-www-form-urlencoded":
		format = strings.TrimSpace(media)
	case "":
		format = "无类型"
	}
	kind := "ASCII"
	if !utf8.Valid(b) || bytes.IndexFunc(b, func(r rune) bool { return r < 32 && r != '\n' && r != '\r' && r != '\t' }) >= 0 {
		kind = "二进制"
	} else if bytes.IndexFunc(b, func(r rune) bool { return r > 127 }) >= 0 {
		kind = "UTF-8"
	}
	var fields []string
	lower := bytes.ToLower(b)
	for _, label := range []string{
		"ulResult", "ulErrorCode", "UserID", "VTID", "SessionID", "status", "result", "code",
		"success", "fail", "error", "login", "login first", "login again", "login.html", "relogin",
		"denied", "retry", "timeout", "time out", "token", "verify", "invalid", "location",
		"script", "function", "var ", "ok", "expired", "错误", "失败", "成功", "验证码",
	} {
		if bytes.Contains(lower, []byte(strings.ToLower(label))) {
			fields = append(fields, strings.TrimSpace(label))
		}
	}
	if len(fields) == 0 {
		fields = []string{"无已知字段"}
	}
	return fmt.Sprintf("%s / %s，%s", format, kind, strings.Join(fields, "、"))
}
