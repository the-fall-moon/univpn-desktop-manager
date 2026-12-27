package main

import (
	"bytes"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestLegacyHTTPBindsSMSResult(t *testing.T) {
	first, err := parseAuthRecord(record(true))
	if err != nil {
		t.Fatal(err)
	}
	msg := "HTTP/1.1 302 Found\r\nLocation: /main.html?UserID=34&RandomID=400&VTID=91&\r\nSet-Cookie: UserID=34&SVN_SessionID=mock-final; Secure\r\nContent-Length: 0\r\n\r\n"
	auth, err := parseLegacyHTTP(strings.NewReader(msg), &first)
	if err != nil || auth.uid != 34 || auth.session != 400 || auth.sms || string(auth.cookie) != "mock-final" {
		t.Fatal("authenticated response not bound to challenge", err)
	}
	for _, variation := range []string{
		strings.ReplaceAll(msg, "UserID=34", "UserID=19"),
		strings.ReplaceAll(msg, "VTID=91", "VTID=900"),
		strings.ReplaceAll(msg, "mock-final", "mock-cookie"),
		strings.ReplaceAll(msg, "/main.html", "https://other.invalid/main.html"),
		strings.ReplaceAll(msg, "/main.html", "/relogin.html"),
		strings.ReplaceAll(msg, "/main.html", "/rdsverificationcode.html"),
		strings.ReplaceAll(msg, "mock-final", ""),
		strings.ReplaceAll(msg, "; Secure", "&SVN_SessionID=second; Secure"),
	} {
		if _, err := parseLegacyHTTP(strings.NewReader(variation), &first); err == nil {
			t.Fatal("invalid authentication response accepted")
		}
	}
	if _, err := parseLegacyHTTP(strings.NewReader(msg), nil); err == nil {
		t.Fatal("unrequested result accepted")
	}
}

func TestLegacyWrongResponseRedacted(t *testing.T) {
	first, err := parseAuthRecord(record(true))
	if err != nil {
		t.Fatal(err)
	}
	for code, body := range map[int]string{25: "not-a-session", 26: "", 27: "<html>mock-cookie user@example.org</html>", 28: "{\"secret\":\"mock-cookie\"}", 24: string(append(record(false), bytes.Repeat([]byte{'x'}, 1200)...))} {
		msg := fmt.Sprintf("HTTP/1.1 200 OK\r\nSet-Cookie: SVN_SessionID=mock-cookie\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		_, err := parseLegacyHTTP(strings.NewReader(msg), &first)
		var failure *responseError
		if !errors.As(err, &failure) || failure.code != code || strings.Contains(err.Error(), "mock-cookie") || strings.Contains(err.Error(), "user@") {
			t.Errorf("unclassified error or leaked data, expected %d", code)
		}
	}
}

func TestLegacyExplicitSMSResponse(t *testing.T) {
	first, err := parseAuthRecord(record(true))
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{"ulResult=OK&ulErrorCode=0&UserID=34&SessionID=320&VTID=91", "var ulResult='OK';\r\nvar ulErrorCode=0;\r\nvar UserID=34;var SessionID=320;var VTID=91;", "ulResult=OK;UserID=34;SessionID=320;VTID=91;"} {
		response := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		result, err := parseLegacyHTTP(strings.NewReader(response), &first)
		if err != nil || result.sms || result.uid != first.uid || result.status != 0 {
			t.Fatal("invalid final SMS result", err)
		}
	}
	for _, body := range []string{"ulResult=UNKNOWN&ulErrorCode=0", "ulResult=OK", "ulResult=OK&ulErrorCode=0", "ulResult=OK&ulErrorCode=3", "ulResult=OK;ulErrorCode=0;UserID=23", "ulResult=OK;ulErrorCode=0;ulResult=FAILL", "<html>ulResult=OK;ulErrorCode=0</html>", "ulResult=OK;UserID=34;SessionID=320;VTID=12;"} {
		response := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Length: %d\r\n\r\n%s", len(body), body)
		if _, err := parseLegacyHTTP(strings.NewReader(response), &first); err == nil {
			t.Fatal("accepted ambiguous response")
		}
	}
	if strings.Contains(safeSummary("application/secret-test; password", []byte("token=mock-12345678;UserID=12")), "12") {
		t.Fatal("response leaked")
	}
}

func TestLegacySMSLoginTextDoesNotEstablishSession(t *testing.T) {
	first, err := parseAuthRecord(record(true))
	if err != nil {
		t.Fatal(err)
	}
	// Synthetic, same diagnostic shape as the gateway. No live response
	// text, session identifier or user input is retained in the fixture.
	body := fmt.Sprintf("%-40s", "LOGIN mock-private-value")
	msg := "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: 40\r\n\r\n" + body
	auth, err := parseLegacyHTTP(strings.NewReader(msg), &first)
	var failure *responseError
	if !errors.As(err, &failure) || failure.code != 29 || auth.uid != 0 || !first.sms {
		t.Fatalf("expected unresolved SMS, got %v", err)
	}
	if !strings.Contains(err.Error(), "40 字节") || strings.Contains(err.Error(), "mock-") {
		t.Fatal("unexpected diagnostic")
	}
}
