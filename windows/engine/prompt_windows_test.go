package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"
	"time"
)

func TestLoginFields(t *testing.T) {
	fields, err := awaitInput(context.Background(), bytes.NewReader([]byte("\x00\x06用户"+"\x00\x05 a b ")), 256, 128)
	if err != nil || len(fields) != 2 || string(fields[0]) != "用户" || string(fields[1]) != " a b " {
		t.Fatal("account and password fields were not preserved")
	}
	otp, err := awaitInput(context.Background(), bytes.NewReader([]byte("\x00\x06001122")), 31)
	if err != nil || string(otp[0]) != "001122" {
		t.Fatal("OTP not preserved")
	}
	for _, bad := range []string{"\x00\x00", "\x00\x08short", "\x00\x02a\x00", "\x00\x01\xff", "\x00\x20"} {
		if _, err := awaitInput(context.Background(), bytes.NewReader([]byte(bad)), 31); err == nil {
			t.Fatal("invalid field accepted")
		}
	}
}

func TestPromptCancellation(t *testing.T) {
	if _, err := awaitInput(context.Background(), bytes.NewReader([]byte("\x00\x00")), 256, 128); !errors.Is(err, context.Canceled) {
		t.Fatal("cancel should not prompt again")
	}
	r, w := io.Pipe()
	defer r.Close()
	defer w.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := awaitInput(ctx, r, 31); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatal("OTP deadline ignored")
	}
}
