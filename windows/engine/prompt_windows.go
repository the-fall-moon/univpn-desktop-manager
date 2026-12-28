package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"os"
	"unicode/utf8"
)

// Login input is delivered only on the child process's inherited anonymous
// pipe. Each field is a uint16 big-endian byte count followed by UTF-8.
// A zero length cancels. No credential is sent to stdout or an error log.
func readInput(r io.Reader, limit int) ([]byte, error) {
	var length [2]byte
	if _, err := io.ReadFull(r, length[:]); err != nil {
		return nil, context.Canceled
	}
	n := int(binary.BigEndian.Uint16(length[:]))
	if n == 0 {
		return nil, context.Canceled
	}
	if n > limit {
		return nil, errors.New("输入内容超过允许长度")
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		clear(buf)
		return nil, context.Canceled
	}
	if !utf8.Valid(buf) || bytes.IndexByte(buf, 0) >= 0 {
		clear(buf)
		return nil, errors.New("输入内容格式无效")
	}
	return buf, nil
}

func promptInput(ctx context.Context, p profile, kind string, limits ...int) ([][]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, err := fmt.Fprintln(os.Stdout, kind, p.vaultTarget()); err != nil {
		return nil, context.Canceled
	}
	return awaitInput(ctx, os.Stdin, limits...)
}

func awaitInput(ctx context.Context, r io.Reader, limits ...int) ([][]byte, error) {
	type result struct {
		fields [][]byte
		err    error
	}
	ch := make(chan result)
	go func() {
		var input result
		defer func() {
			for _, field := range input.fields {
				clear(field)
			}
		}()
		for _, size := range limits {
			field, err := readInput(r, size)
			if err != nil {
				input.err = err
				break
			}
			input.fields = append(input.fields, field)
		}
		select {
		case ch <- input:
			if input.err == nil {
				input.fields = nil // caller now owns and clears the buffers
			}
		case <-ctx.Done():
		}
	}()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case input := <-ch:
		if input.err != nil {
			return nil, input.err
		}
		if err := ctx.Err(); err != nil {
			for _, b := range input.fields {
				clear(b)
			}
			return nil, err
		}
		return input.fields, nil
	}
}
