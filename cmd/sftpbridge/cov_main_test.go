package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/dnoe/sftpbridge/internal/bridge"
)

func TestRunCLI(t *testing.T) {
	origRunOnce := runOnceFn
	origAfter := afterFn
	defer func() {
		runOnceFn = origRunOnce
		afterFn = origAfter
	}()

	var out, errBuf bytes.Buffer
	ctx := context.Background()

	// Forbidden flag
	if code := run(ctx, []string{"--password=secret"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected 2 for forbidden arg, got %d", code)
	}
	// Bad flag
	errBuf.Reset()
	if code := run(ctx, []string{"--does-not-exist"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected 2 for bad flag, got %d", code)
	}
	// Version
	out.Reset()
	if code := run(ctx, []string{"--version"}, &out, &errBuf); code != 0 || !strings.Contains(out.String(), "sftpbridge ") {
		t.Fatalf("expected version output, code=%d out=%q", code, out.String())
	}
	// Positional args
	if code := run(ctx, []string{"extra"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected 2 for positional args, got %d", code)
	}
	// Mutually exclusive --once and --daemon
	if code := run(ctx, []string{"--once", "--daemon"}, &out, &errBuf); code != 2 {
		t.Fatalf("expected 2 for --once --daemon, got %d", code)
	}

	// Secret file errors
	missing := filepath.Join(t.TempDir(), "missing")
	t.Setenv("SFTPBRIDGE_API_KEY", "")
	t.Setenv("SFTPBRIDGE_API_KEY_FILE", missing)
	if code := run(ctx, []string{}, &out, &errBuf); code != 2 {
		t.Fatalf("expected 2 for bad api key file, got %d", code)
	}
	t.Setenv("SFTPBRIDGE_API_KEY_FILE", "")
	t.Setenv("SFTPBRIDGE_PASSWORD", "")
	t.Setenv("SFTPBRIDGE_PASSWORD_FILE", missing)
	if code := run(ctx, []string{}, &out, &errBuf); code != 2 {
		t.Fatalf("expected 2 for bad password file, got %d", code)
	}
	t.Setenv("SFTPBRIDGE_PASSWORD_FILE", "")
	t.Setenv("SFTPBRIDGE_KEY_PASSPHRASE", "")
	t.Setenv("SFTPBRIDGE_KEY_PASSPHRASE_FILE", missing)
	if code := run(ctx, []string{}, &out, &errBuf); code != 2 {
		t.Fatalf("expected 2 for bad passphrase file, got %d", code)
	}
	t.Setenv("SFTPBRIDGE_KEY_PASSPHRASE_FILE", "")

	// Invalid config
	if code := run(ctx, []string{}, &out, &errBuf); code != 2 {
		t.Fatalf("expected 2 for invalid config, got %d", code)
	}

	// Valid base args
	tmp := t.TempDir()
	kh := filepath.Join(tmp, "known_hosts")
	wm := filepath.Join(tmp, "wm.json")
	if err := os.WriteFile(kh, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SFTPBRIDGE_PASSWORD", "pw")
	baseArgs := []string{
		"--host", "sftp.example.test",
		"--user", "u",
		"--dest-url", "https://dest.example.test/v1/upload",
		"--known-hosts", kh,
		"--watermark-file", wm,
	}

	// Non-positive timeout
	if code := run(ctx, append(baseArgs, "--timeout", "0s"), &out, &errBuf); code != 2 {
		t.Fatalf("expected 2 for zero timeout, got %d", code)
	}

	// --once success
	runOnceFn = func(_ context.Context, _ bridge.Config, _ *http.Client, _ func() time.Time) (bridge.PollSummary, error) {
		return bridge.PollSummary{Listed: 2, Uploaded: 1, Skipped: 1, Errors: 0}, nil
	}
	out.Reset()
	if code := run(ctx, append(baseArgs, "--once"), &out, &errBuf); code != 0 || !strings.Contains(out.String(), "uploaded=1") {
		t.Fatalf("expected once success, code=%d out=%q", code, out.String())
	}

	// --once error from RunOnce
	runOnceFn = func(_ context.Context, _ bridge.Config, _ *http.Client, _ func() time.Time) (bridge.PollSummary, error) {
		return bridge.PollSummary{}, errors.New("boom")
	}
	if code := run(ctx, append(baseArgs, "--once"), &out, &errBuf); code != 1 {
		t.Fatalf("expected 1 for runOnce err, got %d", code)
	}

	// --once partial transfer errors
	runOnceFn = func(_ context.Context, _ bridge.Config, _ *http.Client, _ func() time.Time) (bridge.PollSummary, error) {
		return bridge.PollSummary{Listed: 1, Errors: 1}, nil
	}
	if code := run(ctx, append(baseArgs, "--once"), &out, &errBuf); code != 1 {
		t.Fatalf("expected 1 for partial error, got %d", code)
	}

	// --daemon runs twice then exits cleanly on canceled ctx
	dCtx, cancel := context.WithCancel(context.Background())
	calls := 0
	runOnceFn = func(_ context.Context, _ bridge.Config, _ *http.Client, _ func() time.Time) (bridge.PollSummary, error) {
		calls++
		if calls == 1 {
			return bridge.PollSummary{}, errors.New("transient")
		}
		cancel()
		return bridge.PollSummary{Listed: 1, Uploaded: 1}, nil
	}
	afterFn = func(_ time.Duration) <-chan time.Time {
		if calls >= 2 {
			return nil
		}
		ch := make(chan time.Time, 1)
		ch <- time.Now()
		return ch
	}
	if code := run(dCtx, append(baseArgs, "--daemon", "--interval", "10ms"), &out, &errBuf); code != 0 || calls != 2 {
		t.Fatalf("expected daemon exit 0 after 2 calls, code=%d calls=%d", code, calls)
	}
}
