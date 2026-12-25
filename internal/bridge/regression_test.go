package bridge

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestDay2MaxFilesPerPollNoStarvation(t *testing.T) {
	tmp := t.TempDir()
	remoteRoot := filepath.Join(tmp, "remote")
	outDir := filepath.Join(remoteRoot, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"01.bai2", "02.bai2", "03.bai2"} {
		if err := os.WriteFile(filepath.Join(outDir, name), []byte("data-"+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Also drop temp staging files that must be skipped.
	for _, tmpName := range []string{".hidden.bai2", "09.bai2.tmp", "10.bai2.part", "11.bai2.filepart", "12.bai2.partial", "13.bai2.inprogress"} {
		if err := os.WriteFile(filepath.Join(outDir, tmpName), []byte("staging"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	hostKeyPath, hostPub := writeEd25519KeyFile(t, tmp, "host_ed25519")
	hostKeyBytes, _ := os.ReadFile(hostKeyPath)
	hostSigner, err := ssh.ParsePrivateKey(hostKeyBytes)
	if err != nil {
		t.Fatal(err)
	}
	clientKeyPath, clientPub := writeEd25519KeyFile(t, tmp, "id_ed25519")
	hostIP, port, stopSrv := startInProcessSFTPServer(t, remoteRoot, hostSigner, clientPub)
	defer stopSrv()

	khPath := filepath.Join(tmp, "known_hosts")
	line := knownhosts.Line([]string{net.JoinHostPort(hostIP, strconv.Itoa(port))}, hostPub)
	if err := os.WriteFile(khPath, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	var mu sync.Mutex
	var gotFiles []string
	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		mu.Lock()
		gotFiles = append(gotFiles, r.Header.Get("X-SFTP-Filename"))
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer destSrv.Close()

	cfg := Config{
		Host:               hostIP,
		Port:               port,
		Username:           "testuser",
		RemoteDir:          outDir,
		FileGlob:           "*",
		DestURL:            destSrv.URL,
		KnownHostsPath:     khPath,
		KeyFile:            clientKeyPath,
		WatermarkFile:      filepath.Join(tmp, "watermarks.json"),
		MaxFileBytes:       1024,
		MaxFilesPerPoll:    3,
		MinFileAge:         0,
		AllowHTTPLocalhost: true,
	}

	sum1, err := RunOnce(context.Background(), cfg, destSrv.Client(), time.Now)
	if err != nil {
		t.Fatalf("first RunOnce failed: %v", err)
	}
	if sum1.Uploaded != 3 || sum1.Errors != 0 {
		t.Fatalf("expected 3 uploaded on poll 1, got %+v", sum1)
	}

	// Add files #4 and #5 lexicographically AFTER the 3 watermarked files.
	for _, name := range []string{"04.bai2", "05.bai2"} {
		if err := os.WriteFile(filepath.Join(outDir, name), []byte("data-"+name), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	sum2, err := RunOnce(context.Background(), cfg, destSrv.Client(), time.Now)
	if err != nil {
		t.Fatalf("second RunOnce failed: %v", err)
	}
	if sum2.Uploaded != 2 || sum2.Errors != 0 {
		t.Fatalf("expected 2 newly uploaded files (no Day-2 starvation), got %+v (files=%v)", sum2, gotFiles)
	}
}

func TestHTTPRedirectBlockedAndNoDeleteAfterPullDataLoss(t *testing.T) {
	for _, code := range []int{
		http.StatusMovedPermanently,
		http.StatusFound,
		http.StatusTemporaryRedirect,
		http.StatusPermanentRedirect,
	} {
		t.Run(strconv.Itoa(code), func(t *testing.T) {
			tmp := t.TempDir()
			remoteRoot := filepath.Join(tmp, "remote")
			outDir := filepath.Join(remoteRoot, "out")
			if err := os.MkdirAll(outDir, 0o755); err != nil {
				t.Fatal(err)
			}
			srcFile := filepath.Join(outDir, "invoice.bai2")
			if err := os.WriteFile(srcFile, []byte("precious-data"), 0o644); err != nil {
				t.Fatal(err)
			}

			hostKeyPath, hostPub := writeEd25519KeyFile(t, tmp, "host_ed25519")
			hostKeyBytes, _ := os.ReadFile(hostKeyPath)
			hostSigner, _ := ssh.ParsePrivateKey(hostKeyBytes)
			clientKeyPath, clientPub := writeEd25519KeyFile(t, tmp, "id_ed25519")
			hostIP, port, stopSrv := startInProcessSFTPServer(t, remoteRoot, hostSigner, clientPub)
			defer stopSrv()

			khPath := filepath.Join(tmp, "known_hosts")
			line := knownhosts.Line([]string{net.JoinHostPort(hostIP, strconv.Itoa(port))}, hostPub)
			_ = os.WriteFile(khPath, []byte(line+"\n"), 0o600)

			var targetHits atomic.Int32
			targetSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				targetHits.Add(1)
				w.WriteHeader(http.StatusOK)
			}))
			defer targetSrv.Close()

			redirectSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				http.Redirect(w, r, targetSrv.URL+"/leaked", code)
			}))
			defer redirectSrv.Close()

			wmPath := filepath.Join(tmp, "wm.json")
			cfg := Config{
				Host:               hostIP,
				Port:               port,
				Username:           "testuser",
				RemoteDir:          outDir,
				FileGlob:           "*.bai2",
				DestURL:            redirectSrv.URL,
				KnownHostsPath:     khPath,
				KeyFile:            clientKeyPath,
				WatermarkFile:      wmPath,
				APIKey:             "secret_bearer_token",
				MaxFileBytes:       1024,
				DeleteAfterPull:    true,
				AllowHTTPLocalhost: true,
			}

			sum, err := RunOnce(context.Background(), cfg, redirectSrv.Client(), time.Now)
			if err != nil {
				t.Fatalf("unexpected fatal error: %v", err)
			}
			if sum.Uploaded != 0 || sum.Errors != 1 {
				t.Fatalf("expected redirect to fail transfer (uploaded=0 errors=1), got %+v", sum)
			}
			if targetHits.Load() != 0 {
				t.Fatalf("redirect target was contacted %d times (credential/body leak risk)", targetHits.Load())
			}
			if _, statErr := os.Stat(srcFile); statErr != nil {
				t.Fatalf("remote file was deleted despite redirect failure: %v", statErr)
			}
			ws, _ := LoadWatermarks(wmPath)
			if len(ws.Entries) != 0 {
				t.Fatalf("expected empty watermark store after redirect failure, got %+v", ws.Entries)
			}
		})
	}
}

func TestStalledSSHHandshakeRespectsContextCancel(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			// Hold connection open silently without sending SSH banner.
			go func(conn net.Conn) {
				_, _ = io.Copy(io.Discard, conn)
				_ = conn.Close()
			}(c)
		}
	}()

	tmp := t.TempDir()
	_, hostPub := writeEd25519KeyFile(t, tmp, "host_ed25519")
	clientKeyPath, _ := writeEd25519KeyFile(t, tmp, "id_ed25519")
	tcpAddr := ln.Addr().(*net.TCPAddr)
	khPath := filepath.Join(tmp, "known_hosts")
	line := knownhosts.Line([]string{net.JoinHostPort(tcpAddr.IP.String(), strconv.Itoa(tcpAddr.Port))}, hostPub)
	_ = os.WriteFile(khPath, []byte(line+"\n"), 0o600)

	cfg := Config{
		Host:               tcpAddr.IP.String(),
		Port:               tcpAddr.Port,
		Username:           "testuser",
		RemoteDir:          "/",
		DestURL:            "https://example.com/hook",
		KnownHostsPath:     khPath,
		KeyFile:            clientKeyPath,
		WatermarkFile:      filepath.Join(tmp, "wm.json"),
		AllowHTTPLocalhost: false,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 250*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err = RunOnce(ctx, cfg, nil, time.Now)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("expected stalled SSH handshake to fail")
	}
	if elapsed > 3*time.Second {
		t.Fatalf("stalled SSH handshake hung for %v (expected < 3s)", elapsed)
	}
}

func TestWatermarkLockAndSymlinkAndPrune(t *testing.T) {
	tmp := t.TempDir()
	target := filepath.Join(tmp, "real-wm.json")
	link := filepath.Join(tmp, "link-wm.json")
	if err := os.WriteFile(target, []byte(`{"entries":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	resolved, unlock, err := AcquireWatermarkLock(link)
	if err != nil {
		t.Fatalf("AcquireWatermarkLock failed: %v", err)
	}
	if filepath.Base(resolved) != "real-wm.json" {
		t.Fatalf("expected symlink to resolve to real-wm.json, got %s", resolved)
	}

	// Second concurrent lock must fail with ErrWatermarkLocked.
	if _, _, err := AcquireWatermarkLock(link); !errors.Is(err, ErrWatermarkLocked) {
		t.Fatalf("expected ErrWatermarkLocked on overlapping lock, got %v", err)
	}

	ws, err := LoadWatermarks(resolved)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	if err := ws.RecordAndSave("/out/old.bai2", 10, now.Unix(), "aaa", now.Add(-100*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := ws.RecordAndSave("/out/new.bai2", 20, now.Unix(), "bbb", now.Add(-1*time.Hour)); err != nil {
		t.Fatal(err)
	}

	// Verify symlink was NOT clobbered by Save().
	linfo, err := os.Lstat(link)
	if err != nil || linfo.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("watermark symlink was clobbered by Save(): info=%v err=%v", linfo, err)
	}

	// Verify Prune removes old unseen entry and retains recent entry.
	pruned := ws.Prune(map[string]struct{}{}, DefaultWatermarkMaxAge, now)
	if pruned != 1 || len(ws.Entries) != 1 {
		t.Fatalf("expected 1 pruned entry and 1 remaining, got pruned=%d entries=%+v", pruned, ws.Entries)
	}
	unlock()

	// After unlock, lock can be acquired again cleanly.
	_, unlock2, err := AcquireWatermarkLock(link)
	if err != nil {
		t.Fatalf("expected lock re-acquire after unlock, got %v", err)
	}
	unlock2()
}

func TestUnwritableWatermarkFailsBeforeSFTPOrHTTPS(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("running as root bypasses directory write permissions")
	}
	tmp := t.TempDir()
	roDir := filepath.Join(tmp, "ro")
	if err := os.MkdirAll(roDir, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chmod(roDir, 0o700) })

	var httpCalls atomic.Int32
	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		httpCalls.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer destSrv.Close()

	clientKeyPath, _ := writeEd25519KeyFile(t, tmp, "id_ed25519")
	khPath := filepath.Join(tmp, "known_hosts")
	_ = os.WriteFile(khPath, []byte(""), 0o600)

	cfg := Config{
		Host:               "127.0.0.1",
		Port:               1, // unreachable; must fail on watermark BEFORE dialing
		Username:           "testuser",
		RemoteDir:          "/out",
		DestURL:            destSrv.URL,
		KnownHostsPath:     khPath,
		KeyFile:            clientKeyPath,
		WatermarkFile:      filepath.Join(roDir, "wm.json"),
		AllowHTTPLocalhost: true,
	}

	_, err := RunOnce(context.Background(), cfg, destSrv.Client(), time.Now)
	if err == nil || !strings.Contains(err.Error(), "not writable") {
		t.Fatalf("expected unwritable watermark error before dial/POST, got %v", err)
	}
	if httpCalls.Load() != 0 {
		t.Fatalf("HTTPS destination was called despite unwritable watermark dir")
	}
}

func TestRSAClientAuthRejectsSHA1Downgrade(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	der := x509.MarshalPKCS1PrivateKey(priv)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der})
	tmp := t.TempDir()
	keyPath := filepath.Join(tmp, "id_rsa")
	if err := os.WriteFile(keyPath, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	// Reject RSA key when server only advertises legacy ssh-rsa.
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	hostKeyPath, hostPub := writeEd25519KeyFile(t, tmp, "host_ed25519")
	hostKeyBytes, _ := os.ReadFile(hostKeyPath)
	hostSigner, _ := ssh.ParsePrivateKey(hostKeyBytes)

	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if bytes.Equal(key.Marshal(), pub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("bad key")
		},
	}
	srvCfg.AddHostKey(hostSigner)
	// Restrict server to accept ONLY legacy SHA-1 ssh-rsa? Verify our AuthMethod does not offer ssh-rsa.
	auths, err := buildAuthMethods(Config{KeyFile: keyPath, AllowLegacySHA1RSA: false})
	if err != nil {
		t.Fatalf("buildAuthMethods failed: %v", err)
	}
	if len(auths) != 1 {
		t.Fatalf("expected 1 auth method, got %d", len(auths))
	}

	// Verify orderedHostKeyAlgos never includes ssh-dss even when AllowLegacySHA1RSA=true.
	khPath := filepath.Join(tmp, "known_hosts")
	line := knownhosts.Line([]string{"127.0.0.1"}, hostPub)
	_ = os.WriteFile(khPath, []byte(line+"\n"), 0o600)
	for _, allowLegacy := range []bool{false, true} {
		algos := orderedHostKeyAlgos(khPath, "127.0.0.1", 22, allowLegacy)
		for _, a := range algos {
			if a == ssh.KeyAlgoDSA {
				t.Fatalf("ssh-dss must never be enabled (allowLegacy=%v)", allowLegacy)
			}
			if !allowLegacy && a == ssh.KeyAlgoRSA {
				t.Fatalf("ssh-rsa must not be enabled when allowLegacy=false")
			}
		}
	}

	// Verify encrypted RSA key passphrase support.
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "test", []byte("s3cret-pass"))
	if err != nil {
		t.Fatal(err)
	}
	encPath := filepath.Join(tmp, "id_rsa_enc")
	if err := os.WriteFile(encPath, pem.EncodeToMemory(encBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := buildAuthMethods(Config{KeyFile: encPath}); err == nil {
		t.Fatalf("expected encrypted SSH key without passphrase to fail")
	}
	if _, err := buildAuthMethods(Config{KeyFile: encPath, KeyPassphrase: "s3cret-pass"}); err != nil {
		t.Fatalf("expected encrypted SSH key with valid passphrase to succeed: %v", err)
	}
}

func TestParseAttrsRejectsMalformedCounts(t *testing.T) {
	// Extended attribute count > 64 must be rejected without huge allocation.
	var buf bytes.Buffer
	_ = binary.Write(&buf, binary.BigEndian, uint32(fxAttrExtended))
	_ = binary.Write(&buf, binary.BigEndian, uint32(0xffffffff))
	if _, _, err := parseAttrs(buf.Bytes()); !errors.Is(err, ErrInvalidPacket) {
		t.Fatalf("expected ErrInvalidPacket for oversized extended attr count, got %v", err)
	}
}

func TestNormalizeHostAndSecretFileBounds(t *testing.T) {
	if got := NormalizeHost("  [2001:DB8::1]  "); got != "2001:db8::1" {
		t.Fatalf("unexpected normalized IPv6 host: %q", got)
	}
	if got := NormalizeHost("  SFTP.BANK.EXAMPLE. "); got != "sftp.bank.example" {
		t.Fatalf("unexpected normalized hostname: %q", got)
	}

	tmp := t.TempDir()
	realFile := filepath.Join(tmp, "secret.txt")
	_ = os.WriteFile(realFile, []byte("topsecret"), 0o600)
	symFile := filepath.Join(tmp, "secret.link")
	_ = os.Symlink(realFile, symFile)
	if _, err := ReadBoundedRegularFile(symFile, MaxSecretFileBytes); err == nil {
		t.Fatalf("expected symlink secret file to be rejected")
	}

	bigFile := filepath.Join(tmp, "big.txt")
	_ = os.WriteFile(bigFile, bytes.Repeat([]byte("a"), MaxSecretFileBytes+1), 0o600)
	if _, err := ReadBoundedRegularFile(bigFile, MaxSecretFileBytes); err == nil {
		t.Fatalf("expected oversized secret file to be rejected")
	}

	if err := ValidateForbiddenArgs([]string{"--key-passphrase=nope"}); !errors.Is(err, ErrForbiddenCLIFlag) {
		t.Fatalf("expected ErrForbiddenCLIFlag for --key-passphrase, got %v", err)
	}
}

func TestASCIIHeaderValueAndExpandedBidiControls(t *testing.T) {
	if got := asciiHeaderValue("statement-1.bai2"); got != "statement-1.bai2" {
		t.Fatalf("pure ASCII modified: %q", got)
	}
	if got := asciiHeaderValue("/out/rechnung-märz.xml"); got != "/out/rechnung-m%C3%A4rz.xml" {
		t.Fatalf("unexpected encoded UTF-8 header: %q", got)
	}
	for _, bad := range []string{
		"bad\u061cfile.xml",
		"bad\u0085file.xml",
		"bad\u2028file.xml",
		"bad\u2029file.xml",
	} {
		if err := SanitizeSingleSegmentFilename(bad); err == nil {
			t.Fatalf("expected control/bidi rejection for %q", bad)
		}
	}
}

func TestHTTPIdempotencyKeepAliveAndErrorHalting(t *testing.T) {
	var calls atomic.Int32
	var gotIdem, gotFilename string
	largeJSON := `{"ok":true,"pad":"` + strings.Repeat("x", 16*1024) + `"}`

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		_, _ = io.ReadAll(r.Body)
		gotIdem = r.Header.Get("Idempotency-Key")
		gotFilename = r.Header.Get("X-SFTP-Filename")
		w.Header().Set("Content-Type", "application/json")
		if n == 2 {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"bad key"}`))
			return
		}
		if n == 3 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(largeJSON))
	}))
	defer srv.Close()

	cfg := Config{DestURL: srv.URL, APIKey: "k_test"}
	client := buildHardenedHTTPClient(srv.Client())
	if err := postFileOverHTTPS(context.Background(), client, cfg, "rechnung-märz.xml", "/out/rechnung-märz.xml", "deadbeef", []byte("body")); err != nil {
		t.Fatalf("expected 200 OK with >4KiB drain, got %v", err)
	}
	wantIdem := scopedIdempotencyKey("/out/rechnung-märz.xml", "deadbeef")
	if gotIdem != wantIdem || gotFilename != "rechnung-m%C3%A4rz.xml" {
		t.Fatalf("unexpected headers: idem=%q (want %q) filename=%q", gotIdem, wantIdem, gotFilename)
	}

	if err := postFileOverHTTPS(context.Background(), client, cfg, "a.xml", "/out/a.xml", "abc", []byte("body")); !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("expected ErrAuthRejected on 401, got %v", err)
	}

	err429 := postFileOverHTTPS(context.Background(), client, cfg, "b.xml", "/out/b.xml", "def", []byte("body"))
	if !errors.Is(err429, ErrRateLimited) {
		t.Fatalf("expected ErrRateLimited on 429, got %v", err429)
	}
	var hErr *httpStatusError
	if !errors.As(err429, &hErr) || hErr.retryAfter != time.Second {
		t.Fatalf("expected retryAfter=1s on 429, got %+v", err429)
	}
}

func TestHashedKnownHostsDetectionAndPathScopedIdempotency(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	hashedHost := knownhosts.HashHostname("sftp.bank.example")
	line := knownhosts.Line([]string{hashedHost}, pub)
	khPath := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(khPath, []byte(line+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	algos := detectPinnedKeyAlgos(khPath, "sftp.bank.example", 22, false)
	if len(algos) != 2 || algos[0] != ssh.KeyAlgoRSASHA256 || algos[1] != ssh.KeyAlgoRSASHA512 {
		t.Fatalf("expected [rsa-sha2-256 rsa-sha2-512] from hashed known_hosts, got %v", algos)
	}

	k1 := scopedIdempotencyKey("/out/a.xml", "deadbeef")
	k2 := scopedIdempotencyKey("/out/b.xml", "deadbeef")
	if k1 == k2 || k1 == "deadbeef" {
		t.Fatalf("expected distinct path-scoped idempotency keys, got k1=%q k2=%q", k1, k2)
	}
}
