package bridge

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

// --- config.go ---

func TestConfigExtraBranches(t *testing.T) {
	tmp := t.TempDir()

	// ReadBoundedRegularFile: default maxBytes, symlink, oversized file
	reg := filepath.Join(tmp, "ok.txt")
	if err := os.WriteFile(reg, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	got, err := ReadBoundedRegularFile(reg, 0)
	if err != nil || string(got) != "hello" {
		t.Fatalf("ReadBoundedRegularFile default max failed: got=%q err=%v", got, err)
	}
	if _, err := ReadBoundedRegularFile(reg, 2); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for oversized file, got %v", err)
	}
	link := filepath.Join(tmp, "link")
	if err := os.Symlink(reg, link); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadBoundedRegularFile(link, 10); !errors.Is(err, ErrInvalidConfig) {
		t.Fatalf("expected ErrInvalidConfig for symlink, got %v", err)
	}

	// ReadSecretFromEnvOrFile: env, file, empty, bad file
	t.Setenv("TEST_SB_SEC", "from-env")
	if v, err := ReadSecretFromEnvOrFile("TEST_SB_SEC", "TEST_SB_FILE"); err != nil || v != "from-env" {
		t.Fatalf("got %q, %v", v, err)
	}
	t.Setenv("TEST_SB_SEC", "")
	t.Setenv("TEST_SB_FILE", reg)
	if v, err := ReadSecretFromEnvOrFile("TEST_SB_SEC", "TEST_SB_FILE"); err != nil || v != "hello" {
		t.Fatalf("got %q, %v", v, err)
	}
	t.Setenv("TEST_SB_FILE", filepath.Join(tmp, "missing"))
	if _, err := ReadSecretFromEnvOrFile("TEST_SB_SEC", "TEST_SB_FILE"); err == nil {
		t.Fatal("expected error for missing secret file")
	}

	// NormalizeHost IPv6 brackets
	if h := NormalizeHost("  [::1] "); h != "::1" {
		t.Fatalf("NormalizeHost=%q", h)
	}

	// Config.Validate error matrix & defaults
	valid := Config{
		Host:           "sftp.example.test",
		Username:       "u",
		DestURL:        "https://dest.example.test/up",
		KnownHostsPath: reg,
		WatermarkFile:  filepath.Join(tmp, "wm.json"),
		Password:       "pw",
		MinFileAge:     -time.Second,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid config failed: %v", err)
	}
	if valid.Port != DefaultPort || valid.FileGlob != "*" || valid.MaxFileBytes != DefaultMaxFileBytes ||
		valid.MaxFilesPerPoll != DefaultMaxFilesPerPoll || valid.MinFileAge != 0 || valid.PollInterval != DefaultPollInterval {
		t.Fatalf("unexpected defaults: %+v", valid)
	}

	bad := []func(*Config){
		func(c *Config) { c.Port = 70000 },
		func(c *Config) { c.Host = "" },
		func(c *Config) { c.KnownHostsPath = "" },
		func(c *Config) { c.WatermarkFile = "" },
		func(c *Config) { c.RemoteDir = "/../etc" },
		func(c *Config) { c.FileGlob = "[bad" },
		func(c *Config) { c.DestURL = "not-a-url" },
		func(c *Config) { c.DestURL = "http://example.com/up" },
		func(c *Config) { c.DestURL = "ftp://example.com/up" },
		func(c *Config) { c.KeyFile = ""; c.Password = "" },
	}
	for i, mutate := range bad {
		c := valid
		mutate(&c)
		if err := c.Validate(); err == nil {
			t.Errorf("case %d: expected error", i)
		}
	}

	if !isLoopbackHost("localhost") || !isLoopbackHost("127.0.0.1") || isLoopbackHost("8.8.8.8") {
		t.Error("unexpected isLoopbackHost result")
	}
	if !hasControlOrBidi("a\u202eb") || !hasControlOrBidi("a\u0085b") || !hasControlOrBidi("a\u2066b") {
		t.Error("expected control/bidi detection")
	}
	if err := SanitizeSingleSegmentFilename(".."); err == nil {
		t.Error("expected .. rejected")
	}
	if _, err := SanitizeRemoteDir("///"); err != nil {
		t.Errorf("expected /// normalized to /, got %v", err)
	}
	if _, err := SanitizeRemoteDir("/a//b"); err == nil {
		t.Error("expected double slash rejected")
	}
	if _, err := SanitizeRemoteDir("/" + strings.Repeat("a", MaxRemoteDirBytes+1)); err == nil {
		t.Error("expected overlong dir rejected")
	}
}

// --- watermark.go ---

func TestWatermarkExtraBranches(t *testing.T) {
	tmp := t.TempDir()

	// ResolveWatermarkPath: directory error, symlink to file, symlink to dir, broken symlink
	dir := filepath.Join(tmp, "dir")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := ResolveWatermarkPath(dir); err == nil {
		t.Error("expected error for dir watermark path")
	}
	target := filepath.Join(tmp, "real.json")
	if err := os.WriteFile(target, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	symFile := filepath.Join(tmp, "sym.json")
	if err := os.Symlink(target, symFile); err != nil {
		t.Fatal(err)
	}
	resolved, err := ResolveWatermarkPath(symFile)
	if err != nil || filepath.Base(resolved) != "real.json" {
		t.Fatalf("expected symlink resolved to real.json, got %q err=%v", resolved, err)
	}
	symDir := filepath.Join(tmp, "symdir")
	_ = os.Symlink(dir, symDir)
	if _, err := ResolveWatermarkPath(symDir); err == nil {
		t.Error("expected error for symlink to dir")
	}
	symBroken := filepath.Join(tmp, "symbroken")
	_ = os.Symlink(filepath.Join(tmp, "nope"), symBroken)
	if _, err := ResolveWatermarkPath(symBroken); err == nil {
		t.Error("expected error for broken symlink")
	}

	// AcquireWatermarkLock: symlink lock rejected, non-dir parent fails
	wmPath := filepath.Join(tmp, "wm.json")
	lockPath := wmPath + ".lock"
	_ = os.Symlink(target, lockPath)
	if _, _, err := AcquireWatermarkLock(wmPath); err == nil {
		t.Error("expected error when lock file is symlink")
	}
	_ = os.Remove(lockPath)
	blocker := filepath.Join(tmp, "blocker")
	_ = os.WriteFile(blocker, []byte("x"), 0o600)
	if _, _, err := AcquireWatermarkLock(filepath.Join(blocker, "wm.json")); err == nil {
		t.Error("expected error when parent is file")
	}

	// LoadWatermarks: empty file, bad json
	emptyFile := filepath.Join(tmp, "empty.json")
	_ = os.WriteFile(emptyFile, nil, 0o600)
	if ws, err := LoadWatermarks(emptyFile); err != nil || len(ws.Entries) != 0 {
		t.Fatalf("expected empty store, got %+v err=%v", ws, err)
	}
	badFile := filepath.Join(tmp, "bad.json")
	_ = os.WriteFile(badFile, []byte("{bad"), 0o600)
	if _, err := LoadWatermarks(badFile); err == nil {
		t.Error("expected parse error for bad json")
	}

	// Nil WatermarkStore methods
	var nilWM *WatermarkStore
	if nilWM.Matches("/a", 1, 1) {
		t.Error("expected false on nil store")
	}
	if nilWM.Prune(nil, time.Hour, time.Now()) != 0 {
		t.Error("expected 0 pruned on nil store")
	}
	if err := nilWM.RecordAndSave("/a", 1, 1, "abc", time.Now()); err != nil {
		t.Errorf("expected nil error on nil store, got %v", err)
	}

	// Prune skips empty/bad UploadedAt
	ws := &WatermarkStore{
		path: filepath.Join(tmp, "save.json"),
		Entries: map[string]WatermarkEntry{
			"/empty": {UploadedAt: ""},
			"/bad":   {UploadedAt: "not-a-time"},
			"/old":   {UploadedAt: time.Now().Add(-100 * 24 * time.Hour).UTC().Format(time.RFC3339)},
			"/keep":  {UploadedAt: time.Now().Add(-100 * 24 * time.Hour).UTC().Format(time.RFC3339)},
		},
	}
	if n := ws.Prune(map[string]struct{}{"/keep": {}}, DefaultWatermarkMaxAge, time.Now()); n != 1 {
		t.Fatalf("expected 1 pruned, got %d", n)
	}
	// Save under a blocker file fails
	ws.path = filepath.Join(blocker, "wm.json")
	if err := ws.Save(); err == nil {
		t.Error("expected save error under blocker file")
	}
}

// --- bridge.go ---

func TestBridgeHelpersExtraBranches(t *testing.T) {
	// defaultHostKeyAlgos with legacy SHA1 RSA
	algos := defaultHostKeyAlgos(true)
	foundRSA := false
	for _, a := range algos {
		if a == ssh.KeyAlgoRSA {
			foundRSA = true
		}
	}
	if !foundRSA {
		t.Fatal("expected ssh-rsa when allowLegacySHA1RSA=true")
	}

	// matchKnownHostToken hashed |1| format & malformed tokens
	salt := []byte("0123456789abcdef")
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte("sftp.example.test"))
	hashed := "|1|" + base64.StdEncoding.EncodeToString(salt) + "|" + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	if !matchKnownHostToken(hashed, []string{"sftp.example.test"}) {
		t.Fatal("expected hashed known_hosts token match")
	}
	if matchKnownHostToken("|1|bad", []string{"sftp.example.test"}) ||
		matchKnownHostToken("|1|!!!|abc", []string{"sftp.example.test"}) ||
		matchKnownHostToken("|1|"+base64.StdEncoding.EncodeToString(salt)+"|!!!", []string{"sftp.example.test"}) {
		t.Fatal("expected malformed hashed tokens not to match")
	}

	// detectPinnedKeyAlgos: missing file, RSA key, @revoked, negated host
	tmp := t.TempDir()
	if got := detectPinnedKeyAlgos(filepath.Join(tmp, "missing"), "h", 22, false); got != nil {
		t.Fatalf("expected nil for missing known_hosts, got %v", got)
	}
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	rsaPub, err := ssh.NewPublicKey(&rsaKey.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	khLine := "sftp.example.test " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaPub))) + "\n" +
		"@revoked revoked.example.test " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaPub))) + "\n" +
		"neg.example.test,!neg.example.test " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(rsaPub))) + "\n"
	khPath := filepath.Join(tmp, "known_hosts")
	_ = os.WriteFile(khPath, []byte(khLine), 0o600)
	if got := orderedHostKeyAlgos(khPath, "sftp.example.test", 22, true); got[0] != ssh.KeyAlgoRSASHA256 {
		t.Fatalf("expected pinned rsa-sha2-256 first, got %v", got)
	}
	if got := detectPinnedKeyAlgos(khPath, "revoked.example.test", 22, false); len(got) != 0 {
		t.Fatalf("expected revoked line ignored, got %v", got)
	}
	if got := detectPinnedKeyAlgos(khPath, "neg.example.test", 22, false); len(got) != 0 {
		t.Fatalf("expected negated host ignored, got %v", got)
	}

	// parseRetryAfter edge cases
	now := time.Now().UTC().Truncate(time.Second)
	if got := parseRetryAfter("", now); got != 0 {
		t.Errorf("empty=%v", got)
	}
	if got := parseRetryAfter("-5", now); got != 0 {
		t.Errorf("neg=%v", got)
	}
	if got := parseRetryAfter("999", now); got != maxRetryAfter {
		t.Errorf("clamp=%v", got)
	}
	if got := parseRetryAfter(now.Add(5*time.Second).Format(http.TimeFormat), now); got <= 0 || got > 6*time.Second {
		t.Errorf("http date=%v", got)
	}
	if got := parseRetryAfter(now.Add(2*time.Minute).Format(http.TimeFormat), now); got != maxRetryAfter {
		t.Errorf("http date clamp=%v", got)
	}
	if got := parseRetryAfter(now.Add(-5*time.Second).Format(http.TimeFormat), now); got != 0 {
		t.Errorf("past http date=%v", got)
	}
	if got := parseRetryAfter("nonsense", now); got != 0 {
		t.Errorf("nonsense=%v", got)
	}

	// httpStatusError Error() with retryAfter
	he := &httpStatusError{statusCode: 429, retryAfter: 3 * time.Second, sentinel: ErrRateLimited}
	if !strings.Contains(he.Error(), "retry-after") || !errors.Is(he, ErrRateLimited) {
		t.Fatalf("unexpected httpStatusError: %v", he)
	}

	// asciiHeaderValue with non-ASCII & '%'
	if got := asciiHeaderValue("café%1"); !strings.Contains(got, "%25") || !strings.Contains(got, "%C3%A9") {
		t.Fatalf("asciiHeaderValue=%q", got)
	}

	// buildHardenedHTTPClient nil branch
	hc := buildHardenedHTTPClient(nil)
	if hc == nil || hc.CheckRedirect(nil, nil) != http.ErrUseLastResponse {
		t.Fatal("expected hardened default client blocking redirects")
	}

	// buildAuthMethods: RSA restricted to SHA-2, encrypted key, missing key, no auth
	rsaPEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(rsaKey),
	})
	rsaPath := filepath.Join(tmp, "id_rsa")
	_ = os.WriteFile(rsaPath, rsaPEM, 0o600)
	if methods, err := buildAuthMethods(Config{KeyFile: rsaPath}); err != nil || len(methods) != 1 {
		t.Fatalf("expected RSA key auth method, got %d err=%v", len(methods), err)
	}
	if _, err := buildAuthMethods(Config{KeyFile: filepath.Join(tmp, "missing")}); err == nil {
		t.Error("expected missing key error")
	}
	badKey := filepath.Join(tmp, "bad_key")
	_ = os.WriteFile(badKey, []byte("not a key"), 0o600)
	if _, err := buildAuthMethods(Config{KeyFile: badKey}); err == nil {
		t.Error("expected parse key error")
	}
	if _, err := buildAuthMethods(Config{KeyFile: badKey, KeyPassphrase: "pw"}); err == nil {
		t.Error("expected encrypted parse key error")
	}
	if _, err := buildAuthMethods(Config{}); err == nil {
		t.Error("expected no auth method error")
	}

	// postFileOverHTTPS: 302 redirect blocked, 401 auth rejected, 409 idempotent ok, 500 error, invalid URL
	var status int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if status == 302 {
			w.Header().Set("Location", "https://other.example/")
		}
		if status == 429 {
			w.Header().Set("Retry-After", "1")
		}
		w.WriteHeader(status)
	}))
	defer ts.Close()
	cfg := Config{DestURL: ts.URL, APIKey: "k"}
	hcPost := buildHardenedHTTPClient(ts.Client())
	status = 302
	if err := postFileOverHTTPS(context.Background(), hcPost, cfg, "a", "/a", "h", []byte("x")); !errors.Is(err, ErrRedirectBlocked) {
		t.Errorf("expected ErrRedirectBlocked, got %v", err)
	}
	status = 401
	if err := postFileOverHTTPS(context.Background(), hcPost, cfg, "a", "/a", "h", []byte("x")); !errors.Is(err, ErrAuthRejected) {
		t.Errorf("expected ErrAuthRejected, got %v", err)
	}
	status = 429
	if err := postFileOverHTTPS(context.Background(), hcPost, cfg, "a", "/a", "h", []byte("x")); !errors.Is(err, ErrRateLimited) {
		t.Errorf("expected ErrRateLimited, got %v", err)
	}
	status = 409
	if err := postFileOverHTTPS(context.Background(), hcPost, cfg, "a", "/a", "h", []byte("x")); err != nil {
		t.Errorf("expected nil on 409, got %v", err)
	}
	status = 500
	if err := postFileOverHTTPS(context.Background(), hcPost, cfg, "a", "/a", "h", []byte("x")); err == nil {
		t.Error("expected error on 500")
	}
	if err := postFileOverHTTPS(context.Background(), ts.Client(), Config{DestURL: "http://\x7f"}, "a", "/a", "h", []byte("x")); err == nil {
		t.Error("expected invalid URL error")
	}

	// RunOnce early error paths: invalid config, bad known_hosts, dial error, ssh handshake error
	if _, err := RunOnce(context.Background(), Config{}, nil, nil); err == nil {
		t.Error("expected invalid config error")
	}
	wmPath := filepath.Join(tmp, "ro-wm.json")
	badKH := filepath.Join(tmp, "bad_kh")
	_ = os.WriteFile(badKH, []byte("not valid known_hosts"), 0o600)
	baseCfg := Config{
		Host:               "127.0.0.1",
		Port:               1,
		Username:           "u",
		DestURL:            ts.URL,
		AllowHTTPLocalhost: true,
		KnownHostsPath:     badKH,
		WatermarkFile:      wmPath,
		Password:           "pw",
	}
	if _, err := RunOnce(context.Background(), baseCfg, nil, nil); err == nil {
		t.Error("expected bad known_hosts error")
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecPub, _ := ssh.NewPublicKey(&ecKey.PublicKey)
	goodKH := filepath.Join(tmp, "good_kh")
	_ = os.WriteFile(goodKH, []byte("127.0.0.1 "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(ecPub)))+"\n"), 0o600)
	baseCfg.KnownHostsPath = goodKH
	if _, err := RunOnce(context.Background(), baseCfg, nil, nil); err == nil {
		t.Error("expected dial error")
	}
	// Non-SSH TCP listener fails handshake
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		if c, err := ln.Accept(); err == nil {
			_, _ = io.WriteString(c, "NOT-SSH\r\n")
			_ = c.Close()
		}
	}()
	baseCfg.Port = ln.Addr().(*net.TCPAddr).Port
	if _, err := RunOnce(context.Background(), baseCfg, nil, nil); err == nil {
		t.Error("expected ssh handshake error")
	}
}

// --- sftpv3.go ---

type fakeRWC struct {
	r   *bytes.Reader
	w   bytes.Buffer
	err error
}

func (f *fakeRWC) Read(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	return f.r.Read(p)
}

func (f *fakeRWC) Write(p []byte) (int, error) {
	if f.err != nil {
		return 0, f.err
	}
	return f.w.Write(p)
}

func (f *fakeRWC) Close() error { return nil }

func pktFrame(typ byte, body []byte) []byte {
	var out bytes.Buffer
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(1+len(body)))
	out.Write(lenBuf[:])
	out.WriteByte(typ)
	out.Write(body)
	return out.Bytes()
}

func statusBody(id, code uint32) []byte {
	var b [8]byte
	binary.BigEndian.PutUint32(b[0:4], id)
	binary.BigEndian.PutUint32(b[4:8], code)
	return b[:]
}

func handleBody(id uint32, h []byte) []byte {
	var b bytes.Buffer
	var idb [4]byte
	binary.BigEndian.PutUint32(idb[:], id)
	b.Write(idb[:])
	b.Write(appendBytes(nil, h))
	return b.Bytes()
}

func attrsBody(id uint32, flags uint32, payload []byte) []byte {
	var b bytes.Buffer
	var u [4]byte
	binary.BigEndian.PutUint32(u[:], id)
	b.Write(u[:])
	binary.BigEndian.PutUint32(u[:], flags)
	b.Write(u[:])
	b.Write(payload)
	return b.Bytes()
}

func TestSFTPv3WireErrorBranches(t *testing.T) {
	// nil Close
	var nilSess *sftpSession
	if err := nilSess.Close(); err != nil {
		t.Fatal(err)
	}
	nilSess.setDeadline(context.Background(), time.Second)
	nilSess.closeHandle(nil)

	// writePacket oversize
	s := &sftpSession{rw: &fakeRWC{r: bytes.NewReader(nil)}, nextReqID: 1}
	if err := s.writePacket(make([]byte, MaxSFTPPacketBytes+1)); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected ErrInvalidPacket for oversize write, got %v", err)
	}

	// readPacket zero len / oversize len
	var zeroHdr [4]byte
	s.rw = &fakeRWC{r: bytes.NewReader(zeroHdr[:])}
	if _, _, err := s.readPacket(); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected ErrInvalidPacket for zero len, got %v", err)
	}
	var bigHdr [4]byte
	binary.BigEndian.PutUint32(bigHdr[:], MaxSFTPPacketBytes+10)
	s.rw = &fakeRWC{r: bytes.NewReader(bigHdr[:])}
	if _, _, err := s.readPacket(); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected ErrInvalidPacket for oversize len, got %v", err)
	}

	// initSFTP bad type
	s.rw = &fakeRWC{r: bytes.NewReader(pktFrame(fxpStatus, statusBody(1, 2)))}
	if err := s.initSFTP(context.Background()); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected ErrInvalidPacket for bad init version, got %v", err)
	}

	// parseAttrs: truncated, uidgid, extended valid & cnt>64 & truncated extended
	if _, _, err := parseAttrs([]byte{0, 0}); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected truncated flags error")
	}
	var flagBuf [4]byte
	binary.BigEndian.PutUint32(flagBuf[:], fxAttrSize)
	if _, _, err := parseAttrs(flagBuf[:]); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected truncated size error")
	}
	binary.BigEndian.PutUint32(flagBuf[:], fxAttrUIDGID)
	if _, _, err := parseAttrs(append(flagBuf[:], 1, 2, 3)); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected truncated uidgid error")
	}
	if _, _, err := parseAttrs(append(flagBuf[:], make([]byte, 8)...)); err != nil {
		t.Errorf("valid uidgid failed: %v", err)
	}
	binary.BigEndian.PutUint32(flagBuf[:], fxAttrPerms)
	if _, _, err := parseAttrs(flagBuf[:]); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected truncated perms error")
	}
	binary.BigEndian.PutUint32(flagBuf[:], fxAttrACModTime)
	if _, _, err := parseAttrs(flagBuf[:]); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected truncated time error")
	}
	// extended: valid 1 pair
	var ext bytes.Buffer
	binary.Write(&ext, binary.BigEndian, uint32(fxAttrExtended))
	binary.Write(&ext, binary.BigEndian, uint32(1))
	ext.Write(appendStr(nil, "k"))
	ext.Write(appendStr(nil, "v"))
	if _, _, err := parseAttrs(ext.Bytes()); err != nil {
		t.Errorf("valid extended failed: %v", err)
	}
	// extended: cnt > 64
	ext.Reset()
	binary.Write(&ext, binary.BigEndian, uint32(fxAttrExtended))
	binary.Write(&ext, binary.BigEndian, uint32(65))
	if _, _, err := parseAttrs(ext.Bytes()); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected extended cnt>64 error")
	}
	// extended: missing count
	ext.Reset()
	binary.Write(&ext, binary.BigEndian, uint32(fxAttrExtended))
	if _, _, err := parseAttrs(ext.Bytes()); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected truncated extended count error")
	}

	// readStr / readBytes errors
	if _, _, err := readStr([]byte{0, 0}); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected readStr short header error")
	}
	if _, _, err := readStr([]byte{0, 0, 0, 99, 'a'}); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected readStr oob error")
	}
	if _, _, err := readBytes([]byte{0, 0}); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected readBytes short header error")
	}
	if _, _, err := readBytes([]byte{0, 0, 0, 99, 'a'}); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected readBytes oob error")
	}
	if _, err := parseStatusError([]byte{0, 0, 0, 1}); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected parseStatusError short error")
	}

	// openDir: wrong id, status err, wrong type
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpHandle, handleBody(99, []byte("h"))))}, nextReqID: 1}
	if _, err := s.openDir("/"); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("openDir id mismatch: %v", err)
	}
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpStatus, statusBody(1, 2)))}, nextReqID: 1}
	if _, err := s.openDir("/"); err == nil || !strings.Contains(err.Error(), "status 2") {
		t.Errorf("openDir status err: %v", err)
	}
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpData, statusBody(1, 0)))}, nextReqID: 1}
	if _, err := s.openDir("/"); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("openDir bad type: %v", err)
	}

	// fstatHandle: wrong id, status err, wrong type
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpAttrs, attrsBody(99, 0, nil)))}, nextReqID: 1}
	if _, err := s.fstatHandle([]byte("h")); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("fstat id mismatch: %v", err)
	}
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpStatus, statusBody(1, 2)))}, nextReqID: 1}
	if _, err := s.fstatHandle([]byte("h")); err == nil {
		t.Error("expected fstat status err")
	}
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpData, statusBody(1, 0)))}, nextReqID: 1}
	if _, err := s.fstatHandle([]byte("h")); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("fstat bad type: %v", err)
	}

	// streamListCandidates: non-EOF status, wrong type, count>10000, non-regular longname, temp file, glob mismatch, too young, too large, watermark skip
	var frames bytes.Buffer
	frames.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
	frames.Write(pktFrame(fxpStatus, statusBody(2, 4))) // failure
	frames.Write(pktFrame(fxpStatus, statusBody(3, 0))) // close
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(frames.Bytes())}, nextReqID: 1}
	if _, err := s.streamListCandidates(context.Background(), Config{RemoteDir: "/", FileGlob: "*.xml", MaxFileBytes: 100, MinFileAge: 10 * time.Second}, time.Now(), nil); err == nil {
		t.Error("expected readdir status failure")
	}

	// streamListCandidates with count>10000
	frames.Reset()
	frames.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
	var tooMany [8]byte
	binary.BigEndian.PutUint32(tooMany[0:4], 2)
	binary.BigEndian.PutUint32(tooMany[4:8], 10001)
	frames.Write(pktFrame(fxpName, tooMany[:]))
	frames.Write(pktFrame(fxpStatus, statusBody(3, 0)))
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(frames.Bytes())}, nextReqID: 1}
	if _, err := s.streamListCandidates(context.Background(), Config{RemoteDir: "/", FileGlob: "*", MaxFileBytes: 100}, time.Now(), nil); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected ErrInvalidPacket for count>10000, got %v", err)
	}

	// streamListCandidates with valid & skipped entries (longname dir, temp, non-match, young, big, watermarked)
	now := time.Unix(1000000, 0).UTC()
	wm := &WatermarkStore{Entries: map[string]WatermarkEntry{"/seen.xml": {Size: 10, ModTimeUnix: 900000, SHA256: "abc"}}}
	addName := func(buf *bytes.Buffer, name, longname string, size uint64, mtime uint32, withPerm bool, perm uint32) {
		buf.Write(appendStr(nil, name))
		buf.Write(appendStr(nil, longname))
		flags := uint32(fxAttrSize | fxAttrACModTime)
		if withPerm {
			flags |= fxAttrPerms
		}
		var ab bytes.Buffer
		binary.Write(&ab, binary.BigEndian, flags)
		binary.Write(&ab, binary.BigEndian, size)
		if withPerm {
			binary.Write(&ab, binary.BigEndian, perm)
		}
		binary.Write(&ab, binary.BigEndian, uint32(0)) // atime
		binary.Write(&ab, binary.BigEndian, mtime)
		buf.Write(ab.Bytes())
	}
	var nameBody bytes.Buffer
	binary.Write(&nameBody, binary.BigEndian, uint32(2))
	binary.Write(&nameBody, binary.BigEndian, uint32(7))
	addName(&nameBody, "dir", "drwxr-xr-x 1 u u 0 dir", 0, 900000, false, 0)
	addName(&nameBody, "a.tmp", "-rw-r--r-- 1 u u 10 a.tmp", 10, 900000, true, sIfreg|0o644)
	addName(&nameBody, "a.txt", "-rw-r--r-- 1 u u 10 a.txt", 10, 900000, true, sIfreg|0o644)
	addName(&nameBody, "young.xml", "-rw-r--r-- 1 u u 10 young.xml", 10, uint32(now.Unix()), true, sIfreg|0o644)
	addName(&nameBody, "huge.xml", "-rw-r--r-- 1 u u 999 huge.xml", 999, 900000, true, sIfreg|0o644)
	addName(&nameBody, "seen.xml", "-rw-r--r-- 1 u u 10 seen.xml", 10, 900000, true, sIfreg|0o644)
	addName(&nameBody, "good.xml", "-rw-r--r-- 1 u u 10 good.xml", 10, 900000, true, sIfreg|0o644)
	frames.Reset()
	frames.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
	frames.Write(pktFrame(fxpName, nameBody.Bytes()))
	frames.Write(pktFrame(fxpStatus, statusBody(3, fxEOF)))
	frames.Write(pktFrame(fxpStatus, statusBody(4, 0)))
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(frames.Bytes())}, nextReqID: 1}
	lr, err := s.streamListCandidates(context.Background(), Config{RemoteDir: "/", FileGlob: "*.xml", MaxFileBytes: 100, MinFileAge: 10 * time.Second}, now, wm)
	if err != nil || len(lr.candidates) != 1 || lr.candidates[0].filename != "good.xml" || lr.skipped != 6 {
		t.Fatalf("unexpected list result: lr=%+v err=%v", lr, err)
	}

	// readFileBounded: open status error, non-regular pre-stat, oversize pre-stat, too young pre-stat, watermark pre-stat, read EOF, post-stat size mutation
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpStatus, statusBody(1, 2)))}, nextReqID: 1}
	if _, _, _, err := s.readFileBounded(context.Background(), candidateFile{remotePath: "/x"}, 100, 0, 0, nil); err == nil {
		t.Error("expected open status error")
	}

	makeAttrPayload := func(size uint64, perm uint32, mtime uint32) []byte {
		var p bytes.Buffer
		binary.Write(&p, binary.BigEndian, size)
		binary.Write(&p, binary.BigEndian, perm)
		binary.Write(&p, binary.BigEndian, uint32(0))
		binary.Write(&p, binary.BigEndian, mtime)
		return p.Bytes()
	}

	// non-regular pre-stat
	frames.Reset()
	frames.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	frames.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrPayload(10, 0o040755, 900000))))
	frames.Write(pktFrame(fxpStatus, statusBody(3, 0)))
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(frames.Bytes())}, nextReqID: 1}
	if _, _, _, err := s.readFileBounded(context.Background(), candidateFile{remotePath: "/x"}, 100, 0, 0, nil); !errors.Is(err, ErrNonRegularFile) {
		t.Errorf("expected ErrNonRegularFile, got %v", err)
	}

	// oversize pre-stat
	frames.Reset()
	frames.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	frames.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrPayload(500, sIfreg|0o644, 900000))))
	frames.Write(pktFrame(fxpStatus, statusBody(3, 0)))
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(frames.Bytes())}, nextReqID: 1}
	if _, _, _, err := s.readFileBounded(context.Background(), candidateFile{remotePath: "/x"}, 100, 0, 0, nil); !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("expected ErrFileTooLarge, got %v", err)
	}

	// too young pre-stat
	frames.Reset()
	frames.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	frames.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrPayload(10, sIfreg|0o644, uint32(now.Unix())))))
	frames.Write(pktFrame(fxpStatus, statusBody(3, 0)))
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(frames.Bytes())}, nextReqID: 1}
	if _, _, skip, err := s.readFileBounded(context.Background(), candidateFile{remotePath: "/x"}, 100, 10, now.Unix(), nil); !skip || !errors.Is(err, errTooYoung) {
		t.Errorf("expected errTooYoung skip, got skip=%v err=%v", skip, err)
	}

	// post-read mutation: pre size 10, empty data, post size 10 -> ErrFileMutated
	frames.Reset()
	frames.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	frames.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrPayload(10, sIfreg|0o644, 900000))))
	frames.Write(pktFrame(fxpStatus, statusBody(3, fxEOF)))
	frames.Write(pktFrame(fxpAttrs, attrsBody(4, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrPayload(10, sIfreg|0o644, 900000))))
	frames.Write(pktFrame(fxpStatus, statusBody(5, 0)))
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(frames.Bytes())}, nextReqID: 1}
	if _, _, _, err := s.readFileBounded(context.Background(), candidateFile{remotePath: "/x"}, 100, 0, 0, nil); !errors.Is(err, ErrFileMutated) {
		t.Errorf("expected ErrFileMutated, got %v", err)
	}

	// read returns non-EOF status error
	frames.Reset()
	frames.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	frames.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrPayload(10, sIfreg|0o644, 900000))))
	frames.Write(pktFrame(fxpStatus, statusBody(3, 4)))
	frames.Write(pktFrame(fxpStatus, statusBody(4, 0)))
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(frames.Bytes())}, nextReqID: 1}
	if _, _, _, err := s.readFileBounded(context.Background(), candidateFile{remotePath: "/x"}, 100, 0, 0, nil); err == nil {
		t.Error("expected read status error")
	}

	// remove: ok, error, wrong id, wrong type
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpStatus, statusBody(1, 0)))}, nextReqID: 1}
	if err := s.remove(context.Background(), "/a"); err != nil {
		t.Errorf("remove ok failed: %v", err)
	}
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpStatus, statusBody(1, 2)))}, nextReqID: 1}
	if err := s.remove(context.Background(), "/a"); err == nil {
		t.Error("expected remove status err")
	}
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpStatus, statusBody(9, 0)))}, nextReqID: 1}
	if err := s.remove(context.Background(), "/a"); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected remove id mismatch: %v", err)
	}
	s = &sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpData, statusBody(1, 0)))}, nextReqID: 1}
	if err := s.remove(context.Background(), "/a"); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected remove type mismatch: %v", err)
	}
}

func TestFlockConfigWatermarkBridgeAndSFTPMore(t *testing.T) {
	tmp := t.TempDir()

	// flock_unix.go:17 -> flock on closed file returns EBADF
	closedFile, err := os.CreateTemp(tmp, "flock-*")
	if err != nil {
		t.Fatal(err)
	}
	_ = closedFile.Close()
	if err := lockFileExclusiveNonBlock(closedFile, closedFile.Name()); err == nil || errors.Is(err, ErrWatermarkLocked) {
		t.Fatalf("expected non-locked flock error on closed file, got %v", err)
	}

	// config.go:100-101 -> chmod 0000 regular file fails os.Open after os.Lstat succeeds (non-root)
	if os.Geteuid() != 0 {
		noRead := filepath.Join(tmp, "noread.txt")
		_ = os.WriteFile(noRead, []byte("secret"), 0o600)
		_ = os.Chmod(noRead, 0o000)
		defer os.Chmod(noRead, 0o600)
		if _, err := ReadBoundedRegularFile(noRead, 100); err == nil {
			t.Error("expected open error on 0000 file")
		}

		// watermark.go:103-104 -> 0000 lock file fails os.OpenFile
		wmLock := filepath.Join(tmp, "wm_lock_test.json")
		_ = os.WriteFile(wmLock+".lock", []byte(""), 0o000)
		defer os.Chmod(wmLock+".lock", 0o600)
		if _, _, err := AcquireWatermarkLock(wmLock); err == nil {
			t.Error("expected open error on 0000 lock file")
		}

		// watermark.go:213-214 -> Save in read-only dir fails CreateTemp
		roDir := filepath.Join(tmp, "rodir")
		_ = os.MkdirAll(roDir, 0o700)
		_ = os.Chmod(roDir, 0o555)
		defer os.Chmod(roDir, 0o700)
		wsRO := &WatermarkStore{path: filepath.Join(roDir, "wm.json"), Entries: map[string]WatermarkEntry{}}
		if err := wsRO.Save(); err == nil {
			t.Error("expected CreateTemp error in read-only dir")
		}

		// watermark.go:237-238 + 219-221 -> Rename over existing non-empty dir fails and triggers defer cleanup
		nonEmptyDir := filepath.Join(tmp, "nonempty")
		_ = os.MkdirAll(filepath.Join(nonEmptyDir, "child"), 0o700)
		wsDir := &WatermarkStore{path: nonEmptyDir, Entries: map[string]WatermarkEntry{}}
		if err := wsDir.Save(); err == nil {
			t.Error("expected Rename error over non-empty dir")
		}

		// watermark.go:99-100 -> Lstat error on lockPath when unreadable? Actually symlink lock tested above; also test chmod 0000 dir
		noListDir := filepath.Join(tmp, "nolist")
		_ = os.MkdirAll(noListDir, 0o700)
		_ = os.Chmod(noListDir, 0o000)
		defer os.Chmod(noListDir, 0o700)
		if _, err := ResolveWatermarkPath(filepath.Join(noListDir, "wm.json")); err == nil {
			t.Error("expected ResolveWatermarkPath error in 0000 dir")
		}
	}

	// sftpv3.go: additional write/read/handle/parse errors
	var badRW fakeRWC
	badRW.err = errors.New("io boom")
	sBad := &sftpSession{rw: &badRW, nextReqID: 1}
	if err := sBad.initSFTP(context.Background()); err == nil {
		t.Error("expected initSFTP write err")
	}
	if _, err := sBad.openDir("/"); err == nil {
		t.Error("expected openDir write err")
	}
	if _, err := sBad.fstatHandle([]byte("h")); err == nil {
		t.Error("expected fstatHandle write err")
	}
	if err := sBad.remove(context.Background(), "/a"); err == nil {
		t.Error("expected remove write err")
	}
	if _, err := sBad.streamListCandidates(context.Background(), Config{RemoteDir: "/", FileGlob: "*"}, time.Now(), nil); err == nil {
		t.Error("expected streamListCandidates openDir err")
	}
	if _, _, _, err := sBad.readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); err == nil {
		t.Error("expected readFileBounded write err")
	}

	// sftpv3.go: initSFTP read err, openDir/fstat/remove read err, streamListCandidates wrong type & canceled ctx & bad filename/attrs
	sInitRead := &sftpSession{rw: &fakeRWC{r: bytes.NewReader(nil)}, nextReqID: 1}
	if err := sInitRead.initSFTP(context.Background()); err == nil {
		t.Error("expected initSFTP read err")
	}
	if _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(nil)}, nextReqID: 1}).openDir("/"); err == nil {
		t.Error("expected openDir read err")
	}
	if _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(nil)}, nextReqID: 1}).fstatHandle([]byte("h")); err == nil {
		t.Error("expected fstat read err")
	}
	if err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(nil)}, nextReqID: 1}).remove(context.Background(), "/a"); err == nil {
		t.Error("expected remove read err")
	}

	// streamListCandidates: canceled ctx after openDir, wrong packet type, wrong reqID
	var fr bytes.Buffer
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
	fr.Write(pktFrame(fxpStatus, statusBody(2, 0)))
	ctxC, cancelC := context.WithCancel(context.Background())
	cancelC()
	if _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).streamListCandidates(ctxC, Config{RemoteDir: "/", FileGlob: "*"}, time.Now(), nil); err == nil {
		t.Error("expected canceled streamListCandidates err")
	}
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
	fr.Write(pktFrame(fxpData, statusBody(2, 0)))
	fr.Write(pktFrame(fxpStatus, statusBody(3, 0)))
	if _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).streamListCandidates(context.Background(), Config{RemoteDir: "/", FileGlob: "*"}, time.Now(), nil); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected ErrInvalidPacket for wrong readdir type, got %v", err)
	}
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
	fr.Write(pktFrame(fxpName, statusBody(99, 0)))
	fr.Write(pktFrame(fxpStatus, statusBody(3, 0)))
	if _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).streamListCandidates(context.Background(), Config{RemoteDir: "/", FileGlob: "*"}, time.Now(), nil); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected ErrInvalidPacket for readdir id mismatch, got %v", err)
	}

	// readFileBounded: wrong id, wrong type, empty handle read err, watermark skip, canceled ctx, post-read non-regular, post-read mtime mutation, oversized chunk
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(99, []byte("fh"))))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected open id mismatch, got %v", err)
	}
	fr.Reset()
	fr.Write(pktFrame(fxpData, statusBody(1, 0)))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected open type mismatch, got %v", err)
	}

	makeAttrs := func(size uint64, perm, mtime uint32) []byte {
		var p bytes.Buffer
		binary.Write(&p, binary.BigEndian, size)
		binary.Write(&p, binary.BigEndian, perm)
		binary.Write(&p, binary.BigEndian, uint32(0))
		binary.Write(&p, binary.BigEndian, mtime)
		return p.Bytes()
	}
	// Pre-read watermark skip
	wm := &WatermarkStore{Entries: map[string]WatermarkEntry{"/a": {Size: 5, ModTimeUnix: 100, SHA256: "x"}}}
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(5, sIfreg|0o644, 100))))
	fr.Write(pktFrame(fxpStatus, statusBody(3, 0)))
	if _, _, skip, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, wm); !skip || !errors.Is(err, errAlreadyWatermarked) {
		t.Errorf("expected watermark skip, got skip=%v err=%v", skip, err)
	}
	// Oversized chunk returned during read
	var dataBody bytes.Buffer
	binary.Write(&dataBody, binary.BigEndian, uint32(3))
	dataBody.Write(appendBytes(nil, []byte("0123456789")))
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(4, sIfreg|0o644, 100))))
	fr.Write(pktFrame(fxpData, dataBody.Bytes()))
	fr.Write(pktFrame(fxpStatus, statusBody(4, 0)))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 5, 0, 0, nil); !errors.Is(err, ErrFileTooLarge) {
		t.Errorf("expected ErrFileTooLarge on oversize chunk, got %v", err)
	}
	// Post-read non-regular & mtime mutation
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(0, sIfreg|0o644, 100))))
	fr.Write(pktFrame(fxpStatus, statusBody(3, fxEOF)))
	fr.Write(pktFrame(fxpAttrs, attrsBody(4, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(0, 0o040755, 100))))
	fr.Write(pktFrame(fxpStatus, statusBody(5, 0)))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); !errors.Is(err, ErrNonRegularFile) {
		t.Errorf("expected post-read ErrNonRegularFile, got %v", err)
	}
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(0, sIfreg|0o644, 100))))
	fr.Write(pktFrame(fxpStatus, statusBody(3, fxEOF)))
	fr.Write(pktFrame(fxpAttrs, attrsBody(4, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(0, sIfreg|0o644, 101))))
	fr.Write(pktFrame(fxpStatus, statusBody(5, 0)))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); !errors.Is(err, ErrFileMutated) {
		t.Errorf("expected post-read mtime ErrFileMutated, got %v", err)
	}

	// parseAttrs: truncated extended key & value
	var extBad bytes.Buffer
	binary.Write(&extBad, binary.BigEndian, uint32(fxAttrExtended))
	binary.Write(&extBad, binary.BigEndian, uint32(1))
	if _, _, err := parseAttrs(extBad.Bytes()); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected truncated extended key error")
	}
	extBad.Write(appendStr(nil, "k"))
	if _, _, err := parseAttrs(extBad.Bytes()); !errors.Is(err, ErrInvalidPacket) {
		t.Error("expected truncated extended value error")
	}

	// bridge.go: full in-process SFTP server covering 429 retry, 401 abort, 500 continue, DeleteAfterPull, Prune
	sftpRoot := filepath.Join(tmp, "sftp_root")
	_ = os.MkdirAll(sftpRoot, 0o700)
	oldTime := time.Now().Add(-time.Hour)
	for _, name := range []string{"a.xml", "b.xml"} {
		fp := filepath.Join(sftpRoot, name)
		_ = os.WriteFile(fp, []byte("<doc/>"), 0o600)
		_ = os.Chtimes(fp, oldTime, oldTime)
	}
	hostKeyPath, hostPub := writeEd25519KeyFile(t, tmp, "host_ed25519")
	hostRaw, _ := os.ReadFile(hostKeyPath)
	hostSigner, err := ssh.ParsePrivateKey(hostRaw)
	if err != nil {
		t.Fatal(err)
	}
	userKeyPath, userPub := writeEd25519KeyFile(t, tmp, "user_ed25519")
	host, port, stopSrv := startInProcessSFTPServer(t, sftpRoot, hostSigner, userPub)
	defer stopSrv()

	khPath := filepath.Join(tmp, "kh_run")
	_ = os.WriteFile(khPath, []byte("["+host+"]:"+itoa(port)+" "+strings.TrimSpace(string(ssh.MarshalAuthorizedKey(hostPub)))+"\n"), 0o600)

	var attempts int
	var respMode string
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts++
		switch respMode {
		case "429-then-200":
			if attempts == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
		case "401":
			w.WriteHeader(http.StatusUnauthorized)
		case "500":
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusOK)
		}
	}))
	defer httpSrv.Close()

	wmPath := filepath.Join(tmp, "wm_run.json")
	stale := &WatermarkStore{
		path: wmPath,
		Entries: map[string]WatermarkEntry{
			"/stale.xml": {Size: 1, ModTimeUnix: 1, SHA256: "old", UploadedAt: time.Now().Add(-120 * 24 * time.Hour).UTC().Format(time.RFC3339)},
		},
	}
	if err := stale.Save(); err != nil {
		t.Fatal(err)
	}
	runCfg := Config{
		Host:               host,
		Port:               port,
		Username:           "u",
		RemoteDir:          sftpRoot,
		FileGlob:           "*.xml",
		DestURL:            httpSrv.URL,
		AllowHTTPLocalhost: true,
		KnownHostsPath:     khPath,
		KeyFile:            userKeyPath,
		WatermarkFile:      wmPath,
		MinFileAge:         time.Second,
		MaxFilesPerPoll:    1,
		DeleteAfterPull:    true,
	}

	// 1) 401 abort
	respMode = "401"
	if _, err := RunOnce(context.Background(), runCfg, httpSrv.Client(), time.Now); !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("expected ErrAuthRejected, got %v", err)
	}
	// 2) 500 continue (errors=1) and prunes stale watermark entry
	respMode = "500"
	if sum, err := RunOnce(context.Background(), runCfg, httpSrv.Client(), time.Now); err != nil || sum.Errors != 1 || sum.Pruned != 1 {
		t.Fatalf("expected 500 soft error sum.Errors=1 sum.Pruned=1, got sum=%+v err=%v", sum, err)
	}
	// 3) 429 retry-after 1s -> 200 success + DeleteAfterPull + MaxFilesPerPoll=1
	attempts = 0
	respMode = "429-then-200"
	if sum, err := RunOnce(context.Background(), runCfg, httpSrv.Client(), time.Now); err != nil || sum.Uploaded != 1 {
		t.Fatalf("expected 429 retry success, sum=%+v err=%v", sum, err)
	}
	// 4) Second file uploaded
	runCfg.MaxFilesPerPoll = 10
	respMode = "200"
	if sum, err := RunOnce(context.Background(), runCfg, httpSrv.Client(), time.Now); err != nil || sum.Uploaded != 1 {
		t.Fatalf("expected upload=1, sum=%+v err=%v", sum, err)
	}

	// 5) Corrupt watermark file -> LoadWatermarks error in RunOnce
	badWM := filepath.Join(tmp, "bad_wm_run.json")
	_ = os.WriteFile(badWM, []byte("{corrupt"), 0o600)
	badCfg := runCfg
	badCfg.WatermarkFile = badWM
	if _, err := RunOnce(context.Background(), badCfg, httpSrv.Client(), time.Now); err == nil {
		t.Error("expected LoadWatermarks error in RunOnce")
	}

	// 6) Nonexistent RemoteDir -> readdir error in RunOnce
	missingDirCfg := runCfg
	missingDirCfg.RemoteDir = filepath.Join(sftpRoot, "does-not-exist")
	if _, err := RunOnce(context.Background(), missingDirCfg, httpSrv.Client(), time.Now); err == nil {
		t.Error("expected readdir error in RunOnce")
	}

	// 7) Unreadable file in sftpRoot -> read_error branch in RunOnce (non-root)
	if os.Geteuid() != 0 {
		noRead := filepath.Join(sftpRoot, "secret.xml")
		_ = os.WriteFile(noRead, []byte("<s/>"), 0o600)
		_ = os.Chtimes(noRead, oldTime, oldTime)
		_ = os.Chmod(noRead, 0o000)
		defer os.Chmod(noRead, 0o600)
		if sum, err := RunOnce(context.Background(), runCfg, httpSrv.Client(), time.Now); err != nil || sum.Errors != 1 {
			t.Fatalf("expected read_error sum.Errors=1, got sum=%+v err=%v", sum, err)
		}
		_ = os.Chmod(noRead, 0o600)
		_ = os.Remove(noRead)
	}

	// 8) 429 retry canceled during timer sleep -> ctx.Err()
	cRetry := filepath.Join(sftpRoot, "retry.xml")
	_ = os.WriteFile(cRetry, []byte("<r/>"), 0o600)
	_ = os.Chtimes(cRetry, oldTime, oldTime)
	rCtx, rCancel := context.WithCancel(context.Background())
	retrySrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "10")
		w.WriteHeader(http.StatusTooManyRequests)
		go func() {
			time.Sleep(50 * time.Millisecond)
			rCancel()
		}()
	}))
	defer retrySrv.Close()
	retryCfg := runCfg
	retryCfg.DestURL = retrySrv.URL
	if _, err := RunOnce(rCtx, retryCfg, retrySrv.Client(), time.Now); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled during 429 retry, got %v", err)
	}

	// streamListCandidates: truncated filename, truncated longname, truncated attrs, invalid filename "../bad", perm non-regular dir
	for _, tc := range []struct {
		name string
		body []byte
	}{
		{"trunc_filename", func() []byte {
			var b bytes.Buffer
			binary.Write(&b, binary.BigEndian, uint32(2))
			binary.Write(&b, binary.BigEndian, uint32(1))
			return b.Bytes()
		}()},
		{"trunc_longname", func() []byte {
			var b bytes.Buffer
			binary.Write(&b, binary.BigEndian, uint32(2))
			binary.Write(&b, binary.BigEndian, uint32(1))
			b.Write(appendStr(nil, "a.xml"))
			return b.Bytes()
		}()},
		{"trunc_attrs", func() []byte {
			var b bytes.Buffer
			binary.Write(&b, binary.BigEndian, uint32(2))
			binary.Write(&b, binary.BigEndian, uint32(1))
			b.Write(appendStr(nil, "a.xml"))
			b.Write(appendStr(nil, "-rw-r--r--"))
			return b.Bytes()
		}()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var f bytes.Buffer
			f.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
			f.Write(pktFrame(fxpName, tc.body))
			f.Write(pktFrame(fxpStatus, statusBody(3, 0)))
			sess := &sftpSession{rw: &fakeRWC{r: bytes.NewReader(f.Bytes())}, nextReqID: 1}
			if _, err := sess.streamListCandidates(context.Background(), Config{RemoteDir: "/", FileGlob: "*"}, time.Now(), nil); err == nil {
				t.Errorf("%s: expected error", tc.name)
			}
		})
	}

	// streamListCandidates: readPacket EOF after openDir
	var fEOF bytes.Buffer
	fEOF.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
	if _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fEOF.Bytes())}, nextReqID: 1}).streamListCandidates(context.Background(), Config{RemoteDir: "/", FileGlob: "*"}, time.Now(), nil); err == nil {
		t.Error("expected readdir EOF error")
	}

	// streamListCandidates: invalid filename "../bad" and perm non-regular dir
	var nb bytes.Buffer
	binary.Write(&nb, binary.BigEndian, uint32(2))
	binary.Write(&nb, binary.BigEndian, uint32(2))
	nb.Write(appendStr(nil, "../bad"))
	nb.Write(appendStr(nil, "-rw-r--r--"))
	nb.Write(make([]byte, 4)) // flags=0
	nb.Write(appendStr(nil, "sub"))
	nb.Write(appendStr(nil, "drwxr-xr-x"))
	binary.Write(&nb, binary.BigEndian, uint32(fxAttrPerms))
	binary.Write(&nb, binary.BigEndian, uint32(0o040755))
	var fSkip bytes.Buffer
	fSkip.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
	fSkip.Write(pktFrame(fxpName, nb.Bytes()))
	fSkip.Write(pktFrame(fxpStatus, statusBody(3, fxEOF)))
	fSkip.Write(pktFrame(fxpStatus, statusBody(4, 0)))
	if lr, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fSkip.Bytes())}, nextReqID: 1}).streamListCandidates(context.Background(), Config{RemoteDir: "/", FileGlob: "*"}, time.Now(), nil); err != nil || lr.skipped != 2 {
		t.Fatalf("expected 2 skipped, got lr=%+v err=%v", lr, err)
	}

	// readFileBounded: pre-fstat error, read reqID mismatch, read wrong type, empty chunk break, post-fstat error, read EOF error
	fr.Reset()
	// pre-fstat error
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpStatus, statusBody(2, 4)))
	fr.Write(pktFrame(fxpStatus, statusBody(3, 0)))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); err == nil {
		t.Error("expected pre-fstat error")
	}
	// read reqID mismatch
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(0, sIfreg|0o644, 100))))
	fr.Write(pktFrame(fxpData, statusBody(99, 0)))
	fr.Write(pktFrame(fxpStatus, statusBody(4, 0)))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected read reqID mismatch, got %v", err)
	}
	// read wrong type
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(0, sIfreg|0o644, 100))))
	fr.Write(pktFrame(fxpName, statusBody(3, 0)))
	fr.Write(pktFrame(fxpStatus, statusBody(4, 0)))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected read wrong type, got %v", err)
	}
	// empty chunk breaks cleanly + post-fstat error
	var emptyChunk bytes.Buffer
	binary.Write(&emptyChunk, binary.BigEndian, uint32(3))
	emptyChunk.Write(appendBytes(nil, nil))
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(0, sIfreg|0o644, 100))))
	fr.Write(pktFrame(fxpData, emptyChunk.Bytes()))
	fr.Write(pktFrame(fxpStatus, statusBody(4, 4)))
	fr.Write(pktFrame(fxpStatus, statusBody(5, 0)))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); err == nil {
		t.Error("expected post-fstat error after empty chunk")
	}
	// truncated chunk bytes
	var badChunk bytes.Buffer
	binary.Write(&badChunk, binary.BigEndian, uint32(3))
	badChunk.Write([]byte{0, 0})
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(0, sIfreg|0o644, 100))))
	fr.Write(pktFrame(fxpData, badChunk.Bytes()))
	fr.Write(pktFrame(fxpStatus, statusBody(4, 0)))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected ErrInvalidPacket for truncated chunk, got %v", err)
	}
	// readFileBounded: readPacket EOF during read loop
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("fh"))))
	fr.Write(pktFrame(fxpAttrs, attrsBody(2, fxAttrSize|fxAttrPerms|fxAttrACModTime, makeAttrs(0, sIfreg|0o644, 100))))
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); err == nil {
		t.Error("expected read EOF error")
	}

	// sftpv3.go:554-555 -> truncated handle bytes in readFileBounded fxpHandle
	var badHandle bytes.Buffer
	binary.Write(&badHandle, binary.BigEndian, uint32(1))
	badHandle.Write([]byte{0, 0, 0, 99})
	if _, _, _, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(pktFrame(fxpHandle, badHandle.Bytes()))}, nextReqID: 1}).readFileBounded(context.Background(), candidateFile{remotePath: "/a"}, 100, 0, 0, nil); !errors.Is(err, ErrInvalidPacket) {
		t.Errorf("expected ErrInvalidPacket for truncated handle, got %v", err)
	}
	// sftpv3.go:490-491 -> RemoteDir "" yields fullPath without leading "/"
	var nbRel bytes.Buffer
	binary.Write(&nbRel, binary.BigEndian, uint32(2))
	binary.Write(&nbRel, binary.BigEndian, uint32(1))
	nbRel.Write(appendStr(nil, "rel.xml"))
	nbRel.Write(appendStr(nil, "-rw-r--r--"))
	nbRel.Write(make([]byte, 4))
	fr.Reset()
	fr.Write(pktFrame(fxpHandle, handleBody(1, []byte("dh"))))
	fr.Write(pktFrame(fxpName, nbRel.Bytes()))
	fr.Write(pktFrame(fxpStatus, statusBody(3, fxEOF)))
	fr.Write(pktFrame(fxpStatus, statusBody(4, 0)))
	if lr, err := (&sftpSession{rw: &fakeRWC{r: bytes.NewReader(fr.Bytes())}, nextReqID: 1}).streamListCandidates(context.Background(), Config{RemoteDir: "", FileGlob: "*"}, time.Now(), nil); err != nil || len(lr.candidates) != 1 || lr.candidates[0].remotePath != "/rel.xml" {
		t.Fatalf("expected /rel.xml, got lr=%+v err=%v", lr, err)
	}
	// bridge.go:339-340 -> buildAuthMethods error in RunOnce
	badKeyCfg := runCfg
	badKeyCfg.KeyFile = filepath.Join(tmp, "no-such-key")
	if _, err := RunOnce(context.Background(), badKeyCfg, httpSrv.Client(), time.Now); err == nil {
		t.Error("expected buildAuthMethods error in RunOnce")
	}
	// bridge.go:584-585 -> postFileOverHTTPS client.Do error on closed server
	closedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	closedURL := closedSrv.URL
	closedSrv.Close()
	if err := postFileOverHTTPS(context.Background(), http.DefaultClient, Config{DestURL: closedURL}, "a", "/a", "h", []byte("x")); err == nil {
		t.Error("expected client.Do error on closed server")
	}
	// bridge.go:497-499 (DeleteAfterPull remove failure) + bridge.go:450-451 (ctx canceled between files)
	rmTarget := filepath.Join(sftpRoot, "vanish.xml")
	_ = os.WriteFile(rmTarget, []byte("<v/>"), 0o600)
	_ = os.Chtimes(rmTarget, oldTime, oldTime)
	rmSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = os.Remove(rmTarget)
		w.WriteHeader(http.StatusOK)
	}))
	defer rmSrv.Close()
	rmCfg := runCfg
	rmCfg.DestURL = rmSrv.URL
	rmCfg.DeleteAfterPull = true
	rmCfg.WatermarkFile = filepath.Join(tmp, "wm_rm.json")
	if sum, err := RunOnce(context.Background(), rmCfg, rmSrv.Client(), time.Now); err != nil || sum.Errors < 1 {
		t.Fatalf("expected DeleteAfterPull remove error, got sum=%+v err=%v", sum, err)
	}
	// bridge.go:450-451 -> cancel ctx after first file upload before second file
	f1 := filepath.Join(sftpRoot, "c1.xml")
	f2 := filepath.Join(sftpRoot, "c2.xml")
	_ = os.WriteFile(f1, []byte("<1/>"), 0o600)
	_ = os.WriteFile(f2, []byte("<2/>"), 0o600)
	_ = os.Chtimes(f1, oldTime, oldTime)
	_ = os.Chtimes(f2, oldTime, oldTime)
	cCtx, cCancel := context.WithCancel(context.Background())
	cSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		cCancel()
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer cSrv.Close()
	cCfg := runCfg
	cCfg.DestURL = cSrv.URL
	cCfg.DeleteAfterPull = false
	cCfg.WatermarkFile = filepath.Join(tmp, "wm_cancel.json")
	if _, err := RunOnce(cCtx, cCfg, cSrv.Client(), time.Now); !errors.Is(err, context.Canceled) {
		t.Fatalf("expected context.Canceled between files, got %v", err)
	}
	// bridge.go:493-494 -> RecordAndSave fails when watermark path is replaced by non-empty dir during POST
	wmSwap := filepath.Join(tmp, "wm_swap.json")
	swapSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = os.MkdirAll(filepath.Join(wmSwap, "child"), 0o700)
		w.WriteHeader(http.StatusOK)
	}))
	defer swapSrv.Close()
	swapCfg := runCfg
	swapCfg.DestURL = swapSrv.URL
	swapCfg.DeleteAfterPull = false
	swapCfg.WatermarkFile = wmSwap
	if _, err := RunOnce(context.Background(), swapCfg, swapSrv.Client(), time.Now); err == nil {
		t.Error("expected RecordAndSave error when watermark path becomes a non-empty dir")
	}
}

func itoa(v int) string {
	if v == 0 {
		return "0"
	}
	var b [20]byte
	i := len(b)
	for v > 0 {
		i--
		b[i] = byte('0' + v%10)
		v /= 10
	}
	return string(b[i:])
}
