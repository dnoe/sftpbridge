package bridge

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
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
	"testing"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestValidateForbiddenArgs(t *testing.T) {
	for _, bad := range [][]string{
		{"--host", "h", "--password", "secret"},
		{"--password=secret"},
		{"--api-key", "r88_live_x"},
		{"-api-key=secret"},
	} {
		if err := ValidateForbiddenArgs(bad); !errors.Is(err, ErrForbiddenCLIFlag) {
			t.Fatalf("expected ErrForbiddenCLIFlag for %v, got %v", bad, err)
		}
	}
	if err := ValidateForbiddenArgs([]string{"--host", "h", "--known-hosts", "/tmp/kh", "--once"}); err != nil {
		t.Fatalf("unexpected error for clean flags: %v", err)
	}
}

func TestSanitizeSingleSegmentFilename(t *testing.T) {
	for _, bad := range []string{
		"",
		".",
		"..",
		"../etc/passwd",
		"dir/file.txt",
		`dir\file.txt`,
		"bad\x00file.txt",
		"bidi\u202efile.txt",
		strings.Repeat("a", 256),
		string([]byte{0xff, 0xfe}),
	} {
		if err := SanitizeSingleSegmentFilename(bad); err == nil {
			t.Fatalf("expected filename rejection for %q", bad)
		}
	}
	if err := SanitizeSingleSegmentFilename("statement-2026-12.bai2"); err != nil {
		t.Fatalf("valid filename rejected: %v", err)
	}
}

func TestWatermarkAtomic0600AndIdempotency(t *testing.T) {
	dir := t.TempDir()
	wmPath := filepath.Join(dir, "wm.json")
	ws, err := LoadWatermarks(wmPath)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 17, 12, 0, 0, 0, time.UTC)
	if err := ws.RecordAndSave("/out/a.xml", 123, now.Unix(), "abc", now); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(wmPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 watermark perms, got %o", info.Mode().Perm())
	}
	reloaded, err := LoadWatermarks(wmPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.Matches("/out/a.xml", 123, now.Unix()) {
		t.Fatalf("expected watermark match after reload")
	}
	if reloaded.Matches("/out/a.xml", 124, now.Unix()) {
		t.Fatalf("unexpected match when file size changed")
	}
}

func writeEd25519KeyFile(t *testing.T, dir, name string) (string, ssh.PublicKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	pemBlock, err := ssh.MarshalPrivateKey(priv, "test")
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, pem.EncodeToMemory(pemBlock), 0o600); err != nil {
		t.Fatal(err)
	}
	return p, sshPub
}

func startInProcessSFTPServer(t *testing.T, sftpRoot string, hostPrivKey ssh.Signer, expectedUserPub ssh.PublicKey) (string, int, func()) {
	t.Helper()
	srvCfg := &ssh.ServerConfig{
		PublicKeyCallback: func(_ ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if string(key.Marshal()) == string(expectedUserPub.Marshal()) {
				return &ssh.Permissions{}, nil
			}
			return nil, errors.New("unauthorized ssh public key")
		},
	}
	srvCfg.AddHostKey(hostPrivKey)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				select {
				case <-done:
					return
				default:
					return
				}
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, chans, reqs, err := ssh.NewServerConn(conn, srvCfg)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for ch := range chans {
					if ch.ChannelType() != "session" {
						_ = ch.Reject(ssh.UnknownChannelType, "unsupported")
						continue
					}
					channel, creqs, err := ch.Accept()
					if err != nil {
						continue
					}
					go func() {
						defer channel.Close()
						for req := range creqs {
							if req.Type == "subsystem" && len(req.Payload) >= 4 && string(req.Payload[4:]) == "sftp" {
								_ = req.Reply(true, nil)
								srv, err := sftp.NewServer(channel, sftp.WithServerWorkingDirectory(sftpRoot))
								if err == nil {
									_ = srv.Serve()
								}
								return
							}
							_ = req.Reply(false, nil)
						}
					}()
				}
			}(c)
		}
	}()
	tcpAddr := ln.Addr().(*net.TCPAddr)
	return tcpAddr.IP.String(), tcpAddr.Port, func() {
		close(done)
		_ = ln.Close()
	}
}

func TestRunOnceSFTPE2EAndHostKeyPinning(t *testing.T) {
	tmp := t.TempDir()
	remoteRoot := filepath.Join(tmp, "remote")
	outDir := filepath.Join(remoteRoot, "out")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		t.Fatal(err)
	}

	payload := []byte("01,BANK,HEADER/\n88,DETAIL/\n99,TRAILER/\n")
	if err := os.WriteFile(filepath.Join(outDir, "stmt-1.bai2"), payload, 0o644); err != nil {
		t.Fatal(err)
	}
	// Oversized file should be skipped gracefully without failing the valid file.
	if err := os.WriteFile(filepath.Join(outDir, "huge.bai2"), make([]byte, 2048), 0o644); err != nil {
		t.Fatal(err)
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
	uploads := 0
	var gotAuth, gotFile, gotSHA string
	var gotBody []byte
	destSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		uploads++
		gotAuth = r.Header.Get("Authorization")
		gotFile = r.Header.Get("X-SFTP-Filename")
		gotSHA = r.Header.Get("X-SFTP-SHA256")
		gotBody = body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	}))
	defer destSrv.Close()

	cfg := Config{
		Host:               hostIP,
		Port:               port,
		Username:           "testuser",
		RemoteDir:          outDir,
		FileGlob:           "*.bai2",
		DestURL:            destSrv.URL,
		KnownHostsPath:     khPath,
		KeyFile:            clientKeyPath,
		WatermarkFile:      filepath.Join(tmp, "watermarks.json"),
		APIKey:             "r88_live_e2e_key",
		MaxFileBytes:       1024,
		MinFileAge:         0,
		AllowHTTPLocalhost: true,
	}

	sum1, err := RunOnce(context.Background(), cfg, destSrv.Client(), time.Now)
	if err != nil {
		t.Fatalf("first RunOnce failed: %v", err)
	}
	if sum1.Uploaded != 1 || sum1.Errors != 0 {
		t.Fatalf("unexpected first summary: %+v", sum1)
	}
	wantSum := sha256.Sum256(payload)
	if gotAuth != "Bearer r88_live_e2e_key" || gotFile != "stmt-1.bai2" || gotSHA != hex.EncodeToString(wantSum[:]) || string(gotBody) != string(payload) {
		t.Fatalf("unexpected upload headers/body: auth=%q file=%q sha=%q", gotAuth, gotFile, gotSHA)
	}

	// Second RunOnce must skip stmt-1.bai2 because watermark matched.
	sum2, err := RunOnce(context.Background(), cfg, destSrv.Client(), time.Now)
	if err != nil {
		t.Fatalf("second RunOnce failed: %v", err)
	}
	if sum2.Uploaded != 0 || uploads != 1 {
		t.Fatalf("expected second run skipped via watermark, got sum2=%+v uploads=%d", sum2, uploads)
	}

	// Host-key mismatch must fail closed.
	_, wrongPub := writeEd25519KeyFile(t, tmp, "wrong_host")
	wrongLine := knownhosts.Line([]string{net.JoinHostPort(hostIP, strconv.Itoa(port))}, wrongPub)
	if err := os.WriteFile(khPath, []byte(wrongLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := RunOnce(context.Background(), cfg, destSrv.Client(), time.Now); err == nil {
		t.Fatalf("expected strict known_hosts mismatch to fail closed")
	}
}
