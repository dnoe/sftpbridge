package bridge

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
)

func hashKnownHostEntry(host string, salt []byte) string {
	mac := hmac.New(sha1.New, salt)
	mac.Write([]byte(host))
	return fmt.Sprintf("|1|%s|%s",
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(mac.Sum(nil)),
	)
}

func TestDetectPinnedKeyAlgosCustomPortHashedAndRevoked(t *testing.T) {
	pubEd, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshEd, err := ssh.NewPublicKey(pubEd)
	if err != nil {
		t.Fatal(err)
	}
	edLine := string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(sshEd)))

	pubOther, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	sshOther, err := ssh.NewPublicKey(pubOther)
	if err != nil {
		t.Fatal(err)
	}
	otherLine := string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(sshOther)))

	salt := []byte("0123456789abcdef0123")
	dir := t.TempDir()

	// 1. Plain OpenSSH ssh-keyscan -p 2222 format: [sftp.bank.com]:2222
	khPlain := filepath.Join(dir, "kh_plain")
	if err := os.WriteFile(khPlain, []byte("[sftp.bank.com]:2222 "+edLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	algos := detectPinnedKeyAlgos(khPlain, "sftp.bank.com", 2222, false)
	if !slices.Contains(algos, ssh.KeyAlgoED25519) {
		t.Fatalf("expected ed25519 for plain [host]:2222, got %v", algos)
	}

	// 2. Hashed OpenSSH ssh-keyscan -p 2222 -H format: |1|salt|hmac("[sftp.bank.com]:2222")
	khHashed := filepath.Join(dir, "kh_hashed")
	hashedHost := hashKnownHostEntry("[sftp.bank.com]:2222", salt)
	if err := os.WriteFile(khHashed, []byte(hashedHost+" "+edLine+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	algosH := detectPinnedKeyAlgos(khHashed, "sftp.bank.com", 2222, false)
	if !slices.Contains(algosH, ssh.KeyAlgoED25519) {
		t.Fatalf("expected ed25519 for hashed [host]:2222, got %v", algosH)
	}

	// 3. @revoked, @cert-authority, and !negated entries must be ignored.
	khRevoked := filepath.Join(dir, "kh_revoked")
	content := "@revoked [sftp.bank.com]:2222 " + edLine + "\n" +
		"@cert-authority [sftp.bank.com]:2222 " + otherLine + "\n" +
		"*.bank.com,![negated.bank.com]:2222 " + edLine + "\n"
	if err := os.WriteFile(khRevoked, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := detectPinnedKeyAlgos(khRevoked, "sftp.bank.com", 2222, false); len(got) != 0 {
		t.Fatalf("expected no algos for @revoked/@cert-authority entries, got %v", got)
	}
	if got := detectPinnedKeyAlgos(khRevoked, "negated.bank.com", 2222, false); len(got) != 0 {
		t.Fatalf("expected no algos for negated entry, got %v", got)
	}
}

func TestAcquireWatermarkLockRejectsSymlinkAndBoundedLoad(t *testing.T) {
	dir := t.TempDir()
	wmPath := filepath.Join(dir, "wm.json")
	target := filepath.Join(dir, "real.lock")
	if err := os.WriteFile(target, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, wmPath+".lock"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := AcquireWatermarkLock(wmPath); err == nil {
		t.Fatal("expected symlink .lock file to be rejected")
	}

	// Symlink watermark file should also be rejected by LoadWatermarks.
	wmReal := filepath.Join(dir, "real-wm.json")
	if err := os.WriteFile(wmReal, []byte(`{"entries":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	wmLink := filepath.Join(dir, "link-wm.json")
	if err := os.Symlink(wmReal, wmLink); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadWatermarks(wmLink); err == nil {
		t.Fatal("expected symlink watermark file to be rejected by LoadWatermarks")
	}
}

func TestPost409ConflictAdvancesWatermarkAndNoStarvation(t *testing.T) {
	// Mock SFTP server with 5 files where READDIR omits ATTR_ACMODTIME, first 3 already watermarked,
	// MaxFilesPerPoll = 2 -> must NOT starve files #4 and #5!
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	_ = pub
	hs, err := ssh.NewSignerFromKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	oldMtime := uint32(time.Now().Add(-10 * time.Minute).Unix())
	files := map[string][]byte{
		"a.edi": []byte("AAA"),
		"b.edi": []byte("BBB"),
		"c.edi": []byte("CCC"),
		"d.edi": []byte("DDD"),
		"e.edi": []byte("EEE"),
	}
	order := []string{"a.edi", "b.edi", "c.edi", "d.edi", "e.edi"}

	sshCfg := &ssh.ServerConfig{
		PasswordCallback: func(_ ssh.ConnMetadata, pass []byte) (*ssh.Permissions, error) {
			if string(pass) == "pw" {
				return &ssh.Permissions{}, nil
			}
			return nil, fmt.Errorf("bad pass")
		},
	}
	sshCfg.AddHostKey(hs)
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
			go func(conn net.Conn) {
				defer conn.Close()
				sc, chans, reqs, err := ssh.NewServerConn(conn, sshCfg)
				if err != nil {
					return
				}
				defer sc.Close()
				go ssh.DiscardRequests(reqs)
				for nc := range chans {
					ch, chReqs, err := nc.Accept()
					if err != nil {
						continue
					}
					go serveNoMtimeReaddirSFTP(ch, chReqs, order, files, oldMtime)
				}
			}(c)
		}
	}()

	var mu sync.Mutex
	var gotFiles []string
	httpSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := r.Header.Get("X-SFTP-Filename")
		mu.Lock()
		gotFiles = append(gotFiles, name)
		mu.Unlock()
		// Return 409 Conflict for d.edi to prove idempotent duplicate advances watermark.
		if name == "d.edi" {
			w.WriteHeader(http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer httpSrv.Close()

	dir := t.TempDir()
	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	khPath := filepath.Join(dir, "known_hosts")
	khEntry := fmt.Sprintf("[%s]:%d %s\n", host, port, string(bytes.TrimSpace(ssh.MarshalAuthorizedKey(hs.PublicKey()))))
	if err := os.WriteFile(khPath, []byte(khEntry), 0o600); err != nil {
		t.Fatal(err)
	}
	wmPath := filepath.Join(dir, "wm.json")
	wm := &WatermarkStore{path: wmPath, Entries: map[string]WatermarkEntry{}}
	now := time.Now().UTC()
	for _, already := range []string{"a.edi", "b.edi", "c.edi"} {
		wm.Entries["/in/"+already] = WatermarkEntry{
			Size:        int64(len(files[already])),
			ModTimeUnix: int64(oldMtime),
			SHA256:      "abc",
			UploadedAt:  now.Format(time.RFC3339),
		}
	}
	if err := wm.Save(); err != nil {
		t.Fatal(err)
	}

	cfg := Config{
		Host:               host,
		Port:               port,
		Username:           "u",
		Password:           "pw",
		RemoteDir:          "/in",
		FileGlob:           "*.edi",
		DestURL:            httpSrv.URL,
		KnownHostsPath:     khPath,
		WatermarkFile:      wmPath,
		MaxFilesPerPoll:    2,
		MinFileAge:         5 * time.Second,
		AllowHTTPLocalhost: true,
	}
	sum, err := RunOnce(context.Background(), cfg, httpSrv.Client(), time.Now)
	if err != nil {
		t.Fatalf("RunOnce failed: %v", err)
	}
	if sum.Uploaded != 2 || sum.Errors != 0 {
		t.Fatalf("expected 2 uploaded (d.edi via 409 + e.edi via 200) and 0 errors, got %+v", sum)
	}
	mu.Lock()
	got := append([]string(nil), gotFiles...)
	mu.Unlock()
	if !slices.Equal(got, []string{"d.edi", "e.edi"}) {
		t.Fatalf("expected [d.edi e.edi] without starvation, got %v", got)
	}
	reloaded, err := LoadWatermarks(wmPath)
	if err != nil {
		t.Fatal(err)
	}
	if !reloaded.Matches("/in/d.edi", 3, int64(oldMtime)) {
		t.Fatalf("expected 409 retry response to advance watermark for /in/d.edi, got %+v", reloaded.Entries["/in/d.edi"])
	}
}

func serveNoMtimeReaddirSFTP(ch ssh.Channel, reqs <-chan *ssh.Request, order []string, files map[string][]byte, mtime uint32) {
	defer ch.Close()
	for req := range reqs {
		if req.Type == "subsystem" {
			_ = req.Reply(true, nil)
			break
		}
		_ = req.Reply(false, nil)
	}
	go ssh.DiscardRequests(reqs)
	writePkt := func(p []byte) {
		var hdr [4]byte
		binary.BigEndian.PutUint32(hdr[:], uint32(len(p)))
		_, _ = ch.Write(hdr[:])
		_, _ = ch.Write(p)
	}
	readPkt := func() (byte, []byte, error) {
		var hdr [4]byte
		if _, err := ch.Read(hdr[:1]); err != nil {
			return 0, nil, err
		}
		for i := 1; i < 4; i++ {
			if _, err := ch.Read(hdr[i : i+1]); err != nil {
				return 0, nil, err
			}
		}
		n := binary.BigEndian.Uint32(hdr[:])
		buf := make([]byte, n)
		for off := 0; off < int(n); {
			k, err := ch.Read(buf[off:])
			if err != nil {
				return 0, nil, err
			}
			off += k
		}
		return buf[0], buf[1:], nil
	}
	sendStatus := func(id []byte, code uint32) {
		out := append([]byte{fxpStatus}, id...)
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], code)
		out = append(out, b[:]...)
		out = appendStr(out, "")
		out = appendStr(out, "")
		writePkt(out)
	}
	dirDone := false
	handles := map[string]string{}
	nextH := 1
	for {
		typ, body, err := readPkt()
		if err != nil {
			return
		}
		switch typ {
		case fxpInit:
			var r [5]byte
			r[0] = fxpVersion
			binary.BigEndian.PutUint32(r[1:5], 3)
			writePkt(r[:])
		case fxpOpendir:
			out := append([]byte{fxpHandle}, body[:4]...)
			out = appendStr(out, "d1")
			writePkt(out)
		case fxpReaddir:
			if dirDone {
				sendStatus(body[:4], fxEOF)
				continue
			}
			dirDone = true
			out := append([]byte{fxpName}, body[:4]...)
			var c [4]byte
			binary.BigEndian.PutUint32(c[:], uint32(len(order)))
			out = append(out, c[:]...)
			for _, name := range order {
				out = appendStr(out, name)
				out = appendStr(out, "-rw-r--r-- 1 u u 3 Jan 1 00:00 "+name)
				// Omit ATTR_ACMODTIME deliberately (only size + perms).
				var attrs [16]byte
				binary.BigEndian.PutUint32(attrs[0:4], fxAttrSize|fxAttrPerms)
				binary.BigEndian.PutUint64(attrs[4:12], uint64(len(files[name])))
				binary.BigEndian.PutUint32(attrs[12:16], 0o100644)
				out = append(out, attrs[:]...)
			}
			writePkt(out)
		case fxpOpen:
			p, _, _ := readStr(body[4:])
			h := fmt.Sprintf("f%d", nextH)
			nextH++
			handles[h] = p
			out := append([]byte{fxpHandle}, body[:4]...)
			out = appendStr(out, h)
			writePkt(out)
		case fxpFstat:
			hb, _, _ := readBytes(body[4:])
			p := handles[string(hb)]
			name := filepath.Base(p)
			out := append([]byte{fxpAttrs}, body[:4]...)
			var attrs [24]byte
			binary.BigEndian.PutUint32(attrs[0:4], fxAttrSize|fxAttrPerms|fxAttrACModTime)
			binary.BigEndian.PutUint64(attrs[4:12], uint64(len(files[name])))
			binary.BigEndian.PutUint32(attrs[12:16], 0o100644)
			binary.BigEndian.PutUint32(attrs[16:20], mtime)
			binary.BigEndian.PutUint32(attrs[20:24], mtime)
			out = append(out, attrs[:]...)
			writePkt(out)
		case fxpRead:
			hb, r1, _ := readBytes(body[4:])
			off := int(binary.BigEndian.Uint64(r1[:8]))
			p := handles[string(hb)]
			data := files[filepath.Base(p)]
			if off >= len(data) {
				sendStatus(body[:4], fxEOF)
				continue
			}
			out := append([]byte{fxpData}, body[:4]...)
			out = appendBytes(out, data[off:])
			writePkt(out)
		case fxpClose:
			sendStatus(body[:4], 0)
		default:
			sendStatus(body[:4], 8)
		}
	}
}
