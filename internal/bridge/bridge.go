package bridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// PollSummary reports the outcome of one SFTP poll pass.
type PollSummary struct {
	Listed   int
	Uploaded int
	Skipped  int
	Errors   int
	Pruned   int
}

func preferredKEX() []string {
	return []string{
		ssh.KeyExchangeMLKEM768X25519,
		ssh.KeyExchangeCurve25519,
		ssh.KeyExchangeECDHP256,
		ssh.KeyExchangeECDHP384,
		ssh.KeyExchangeECDHP521,
	}
}

func preferredCiphers() []string {
	return []string{
		ssh.CipherAES128GCM,
		ssh.CipherAES256GCM,
		ssh.CipherChaCha20Poly1305,
		ssh.CipherAES128CTR,
		ssh.CipherAES256CTR,
	}
}

func preferredMACs() []string {
	return []string{
		"hmac-sha2-256-etm@openssh.com",
		"hmac-sha2-512-etm@openssh.com",
		"hmac-sha2-256",
		"hmac-sha2-512",
	}
}

func defaultHostKeyAlgos(allowLegacySHA1RSA bool) []string {
	algos := []string{
		ssh.KeyAlgoED25519,
		ssh.KeyAlgoECDSA256,
		ssh.KeyAlgoECDSA384,
		ssh.KeyAlgoECDSA521,
		ssh.KeyAlgoRSASHA256,
		ssh.KeyAlgoRSASHA512,
	}
	if allowLegacySHA1RSA {
		algos = append(algos, ssh.KeyAlgoRSA)
	}
	return algos
}

func orderedHostKeyAlgos(knownHostsPath, host string, port int, allowLegacySHA1RSA bool) []string {
	base := defaultHostKeyAlgos(allowLegacySHA1RSA)
	pinned := detectPinnedKeyAlgos(knownHostsPath, host, port, allowLegacySHA1RSA)
	if len(pinned) == 0 {
		return base
	}
	seen := make(map[string]struct{}, len(base))
	out := make([]string, 0, len(base))
	for _, a := range pinned {
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	for _, a := range base {
		if _, ok := seen[a]; !ok {
			seen[a] = struct{}{}
			out = append(out, a)
		}
	}
	return out
}

func detectPinnedKeyAlgos(knownHostsPath, host string, port int, allowLegacySHA1RSA bool) []string {
	f, err := os.Open(knownHostsPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > 4<<20 {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil || len(raw) > 4<<20 {
		return nil
	}

	addrNoPort := NormalizeHost(host)
	addrWithPort := net.JoinHostPort(addrNoPort, strconv.Itoa(port))
	targets := []string{addrNoPort, addrWithPort}

	var matched []string
	rest := raw
	for len(rest) > 0 {
		_, hosts, pubKey, _, next, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			break
		}
		rest = next
		hit := false
		for _, h := range hosts {
			norm := strings.ToLower(strings.TrimSpace(h))
			for _, t := range targets {
				if norm == t || norm == "["+t+"]" {
					hit = true
					break
				}
			}
			if hit {
				break
			}
		}
		if !hit || pubKey == nil {
			continue
		}
		switch pubKey.Type() {
		case ssh.KeyAlgoRSA:
			matched = append(matched, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSASHA512)
			if allowLegacySHA1RSA {
				matched = append(matched, ssh.KeyAlgoRSA)
			}
		case ssh.KeyAlgoED25519, ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521:
			matched = append(matched, pubKey.Type())
		}
	}
	return matched
}

func rejectRedirect(_ *http.Request, _ []*http.Request) error {
	return http.ErrUseLastResponse
}

func buildHardenedHTTPClient(provided *http.Client) *http.Client {
	if provided != nil {
		// Clone shallowly so we never mutate caller state, and always fail closed on redirects.
		c := *provided
		c.CheckRedirect = rejectRedirect
		return &c
	}
	tr := &http.Transport{
		Proxy: nil,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
		DialContext: (&net.Dialer{
			Timeout:   15 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 25 * time.Second,
		IdleConnTimeout:       60 * time.Second,
		MaxIdleConns:          10,
		MaxIdleConnsPerHost:   4,
	}
	return &http.Client{
		Transport:     tr,
		Timeout:       30 * time.Second,
		CheckRedirect: rejectRedirect,
	}
}

// RunOnce executes a single SFTP directory scan, watermark check, and HTTPS POST forwarding cycle.
func RunOnce(ctx context.Context, cfg Config, httpClient *http.Client, nowFn func() time.Time) (PollSummary, error) {
	if err := cfg.Validate(); err != nil {
		return PollSummary{}, err
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	clientHTTP := buildHardenedHTTPClient(httpClient)

	// Acquire exclusive non-blocking flock and verify directory writability BEFORE any SFTP dial or HTTPS POST.
	resolvedWM, unlock, err := AcquireWatermarkLock(cfg.WatermarkFile)
	if err != nil {
		return PollSummary{}, err
	}
	defer unlock()

	wm, err := LoadWatermarks(resolvedWM)
	if err != nil {
		return PollSummary{}, err
	}

	hostKeyCB, err := knownhosts.New(cfg.KnownHostsPath)
	if err != nil {
		return PollSummary{}, fmt.Errorf("load known_hosts: %w", err)
	}

	auths, err := buildAuthMethods(cfg)
	if err != nil {
		return PollSummary{}, err
	}

	sshCfg := &ssh.ClientConfig{
		User:              cfg.Username,
		Auth:              auths,
		HostKeyCallback:   hostKeyCB,
		HostKeyAlgorithms: orderedHostKeyAlgos(cfg.KnownHostsPath, cfg.Host, cfg.Port, cfg.AllowLegacySHA1RSA),
		Timeout:           SSHHandshakeTimeout,
	}
	sshCfg.SetDefaults()
	sshCfg.Ciphers = preferredCiphers()
	sshCfg.KeyExchanges = preferredKEX()
	sshCfg.MACs = preferredMACs()
	sshCfg.Config.Ciphers = preferredCiphers()
	sshCfg.Config.KeyExchanges = preferredKEX()
	sshCfg.Config.MACs = preferredMACs()

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialCtx, dialCancel := context.WithTimeout(ctx, TCPDialTimeout)
	var d net.Dialer
	d.Timeout = TCPDialTimeout
	conn, err := d.DialContext(dialCtx, "tcp", addr)
	dialCancel()
	if err != nil {
		return PollSummary{}, fmt.Errorf("dial sftp %s: %w", addr, err)
	}

	// Ensure context cancellation / SIGTERM immediately unblocks stalled SSH/SFTP calls.
	stopWatch := make(chan struct{})
	watchDone := make(chan struct{})
	go func() {
		defer close(watchDone)
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stopWatch:
		}
	}()
	defer func() {
		close(stopWatch)
		<-watchDone
	}()

	hsCtx, hsCancel := context.WithTimeout(ctx, SSHHandshakeTimeout)
	if dl, ok := hsCtx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, sshCfg)
	hsCancel()
	if err != nil {
		_ = conn.Close()
		return PollSummary{}, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	_ = conn.SetDeadline(time.Time{})

	// Reject all server-opened channels and discard global requests.
	safeChans := make(chan ssh.NewChannel)
	close(safeChans)
	go func() {
		for ch := range chans {
			_ = ch.Reject(ssh.Prohibited, "server-opened channels are disabled")
		}
	}()
	sshClient := ssh.NewClient(sshConn, safeChans, reqs)

	ch, inReqs, err := sshClient.OpenChannel("session", nil)
	if err != nil {
		_ = sshClient.Close()
		_ = conn.Close()
		return PollSummary{}, fmt.Errorf("open ssh session channel: %w", err)
	}
	go ssh.DiscardRequests(inReqs)

	ok, err := ch.SendRequest("subsystem", true, ssh.Marshal(&struct{ Name string }{"sftp"}))
	if err != nil || !ok {
		_ = ch.Close()
		_ = sshClient.Close()
		_ = conn.Close()
		return PollSummary{}, fmt.Errorf("open sftp subsystem: ok=%v err=%v", ok, err)
	}

	sess := &sftpSession{
		sshClient: sshClient,
		conn:      conn,
		rw:        ch,
		nextReqID: 1,
	}
	defer sess.Close()

	if err := sess.initSFTP(ctx); err != nil {
		return PollSummary{}, fmt.Errorf("init sftp: %w", err)
	}

	now := nowFn().UTC()
	listRes, err := sess.streamListCandidates(ctx, cfg, now, wm)
	if err != nil {
		return PollSummary{Listed: listRes.listed, Skipped: listRes.skipped}, fmt.Errorf("readdir %s: %w", cfg.RemoteDir, err)
	}

	sum := PollSummary{
		Listed:  listRes.listed,
		Skipped: listRes.skipped,
	}

	for _, cand := range listRes.candidates {
		if ctx.Err() != nil {
			return sum, ctx.Err()
		}

		payload, mtimeUnix, alreadyDone, readErr := sess.readFileBounded(ctx, cand, cfg.MaxFileBytes, wm)
		if alreadyDone {
			sum.Skipped++
			continue
		}
		if readErr != nil {
			sum.Errors++
			continue
		}
		digest := sha256.Sum256(payload)
		shaHex := hex.EncodeToString(digest[:])

		if err := postFileOverHTTPS(ctx, clientHTTP, cfg, cand.filename, cand.remotePath, shaHex, payload); err != nil {
			sum.Errors++
			continue
		}
		if err := wm.RecordAndSave(cand.remotePath, int64(len(payload)), mtimeUnix, shaHex, nowFn()); err != nil {
			return sum, err
		}
		if cfg.DeleteAfterPull {
			if rmErr := sess.remove(ctx, cand.remotePath); rmErr != nil {
				sum.Errors++
				fmt.Fprintf(os.Stderr, "sftpbridge: uploaded %s but remote remove failed: %v\n", cand.remotePath, rmErr)
			}
		}
		sum.Uploaded++
	}

	// Only prune stale watermark entries after a complete, non-truncated directory listing.
	if !listRes.truncated {
		if pruned := wm.Prune(listRes.seenPaths, DefaultWatermarkMaxAge, nowFn()); pruned > 0 {
			if err := wm.Save(); err != nil {
				return sum, err
			}
			sum.Pruned = pruned
		}
	}
	return sum, nil
}

func buildAuthMethods(cfg Config) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if cfg.KeyFile != "" {
		raw, err := ReadBoundedRegularFile(cfg.KeyFile, MaxSecretFileBytes)
		if err != nil {
			return nil, fmt.Errorf("read ssh key %s: %w", cfg.KeyFile, err)
		}
		defer clear(raw)

		var signer ssh.Signer
		if cfg.KeyPassphrase != "" {
			passBytes := []byte(cfg.KeyPassphrase)
			defer clear(passBytes)
			signer, err = ssh.ParsePrivateKeyWithPassphrase(raw, passBytes)
		} else {
			signer, err = ssh.ParsePrivateKey(raw)
		}
		if err != nil {
			return nil, fmt.Errorf("parse ssh key %s: %w", cfg.KeyFile, err)
		}

		// Prevent SHA-1 ssh-rsa client userauth downgrade unless explicitly allowed.
		if !cfg.AllowLegacySHA1RSA && signer.PublicKey().Type() == ssh.KeyAlgoRSA {
			if algSigner, ok := signer.(ssh.AlgorithmSigner); ok {
				wrapped, werr := ssh.NewSignerWithAlgorithms(algSigner, []string{
					ssh.KeyAlgoRSASHA256,
					ssh.KeyAlgoRSASHA512,
				})
				if werr != nil {
					return nil, fmt.Errorf("restrict RSA key %s to SHA-2: %w", cfg.KeyFile, werr)
				}
				signer = wrapped
			} else {
				return nil, fmt.Errorf("RSA key %s does not support AlgorithmSigner", cfg.KeyFile)
			}
		}
		methods = append(methods, ssh.PublicKeys(signer))
	}
	if cfg.Password != "" {
		pass := cfg.Password
		methods = append(methods, ssh.Password(pass))
	}
	if len(methods) == 0 {
		return nil, errors.New("no ssh authentication method configured")
	}
	return methods, nil
}

func postFileOverHTTPS(ctx context.Context, client *http.Client, cfg Config, filename, remotePath, shaHex string, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.DestURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-SFTP-Filename", filename)
	req.Header.Set("X-SFTP-Remote-Path", remotePath)
	req.Header.Set("X-SFTP-SHA256", shaHex)
	if strings.TrimSpace(cfg.APIKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.APIKey))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%w: HTTP %d", ErrRedirectBlocked, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("destination returned HTTP %d", resp.StatusCode)
	}
	return nil
}
