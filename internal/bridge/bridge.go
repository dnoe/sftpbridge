package bridge

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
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

func matchKnownHostToken(pattern string, targets []string) bool {
	p := strings.TrimSpace(pattern)
	if strings.HasPrefix(p, "|1|") {
		parts := strings.Split(p, "|")
		if len(parts) != 4 {
			return false
		}
		salt, err := base64.StdEncoding.DecodeString(parts[2])
		if err != nil {
			return false
		}
		wantMAC, err := base64.StdEncoding.DecodeString(parts[3])
		if err != nil {
			return false
		}
		for _, t := range targets {
			mac := hmac.New(sha1.New, salt)
			mac.Write([]byte(t))
			if hmac.Equal(mac.Sum(nil), wantMAC) {
				return true
			}
		}
		return false
	}
	norm := strings.ToLower(p)
	for _, t := range targets {
		if norm == t || norm == "["+t+"]" {
			return true
		}
	}
	return false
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
	addrNormalized := knownhosts.Normalize(net.JoinHostPort(addrNoPort, strconv.Itoa(port)))
	targets := []string{addrNormalized}
	if port == 22 && addrNormalized != addrNoPort {
		targets = append(targets, addrNoPort)
	}

	var matched []string
	rest := raw
	for len(rest) > 0 {
		marker, hosts, pubKey, _, next, err := ssh.ParseKnownHosts(rest)
		if err != nil {
			break
		}
		rest = next
		// Never match @revoked or @cert-authority marker lines when pinning host key algorithms.
		if marker != "" {
			continue
		}
		hit := false
		negated := false
		for _, h := range hosts {
			if strings.HasPrefix(strings.TrimSpace(h), "!") {
				if matchKnownHostToken(strings.TrimPrefix(strings.TrimSpace(h), "!"), targets) {
					negated = true
				}
				continue
			}
			if matchKnownHostToken(h, targets) {
				hit = true
			}
		}
		if negated || !hit || pubKey == nil {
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

const (
	maxDrainBytes = 2 << 20
	maxRetryAfter = 30 * time.Second
)

type httpStatusError struct {
	statusCode int
	retryAfter time.Duration
	sentinel   error
}

func (e *httpStatusError) Error() string {
	if e.retryAfter > 0 {
		return fmt.Sprintf("destination returned HTTP %d (retry-after %s)", e.statusCode, e.retryAfter)
	}
	return fmt.Sprintf("destination returned HTTP %d", e.statusCode)
}

func (e *httpStatusError) Unwrap() error {
	return e.sentinel
}

func parseRetryAfter(val string, now time.Time) time.Duration {
	s := strings.TrimSpace(val)
	if s == "" {
		return 0
	}
	if secs, err := strconv.ParseInt(s, 10, 64); err == nil {
		if secs <= 0 {
			return 0
		}
		d := time.Duration(secs) * time.Second
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	if t, err := http.ParseTime(s); err == nil {
		d := t.Sub(now)
		if d <= 0 {
			return 0
		}
		if d > maxRetryAfter {
			return maxRetryAfter
		}
		return d
	}
	return 0
}

// asciiHeaderValue preserves pure printable ASCII header values verbatim and percent-encodes
// non-ASCII UTF-8 octets (escaping '%' only when encoding occurs) for RFC 9110 portability.
func asciiHeaderValue(s string) string {
	needsEncode := false
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] > 0x7e {
			needsEncode = true
			break
		}
	}
	if !needsEncode {
		return s
	}
	const hexDigits = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x20 && c <= 0x7e && c != '%' {
			b.WriteByte(c)
			continue
		}
		b.WriteByte('%')
		b.WriteByte(hexDigits[c>>4])
		b.WriteByte(hexDigits[c&0x0f])
	}
	return b.String()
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

	transferred := 0
	for _, cand := range listRes.candidates {
		if cfg.MaxFilesPerPoll > 0 && transferred >= cfg.MaxFilesPerPoll {
			break
		}
		if ctx.Err() != nil {
			return sum, ctx.Err()
		}

		minAgeSec := int64(cfg.MinFileAge / time.Second)
		payload, mtimeUnix, skipFile, readErr := sess.readFileBounded(ctx, cand, cfg.MaxFileBytes, minAgeSec, now.Unix(), wm)
		if skipFile {
			sum.Skipped++
			continue
		}
		if readErr != nil {
			sum.Errors++
			transferred++
			fmt.Fprintf(os.Stderr, "sftpbridge: read_error file=%q err=%v\n", cand.filename, readErr)
			continue
		}
		transferred++
		digest := sha256.Sum256(payload)
		shaHex := hex.EncodeToString(digest[:])

		postErr := postFileOverHTTPS(ctx, clientHTTP, cfg, cand.filename, cand.remotePath, shaHex, payload)
		if errors.Is(postErr, ErrRateLimited) {
			var hErr *httpStatusError
			if errors.As(postErr, &hErr) && hErr.retryAfter > 0 {
				fmt.Fprintf(os.Stderr, "sftpbridge: rate_limited file=%q status=429 retry_after=%s\n", cand.filename, hErr.retryAfter)
				timer := time.NewTimer(hErr.retryAfter)
				select {
				case <-timer.C:
					postErr = postFileOverHTTPS(ctx, clientHTTP, cfg, cand.filename, cand.remotePath, shaHex, payload)
				case <-ctx.Done():
					timer.Stop()
					return sum, ctx.Err()
				}
			}
		}
		if postErr != nil {
			sum.Errors++
			fmt.Fprintf(os.Stderr, "sftpbridge: upload_error file=%q err=%v\n", cand.filename, postErr)
			if errors.Is(postErr, ErrAuthRejected) || errors.Is(postErr, ErrRateLimited) {
				return sum, postErr
			}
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

func scopedIdempotencyKey(remotePath, shaHex string) string {
	sum := sha256.Sum256([]byte(remotePath + "\x00" + shaHex))
	return hex.EncodeToString(sum[:])
}

func postFileOverHTTPS(ctx context.Context, client *http.Client, cfg Config, filename, remotePath, shaHex string, payload []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.DestURL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("Idempotency-Key", scopedIdempotencyKey(remotePath, shaHex))
	req.Header.Set("X-SFTP-Filename", asciiHeaderValue(filename))
	req.Header.Set("X-SFTP-Remote-Path", asciiHeaderValue(remotePath))
	req.Header.Set("X-SFTP-SHA256", shaHex)
	if strings.TrimSpace(cfg.APIKey) != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(cfg.APIKey))
	}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxDrainBytes))
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return fmt.Errorf("%w: HTTP %d", ErrRedirectBlocked, resp.StatusCode)
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusPaymentRequired || resp.StatusCode == http.StatusForbidden {
		return &httpStatusError{statusCode: resp.StatusCode, sentinel: ErrAuthRejected}
	}
	if resp.StatusCode == http.StatusTooManyRequests {
		return &httpStatusError{
			statusCode: resp.StatusCode,
			retryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
			sentinel:   ErrRateLimited,
		}
	}
	// 409 Conflict indicates an idempotent duplicate on Idempotency-Key retry; treat as delivered.
	if resp.StatusCode == http.StatusConflict {
		return nil
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &httpStatusError{statusCode: resp.StatusCode}
	}
	return nil
}
