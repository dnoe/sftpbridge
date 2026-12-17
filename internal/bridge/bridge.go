package bridge

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

// PollSummary reports the outcome of one SFTP poll pass.
type PollSummary struct {
	Listed   int
	Uploaded int
	Skipped  int
	Errors   int
}

// RunOnce executes a single SFTP directory scan, watermark check, and HTTPS POST forwarding cycle.
func RunOnce(ctx context.Context, cfg Config, httpClient *http.Client, nowFn func() time.Time) (PollSummary, error) {
	if err := cfg.Validate(); err != nil {
		return PollSummary{}, err
	}
	if nowFn == nil {
		nowFn = time.Now
	}
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 30 * time.Second}
	}

	wm, err := LoadWatermarks(cfg.WatermarkFile)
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
		User:            cfg.Username,
		Auth:            auths,
		HostKeyCallback: hostKeyCB,
		Timeout:         15 * time.Second,
	}
	if !cfg.AllowLegacySHA1RSA {
		sshCfg.HostKeyAlgorithms = []string{
			ssh.KeyAlgoED25519,
			ssh.KeyAlgoECDSA256,
			ssh.KeyAlgoECDSA384,
			ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA256,
			ssh.KeyAlgoRSASHA512,
		}
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	var d net.Dialer
	d.Timeout = 15 * time.Second
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return PollSummary{}, fmt.Errorf("dial sftp %s: %w", addr, err)
	}
	sshConn, chans, reqs, err := ssh.NewClientConn(conn, addr, sshCfg)
	if err != nil {
		_ = conn.Close()
		return PollSummary{}, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}
	client := ssh.NewClient(sshConn, chans, reqs)
	defer client.Close()

	sftpClient, err := sftp.NewClient(client)
	if err != nil {
		return PollSummary{}, fmt.Errorf("open sftp subsystem: %w", err)
	}
	defer sftpClient.Close()

	entries, err := sftpClient.ReadDir(cfg.RemoteDir)
	if err != nil {
		return PollSummary{}, fmt.Errorf("readdir %s: %w", cfg.RemoteDir, err)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].Name() < entries[j].Name()
	})
	if len(entries) > cfg.MaxFilesPerPoll {
		entries = entries[:cfg.MaxFilesPerPoll]
	}

	now := nowFn().UTC()
	var sum PollSummary
	sum.Listed = len(entries)

	for _, ent := range entries {
		if ctx.Err() != nil {
			return sum, ctx.Err()
		}
		if ent.IsDir() || !ent.Mode().IsRegular() || (ent.Mode()&fs.ModeSymlink != 0) {
			sum.Skipped++
			continue
		}
		name := ent.Name()
		if err := SanitizeSingleSegmentFilename(name); err != nil {
			sum.Skipped++
			continue
		}
		matched, mErr := path.Match(cfg.FileGlob, name)
		if mErr != nil || !matched {
			sum.Skipped++
			continue
		}
		if cfg.MinFileAge > 0 && now.Sub(ent.ModTime().UTC()) < cfg.MinFileAge {
			sum.Skipped++
			continue
		}
		if ent.Size() < 0 || ent.Size() > cfg.MaxFileBytes {
			sum.Skipped++
			continue
		}

		remotePath := path.Join(cfg.RemoteDir, name)
		modUnix := ent.ModTime().UTC().Unix()
		if wm.Matches(remotePath, ent.Size(), modUnix) {
			sum.Skipped++
			continue
		}

		payload, readErr := readBoundedSFTPFile(sftpClient, remotePath, cfg.MaxFileBytes)
		if readErr != nil {
			sum.Errors++
			continue
		}
		digest := sha256.Sum256(payload)
		shaHex := hex.EncodeToString(digest[:])

		if err := postFileOverHTTPS(ctx, httpClient, cfg, name, remotePath, shaHex, payload); err != nil {
			sum.Errors++
			continue
		}
		if err := wm.RecordAndSave(remotePath, int64(len(payload)), modUnix, shaHex, nowFn()); err != nil {
			return sum, err
		}
		if cfg.DeleteAfterPull {
			_ = sftpClient.Remove(remotePath)
		}
		sum.Uploaded++
	}
	return sum, nil
}

func buildAuthMethods(cfg Config) ([]ssh.AuthMethod, error) {
	var methods []ssh.AuthMethod
	if cfg.KeyFile != "" {
		raw, err := os.ReadFile(cfg.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("read ssh key %s: %w", cfg.KeyFile, err)
		}
		defer clear(raw)
		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			return nil, fmt.Errorf("parse ssh key %s: %w", cfg.KeyFile, err)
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

func readBoundedSFTPFile(c *sftp.Client, remotePath string, maxBytes int64) ([]byte, error) {
	f, err := c.Open(remotePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > maxBytes {
		return nil, ErrFileTooLarge
	}
	return data, nil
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
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("destination returned HTTP %d", resp.StatusCode)
	}
	return nil
}
