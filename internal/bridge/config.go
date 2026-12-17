package bridge

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"path"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	DefaultPort            = 22
	DefaultMaxFileBytes    = 16 << 20
	DefaultMaxFilesPerPoll = 500
	DefaultMinFileAge      = 5 * time.Second
	DefaultPollInterval    = 5 * time.Minute
	MaxFilenameBytes       = 255
	MaxRemoteDirBytes      = 1024
)

var (
	ErrForbiddenCLIFlag = errors.New("credentials must not be passed via CLI flags; use env vars or *_FILE instead")
	ErrInvalidConfig    = errors.New("invalid configuration")
	ErrInvalidFilename  = errors.New("unsafe or invalid filename")
	ErrInvalidRemoteDir = errors.New("invalid remote directory")
	ErrFileTooLarge     = errors.New("remote file exceeds max_file_bytes limit")
)

// Config controls an sftpbridge polling and HTTPS forwarding worker.
type Config struct {
	Host               string
	Port               int
	Username           string
	RemoteDir          string
	FileGlob           string
	DestURL            string
	KnownHostsPath     string
	KeyFile            string
	WatermarkFile      string
	APIKey             string
	Password           string
	MaxFileBytes       int64
	MaxFilesPerPoll    int
	MinFileAge         time.Duration
	PollInterval       time.Duration
	DeleteAfterPull    bool
	AllowHTTPLocalhost bool
	AllowLegacySHA1RSA bool
}

// ValidateForbiddenArgs rejects --password / --api-key (and single-dash variants) in argv
// so secrets cannot leak to /proc/<pid>/cmdline or ps output.
func ValidateForbiddenArgs(args []string) error {
	for _, a := range args {
		name := a
		if idx := strings.IndexByte(name, '='); idx >= 0 {
			name = name[:idx]
		}
		switch strings.ToLower(strings.TrimLeft(name, "-")) {
		case "password", "pass", "api-key", "apikey", "api_key", "token":
			return fmt.Errorf("%w: %s", ErrForbiddenCLIFlag, name)
		}
	}
	return nil
}

// ReadSecretFromEnvOrFile reads a secret from an environment variable or its companion *_FILE path.
func ReadSecretFromEnvOrFile(envVar, fileEnvVar string) (string, error) {
	if v := strings.TrimSpace(os.Getenv(envVar)); v != "" {
		return v, nil
	}
	if fp := strings.TrimSpace(os.Getenv(fileEnvVar)); fp != "" {
		raw, err := os.ReadFile(fp)
		if err != nil {
			return "", fmt.Errorf("read %s (%s): %w", fileEnvVar, fp, err)
		}
		return strings.TrimSpace(string(raw)), nil
	}
	return "", nil
}

// Validate applies defaults and validates all security and transport invariants.
func (c *Config) Validate() error {
	c.Host = strings.TrimSpace(c.Host)
	c.Username = strings.TrimSpace(c.Username)
	c.KnownHostsPath = strings.TrimSpace(c.KnownHostsPath)
	c.WatermarkFile = strings.TrimSpace(c.WatermarkFile)
	c.KeyFile = strings.TrimSpace(c.KeyFile)
	c.DestURL = strings.TrimSpace(c.DestURL)
	if c.Port <= 0 {
		c.Port = DefaultPort
	}
	if c.Port > 65535 {
		return fmt.Errorf("%w: invalid port %d", ErrInvalidConfig, c.Port)
	}
	if c.Host == "" || c.Username == "" {
		return fmt.Errorf("%w: --host and --user are required", ErrInvalidConfig)
	}
	if c.KnownHostsPath == "" {
		return fmt.Errorf("%w: --known-hosts is required (strict host-key verification cannot be bypassed)", ErrInvalidConfig)
	}
	if c.WatermarkFile == "" {
		return fmt.Errorf("%w: --watermark-file is required", ErrInvalidConfig)
	}
	cleanDir, err := SanitizeRemoteDir(c.RemoteDir)
	if err != nil {
		return err
	}
	c.RemoteDir = cleanDir
	c.FileGlob = strings.TrimSpace(c.FileGlob)
	if c.FileGlob == "" {
		c.FileGlob = "*"
	}
	if _, err := path.Match(c.FileGlob, "sample.txt"); err != nil {
		return fmt.Errorf("%w: invalid --glob %q: %v", ErrInvalidConfig, c.FileGlob, err)
	}
	u, err := url.Parse(c.DestURL)
	if err != nil || u.Hostname() == "" {
		return fmt.Errorf("%w: invalid --dest-url", ErrInvalidConfig)
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
	case "http":
		if !c.AllowHTTPLocalhost || !isLoopbackHost(u.Hostname()) {
			return fmt.Errorf("%w: --dest-url must use https://", ErrInvalidConfig)
		}
	default:
		return fmt.Errorf("%w: --dest-url must use https://", ErrInvalidConfig)
	}
	if c.KeyFile == "" && strings.TrimSpace(c.Password) == "" {
		return fmt.Errorf("%w: provide --key-file or SFTPBRIDGE_PASSWORD / SFTPBRIDGE_PASSWORD_FILE", ErrInvalidConfig)
	}
	if c.MaxFileBytes <= 0 {
		c.MaxFileBytes = DefaultMaxFileBytes
	}
	if c.MaxFilesPerPoll <= 0 {
		c.MaxFilesPerPoll = DefaultMaxFilesPerPoll
	}
	if c.MinFileAge < 0 {
		c.MinFileAge = 0
	}
	if c.PollInterval <= 0 {
		c.PollInterval = DefaultPollInterval
	}
	return nil
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func hasControlOrBidi(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f || r == '\\' {
			return true
		}
		if (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069) || r == 0x200e || r == 0x200f {
			return true
		}
	}
	return false
}

// SanitizeSingleSegmentFilename validates a leaf SFTP filename from an untrusted server.
func SanitizeSingleSegmentFilename(name string) error {
	if len(name) == 0 || len(name) > MaxFilenameBytes || !utf8.ValidString(name) {
		return ErrInvalidFilename
	}
	if name == "." || name == ".." {
		return ErrInvalidFilename
	}
	if strings.ContainsRune(name, '/') || hasControlOrBidi(name) {
		return ErrInvalidFilename
	}
	return nil
}

// SanitizeRemoteDir normalizes a remote directory path without allowing traversal or NUL/Bidi bytes.
func SanitizeRemoteDir(rawDir string) (string, error) {
	d := strings.TrimSpace(rawDir)
	if d == "" || d == "/" {
		return "/", nil
	}
	if len(d) > MaxRemoteDirBytes || !utf8.ValidString(d) || hasControlOrBidi(d) {
		return "", ErrInvalidRemoteDir
	}
	trimmed := strings.Trim(d, "/")
	if trimmed == "" {
		return "/", nil
	}
	if strings.Contains(trimmed, "//") {
		return "", ErrInvalidRemoteDir
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == "" || seg == "." || seg == ".." {
			return "", ErrInvalidRemoteDir
		}
	}
	return "/" + trimmed, nil
}
