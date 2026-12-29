package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dnoe/sftpbridge/internal/bridge"
)

var (
	version = "dev"

	runOnceFn = bridge.RunOnce
	afterFn   = time.After
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	if code := run(ctx, os.Args[1:], os.Stdout, os.Stderr); code != 0 {
		os.Exit(code)
	}
}

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if err := bridge.ValidateForbiddenArgs(args); err != nil {
		fmt.Fprintf(stderr, "security error: %v\n", err)
		return 2
	}

	fs := flag.NewFlagSet("sftpbridge", flag.ContinueOnError)
	fs.SetOutput(stderr)

	var cfg bridge.Config
	var once bool
	var daemon bool
	var showVersion bool
	var passTimeout time.Duration

	fs.StringVar(&cfg.Host, "host", "", "Remote SFTP server hostname or IP")
	fs.IntVar(&cfg.Port, "port", bridge.DefaultPort, "Remote SFTP server TCP port")
	fs.StringVar(&cfg.Username, "user", "", "Remote SSH username")
	fs.StringVar(&cfg.RemoteDir, "remote-dir", "/", "Remote SFTP directory to poll")
	fs.StringVar(&cfg.FileGlob, "glob", "*", "Filename glob pattern (e.g. *.xml, *.bai2)")
	fs.StringVar(&cfg.DestURL, "dest-url", "", "Destination HTTPS endpoint URL (e.g. https://record88.dev/v1/parse)")
	fs.StringVar(&cfg.KnownHostsPath, "known-hosts", "", "Path to OpenSSH known_hosts file (required)")
	fs.StringVar(&cfg.KeyFile, "key-file", "", "Path to private SSH key file")
	fs.StringVar(&cfg.WatermarkFile, "watermark-file", "sftpbridge-watermarks.json", "Path to persistent atomic 0600 watermark JSON file")
	fs.Int64Var(&cfg.MaxFileBytes, "max-file-bytes", bridge.DefaultMaxFileBytes, "Maximum file size in bytes")
	fs.IntVar(&cfg.MaxFilesPerPoll, "max-files-per-poll", bridge.DefaultMaxFilesPerPoll, "Maximum directory entries evaluated per poll")
	fs.DurationVar(&cfg.MinFileAge, "min-file-age", bridge.DefaultMinFileAge, "Minimum file modification age before polling")
	fs.DurationVar(&cfg.PollInterval, "interval", bridge.DefaultPollInterval, "Poll interval in --daemon mode")
	fs.DurationVar(&passTimeout, "timeout", 2*time.Minute, "Maximum duration for a single poll pass")
	fs.BoolVar(&cfg.DeleteAfterPull, "delete-after-pull", false, "Remove remote file after confirmed 2xx HTTPS delivery")
	fs.BoolVar(&cfg.AllowHTTPLocalhost, "allow-http-localhost", false, "Allow plain HTTP only for loopback test targets")
	fs.BoolVar(&cfg.AllowLegacySHA1RSA, "allow-legacy-sha1-rsa", false, "Allow legacy ssh-rsa SHA-1 SSH algorithms when required by old servers")
	fs.BoolVar(&once, "once", false, "Run one poll pass and exit (default when --daemon is not set)")
	fs.BoolVar(&daemon, "daemon", false, "Run continuous poll loop on --interval")
	fs.BoolVar(&showVersion, "version", false, "Print version and exit")
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if showVersion {
		fmt.Fprintf(stdout, "sftpbridge %s\n", version)
		return 0
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "config error: unexpected positional arguments: %v\n", fs.Args())
		return 2
	}
	var onceSet, daemonSet bool
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "once":
			onceSet = true
		case "daemon":
			daemonSet = true
		}
	})
	if onceSet && daemonSet {
		fmt.Fprintf(stderr, "config error: --once and --daemon are mutually exclusive\n")
		return 2
	}

	apiKey, err := bridge.ReadSecretFromEnvOrFile("SFTPBRIDGE_API_KEY", "SFTPBRIDGE_API_KEY_FILE")
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 2
	}
	password, err := bridge.ReadSecretFromEnvOrFile("SFTPBRIDGE_PASSWORD", "SFTPBRIDGE_PASSWORD_FILE")
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 2
	}
	keyPassphrase, err := bridge.ReadSecretFromEnvOrFile("SFTPBRIDGE_KEY_PASSPHRASE", "SFTPBRIDGE_KEY_PASSPHRASE_FILE")
	if err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 2
	}
	cfg.APIKey = apiKey
	cfg.Password = password
	cfg.KeyPassphrase = keyPassphrase

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(stderr, "config error: %v\n", err)
		return 2
	}
	if passTimeout <= 0 {
		fmt.Fprintf(stderr, "config error: --timeout must be positive\n")
		return 2
	}

	runPass := func() error {
		passCtx, cancel := context.WithTimeout(ctx, passTimeout)
		defer cancel()
		res, err := runOnceFn(passCtx, cfg, nil, time.Now)
		if err != nil {
			return err
		}
		fmt.Fprintf(stdout, "sftpbridge listed=%d uploaded=%d skipped=%d errors=%d\n", res.Listed, res.Uploaded, res.Skipped, res.Errors)
		if res.Errors > 0 {
			return fmt.Errorf("%d file transfer(s) failed", res.Errors)
		}
		return nil
	}

	if !daemon {
		if err := runPass(); err != nil {
			fmt.Fprintf(stderr, "poll error: %v\n", err)
			return 1
		}
		return 0
	}

	for {
		if err := runPass(); err != nil {
			fmt.Fprintf(stderr, "poll warning: %v\n", err)
		}
		select {
		case <-ctx.Done():
			return 0
		case <-afterFn(cfg.PollInterval):
		}
	}
}
