package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/dnoe/sftpbridge/internal/bridge"
)

var version = "dev"

func main() {
	if err := bridge.ValidateForbiddenArgs(os.Args[1:]); err != nil {
		fmt.Fprintf(os.Stderr, "security error: %v\n", err)
		os.Exit(2)
	}

	var cfg bridge.Config
	var once bool
	var daemon bool
	var showVersion bool
	var passTimeout time.Duration

	flag.StringVar(&cfg.Host, "host", "", "Remote SFTP server hostname or IP")
	flag.IntVar(&cfg.Port, "port", bridge.DefaultPort, "Remote SFTP server TCP port")
	flag.StringVar(&cfg.Username, "user", "", "Remote SSH username")
	flag.StringVar(&cfg.RemoteDir, "remote-dir", "/", "Remote SFTP directory to poll")
	flag.StringVar(&cfg.FileGlob, "glob", "*", "Filename glob pattern (e.g. *.xml, *.bai2)")
	flag.StringVar(&cfg.DestURL, "dest-url", "", "Destination HTTPS endpoint URL (e.g. https://record88.dev/v1/parse)")
	flag.StringVar(&cfg.KnownHostsPath, "known-hosts", "", "Path to OpenSSH known_hosts file (required)")
	flag.StringVar(&cfg.KeyFile, "key-file", "", "Path to private SSH key file")
	flag.StringVar(&cfg.WatermarkFile, "watermark-file", "sftpbridge-watermarks.json", "Path to persistent atomic 0600 watermark JSON file")
	flag.Int64Var(&cfg.MaxFileBytes, "max-file-bytes", bridge.DefaultMaxFileBytes, "Maximum file size in bytes")
	flag.IntVar(&cfg.MaxFilesPerPoll, "max-files-per-poll", bridge.DefaultMaxFilesPerPoll, "Maximum directory entries evaluated per poll")
	flag.DurationVar(&cfg.MinFileAge, "min-file-age", bridge.DefaultMinFileAge, "Minimum file modification age before polling")
	flag.DurationVar(&cfg.PollInterval, "interval", bridge.DefaultPollInterval, "Poll interval in --daemon mode")
	flag.DurationVar(&passTimeout, "timeout", 2*time.Minute, "Maximum duration for a single poll pass")
	flag.BoolVar(&cfg.DeleteAfterPull, "delete-after-pull", false, "Remove remote file after confirmed 2xx HTTPS delivery")
	flag.BoolVar(&cfg.AllowHTTPLocalhost, "allow-http-localhost", false, "Allow plain HTTP only for loopback test targets")
	flag.BoolVar(&cfg.AllowLegacySHA1RSA, "allow-legacy-sha1-rsa", false, "Allow legacy ssh-rsa SHA-1 SSH algorithms when required by old servers")
	flag.BoolVar(&once, "once", false, "Run one poll pass and exit (default when --daemon is not set)")
	flag.BoolVar(&daemon, "daemon", false, "Run continuous poll loop on --interval")
	flag.BoolVar(&showVersion, "version", false, "Print version and exit")
	flag.Parse()

	if showVersion {
		fmt.Printf("sftpbridge %s\n", version)
		return
	}
	if flag.NArg() > 0 {
		fmt.Fprintf(os.Stderr, "config error: unexpected positional arguments: %v\n", flag.Args())
		os.Exit(2)
	}
	var onceSet, daemonSet bool
	flag.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "once":
			onceSet = true
		case "daemon":
			daemonSet = true
		}
	})
	if onceSet && daemonSet {
		fmt.Fprintf(os.Stderr, "config error: --once and --daemon are mutually exclusive\n")
		os.Exit(2)
	}

	apiKey, err := bridge.ReadSecretFromEnvOrFile("SFTPBRIDGE_API_KEY", "SFTPBRIDGE_API_KEY_FILE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(2)
	}
	password, err := bridge.ReadSecretFromEnvOrFile("SFTPBRIDGE_PASSWORD", "SFTPBRIDGE_PASSWORD_FILE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(2)
	}
	keyPassphrase, err := bridge.ReadSecretFromEnvOrFile("SFTPBRIDGE_KEY_PASSPHRASE", "SFTPBRIDGE_KEY_PASSPHRASE_FILE")
	if err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(2)
	}
	cfg.APIKey = apiKey
	cfg.Password = password
	cfg.KeyPassphrase = keyPassphrase

	if err := cfg.Validate(); err != nil {
		fmt.Fprintf(os.Stderr, "config error: %v\n", err)
		os.Exit(2)
	}
	if passTimeout <= 0 {
		fmt.Fprintf(os.Stderr, "config error: --timeout must be positive\n")
		os.Exit(2)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	runPass := func() error {
		passCtx, cancel := context.WithTimeout(ctx, passTimeout)
		defer cancel()
		res, err := bridge.RunOnce(passCtx, cfg, nil, time.Now)
		if err != nil {
			return err
		}
		fmt.Fprintf(os.Stdout, "sftpbridge listed=%d uploaded=%d skipped=%d errors=%d\n", res.Listed, res.Uploaded, res.Skipped, res.Errors)
		if res.Errors > 0 {
			return fmt.Errorf("%d file transfer(s) failed", res.Errors)
		}
		return nil
	}

	if !daemon {
		if err := runPass(); err != nil {
			fmt.Fprintf(os.Stderr, "poll error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	for {
		if err := runPass(); err != nil {
			fmt.Fprintf(os.Stderr, "poll warning: %v\n", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(cfg.PollInterval):
		}
	}
}
