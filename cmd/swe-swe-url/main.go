// Command swe-swe-url is both the tunnel server and its client.
package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"syscall"
	"time"

	"github.com/choonkeat/swe-swe-url/internal/allowlist"
	"github.com/choonkeat/swe-swe-url/internal/client"
	"github.com/choonkeat/swe-swe-url/internal/config"
	"github.com/choonkeat/swe-swe-url/internal/handshake"
	"github.com/choonkeat/swe-swe-url/internal/identity"
	"github.com/choonkeat/swe-swe-url/internal/server"
	"github.com/choonkeat/swe-swe-url/internal/usage"
)

var usageText = `usage: swe-swe-url <command> [flags]

commands:
  server        run the tunnel server (plain HTTP; TLS is handled by hosting)
  keygen        generate a client key and print its allowlist line
  fingerprint   print the allowlist line for an existing key
  connect       connect to a server and expose a local app

examples:
  ` + usage.Keygen + `
  ` + usage.ConnectTo("https://tunnel.example.com") + `
  ` + usage.ConnectExec("https://tunnel.example.com") + `
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usageText)
		return 2
	}
	switch args[0] {
	case "server":
		return runServer(args[1:], stderr)
	case "keygen":
		return runKeygen(args[1:], stdout, stderr)
	case "fingerprint":
		return runFingerprint(args[1:], stdout, stderr)
	case "connect":
		return runConnect(args[1:], stderr)
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usageText)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usageText)
		return 2
	}
}

func defaultKeyPath() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		dir = "."
	}
	return filepath.Join(dir, "swe-swe-url", "id_ed25519")
}

func keyComment() string {
	name := "user"
	if u, err := user.Current(); err == nil && u.Username != "" {
		name = u.Username
	}
	host, _ := os.Hostname()
	if host == "" {
		host = "host"
	}
	return name + "@" + host
}

func runKeygen(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", defaultKeyPath(), "where to write the private key")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	priv, err := identity.Generate()
	if err == nil {
		err = identity.Save(*keyPath, priv)
	}
	if err != nil {
		fmt.Fprintln(stderr, "keygen:", err)
		return 1
	}
	fmt.Fprintf(stderr, "key written to %s\nsend this line to the server admin (it contains no secrets):\n", *keyPath)
	fmt.Fprintln(stdout, identity.AllowlistLine(priv.Public().(ed25519.PublicKey), keyComment()))
	return 0
}

func runFingerprint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("fingerprint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	keyPath := fs.String("key", defaultKeyPath(), "private key file")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	priv, err := identity.Load(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "fingerprint: %v\nrun `%s` first\n", err, usage.Keygen)
		return 1
	}
	fmt.Fprintln(stdout, identity.AllowlistLine(priv.Public().(ed25519.PublicKey), keyComment()))
	return 0
}

func runConnect(args []string, stderr io.Writer) int {
	fs := flag.NewFlagSet("connect", flag.ContinueOnError)
	fs.SetOutput(stderr)
	serverURL := fs.String("server", os.Getenv("SWE_SWE_URL_SERVER"), "server base URL, e.g. https://tunnel.example.com (env SWE_SWE_URL_SERVER)")
	keyPath := fs.String("key", defaultKeyPath(), "private key file")
	to := fs.String("to", "", "forward requests to this local HTTP address (host:port or URL)")
	decode := fs.Bool("decode", false, "stdio mode: uncompress bodies and send text bodies as plain strings")
	timeout := fs.Duration("timeout", 30*time.Second, "stdio mode: max wait for a response line")
	fs.Usage = func() {
		fmt.Fprintf(stderr, "usage: swe-swe-url connect --server URL [--to host:port | [--decode] [-- program args...]]\n\n"+
			"Without --to, requests are NDJSON lines: written to the program's stdin (or ours),\n"+
			"responses read from its stdout (or ours). Logs go to stderr.\n\n")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *serverURL == "" {
		fmt.Fprintln(stderr, "connect: --server is required")
		return 2
	}
	command := fs.Args()
	if *to != "" && len(command) > 0 {
		fmt.Fprintln(stderr, "connect: use either --to or a program after --, not both")
		return 2
	}
	priv, err := identity.Load(*keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "connect: %v\nrun `%s` first\n", err, usage.Keygen)
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	slog.SetDefault(log)

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	var handler http.Handler
	switch {
	case *to != "":
		if handler, err = client.ToHandler(*to); err != nil {
			fmt.Fprintln(stderr, "connect:", err)
			return 2
		}
	default:
		in, out := io.Reader(os.Stdin), io.Writer(os.Stdout)
		if len(command) > 0 {
			cmd := exec.CommandContext(ctx, command[0], command[1:]...)
			cmd.Stderr = stderr
			w, err1 := cmd.StdinPipe()
			r, err2 := cmd.StdoutPipe()
			if err := errors.Join(err1, err2); err != nil {
				fmt.Fprintln(stderr, "connect:", err)
				return 1
			}
			if err := cmd.Start(); err != nil {
				fmt.Fprintln(stderr, "connect:", err)
				return 1
			}
			defer cmd.Wait()
			defer w.Close()
			in, out = r, w
		}
		h := client.NewStdioHandler(in, out, client.StdioOptions{Decode: *decode, Timeout: *timeout, Log: log})
		go func() { <-h.Done(); log.Info("handler output closed; exiting"); cancel() }()
		handler = h
	}

	err = client.Connect(ctx, client.Options{
		Server:  *serverURL,
		Key:     priv,
		Handler: handler,
		Log:     log,
		OnConnect: func(r handshake.Result) {
			fmt.Fprintf(stderr, "public URL: %s  (mode=%s)\n", r.URL, r.Mode)
		},
	})
	if errors.Is(err, client.ErrDenied) {
		fmt.Fprintf(stderr, "connect: access denied. Send this line to the server admin:\n  %s\n",
			identity.AllowlistLine(priv.Public().(ed25519.PublicKey), keyComment()))
		return 2
	}
	if err != nil {
		fmt.Fprintln(stderr, "connect:", err)
		return 1
	}
	return 0
}

func runServer(args []string, stderr io.Writer) int {
	cfg, err := config.FromEnv(os.Getenv)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	fs := flag.NewFlagSet("server", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&cfg.ListenAddr, "listen", cfg.ListenAddr, "listen address (env LISTEN_ADDR)")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	// Without a fixed base URL the handshake would sign whatever Host header a
	// caller sends, letting a malicious server relay a client's login to us.
	if cfg.PublicBaseURL == "" {
		fmt.Fprintln(stderr, "PUBLIC_BASE_URL is required: set it to the exact URL clients pass to --server (e.g. https://tunnel.example.com)")
		return 2
	}
	log := slog.New(slog.NewTextHandler(stderr, nil))
	allowed, src, err := allowlist.Load(os.Getenv, os.ReadFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	log.Info("allowlist loaded", "source", src, "keys", allowed.Len())
	ln, err := net.Listen("tcp", cfg.ListenAddr)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	log.Info("listening", "addr", ln.Addr().String())
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	srv := server.New(server.Options{Config: cfg, Allowed: allowed.Contains, Log: log})
	if err := server.Run(ctx, ln, srv, log, 15*time.Second); err != nil {
		log.Error("server stopped", "err", err)
		return 1
	}
	log.Info("server stopped")
	return 0
}
