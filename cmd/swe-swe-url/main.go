// Command swe-swe-url is both the tunnel server and its client.
package main

import (
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"

	"github.com/choonkeat/swe-swe-url/internal/allowlist"
	"github.com/choonkeat/swe-swe-url/internal/config"
	"github.com/choonkeat/swe-swe-url/internal/server"
)

const usage = `usage: swe-swe-url <command> [flags]

commands:
  server        run the tunnel server (plain HTTP; TLS is handled by hosting)
  keygen        generate a client key and print its allowlist line
  fingerprint   print the allowlist line for an existing key
  connect       connect to a server and expose a local app
`

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		fmt.Fprint(stderr, usage)
		return 2
	}
	switch args[0] {
	case "server":
		return runServer(args[1:], stderr)
	case "keygen", "fingerprint", "connect":
		fmt.Fprintf(stderr, "swe-swe-url %s: not implemented yet\n", args[0])
		return 1
	case "-h", "--help", "help":
		fmt.Fprint(stdout, usage)
		return 0
	default:
		fmt.Fprintf(stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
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
	log := slog.New(slog.NewTextHandler(stderr, nil))
	allowed, src, err := allowlist.Load(os.Getenv, os.ReadFile)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	log.Info("allowlist loaded", "source", src, "keys", allowed.Len())
	log.Info("listening", "addr", cfg.ListenAddr)
	srv := server.New(server.Options{Config: cfg, Allowed: allowed.Contains, Log: log})
	if err := http.ListenAndServe(cfg.ListenAddr, srv); err != nil {
		log.Error("server stopped", "err", err)
		return 1
	}
	return 0
}
