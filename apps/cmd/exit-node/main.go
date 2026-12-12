package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"flag"
	"log"
	"net/url"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/keshon/orem-ui/apps/internal/nodepolicy"
)

func main() {
	mode := flag.String("mode", "sync", "sync, publish or serve")
	node := flag.String("node", "", "stable exit node ID")
	dir := flag.String("state", ".state", "dedicated exit state directory")
	source := flag.String("source", "", "authenticated HTTPS policy URL")
	keyFile := flag.String("key", "", "hex Ed25519 public key for sync or private key for publish")
	registry := flag.String("registry", ".state/users", "registry file for policy publication")
	version := flag.Uint64("version", 0, "monotonically increasing policy version to publish")
	listen := flag.String("listen", "127.0.0.1:8093", "policy publisher listen address")
	cert := flag.String("tls-cert", "", "TLS certificate for publish server")
	tlsKey := flag.String("tls-key", "", "TLS private key for publish server")
	output := flag.String("out", "", "private path for published snapshot")
	interval := flag.Duration("interval", 15*time.Second, "policy polling interval")
	relayPort := flag.Uint("relay-port", 0, "managed relay gateway port to advertise to the master")
	flag.Parse()

	if *mode == "serve" {
		err := servePolicy(*listen, *cert, *tlsKey, *output, os.Getenv("EXIT_NODE_TOKEN"))
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	var key []byte
	if *mode == "sync" || *mode == "publish" {
		raw, err := os.ReadFile(*keyFile)
		if err != nil {
			log.Fatal(err)
		}
		key, err = hex.DecodeString(strings.TrimSpace(string(raw)))
		if err != nil {
			log.Fatal("invalid hex signing key")
		}
	}
	switch *mode {
	case "publish":
		if *output == "" {
			log.Fatal("publish requires an output file")
		}
		data, err := os.ReadFile(*registry)
		if err != nil {
			log.Fatal(err)
		}
		signed, err := nodepolicy.Sign(*node, *version, data, ed25519.PrivateKey(key))
		if err != nil {
			log.Fatal(err)
		}
		err = nodepolicy.WritePrivate(*output, signed)
		if err != nil {
			log.Fatal(err)
		}
	case "sync":
		address, err := url.Parse(*source)
		token := os.Getenv("EXIT_NODE_TOKEN")
		if value := os.Getenv("EXIT_RELAY_PORT"); value != "" && *relayPort == 0 {
			port, err := strconv.ParseUint(value, 10, 16)
			if err != nil {
				log.Fatal("invalid EXIT_RELAY_PORT")
			}
			*relayPort = uint(port)
		}
		if *interval <= 0 {
			log.Fatal("policy polling interval must be positive")
		}
		if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil ||
			address.RawQuery != "" || address.Fragment != "" || token == "" ||
			len(key) != ed25519.PublicKeySize || *node == "" || *relayPort > 65535 {
			log.Fatal("sync requires a node ID, HTTPS source, bearer token, public key and positive interval")
		}
		err = os.MkdirAll(*dir, 0700)
		if err != nil {
			log.Fatal(err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		source := nodepolicy.Source{URL: address, Token: token, Dir: *dir, Node: *node, Key: ed25519.PublicKey(key), RelayPort: uint16(*relayPort)}
		syncPolicies(ctx, *interval, source)
	default:
		log.Fatal("unknown mode")
	}
}
