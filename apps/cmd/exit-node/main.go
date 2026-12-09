package main

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"naive-proxy-stack/internal/nodepolicy"
)

func main() {
	mode := flag.String("mode", "sync", "sync, publish or serve")
	node := flag.String("node", "", "stable exit node ID")
	dir := flag.String("state", ".state", "dedicated exit state directory")
	source := flag.String("source", "", "authenticated HTTPS policy URL")
	keyFile := flag.String("key", "", "hex Ed25519 public key for sync or private key for publish")
	registry := flag.String("registry", ".state/users", "registry file to sign on the master")
	version := flag.Uint64("version", 0, "monotonically increasing policy version to publish")
	listen := flag.String("listen", "127.0.0.1:8093", "policy publisher listen address")
	cert := flag.String("tls-cert", "", "publisher TLS certificate")
	tlsKey := flag.String("tls-key", "", "publisher TLS private key")
	output := flag.String("out", "", "private path for published snapshot")
	interval := flag.Duration("interval", 15*time.Second, "policy polling interval")
	flag.Parse()

	if *mode == "serve" {
		err := servePolicy(*listen, *cert, *tlsKey, *output, os.Getenv("EXIT_NODE_TOKEN"))
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	raw, err := os.ReadFile(*keyFile)
	if err != nil {
		log.Fatal(err)
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil {
		log.Fatal("invalid hex signing key")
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
		if err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil ||
			address.RawQuery != "" || address.Fragment != "" || token == "" || *interval <= 0 ||
			len(key) != ed25519.PublicKeySize || *node == "" {
			log.Fatal("sync requires a node ID, HTTPS source, bearer token, public key and positive interval")
		}
		err = os.MkdirAll(*dir, 0700)
		if err != nil {
			log.Fatal(err)
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		syncPolicies(ctx, *interval, address, token, *dir, *node, ed25519.PublicKey(key))
	default:
		log.Fatal("unknown mode")
	}
}

func syncPolicies(ctx context.Context, interval time.Duration, source *url.URL, token, dir, node string, key ed25519.PublicKey) {
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	timer := time.NewTimer(0)
	defer timer.Stop()
	applied, err := nodepolicy.Restore(dir, node, key)
	if err != nil {
		log.Printf("restore exit policy: %v", err)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		version, err := syncPolicy(ctx, client, source, token, dir, node, key, applied)
		if err != nil {
			log.Printf("policy sync: %v", err)
		} else if applied != version {
			applied = version
			log.Printf("applied exit policy version %d", version)
		}
		timer.Reset(interval)
	}
}

func syncPolicy(ctx context.Context, client *http.Client, source *url.URL, token, dir, node string, key ed25519.PublicKey, applied uint64) (uint64, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, source.String(), nil)
	if err != nil {
		return 0, errors.New("invalid policy request")
	}
	request.Header.Set("Authorization", "Bearer "+token)
	request.Header.Set("X-Applied-Policy", fmt.Sprint(applied))
	response, err := client.Do(request)
	if err != nil {
		return 0, errors.New("policy master unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return 0, fmt.Errorf("policy master returned HTTP %d", response.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(response.Body, nodepolicy.MaxSnapshot+1))
	if err != nil {
		return 0, err
	}
	return nodepolicy.Apply(dir, node, key, data)
}
