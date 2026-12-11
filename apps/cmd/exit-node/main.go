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
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"naive-proxy-stack/internal/exit"
	"naive-proxy-stack/internal/nodepolicy"
)

func main() {
	mode := flag.String("mode", "sync", "sync, local, route-engines, publish or serve")
	node := flag.String("node", "", "stable exit node ID")
	dir := flag.String("state", ".state", "dedicated exit state directory")
	source := flag.String("source", "", "authenticated HTTPS policy URL")
	keyFile := flag.String("key", "", "hex Ed25519 public key for sync or private key for publish")
	accessRoute := flag.String("access-route", "direct", "route ID whose users may connect to these engines")
	registry := flag.String("registry", ".state/users", "registry file for local engines or policy publication")
	version := flag.Uint64("version", 0, "monotonically increasing policy version to publish")
	listen := flag.String("listen", "127.0.0.1:8093", "policy publisher listen address")
	cert := flag.String("tls-cert", "", "TLS certificate for publish server or AnyTLS")
	tlsKey := flag.String("tls-key", "", "TLS private key for publish server or AnyTLS")
	output := flag.String("out", "", "private path for published snapshot")
	interval := flag.Duration("interval", 15*time.Second, "policy polling interval")
	relayPort := flag.Uint("relay-port", 0, "managed relay gateway port to advertise to the master")
	trojanAPI := flag.String("trojan-api", "", "private Xray API address for a dedicated Trojan inbound")
	trojanTag := flag.String("trojan-tag", "trojan", "Xray inbound managed by this exit")
	xray := flag.String("xray", "xray", "path to the Xray CLI")
	hysteriaControl := flag.String("hysteria-control", "", "Hysteria traffic API on the shared loopback")
	hysteriaAuth := flag.String("hysteria-auth-listen", "", "private Hysteria HTTP auth listener")
	anyTLSListen := flag.String("anytls-listen", "", "AnyTLS listener address")
	anyTLSEgress := flag.String("anytls-egress", "", "private SOCKS address for AnyTLS egress")
	flag.Parse()

	if *mode == "serve" {
		err := servePolicy(*listen, *cert, *tlsKey, *output, os.Getenv("EXIT_NODE_TOKEN"))
		if err != nil {
			log.Fatal(err)
		}
		return
	}

	var key []byte
	if *mode == "sync" || *mode == "route-engines" || *mode == "publish" {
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
	case "sync", "local", "route-engines":
		if !regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`).MatchString(*accessRoute) {
			log.Fatal("invalid engine access route")
		}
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
		if *mode == "local" && (*registry == "" || *source != "" || *relayPort != 0) {
			log.Fatal("local mode requires a local registry and does not advertise a relay gateway")
		}
		if *mode == "route-engines" && (*node == "" || len(key) != ed25519.PublicKeySize ||
			*accessRoute == "direct" || *source != "" || *relayPort != 0) {
			log.Fatal("route-engines mode requires a node ID, route ID and public key for the installed policy")
		}
		if *mode == "sync" && (err != nil || address.Scheme != "https" || address.Hostname() == "" || address.User != nil ||
			address.RawQuery != "" || address.Fragment != "" || token == "" ||
			len(key) != ed25519.PublicKeySize || *node == "" || *relayPort > 65535) {
			log.Fatal("sync requires a node ID, HTTPS source, bearer token, public key and positive interval")
		}
		if *mode == "sync" {
			if err := os.MkdirAll(*dir, 0700); err != nil {
				log.Fatal(err)
			}
		} else if *mode == "local" {
			_, err = os.Stat(*registry)
			if err != nil {
				log.Fatal("local exit registry is unavailable")
			}
		}
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
		defer stop()
		var protocols []exit.Protocol
		if *trojanAPI != "" {
			trojan := exit.Trojan{Binary: *xray, Address: *trojanAPI, Tag: *trojanTag}
			protocols = append(protocols, exit.Protocol{Name: "trojan", Adapter: trojan})
		}
		if *hysteriaAuth != "" {
			if *hysteriaControl != "" && *hysteriaControl != "http://127.0.0.1:9999" {
				log.Fatal("Hysteria control must use the shared loopback at port 9999")
			}
			hysteria := &exit.Hysteria{ControlURL: *hysteriaControl}
			stopAuth, err := startHysteriaAuth(*hysteriaAuth, hysteria)
			if err != nil {
				log.Fatal(err)
			}
			defer stopAuth()
			protocols = append(protocols, exit.Protocol{Name: "hysteria2", Adapter: hysteria})
		}
		if *anyTLSListen != "" {
			adapter, err := exit.NewAnyTLS(*anyTLSEgress)
			if err != nil {
				log.Fatal(err)
			}
			waitAnyTLS, err := startAnyTLS(ctx, stop, adapter, *anyTLSListen, *cert, *tlsKey)
			if err != nil {
				log.Fatal(err)
			}
			defer func() {
				stop()
				<-waitAnyTLS
			}()
			protocols = append(protocols, exit.Protocol{Name: "anytls", Adapter: adapter})
		}
		if *mode == "local" {
			syncLocalUsers(ctx, *interval, *registry, *accessRoute, protocols)
			return
		}
		if *mode == "route-engines" {
			source := nodepolicy.Source{Dir: *dir, Node: *node, Key: ed25519.PublicKey(key)}
			syncRouteEngines(ctx, *interval, source, *accessRoute, protocols)
			return
		}
		source := nodepolicy.Source{URL: address, Token: token, Dir: *dir, Node: *node, Key: ed25519.PublicKey(key), RelayPort: uint16(*relayPort)}
		syncPolicies(ctx, *interval, source, *accessRoute, protocols)
	default:
		log.Fatal("unknown mode")
	}
}
