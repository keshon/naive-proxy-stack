// route-relay carries the original client TLS stream inside a mutually authenticated connection.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"sync/atomic"
	"time"

	"github.com/keshon/orem/apps/internal/alerts"
	"github.com/keshon/orem/apps/internal/enrollment"
)

const connectTimeout = 8 * time.Second

func main() {
	mode := flag.String("mode", "", "entry, managed, exit, gateway, issuer, enroll, renew-gateway, gateway-renewal, or renewal-alert-test")
	listen := flag.String("listen", "", "TCP listen address")
	target := flag.String("target", "", "fixed TCP upstream address")
	cert := flag.String("cert", "", "TLS certificate PEM")
	key := flag.String("key", "", "TLS private key PEM")
	ca := flag.String("ca", "", "peer CA certificate PEM")
	serverName := flag.String("server-name", "", "exit certificate DNS name (entry mode)")
	peerKey := flag.String("peer-key-sha256", "", "hex SHA-256 of the entry public key DER (exit mode)")
	limit := flag.Int("max-connections", 256, "maximum simultaneous connections")
	state := flag.String("state", "", "enrollment state directory")
	gatewayInterval := flag.Duration("gateway-check-interval", gatewayCheckInterval, "time between gateway certificate checks")
	rotationOverlap := flag.Duration("rotation-overlap", rotationOverlapAfterSwitch, "minimum CA overlap after switching the signer")
	rotation := flag.String("rotation-state", "", "private CA rotation exchange directory")
	observations := flag.String("relay-observations", "", "directory for authenticated relay certificate observations")
	route := flag.String("route", "", "enrolled route ID (entry mode)")
	url := flag.String("enrollment-url", "", "HTTPS enrollment endpoint (enroll mode)")
	roots := flag.String("enrollment-ca", "", "optional HTTPS trust root (enroll mode)")
	renewal := flag.String("renewal-url", "", "HTTPS renewal endpoint (enrolled entry mode)")
	renewInterval := flag.Duration("renew-interval", time.Hour, "time between certificate renewal checks")
	lifetime := flag.Duration("certificate-lifetime", 90*24*time.Hour, "certificate lifetime (issuer mode)")
	reloadInterval := flag.Duration("tls-reload-interval", 15*time.Second, "certificate and CA file check interval")
	signerCert := flag.String("signer-cert", "", "local issuer certificate (renew-gateway mode)")
	signerKey := flag.String("signer-key", "", "local issuer private key (renew-gateway mode)")
	activeSigner := flag.String("active-signer", "", "optional atomic PEM containing the active CA certificate and key")
	exitPolicy := flag.String("exit-policy-state", "", "managed exit state authorizing relay control")
	force := flag.Bool("force-renew", false, "renew a gateway certificate immediately (rotation)")
	flag.Parse()

	store := enrollment.Store(*state)
	signer := signerFiles{cert: *signerCert, key: *signerKey, active: *activeSigner}
	switch *mode {
	case "gateway-renewal":
		if *gatewayInterval <= 0 || *rotationOverlap <= 0 {
			log.Fatal("gateway check interval and CA rollback window must be positive")
		}
		runGatewayRenewal(*cert, *key, signer, *serverName, *lifetime, store, *observations, *rotation, *gatewayInterval, *rotationOverlap)
		return
	case "renewal-alert-test":
		if os.Getenv("SMTP_URL") == "" && os.Getenv("TELEGRAM_TOKEN") == "" {
			log.Fatal("no renewal alert channels configured")
		}
		err := alerts.Send(context.Background(), "NaiveProxy gateway renewal test")
		if err != nil {
			log.Fatal(err)
		}
		return
	case "renew-gateway":
		err := renewGatewayWithSigner(*cert, *key, signer, *serverName, *lifetime, *force)
		if err != nil {
			log.Fatal(err)
		}
		return
	case "issuer":
		if err := serveIssuer(*listen, signerFiles{cert: *cert, key: *key, active: *activeSigner}, store, *lifetime, *rotation, *exitPolicy); err != nil {
			log.Fatal(err)
		}
		return
	case "managed":
		if *limit < 1 || os.Getenv("NODE_POLICY_URL") == "" || os.Getenv("NODE_POLICY_LISTEN_PORTS") == "" {
			log.Fatal("managed mode requires a policy source, explicit listener ports and a positive connection limit")
		}
		upstream := new(atomic.Pointer[string])
		upstream.Store(new(string))
		stop, err := startRelayPolicy(*mode, *route, *roots, nil, upstream, nil, make(chan struct{}, *limit))
		if err != nil {
			log.Fatal(err)
		}
		defer stop()
		// Network I/O in the policy worker keeps the process alive.
		select {}
	case "enroll":
		if err := enroll(*url, *roots, *route, *state, os.Stdin); err != nil {
			log.Fatal(err)
		}
		return
	}
	if *listen == "" || *target == "" || *limit < 1 || *reloadInterval < time.Second {
		log.Fatal("listen, target and a positive connection limit are required")
	}
	if (*route != "" && (*mode != "entry" || !enrollment.ValidRoute(*route))) ||
		(*mode == "gateway" && *state == "") {
		log.Fatal("gateway requires enrollment state and only entry accepts a route ID")
	}
	config, err := relayTLS(*mode, *cert, *key, *ca, *serverName, *peerKey)
	if err != nil {
		log.Fatal(err)
	}
	if *renewal != "" && (*mode != "entry" || *route == "" || *renewInterval < time.Second) {
		log.Fatal("renewal requires an enrolled entry and a positive check interval")
	}

	active := new(atomic.Pointer[tls.Config])
	active.Store(config)
	upstream := new(atomic.Pointer[string])
	upstream.Store(target)
	if *renewal != "" {
		err = startRenewal(context.Background(), config, active, *route, upstream, *cert, *key, *ca, *renewal, *roots, *renewInterval)
		if err != nil {
			log.Fatal(err)
		}
	}
	if *mode == "entry" || *mode == "gateway" {
		go reloadTLS(context.Background(), active, *mode, *cert, *key, *ca, *reloadInterval)
	}
	prepared := new(atomic.Pointer[relayPaths])
	slots := make(chan struct{}, *limit)
	listener, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	defer listener.Close()
	stopPolicy, err := startRelayPolicy(*mode, *route, *roots, active, upstream, prepared, slots)
	if err != nil {
		log.Fatal(err)
	}
	defer stopPolicy()
	relay := tcpRelay{exit: *mode != "entry", upstream: upstream, tls: active, route: *route, prepared: prepared}
	if *mode == "gateway" {
		relay.store = store
		if *observations != "" {
			relay.observations = &relayObservations{dir: *observations, routes: make(map[string]relayObservation)}
		}
	}
	err = relay.serve(listener, slots)
	if err != nil {
		log.Fatal(err)
	}
}

func relayTLS(mode, certPath, keyPath, caPath, serverName, peerKey string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading local TLS identity: %w", err)
	}
	roots, err := loadRoots(caPath)
	if err != nil {
		return nil, fmt.Errorf("reading peer CA: %w", err)
	}

	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	switch mode {
	case "entry":
		if serverName == "" || peerKey != "" {
			return nil, errors.New("entry requires a server name and no peer key")
		}
		config.RootCAs = roots
		config.ServerName = serverName
	case "gateway":
		if serverName != "" || peerKey != "" {
			return nil, errors.New("gateway uses the enrolled peer registry")
		}
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = roots
		config.SessionTicketsDisabled = true
	case "exit":
		pin, err := hex.DecodeString(peerKey)
		if err != nil || len(pin) != sha256.Size || serverName != "" {
			return nil, errors.New("exit requires a SHA-256 peer key and no server name")
		}
		config.ClientAuth = tls.RequireAndVerifyClientCert
		config.ClientCAs = roots
		config.SessionTicketsDisabled = true
		config.VerifyConnection = func(state tls.ConnectionState) error {
			digest := sha256.Sum256(state.PeerCertificates[0].RawSubjectPublicKeyInfo)
			if subtle.ConstantTimeCompare(digest[:], pin) != 1 {
				return errors.New("entry key is not assigned to this ingress")
			}
			return nil
		}
	default:
		return nil, errors.New("invalid relay mode")
	}
	return config, nil
}

type tcpRelay struct {
	exit         bool
	upstream     *atomic.Pointer[string]
	prepared     *atomic.Pointer[relayPaths]
	tls          *atomic.Pointer[tls.Config]
	route        string
	store        enrollment.Store
	observations *relayObservations
}

func (r tcpRelay) serve(listener net.Listener, slots chan struct{}) error {
	return serveRelay(listener, slots, r.forward)
}

func serveRelay(listener net.Listener, slots chan struct{}, forward func(net.Conn)) error {
	for {
		conn, err := listener.Accept()
		if err != nil {
			return err
		}
		select {
		case slots <- struct{}{}:
			go func() {
				defer func() { <-slots }()
				defer conn.Close()
				forward(conn)
			}()
		default:
			conn.Close()
		}
	}
}

func (r tcpRelay) forward(front net.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	config := r.tls.Load()
	target := *r.upstream.Load()
	if !r.exit && r.prepared != nil {
		paths := r.prepared.Load()
		if paths != nil {
			replay, name := clientHello(ctx, front)
			front = replay
			if candidate := (*paths)[name]; candidate != nil {
				target, config = candidate.upstream, candidate.tls.Load()
			}
		}
	}
	var route string
	if r.exit {
		incoming := tls.Server(front, config)
		err := incoming.HandshakeContext(ctx)
		if err != nil {
			return
		}
		front = incoming
		if r.store != "" {
			route = r.readRoute(incoming, config.Certificates[0].Leaf)
			if route == "" {
				return
			}
		}
	}

	dialer := net.Dialer{Timeout: connectTimeout}
	var upstream net.Conn
	var err error
	if r.exit {
		upstream, err = dialer.DialContext(ctx, "tcp", target)
	} else {
		tlsDialer := tls.Dialer{NetDialer: &dialer, Config: config}
		upstream, err = tlsDialer.DialContext(ctx, "tcp", target)
	}
	if err != nil {
		return
	}
	defer upstream.Close()
	if !prepareStream(upstream, r.route, route) {
		return
	}
	cancel()

	done := make(chan struct{})
	go func() {
		copyStream(upstream, front)
		close(done)
	}()
	copyStream(front, upstream)
	<-done
}

func (r tcpRelay) readRoute(conn *tls.Conn, gateway *x509.Certificate) string {
	conn.SetReadDeadline(time.Now().Add(connectTimeout))
	defer conn.SetReadDeadline(time.Time{})
	var size [1]byte
	_, err := io.ReadFull(conn, size[:])
	if err != nil || size[0] == 0 || size[0] > 32 {
		return ""
	}
	name := make([]byte, size[0])
	_, err = io.ReadFull(conn, name)
	if err != nil {
		return ""
	}
	route := string(name)
	cert := conn.ConnectionState().PeerCertificates[0]
	if enrollment.CertificateRoute(cert) != route || !r.store.Check(route, cert.RawSubjectPublicKeyInfo) {
		return ""
	}
	if r.observations != nil {
		r.observations.record(route, cert, gateway)
	}
	return route
}

func prepareStream(upstream net.Conn, entryRoute, gatewayRoute string) bool {
	upstream.SetWriteDeadline(time.Now().Add(connectTimeout))
	defer upstream.SetWriteDeadline(time.Time{})
	switch {
	case entryRoute != "":
		_, err := upstream.Write(append([]byte{byte(len(entryRoute))}, entryRoute...))
		return err == nil
	case gatewayRoute != "":
		_, err := fmt.Fprintf(upstream, "PROXY TCP6 %s ::1 1 1\r\n", enrollment.Address(gatewayRoute))
		return err == nil
	default:
		return true
	}
}

func copyStream(dst, src net.Conn) {
	_, err := io.Copy(dst, src)
	if err != nil {
		dst.Close()
		src.Close()
		return
	}
	err = dst.(interface{ CloseWrite() error }).CloseWrite()
	if err != nil {
		dst.Close()
		src.Close()
	}
}
