package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"testing"
	"time"

	"naive-proxy-stack/internal/enrollment"
	"naive-proxy-stack/internal/nodepolicy"
)

func TestManagedEntryOpensRestoresAndDrains(t *testing.T) {
	dir := t.TempDir()
	gateway, issuer, origin, roots := managedEntryFixture(t, dir)
	const route = "new-route"
	token, err := enrollment.Store(dir).Invite(route, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	reserved, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	defer reserved.Close()
	port := reserved.Addr().(*net.TCPAddr).Port
	entries, err := managedListeners(strconv.Itoa(port), make(chan struct{}, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer entries.close()

	public, signer, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	snapshot := nodepolicy.Snapshot{Node: "relay-a", Relay: &nodepolicy.RelayConfig{
		Route: "old-route", Upstream: "primary.example.test:443",
		Listener: &nodepolicy.RelayListenerPlan{
			Route: route, Port: uint16(port),
			Identity: nodepolicy.RelayIdentityPlan{
				ID: "0102030405060708090a0b0c0d0e0f10", URL: issuer.URL + "/relay-enroll",
				Token: token, Gateway: gateway, ServerName: "gateway.example.test",
			},
		},
	}}
	candidate := filepath.Join(dir, "pending.json")
	current := filepath.Join(dir, "relay-active.json")
	_, _, err = nodepolicy.UpdateSnapshot(candidate, snapshot, signer)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := nodepolicy.ReadVerified(candidate, snapshot.Node, public)
	if err != nil {
		t.Fatal(err)
	}
	cfg := verified.Relay
	err = entries.apply(t.Context(), cfg, cfg.Upstream, candidate, current, roots)
	if err == nil || entries.current != nil {
		t.Fatal("occupied port was applied")
	}
	if _, err := os.Stat(current); !os.IsNotExist(err) {
		t.Fatal("occupied port advanced the applied snapshot")
	}
	reserved.Close()
	err = entries.apply(t.Context(), cfg, cfg.Upstream, candidate, current, roots)
	if err != nil {
		t.Fatal(err)
	}

	check := func() (net.Conn, *bufio.Reader) {
		t.Helper()
		address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
		conn, err := net.DialTimeout("tcp", address, 3*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { conn.Close() })
		if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AddCert(origin.Certificate())
		stream := tls.Client(conn, &tls.Config{RootCAs: pool, ServerName: "example.com"})
		return stream, bufio.NewReader(stream)
	}
	exchange := func(conn net.Conn, reader *bufio.Reader) {
		t.Helper()
		_, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: fixture\r\n\r\n")
		if err != nil {
			t.Fatal(err)
		}
		response, err := http.ReadResponse(reader, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer response.Body.Close()
		body, err := io.ReadAll(response.Body)
		if err != nil || string(body) != "new route" {
			t.Fatalf("managed listener response %q: %v", body, err)
		}
	}
	conn, reader := check()
	exchange(conn, reader)
	entries.close()
	exchange(conn, reader)

	address := net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
	if fresh, err := net.DialTimeout("tcp", address, time.Second); err == nil {
		fresh.Close()
		t.Fatal("retired listener accepted another connection")
	}
	conn.Close()
	saved, err := nodepolicy.ReadVerified(current, snapshot.Node, public)
	if err != nil {
		t.Fatal(err)
	}
	if err := entries.restore(t.Context(), saved.Relay, dir, roots); err != nil {
		t.Fatal(err)
	}
	conn, reader = check()
	exchange(conn, reader)
}

func managedEntryFixture(t *testing.T, dir string) (string, *httptest.Server, *httptest.Server, string) {
	t.Helper()
	files := signerFiles{cert: filepath.Join(dir, "ca.pem"), key: filepath.Join(dir, "ca.key")}
	root := makeTestSigner(t, files.cert, files.key, 1)
	pair, err := files.load(time.Now())
	if err != nil {
		t.Fatal(err)
	}
	store := enrollment.Store(dir)
	handler := enrollment.Issuer{Store: store, CA: pair, Lifetime: time.Hour}
	mux := http.NewServeMux()
	mux.Handle("POST /relay-enroll", handler)
	mux.HandleFunc("POST /relay-renew", handler.Renew)
	issuer := httptest.NewTLSServer(mux)
	t.Cleanup(issuer.Close)
	roots := filepath.Join(dir, "https.pem")
	if err := os.WriteFile(roots, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: issuer.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}

	public, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(2), NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, DNSNames: []string{"gateway.example.test"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, root, public, pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	config := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key, Leaf: cert}},
		ClientAuth:   tls.RequireAndVerifyClientCert, ClientCAs: pool, MinVersion: tls.VersionTLS13,
	}
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		// The production gateway prepends the authenticated route before forwarding.
		io.WriteString(w, "new route")
	}))
	t.Cleanup(origin.Close)
	target := origin.Listener.Addr().String()
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	// Consume the route preface at the fixture exit before forwarding the inner TLS connection.
	go func() {
		for {
			raw, err := listener.Accept()
			if err != nil {
				return
			}
			go func() {
				defer raw.Close()
				conn := tls.Server(raw, config)
				if err := conn.Handshake(); err != nil {
					return
				}
				relay := tcpRelay{store: store}
				if relay.readRoute(conn, cert) != "new-route" {
					return
				}
				backend, err := net.Dial("tcp", target)
				if err != nil {
					return
				}
				defer backend.Close()
				done := make(chan struct{})
				go func() { copyStream(backend, conn); close(done) }()
				copyStream(conn, backend)
				<-done
			}()
		}
	}()
	return listener.Addr().String(), issuer, origin, roots
}

func TestManagedTransitPreservesEndToEndTLS(t *testing.T) {
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		io.WriteString(w, "transit")
	}))
	defer origin.Close()
	reserved, err := net.Listen("tcp", ":0")
	if err != nil {
		t.Fatal(err)
	}
	port := reserved.Addr().(*net.TCPAddr).Port
	reserved.Close()
	entries, err := managedListeners(strconv.Itoa(port), make(chan struct{}, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer entries.close()
	config := &nodepolicy.RelayConfig{Route: "transit-node", Address: "127.0.0.1",
		Listener: &nodepolicy.RelayListenerPlan{
			Route: "chain", Port: uint16(port), ForwardTo: origin.Listener.Addr().String(),
			Identity: nodepolicy.RelayIdentityPlan{ID: "test-transit-generation"},
		},
	}
	dir := t.TempDir()
	candidate := filepath.Join(dir, "pending.json")
	current := filepath.Join(dir, "active.json")
	if err := os.WriteFile(candidate, []byte("verified transit fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := entries.apply(t.Context(), config, "", candidate, current, ""); err != nil {
		t.Fatal(err)
	}
	dialer := net.Dialer{Timeout: time.Second}
	roots := x509.NewCertPool()
	roots.AddCert(origin.Certificate())
	conn, err := tls.DialWithDialer(&dialer, "tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)),
		&tls.Config{RootCAs: roots, ServerName: "example.com", MinVersion: tls.VersionTLS12})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(5 * time.Second))
	entries.close()
	if _, err := io.WriteString(conn, "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n"); err != nil {
		t.Fatal(err)
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil || string(body) != "transit" {
		t.Fatalf("transit did not forward TLS traffic: %q, %v", body, err)
	}
}
