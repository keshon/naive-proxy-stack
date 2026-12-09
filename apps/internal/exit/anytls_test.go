package exit

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"os"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/sing-anytls"
	M "github.com/sagernet/sing/common/metadata"
	"github.com/sagernet/sing/common/uot"
)

func TestAnyTLSLiveCredentials(t *testing.T) {
	singBox := os.Getenv("TEST_SING_BOX")
	if singBox == "" {
		t.Skip("set TEST_SING_BOX")
	}
	ctx, stop := context.WithTimeout(t.Context(), 25*time.Second)
	defer stop()
	tcpTarget, udpTarget := echoPorts(t)
	dir := t.TempDir()
	cert, key := fixtureTLS(t, dir)
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		t.Fatal(err)
	}
	pem, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		t.Fatal("reading test certificate")
	}

	port := freePort(t, "tcp")
	config := map[string]any{
		"inbounds":  []any{map[string]any{"type": "socks", "listen": "127.0.0.1", "listen_port": port}},
		"outbounds": []any{map[string]string{"type": "direct", "tag": "echo"}},
		"route": map[string]any{"rules": []any{
			map[string]any{"ip_cidr": []string{"127.0.0.1/32"}, "port": []int{tcpTarget, udpTarget}, "action": "route", "outbound": "echo"},
			map[string]string{"action": "reject"},
		}},
	}
	startEngine(t, singBox, "run", "-c", writeConfig(t, dir, "egress.json", config))
	waitTCP(t, port)
	adapter, err := NewAnyTLS(loopback(port))
	if err != nil {
		t.Fatal(err)
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	listener := tls.NewListener(tcp, &tls.Config{Certificates: []tls.Certificate{pair}})
	done := make(chan error, 1)
	go func() { done <- adapter.Serve(ctx, listener) }()
	defer func() {
		stop()
		err := <-done
		if err != nil {
			t.Error(err)
		}
	}()
	update := func(alice string) {
		t.Helper()
		users := map[string]string{"bob": "fixture-b"}
		if alice != "" {
			users["alice"] = alice
		}
		err := adapter.Apply(ctx, users)
		if err != nil {
			t.Fatal(err)
		}
	}
	update("")
	newClient := func(secret string, dials *atomic.Int32) *anytls.Client {
		t.Helper()
		dialer := &tls.Dialer{Config: &tls.Config{RootCAs: roots, ServerName: "example.com"}}
		client, err := anytls.NewClient(anytls.ClientOptions{Password: secret, DialOut: func(ctx context.Context) (net.Conn, error) {
			dials.Add(1)
			return dialer.DialContext(ctx, "tcp", listener.Addr().String())
		}})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = client.Close() })
		return client
	}
	target := M.ParseSocksaddr(loopback(tcpTarget))
	udpDestination := M.ParseSocksaddr(loopback(udpTarget))
	open := func(client *anytls.Client, udp bool) (net.Conn, error) {
		if !udp {
			return client.DialContext(ctx, target)
		}
		stream, err := client.DialContext(ctx, uot.RequestDestination(uot.Version))
		if err != nil {
			return nil, err
		}
		return uot.NewLazyConn(stream, uot.Request{IsConnect: true, Destination: udpDestination}), nil
	}
	exchange := func(conn net.Conn) error {
		_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := conn.Write([]byte("ping")); err != nil {
			return err
		}
		reply := make([]byte, 4)
		_, err := io.ReadFull(conn, reply)
		if err == nil && string(reply) != "ping" {
			return fmt.Errorf("unexpected echo %q", reply)
		}
		return err
	}
	experiment := func(client *anytls.Client, udp, allow bool) {
		t.Helper()
		stream, err := open(client, udp)
		if err == nil {
			defer stream.Close()
			err = exchange(stream)
		}
		if (err == nil) != allow {
			t.Fatalf("new stream udp=%t allow=%t: %v", udp, allow, err)
		}
	}

	var bobDials, aliceDials atomic.Int32
	bob := newClient("fixture-b", &bobDials)
	bobTCP, err := open(bob, false)
	if err != nil {
		t.Fatal(err)
	}
	defer bobTCP.Close()
	bobUDP, err := open(bob, true)
	if err != nil {
		t.Fatal(err)
	}
	defer bobUDP.Close()
	checkBob := func(step string) {
		t.Helper()
		for _, stream := range []net.Conn{bobTCP, bobUDP} {
			if err := exchange(stream); err != nil {
				t.Fatalf("%s interrupted Bob: %v", step, err)
			}
		}
		if bobDials.Load() != 2 {
			t.Fatal("Bob reconnected")
		}
	}
	checkBob("initial")
	experiment(newClient("fixture-a-old", new(atomic.Int32)), false, false)

	update("fixture-a-old")
	old := newClient("fixture-a-old", &aliceDials)
	experiment(old, false, true)
	experiment(old, true, true)
	established := aliceDials.Load()
	checkBob("create")

	update("fixture-a-new")
	experiment(old, false, false)
	if aliceDials.Load() != established {
		t.Fatal("stale credentials test did not reuse the authenticated TLS session")
	}
	experiment(newClient("fixture-a-old", new(atomic.Int32)), false, false)
	var newDials atomic.Int32
	newer := newClient("fixture-a-new", &newDials)
	experiment(newer, false, true)
	experiment(newer, true, true)
	checkBob("rotation")
	t.Run("sing-box-client", func(t *testing.T) {
		tcp, udp := startClient(t, singBox, t.TempDir(), "anytls", listener.Addr().(*net.TCPAddr).Port,
			tcpTarget, udpTarget, "fixture-a-new")
		roundTrip(t, tcp, true)
		roundTrip(t, udp, true)
	})

	update("")
	established = newDials.Load()
	experiment(newer, true, false)
	if newDials.Load() != established {
		t.Fatal("revocation test did not reuse the authenticated TLS session")
	}
	experiment(newClient("fixture-a-new", new(atomic.Int32)), false, false)
	checkBob("revocation")
}
