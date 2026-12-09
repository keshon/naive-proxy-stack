package exit

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"io"
	"net"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"naive-proxy-stack/internal/nodepolicy"
)

// Supply pinned Xray, Hysteria and sing-box binaries to exercise real listeners.
func TestEngineCredentialChanges(t *testing.T) {
	xray, hysteria, client := os.Getenv("TEST_XRAY"), os.Getenv("TEST_HYSTERIA"), os.Getenv("TEST_SING_BOX")
	if xray == "" || hysteria == "" || client == "" {
		t.Skip("set TEST_XRAY, TEST_HYSTERIA and TEST_SING_BOX")
	}

	dir := t.TempDir()
	tcpTarget, udpTarget := echoPorts(t)
	cert, key := fixtureTLS(t, dir)
	hysteriaAuth := new(Hysteria)
	auth := httptest.NewServer(hysteriaAuth)
	t.Cleanup(auth.Close)

	api, trojanPort, hysteriaPort := freePort(t, "tcp"), freePort(t, "tcp"), freePort(t, "udp")
	xrayConfig := map[string]any{
		"api": map[string]any{"tag": "api", "listen": loopback(api), "services": []string{"HandlerService"}},
		"inbounds": []any{map[string]any{
			"tag": "trojan", "listen": "127.0.0.1", "port": trojanPort, "protocol": "trojan",
			"settings": map[string]any{"clients": []any{}},
			"streamSettings": map[string]any{"security": "tls", "tlsSettings": map[string]any{
				"certificates": []any{map[string]string{"certificateFile": cert, "keyFile": key}},
			}},
		}},
		"outbounds": []any{map[string]any{
			"protocol": "freedom",
			"settings": map[string]any{"finalRules": []any{
				map[string]any{"action": "allow", "ip": []string{"127.0.0.1/32"}, "port": strconv.Itoa(tcpTarget) + "," + strconv.Itoa(udpTarget)},
				map[string]string{"action": "block"},
			}},
		}},
	}
	startEngine(t, xray, "run", "-c", writeConfig(t, dir, "xray.json", xrayConfig))
	waitTCP(t, api)

	hysteriaConfig := map[string]any{
		"listen": loopback(hysteriaPort),
		"tls":    map[string]string{"cert": cert, "key": key},
		"auth":   map[string]any{"type": "http", "http": map[string]string{"url": auth.URL + "/auth"}},
	}
	startEngine(t, hysteria, "server", "-c", writeConfig(t, dir, "hysteria.json", hysteriaConfig))

	protocols := []Protocol{
		{Name: "trojan", Adapter: Trojan{Binary: xray, Address: loopback(api), Tag: "trojan"}},
		{Name: "hysteria2", Adapter: hysteriaAuth},
	}
	apply := func(version uint64, alice string) {
		t.Helper()
		registry := "bob:bob-login:bob-secret:enabled:2026-12-01::direct\n" + alice
		policy := nodepolicy.Snapshot{Version: version, Registry: registry}
		err := Apply(t.Context(), policy, protocols)
		if err != nil {
			t.Fatal(err)
		}
	}
	apply(1, "")
	for _, protocol := range []struct {
		name string
		port int
	}{{"trojan", trojanPort}, {"hysteria2", hysteriaPort}} {
		t.Run(protocol.name, func(t *testing.T) {
			apply(1, "")
			open := func(t *testing.T, password string) (net.Conn, net.Conn) {
				t.Helper()
				return startClient(t, client, dir, protocol.name, protocol.port, tcpTarget, udpTarget, password)
			}
			bobTCP, bobUDP := open(t, "bob-secret")
			roundTrip(t, bobTCP, true)
			roundTrip(t, bobUDP, true)

			checkAlice := func(name, password string, allowed bool) {
				t.Helper()
				t.Run(name, func(t *testing.T) {
					tcp, udp := open(t, password)
					roundTrip(t, tcp, allowed)
					roundTrip(t, udp, allowed)
				})
				roundTrip(t, bobTCP, true)
				roundTrip(t, bobUDP, true)
			}

			checkAlice("before-create", "alice-old", false)
			apply(2, "alice:alice-login:alice-old:enabled:2026-12-01::direct\n")
			checkAlice("created", "alice-old", true)
			apply(3, "alice:alice-login:alice-new:enabled:2026-12-01::direct\n")
			checkAlice("old-password", "alice-old", false)
			checkAlice("new-password", "alice-new", true)
			apply(4, "alice:alice-login:alice-new:disabled:2026-12-01::direct\n")
			checkAlice("revoked", "alice-new", false)
		})
	}
}

func startClient(t *testing.T, binary, dir, protocol string, server, tcpTarget, udpTarget int, password string) (net.Conn, net.Conn) {
	t.Helper()
	tcpPort, udpPort := freePort(t, "tcp"), freePort(t, "udp")
	config := map[string]any{
		"inbounds": []any{
			map[string]any{"type": "direct", "tag": "tcp", "listen": "127.0.0.1", "listen_port": tcpPort, "network": "tcp", "override_address": "127.0.0.1", "override_port": tcpTarget},
			map[string]any{"type": "direct", "tag": "udp", "listen": "127.0.0.1", "listen_port": udpPort, "network": "udp", "override_address": "127.0.0.1", "override_port": udpTarget},
		},
		"outbounds": []any{map[string]any{
			"type": protocol, "tag": "exit", "server": "127.0.0.1", "server_port": server, "password": password,
			"tls": map[string]any{"enabled": true, "insecure": true},
		}},
		"route": map[string]string{"final": "exit"},
	}
	name := strings.ReplaceAll(t.Name(), "/", "-") + "-client.json"
	startEngine(t, binary, "run", "-c", writeConfig(t, dir, name, config))
	waitTCP(t, tcpPort)

	tcp, err := net.DialTimeout("tcp", loopback(tcpPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	udp, err := net.DialTimeout("udp", loopback(udpPort), time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	return tcp, udp
}

func roundTrip(t *testing.T, conn net.Conn, allowed bool) {
	t.Helper()
	timeout := 5 * time.Second
	if !allowed {
		timeout = time.Second
	}
	err := conn.SetDeadline(time.Now().Add(timeout))
	if err != nil {
		t.Fatal(err)
	}
	const payload = "credential-change"
	_, err = io.WriteString(conn, payload)
	if err == nil {
		reply := make([]byte, len(payload))
		_, err = io.ReadFull(conn, reply)
		if err == nil && string(reply) != payload {
			t.Fatal("echo payload changed")
		}
	}
	if allowed != (err == nil) {
		t.Fatalf("%s echo: allowed=%v, error=%v", conn.LocalAddr().Network(), allowed, err)
	}
}

func echoPorts(t *testing.T) (int, int) {
	t.Helper()
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { tcp.Close() })
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { udp.Close() })
	go func() {
		for {
			conn, err := tcp.Accept()
			if err != nil {
				return
			}
			go func() {
				defer conn.Close()
				io.Copy(conn, conn)
			}()
		}
	}()
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := udp.ReadFrom(buf)
			if err != nil {
				return
			}
			udp.WriteTo(buf[:n], addr)
		}
	}()
	return tcp.Addr().(*net.TCPAddr).Port, udp.LocalAddr().(*net.UDPAddr).Port
}

func fixtureTLS(t *testing.T, dir string) (string, string) {
	t.Helper()
	server := httptest.NewTLSServer(nil)
	defer server.Close()
	pair := server.TLS.Certificates[0]
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: pair.Certificate[0]})
	private, err := x509.MarshalPKCS8PrivateKey(pair.PrivateKey)
	if err != nil {
		t.Fatal(err)
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	certPath, keyPath := filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem")
	for path, content := range map[string][]byte{certPath: cert, keyPath: key} {
		err = os.WriteFile(path, content, 0600)
		if err != nil {
			t.Fatal(err)
		}
	}
	return certPath, keyPath
}

func writeConfig(t *testing.T, dir, name string, config map[string]any) string {
	t.Helper()
	data, err := json.Marshal(config)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, name)
	err = os.WriteFile(path, data, 0600)
	if err != nil {
		t.Fatal(err)
	}
	return path
}

func startEngine(t *testing.T, binary string, args ...string) {
	t.Helper()
	ctx, stop := context.WithCancel(t.Context())
	cmd := exec.CommandContext(ctx, binary, args...)
	log, err := os.CreateTemp(t.TempDir(), "engine-*.log")
	if err != nil {
		stop()
		t.Fatal(err)
	}
	cmd.Stdout, cmd.Stderr = log, log
	err = cmd.Start()
	if err != nil {
		stop()
		log.Close()
		t.Fatal(err)
	}
	t.Cleanup(func() {
		stop()
		cmd.Wait()
		log.Close()
		if t.Failed() {
			output, err := os.ReadFile(log.Name())
			if err == nil {
				t.Logf("%s", output)
			}
		}
	})
}

func waitTCP(t *testing.T, port int) {
	t.Helper()
	for range 50 {
		conn, err := net.DialTimeout("tcp", loopback(port), 200*time.Millisecond)
		if err == nil {
			conn.Close()
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("no listener on %s", loopback(port))
}

func freePort(t *testing.T, network string) int {
	t.Helper()
	if network == "udp" {
		listener, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		defer listener.Close()
		return listener.LocalAddr().(*net.UDPAddr).Port
	}
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func loopback(port int) string {
	return net.JoinHostPort("127.0.0.1", strconv.Itoa(port))
}
