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
	"time"
)

const connectTimeout = 8 * time.Second

func main() {
	mode := flag.String("mode", "", "entry or exit")
	listen := flag.String("listen", "", "TCP listen address")
	target := flag.String("target", "", "fixed TCP upstream address")
	cert := flag.String("cert", "", "TLS certificate PEM")
	key := flag.String("key", "", "TLS private key PEM")
	ca := flag.String("ca", "", "peer CA certificate PEM")
	serverName := flag.String("server-name", "", "exit certificate DNS name (entry mode)")
	peerKey := flag.String("peer-key-sha256", "", "hex SHA-256 of the entry public key DER (exit mode)")
	limit := flag.Int("max-connections", 256, "maximum simultaneous connections")
	flag.Parse()

	if *listen == "" || *target == "" || *limit < 1 {
		log.Fatal("listen, target and a positive connection limit are required")
	}
	config, err := relayTLS(*mode, *cert, *key, *ca, *serverName, *peerKey)
	if err != nil {
		log.Fatal(err)
	}
	relay := tcpRelay{exit: *mode == "exit", target: *target, tls: config}
	err = relay.serve(*listen, *limit)
	if err != nil {
		log.Fatal(err)
	}
}

func relayTLS(mode, certPath, keyPath, caPath, serverName, peerKey string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("loading local TLS identity: %w", err)
	}
	pem, err := os.ReadFile(caPath)
	if err != nil {
		return nil, fmt.Errorf("reading peer CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pem) {
		return nil, errors.New("peer CA contains no certificates")
	}

	config := &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
	switch mode {
	case "entry":
		if serverName == "" || peerKey != "" {
			return nil, errors.New("entry requires a server name and no peer key")
		}
		config.RootCAs = roots
		config.ServerName = serverName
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
		return nil, errors.New("mode must be entry or exit")
	}
	return config, nil
}

type tcpRelay struct {
	exit   bool
	target string
	tls    *tls.Config
}

func (r tcpRelay) serve(address string, limit int) error {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return err
	}
	defer listener.Close()
	slots := make(chan struct{}, limit)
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
				r.forward(conn)
			}()
		default:
			conn.Close()
		}
	}
}

func (r tcpRelay) forward(front net.Conn) {
	ctx, cancel := context.WithTimeout(context.Background(), connectTimeout)
	defer cancel()
	if r.exit {
		incoming := tls.Server(front, r.tls)
		err := incoming.HandshakeContext(ctx)
		if err != nil {
			return
		}
		front = incoming
	}

	dialer := net.Dialer{Timeout: connectTimeout}
	var upstream net.Conn
	var err error
	if r.exit {
		upstream, err = dialer.DialContext(ctx, "tcp", r.target)
	} else {
		tlsDialer := tls.Dialer{NetDialer: &dialer, Config: r.tls}
		upstream, err = tlsDialer.DialContext(ctx, "tcp", r.target)
	}
	if err != nil {
		return
	}
	defer upstream.Close()
	cancel()

	done := make(chan struct{})
	go func() {
		copyStream(upstream, front)
		close(done)
	}()
	copyStream(front, upstream)
	<-done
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
