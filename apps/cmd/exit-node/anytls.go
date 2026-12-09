package main

import (
	"context"
	"crypto/tls"
	"log"
	"net"

	"naive-proxy-stack/internal/exit"
)

func startAnyTLS(ctx context.Context, stop context.CancelFunc, adapter *exit.AnyTLS, address, certPath, keyPath string) (<-chan struct{}, error) {
	_, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, err
	}
	config := &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			pair, err := tls.LoadX509KeyPair(certPath, keyPath)
			return &pair, err
		},
	}
	tcp, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	listener := tls.NewListener(tcp, config)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer stop()
		err := adapter.Serve(ctx, listener)
		if err != nil {
			log.Printf("serve anytls: %v", err)
		}
	}()
	return done, nil
}
