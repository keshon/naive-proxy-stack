package main

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"

	"naive-proxy-stack/internal/exit"
	"naive-proxy-stack/internal/nodepolicy"
)

type policySource struct {
	URL       *url.URL
	Token     string
	Dir       string
	Node      string
	Key       ed25519.PublicKey
	RelayPort uint16
}

func syncPolicies(ctx context.Context, interval time.Duration, source policySource, protocols []exit.Protocol) {
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	timer := time.NewTimer(0)
	defer timer.Stop()

	desired, err := nodepolicy.Restore(source.Dir, source.Node, source.Key)
	if err != nil {
		log.Printf("restore exit policy: %v", err)
	}
	var applied uint64
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		if desired.Version > 0 {
			reconcileCtx, stop := context.WithTimeout(ctx, 10*time.Second)
			err = exit.Apply(reconcileCtx, desired, protocols)
			stop()
			if err != nil {
				log.Printf("apply exit policy %d: %v", desired.Version, err)
			} else if applied != desired.Version {
				applied = desired.Version
				log.Printf("applied exit policy version %d", applied)
			}
		}

		snapshot, err := source.fetch(ctx, client, applied)
		if err != nil {
			log.Printf("sync exit policy: %v", err)
		}
		if err == nil && snapshot.Version != desired.Version {
			desired = snapshot
			timer.Reset(0)
		} else {
			timer.Reset(interval)
		}
	}
}

func (s policySource) fetch(ctx context.Context, client *http.Client, applied uint64) (nodepolicy.Snapshot, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL.String(), nil)
	if err != nil {
		return nodepolicy.Snapshot{}, errors.New("invalid policy request")
	}
	request.Header.Set("Authorization", "Bearer "+s.Token)
	request.Header.Set("X-Applied-Policy", fmt.Sprint(applied))
	if s.RelayPort != 0 {
		request.Header.Set("X-Relay-Gateway-Port", fmt.Sprint(s.RelayPort))
	}
	response, err := client.Do(request)
	if err != nil {
		return nodepolicy.Snapshot{}, errors.New("policy master unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nodepolicy.Snapshot{}, fmt.Errorf("policy master returned HTTP %d", response.StatusCode)
	}

	signed, err := io.ReadAll(io.LimitReader(response.Body, nodepolicy.MaxSnapshot+1))
	if err != nil {
		return nodepolicy.Snapshot{}, err
	}
	return nodepolicy.Apply(s.Dir, s.Node, s.Key, signed)
}

func startHysteriaAuth(address string, handler http.Handler) (func(), error) {
	listener, err := net.Listen("tcp", address)
	if err != nil {
		return nil, err
	}
	server := &http.Server{
		Handler:           handler,
		ReadHeaderTimeout: 3 * time.Second,
		ReadTimeout:       5 * time.Second,
		WriteTimeout:      5 * time.Second,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		err := server.Serve(listener)
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Printf("serve hysteria auth: %v", err)
		}
	}()
	return func() {
		err := server.Close()
		if err != nil {
			log.Printf("close hysteria auth: %v", err)
		}
		<-done
	}, nil
}
