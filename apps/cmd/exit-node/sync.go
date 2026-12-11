package main

import (
	"context"
	"errors"
	"log"
	"net"
	"net/http"
	"os"
	"slices"
	"time"

	"naive-proxy-stack/internal/exit"
	"naive-proxy-stack/internal/nodepolicy"
)

func syncPolicies(ctx context.Context, interval time.Duration, source nodepolicy.Source, route string, protocols []exit.Protocol) {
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
			err = exit.ApplyRoute(reconcileCtx, desired, route, protocols)
			stop()
			if err != nil {
				log.Printf("apply exit policy %d: %v", desired.Version, err)
			} else if applied != desired.Version {
				applied = desired.Version
				log.Printf("applied exit policy version %d", applied)
			}
		}

		snapshot, err := source.Fetch(ctx, client, applied)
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

// Route engines consume the exit policy without reporting the node's acknowledgement.
func syncRouteEngines(ctx context.Context, interval time.Duration, source nodepolicy.Source, route string, protocols []exit.Protocol) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		policy, err := nodepolicy.ReadSnapshot(source.Dir, source.Node, source.Key)
		if err != nil {
			log.Printf("read installed exit policy: %v", err)
		}
		if err != nil || policy.Relay != nil || !slices.Contains(policy.RelayRoutes, route) {
			policy.Registry = ""
		}

		reconcile, cancel := context.WithTimeout(ctx, 10*time.Second)
		err = exit.ApplyRoute(reconcile, policy, route, protocols)
		cancel()
		if err != nil {
			log.Printf("apply route engines: %v", err)
		}
		timer.Reset(interval)
	}
}

// A master-host exit reads the registry written atomically by ctl and the panel.
func syncLocalUsers(ctx context.Context, interval time.Duration, registry, route string, protocols []exit.Protocol) {
	timer := time.NewTimer(0)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		rows, err := os.ReadFile(registry)
		if err == nil {
			reconcile, cancel := context.WithTimeout(ctx, 10*time.Second)
			err = exit.ApplyRoute(reconcile, nodepolicy.Snapshot{Registry: string(rows)}, route, protocols)
			cancel()
		}
		if err != nil {
			log.Printf("apply local exit users: %v", err)
		}
		timer.Reset(interval)
	}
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
