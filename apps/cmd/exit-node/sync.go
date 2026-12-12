package main

import (
	"context"
	"log"
	"net/http"
	"time"

	"github.com/keshon/orem-ui/apps/internal/nodepolicy"
)

func syncPolicies(ctx context.Context, interval time.Duration, source nodepolicy.Source) {
	client := &http.Client{Timeout: 10 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	timer := time.NewTimer(0)
	defer timer.Stop()

	installed, err := nodepolicy.Restore(source.Dir, source.Node, source.Key)
	if err != nil {
		log.Printf("restore exit policy: %v", err)
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}

		snapshot, err := source.Fetch(ctx, client, installed.Version)
		if err != nil {
			log.Printf("sync exit policy: %v", err)
		}
		if err == nil {
			installed = snapshot
		}
		timer.Reset(interval)
	}
}
