package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log"
	"os/signal"
	"syscall"
	"time"

	"naive-proxy-stack/internal/enrollment"
)

const gatewayCheckInterval = 24 * time.Hour
const gatewayRetryInterval = time.Hour
const signerWarningWindow = 90 * 24 * time.Hour

func runGatewayRenewal(cert, key, signer, signerKey, name string, lifetime time.Duration, store enrollment.Store, observations string) {
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()

	var lastRelayAlert string
	var lastRelayAlertAt time.Time
	check := func() error {
		renewal := renewGateway(cert, key, signer, signerKey, name, lifetime, false)
		signerHealth := checkSigner(signer, signerKey, time.Now())
		if observations != "" {
			reportRelayCertificates(ctx, store, observations, &lastRelayAlert, &lastRelayAlertAt)
		}
		return errors.Join(renewal, signerHealth)
	}
	report := func(ctx context.Context, failure error) {
		log.Printf("gateway renewal check: %v", failure)
		err := sendRenewalAlert(ctx, "NaiveProxy gateway renewal or CA expiry check failed")
		if err != nil {
			log.Printf("renewal notification: %v", err)
		}
	}

	log.Print("checking the gateway certificate now and daily")
	checkGatewayOnSchedule(ctx, gatewayCheckInterval, gatewayRetryInterval, check, report)
}

func checkSigner(cert, key string, now time.Time) error {
	pair, err := tls.LoadX509KeyPair(cert, key)
	if err != nil {
		return fmt.Errorf("load relay CA: %w", err)
	}
	if !pair.Leaf.IsCA || now.Before(pair.Leaf.NotBefore) {
		return errors.New("relay CA is not valid")
	}
	if !pair.Leaf.NotAfter.After(now.Add(signerWarningWindow)) {
		return fmt.Errorf("relay CA expires at %s", pair.Leaf.NotAfter.UTC().Format(time.RFC3339))
	}
	return nil
}

func checkGatewayOnSchedule(ctx context.Context, interval, retry time.Duration, check func() error, report func(context.Context, error)) {
	timer := time.NewTimer(0)
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		if ctx.Err() != nil {
			return
		}

		delay := interval
		err := check()
		if err != nil {
			report(ctx, err)
			delay = retry
		}
		timer.Reset(delay)
	}
}

func reportRelayCertificates(ctx context.Context, store enrollment.Store, dir string, lastAlert *string, lastAlertAt *time.Time) {
	now := time.Now()
	warning, unknown := checkRelayCertificates(store, dir, now)
	if unknown != nil {
		log.Printf("relay certificate coverage: %v", unknown)
	}
	if warning == nil {
		*lastAlert = ""
		return
	}

	message := "NaiveProxy relay certificate warning\n" + warning.Error()
	if *lastAlert == message && now.Sub(*lastAlertAt) < gatewayCheckInterval {
		return
	}
	log.Print(message)
	err := sendRenewalAlert(ctx, message)
	if err != nil {
		log.Printf("relay certificate notification: %v", err)
		return
	}
	*lastAlert = message
	*lastAlertAt = now
}
