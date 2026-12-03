package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"time"

	"naive-proxy-stack/internal/enrollment"
)

type relayEnrollment struct {
	URL         string `json:"url"`
	Gateway     string `json:"gateway"`
	GatewayName string `json:"gatewayName"`
	Image       string `json:"image"`
	store       enrollment.Store
	probeCA     string
}

func configureEnrollment(address, gateway, gatewayName, image, state string) (*relayEnrollment, error) {
	if address == "" && gateway == "" && gatewayName == "" && image == "" {
		return nil, nil
	}
	endpoint, err := url.Parse(address)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() == "" || endpoint.User != nil ||
		endpoint.RawQuery != "" || endpoint.Fragment != "" {
		return nil, errors.New("set a valid HTTPS enrollment endpoint")
	}
	host, port, err := net.SplitHostPort(gateway)
	number, portErr := strconv.ParseUint(port, 10, 16)
	if err != nil || portErr != nil || host == "" || number == 0 || gatewayName == "" || image == "" {
		return nil, errors.New("enrollment requires a gateway address, TLS name and relay image")
	}
	return &relayEnrollment{URL: address, Gateway: gateway, GatewayName: gatewayName,
		Image: image, store: enrollment.Store(state)}, nil
}

func (p *panel) inviteRelay(w http.ResponseWriter, r *http.Request) {
	if p.enrollment == nil {
		http.NotFound(w, r)
		return
	}
	route := r.PathValue("id")
	if !enrollment.ValidRoute(route) {
		http.Error(w, "Invalid route ID.", http.StatusBadRequest)
		return
	}
	token, err := p.enrollment.store.Invite(route, time.Now())
	if err != nil {
		http.Error(w, "Could not issue an invitation. The route may already have an enrolled key.", http.StatusConflict)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (e *relayEnrollment) verify(ctx context.Context, route, hop string) error {
	peer, err := e.store.Lookup(enrollment.Address(route))
	if err != nil || peer.Route != route {
		return errors.New("enroll this route before saving")
	}
	entry, err := netip.ParseAddrPort(hop)
	if err != nil || !entry.Addr().Is4() || entry.Port() == 0 {
		return errors.New("invalid entry endpoint")
	}
	endpoint, err := url.Parse(e.URL)
	if err != nil {
		return err
	}
	endpoint.Path, endpoint.RawPath = "/.well-known/naive-relay-ready", ""
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint.String(), nil)
	if err != nil {
		return err
	}
	request.Header.Set("X-Naive-Probe-Key", peer.Key)

	dialer := net.Dialer{Timeout: 4 * time.Second}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return dialer.DialContext(ctx, network, entry.String())
		},
		ForceAttemptHTTP2: true,
	}
	if e.probeCA != "" {
		pem, err := os.ReadFile(e.probeCA)
		if err != nil {
			return errors.New("could not load the relay verification CA")
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return errors.New("invalid relay verification CA")
		}
		transport.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	defer transport.CloseIdleConnections()
	client := http.Client{Timeout: 8 * time.Second, Transport: transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	response, err := client.Do(request)
	if err != nil {
		log.Printf("relay verification for %s: %v", route, err)
		return errors.New("could not reach the authenticated entry")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusNoContent || response.Header.Get("X-Naive-Route") != route {
		return errors.New("the public entry did not reach its enrolled route")
	}
	return nil
}
