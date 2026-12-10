package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"naive-proxy-stack/internal/enrollment"
)

type relayExit struct {
	host         string
	port         uint16
	controlToken string
}

func (p *panel) relayExit(id string) (relayExit, error) {
	if p.exits == nil || !exitID.MatchString(id) || id == "local" {
		return relayExit{}, errors.New("choose a registered exit with an active relay gateway")
	}
	routes, err := readExitRoutes(p.exits.registry)
	if err != nil {
		return relayExit{}, errors.New("could not read exit routes")
	}
	route := routes[id]
	if !validExitHostname(route.Host) {
		return relayExit{}, errors.New("attach a direct route to set the exit hostname first")
	}
	p.exits.mu.Lock()
	record, err := p.exits.load(id)
	online := p.exits.online(id)
	p.exits.mu.Unlock()
	if err != nil || !online {
		return relayExit{}, errors.New("the exit has not checked in recently")
	}
	if err != nil || record.RelayPort == 0 || record.RelayVersion == 0 ||
		record.Applied < record.RelayVersion || record.RelayControl == "" {
		return relayExit{}, errors.New("the exit has not acknowledged its relay gateway configuration")
	}
	return relayExit{host: route.Host, port: record.RelayPort, controlToken: record.RelayControl}, nil
}

func (p *panel) verifyManagedEntry(ctx context.Context, target relayExit, route, hop string, policyRequired bool) error {
	var peer enrollment.Peer
	err := target.control(ctx, http.MethodGet, "peer", route, &peer)
	if err != nil || peer.Route != route || !archiveDigest.MatchString(peer.Key) {
		return errors.New("enroll the entry on the selected exit first")
	}
	return p.enrollment.verifyEntry(ctx, "https://"+target.host, route, hop, peer.Key, policyRequired)
}

func (x relayExit) control(ctx context.Context, method, operation, route string, dst any) error {
	endpoint := "https://" + x.host + "/.well-known/naive-relay-control/" + operation + "/" + route
	request, err := http.NewRequestWithContext(ctx, method, endpoint, nil)
	if err != nil {
		return err
	}
	request.Header.Set("Authorization", "Bearer "+x.controlToken)

	client := http.Client{Timeout: 5 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	response, err := client.Do(request)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return errors.New("exit relay control request was rejected")
	}
	return json.NewDecoder(http.MaxBytesReader(nil, response.Body, 4096)).Decode(dst)
}
