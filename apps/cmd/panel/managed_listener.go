package main

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"

	"naive-proxy-stack/internal/nodepolicy"
)

type listenerDraft struct {
	ID      string           `json:"id"`
	Label   string           `json:"label"`
	ExitID  string           `json:"exitId"`
	Hop     string           `json:"hop"`
	Transit *listenerTransit `json:"transit,omitempty"`
}

type listenerTransit struct {
	Node string `json:"node"`
	Hop  string `json:"hop"`
}

func advertisesPort(ports string, port uint16) bool {
	return slices.Contains(strings.Split(ports, ","), strconv.Itoa(int(port)))
}

func (p *panel) manageListener(w http.ResponseWriter, r *http.Request) {
	action, node := r.PathValue("action"), r.PathValue("id")
	if p.enrollment == nil || !exitID.MatchString(node) || (action != "prepare" && action != "publish" && action != "discard") {
		http.NotFound(w, r)
		return
	}
	var draft listenerDraft
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	err := decoder.Decode(&draft)
	endpoint, parseErr := netip.ParseAddrPort(draft.Hop)
	draft.Label = strings.TrimSpace(draft.Label)
	if err != nil || decoder.Decode(new(any)) != io.EOF || parseErr != nil || !endpoint.Addr().Is4() ||
		endpoint.Port() < 1024 || !routeID.MatchString(draft.ID) || draft.ID == "direct" || draft.ID == "relay" ||
		draft.Label == "" || len(draft.Label) > 192 || strings.IndexFunc(draft.Label, unicode.IsControl) != -1 {
		http.Error(w, "Choose a relay port, route name and registered exit.", http.StatusBadRequest)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	topology, err := p.readTopology(ctx)
	if err != nil {
		http.Error(w, "Could not read the configured routes.", http.StatusServiceUnavailable)
		return
	}
	record, err := p.listenerNode(node, endpoint, draft, topology)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	var transitRecord registeredExit
	var transitEndpoint netip.AddrPort
	if draft.Transit != nil {
		transitEndpoint, err = netip.ParseAddrPort(draft.Transit.Hop)
		if err != nil || !transitEndpoint.Addr().Is4() || transitEndpoint.Port() < 1024 ||
			!exitID.MatchString(draft.Transit.Node) || draft.Transit.Node == node || transitEndpoint == endpoint {
			http.Error(w, "Choose a separate managed relay and transit port.", http.StatusBadRequest)
			return
		}
		transitDraft := draft
		transitDraft.Hop = draft.Transit.Hop
		transitRecord, err = p.listenerNode(draft.Transit.Node, transitEndpoint, transitDraft, topology)
		if err != nil || transitRecord.Relay.Address == "" {
			http.Error(w, "The second relay is offline or does not advertise this transit port.", http.StatusConflict)
			return
		}
	}
	if action == "discard" {
		if err := p.exits.discardListener(node, endpoint.Port(), draft); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		if draft.Transit != nil {
			if err := p.exits.discardListener(draft.Transit.Node, transitEndpoint.Port(), draft); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	target, err := p.relayExit(draft.ExitID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	gateway := net.JoinHostPort(target.host, strconv.Itoa(int(target.port)))
	entryTarget := gateway
	if draft.Transit != nil {
		entryTarget = transitEndpoint.String()
	}
	if action == "prepare" {
		if draft.Transit != nil {
			if err := p.exits.queueTransit(ctx, draft.Transit.Node, transitEndpoint.Port(), draft, gateway); err != nil {
				http.Error(w, err.Error(), http.StatusConflict)
				return
			}
		}
		if err := p.exits.queueListener(ctx, node, endpoint.Port(), draft, target, entryTarget); err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		w.WriteHeader(http.StatusAccepted)
		return
	}
	listener := record.Relay.Listener
	if listener == nil || listener.Route != draft.ID || listener.Port != endpoint.Port() ||
		record.ListenerExit != draft.ExitID || listener.Identity.ServerName != target.host ||
		listener.Identity.Gateway != entryTarget {
		http.Error(w, "Prepare this entry on the relay first.", http.StatusConflict)
		return
	}
	if draft.Transit != nil {
		transit := transitRecord.Relay.Listener
		if transit == nil || transit.Route != draft.ID || transit.Port != transitEndpoint.Port() ||
			transitRecord.ListenerExit != draft.ExitID || transit.ForwardTo != gateway || !listenerApplied(transitRecord) {
			http.Error(w, "The second relay has not acknowledged the transit port yet.", http.StatusConflict)
			return
		}
	}
	if !listenerApplied(record) {
		http.Error(w, "The entry relay has not acknowledged the new port yet. Check the downstream relay and retry.", http.StatusConflict)
		return
	}
	if err := p.verifyManagedEntry(ctx, target, draft.ID, draft.Hop, false); err != nil {
		http.Error(w, "The public entry is not ready yet. "+err.Error(), http.StatusConflict)
		return
	}
	probe, err := newRouteProbe(draft.ID)
	if err != nil {
		http.Error(w, "Could not create a temporary route probe.", http.StatusServiceUnavailable)
		return
	}
	stage := &stagedReconnect{
		exitID: draft.ExitID, routes: []string{draft.ID},
		grants: map[string]string{draft.ID: ""}, probeRegistry: probe.registry,
	}
	release, err := p.exits.stagePolicy(ctx, stage)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	defer release()
	if err := p.verifyManagedEntry(ctx, target, draft.ID, draft.Hop, true); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	if err := p.enrollment.verifyRouteTraffic(ctx, target.host, endpoint, probe); err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	args := []string{"route", "create-to", draft.ID, draft.Label, draft.ExitID, draft.Hop}
	if draft.Transit != nil {
		args = append(args, draft.Transit.Hop)
	}
	p.writeRoute(w, args)
}

func listenerApplied(record registeredExit) bool {
	return record.Relay.Listener != nil && record.PublishedListener == record.Relay.Listener.Identity.ID &&
		record.Published > 0 && record.Applied == record.Published
}

func (p *panel) listenerNode(node string, endpoint netip.AddrPort, draft listenerDraft, topology stackTopology) (registeredExit, error) {
	p.exits.mu.Lock()
	record, err := p.exits.load(node)
	online := p.exits.online(node)
	p.exits.mu.Unlock()
	if err != nil || !online || record.Relay == nil || !advertisesPort(record.ListenerPorts, endpoint.Port()) {
		return registeredExit{}, errors.New("the selected relay has not enabled this port")
	}
	matches := record.Relay.Address == endpoint.Addr().String()
	for _, route := range topology.Routes {
		if route.ID == draft.ID || slices.Contains(route.Hops, draft.Hop) {
			return registeredExit{}, errors.New("this route ID or public entry is already in use")
		}
		if record.Relay.Address == "" && route.ID == record.Relay.Route && len(route.Hops) > 0 {
			entry, err := netip.ParseAddrPort(route.Hops[0])
			matches = err == nil && entry.Addr() == endpoint.Addr()
		}
	}
	if !matches {
		return registeredExit{}, errors.New("the public entry address does not belong to this relay")
	}
	return record, nil
}

func (p *exitPolicies) hasManagedListener(route string) (bool, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	owner, err := p.listenerOwnerLocked(route)
	return owner != "", err
}

func (p *exitPolicies) listenerOwnerLocked(route string) (string, error) {
	nodes, err := p.statusesLocked()
	if err != nil {
		return "", err
	}
	for _, node := range nodes {
		if node.Relay == nil {
			continue
		}
		record, err := p.load(node.ID)
		if err != nil {
			return "", err
		}
		if listener := record.Relay.Listener; listener != nil && listener.Route == route && listener.ForwardTo == "" {
			return node.ID, nil
		}
	}
	return "", nil
}

func (p *exitPolicies) discardListener(node string, port uint16, draft listenerDraft) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.staged != nil && slices.Contains(p.staged.routes, draft.ID) {
		return errors.New("wait for the current route checks to finish")
	}
	routes, err := readExitRoutes(p.registry)
	if err != nil {
		return errors.New("could not read published routes")
	}
	for _, route := range routes {
		if slices.Contains(route.Relays, draft.ID) {
			return errors.New("this entry already serves a published route")
		}
	}
	record, err := p.load(node)
	if err != nil || record.Relay == nil || record.Relay.Listener == nil {
		return errors.New("there is no prepared entry on this relay")
	}
	listener := record.Relay.Listener
	if listener.Route != draft.ID || listener.Port != port || record.ListenerExit != draft.ExitID {
		return errors.New("the prepared entry has changed")
	}
	record.Relay.Listener = nil
	record.ListenerExit = ""
	data, err := json.Marshal(record)
	if err != nil || nodepolicy.WritePrivate(p.registration(node), data) != nil {
		return errors.New("could not discard the prepared entry")
	}
	return nil
}

func (p *exitPolicies) queueListener(ctx context.Context, node string, port uint16, draft listenerDraft, target relayExit, gateway string) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := p.load(node)
	if err != nil || record.Relay == nil || !p.online(node) || !advertisesPort(record.ListenerPorts, port) {
		return errors.New("the selected relay has not enabled this port")
	}
	if pending := record.Relay.Listener; pending != nil {
		if pending.Route == draft.ID && pending.Port == port && record.ListenerExit == draft.ExitID && pending.Identity.Gateway == gateway {
			return nil
		}
		return errors.New("this relay already has an additional managed entry")
	}
	owner, err := p.listenerOwnerLocked(draft.ID)
	if err != nil {
		return errors.New("could not read prepared relay routes")
	}
	if owner != "" {
		return errors.New("this route ID is already reserved on another relay")
	}
	if record.Relay.Prepare != nil || record.Applied != record.Published {
		return errors.New("wait for the relay to apply its pending configuration")
	}
	var invitation struct{ Token string }
	err = target.control(ctx, http.MethodPost, "invite", draft.ID, &invitation)
	if err != nil || !archiveDigest.MatchString(invitation.Token) {
		return errors.New("the selected exit could not issue a relay invitation")
	}
	var generation [16]byte
	if _, err := rand.Read(generation[:]); err != nil {
		return errors.New("could not create the listener generation")
	}
	record.ListenerExit = draft.ExitID
	record.Relay.Listener = &nodepolicy.RelayListenerPlan{
		Route: draft.ID, Port: port,
		Identity: nodepolicy.RelayIdentityPlan{
			ID: hex.EncodeToString(generation[:]), URL: "https://" + target.host + "/relay-enroll",
			Token: invitation.Token, Gateway: gateway, ServerName: target.host,
		},
	}
	data, err := json.Marshal(record)
	if err != nil {
		return errors.New("could not encode the relay listener")
	}
	if err := nodepolicy.WritePrivate(p.registration(node), data); err != nil {
		return errors.New("could not save the relay listener")
	}
	return nil
}

func (p *exitPolicies) queueTransit(ctx context.Context, node string, port uint16, draft listenerDraft, gateway string) error {
	p.mu.Lock()
	record, err := p.load(node)
	if err != nil || record.Relay == nil || record.Relay.Address == "" || !p.online(node) ||
		!advertisesPort(record.ListenerPorts, port) {
		p.mu.Unlock()
		return errors.New("the transit relay is not ready")
	}
	if pending := record.Relay.Listener; pending != nil {
		if pending.Route != draft.ID || pending.Port != port || pending.ForwardTo != gateway || record.ListenerExit != draft.ExitID {
			p.mu.Unlock()
			return errors.New("the second relay already has a different listener")
		}
	} else {
		var generation [16]byte
		if _, err := rand.Read(generation[:]); err != nil {
			p.mu.Unlock()
			return errors.New("could not create the transit generation")
		}
		record.ListenerExit = draft.ExitID
		record.Relay.Listener = &nodepolicy.RelayListenerPlan{
			Route: draft.ID, Port: port, ForwardTo: gateway,
			Identity: nodepolicy.RelayIdentityPlan{ID: hex.EncodeToString(generation[:])},
		}
		data, err := json.Marshal(record)
		if err != nil || nodepolicy.WritePrivate(p.registration(node), data) != nil {
			p.mu.Unlock()
			return errors.New("could not save the transit listener")
		}
	}
	generation := record.Relay.Listener.Identity.ID
	p.mu.Unlock()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()
	wait, cancel := context.WithTimeout(ctx, 32*time.Second)
	defer cancel()
	for {
		select {
		case <-wait.Done():
			return errors.New("the second relay has not acknowledged the transit port")
		case <-ticker.C:
			p.mu.Lock()
			record, err := p.load(node)
			ready := err == nil && p.online(node) && record.Relay != nil && listenerApplied(record) &&
				record.Relay.Listener.Identity.ID == generation
			p.mu.Unlock()
			if ready {
				return nil
			}
		}
	}
}
