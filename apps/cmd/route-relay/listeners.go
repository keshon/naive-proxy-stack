package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/url"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"naive-proxy-stack/internal/enrollment"
	"naive-proxy-stack/internal/nodepolicy"
)

// relayListeners is owned by the policy loop. Accepted connections own
// their relay path and can finish after the listener stops accepting.
type relayListeners struct {
	ports   map[uint16]bool
	slots   chan struct{}
	current *managedEntry
}

type managedEntry struct {
	plan   nodepolicy.RelayListenerPlan
	socket net.Listener
	path   *relayPath
}

func managedListeners(allowed string, slots chan struct{}) (*relayListeners, error) {
	entries := &relayListeners{ports: make(map[uint16]bool), slots: slots}
	if allowed == "" {
		return entries, nil
	}
	for item := range strings.SplitSeq(allowed, ",") {
		port, err := strconv.ParseUint(strings.TrimSpace(item), 10, 16)
		if err != nil || port < 1024 {
			return nil, errors.New("NODE_POLICY_LISTEN_PORTS must list TCP ports from 1024 to 65535")
		}
		entries.ports[uint16(port)] = true
	}
	return entries, nil
}

func (l *relayListeners) advertisedPorts() string {
	ports := make([]string, 0, len(l.ports))
	for _, port := range slices.Sorted(maps.Keys(l.ports)) {
		ports = append(ports, strconv.Itoa(int(port)))
	}
	return strings.Join(ports, ",")
}

func (l *relayListeners) matches(plan *nodepolicy.RelayListenerPlan) bool {
	return l.current != nil && plan != nil && l.current.plan == *plan
}

func (l *relayListeners) apply(ctx context.Context, config *nodepolicy.RelayConfig, upstream, candidate, current, httpsCA string) error {
	if config.Prepare != nil || config.Upstream != upstream {
		return errors.New("managed listener cannot change the primary relay upstream or prepare its identity")
	}
	entry, err := l.open(ctx, config, filepath.Dir(current), httpsCA, true)
	if err != nil {
		return err
	}
	if err = saveAppliedRelayPolicy(candidate, current); err != nil {
		entry.close()
		return err
	}
	l.activate(entry)
	return nil
}

func (l *relayListeners) restore(ctx context.Context, config *nodepolicy.RelayConfig, dir, httpsCA string) error {
	if config.Listener == nil {
		return nil
	}
	entry, err := l.open(ctx, config, dir, httpsCA, false)
	if err != nil {
		return err
	}
	l.activate(entry)
	return nil
}

func (l *relayListeners) open(ctx context.Context, config *nodepolicy.RelayConfig, dir, httpsCA string, enrollIdentity bool) (*managedEntry, error) {
	plan := *config.Listener
	if !l.ports[plan.Port] {
		return nil, errors.New("managed listener port is not allowed on this relay")
	}
	if !enrollment.ValidRoute(plan.Route) || plan.Route == config.Route {
		return nil, errors.New("managed listener requires a different route ID")
	}
	if plan.ForwardTo != "" {
		if config.Address == "" || !validPolicyUpstream(plan.ForwardTo) || plan.Identity.ID == "" ||
			plan.Identity.URL != "" || plan.Identity.Token != "" || plan.Identity.Gateway != "" || plan.Identity.ServerName != "" {
			return nil, errors.New("invalid transit listener policy")
		}
		socket, err := net.Listen("tcp", ":"+strconv.Itoa(int(plan.Port)))
		if err != nil {
			return nil, fmt.Errorf("open transit listener: %w", err)
		}
		return &managedEntry{plan: plan, socket: socket}, nil
	}
	endpoint, err := url.Parse(plan.Identity.URL)
	if err != nil || endpoint.Scheme != "https" || endpoint.Hostname() != plan.Identity.ServerName || endpoint.User != nil {
		return nil, errors.New("invalid listener enrollment endpoint")
	}
	address := ":" + strconv.Itoa(int(plan.Port))
	socket, err := net.Listen("tcp", address)
	if err != nil {
		return nil, fmt.Errorf("open managed listener on %s: %w", address, err)
	}
	if enrollIdentity {
		err = prepareRelayIdentity(ctx, plan.Route, plan.Identity, dir, httpsCA)
		if err != nil {
			socket.Close()
			return nil, err
		}
	}
	path, err := preparedRelayPath(ctx, plan.Route, plan.Identity, dir, httpsCA)
	if err != nil {
		socket.Close()
		return nil, err
	}
	return &managedEntry{plan: plan, socket: socket, path: path}, nil
}

func (l *relayListeners) activate(entry *managedEntry) {
	l.close()
	l.current = entry
	var forward func(net.Conn)
	if entry.plan.ForwardTo == "" {
		upstream := new(atomic.Pointer[string])
		upstream.Store(&entry.path.upstream)
		relay := tcpRelay{route: entry.plan.Route, upstream: upstream, tls: entry.path.tls}
		forward = relay.forward
	} else {
		forward = func(front net.Conn) { forwardTransit(front, entry.plan.ForwardTo) }
	}
	go func() {
		if err := serveRelay(entry.socket, l.slots, forward); err != nil && !errors.Is(err, net.ErrClosed) {
			log.Printf("managed relay listener on %d: %v", entry.plan.Port, err)
		}
	}()
}

func (l *relayListeners) close() {
	if l.current != nil {
		l.current.close()
		l.current = nil
	}
}

func (e *managedEntry) close() {
	e.socket.Close()
	if e.path != nil {
		e.path.cancel()
	}
}

func forwardTransit(front net.Conn, target string) {
	upstream, err := net.DialTimeout("tcp", target, connectTimeout)
	if err != nil {
		return
	}
	defer upstream.Close()
	done := make(chan struct{})
	go func() {
		defer close(done)
		copyStream(upstream, front)
	}()
	copyStream(front, upstream)
	<-done
}
