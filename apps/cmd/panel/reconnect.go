package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"sync"
	"time"
)

type reconnectPath struct {
	ID     string   `json:"id"`
	Label  string   `json:"label,omitempty"`
	Before []string `json:"before"`
	After  []string `json:"after"`
	Hops   []string `json:"hops"`
}

func (t stackTopology) reconnectPaths(hop, exitID, host string) ([]reconnectPath, error) {
	var paths []reconnectPath
	for _, route := range t.Routes {
		index := slices.Index(route.Hops, hop)
		if index == -1 {
			continue
		}
		if route.ExitID == exitID {
			return nil, errors.New("a path through this relay already uses the selected exit")
		}
		source := route.Host
		if source == "" {
			source = t.Exit
		}
		hops := route.Hops[:index+1]
		paths = append(paths, reconnectPath{
			ID: route.ID, Label: t.Labels[route.ID], Hops: hops,
			Before: append(slices.Clone(route.Hops), source+":443"),
			After:  append(slices.Clone(hops), host+":443"),
		})
	}
	if len(paths) == 0 {
		return nil, errors.New("no configured routes use this relay")
	}
	return paths, nil
}

func (p *panel) reconnectRelay(w http.ResponseWriter, r *http.Request) {
	if p.enrollment == nil || p.exits == nil {
		http.NotFound(w, r)
		return
	}
	var input struct {
		Hop      string `json:"hop"`
		ExitID   string `json:"exitId"`
		Revision string `json:"revision"`
		Route    string `json:"route"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 2048))
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid reconnect request.", http.StatusBadRequest)
		return
	}
	endpoint, err := netip.ParseAddrPort(input.Hop)
	if err != nil || !endpoint.Addr().Is4() || endpoint.Port() == 0 {
		http.Error(w, "Choose a configured relay.", http.StatusBadRequest)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 8*time.Second)
	defer cancel()
	topology, err := p.readTopology(ctx)
	if err != nil {
		http.Error(w, "Unable to read the current topology.", http.StatusServiceUnavailable)
		return
	}
	action := r.PathValue("action")
	if action != "preview" && input.Revision != topology.Revision {
		http.Error(w, "Setup changed. Review the affected routes again.", http.StatusConflict)
		return
	}
	target, err := p.relayExit(input.ExitID)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}
	paths, err := topology.reconnectPaths(endpoint.String(), input.ExitID, target.host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusConflict)
		return
	}

	switch action {
	case "preview":
		ready := p.verifyReconnect(ctx, target, paths) == nil
		writeJSON(w, http.StatusOK, struct {
			Revision string          `json:"revision"`
			Host     string          `json:"host"`
			Gateway  string          `json:"gateway"`
			Routes   []reconnectPath `json:"routes"`
			Ready    bool            `json:"ready"`
		}{topology.Revision, target.host, net.JoinHostPort(target.host, strconv.Itoa(int(target.port))), paths, ready})
	case "invite":
		if !slices.ContainsFunc(paths, func(path reconnectPath) bool { return path.ID == input.Route }) {
			http.Error(w, "That route is outside this reconnect.", http.StatusBadRequest)
			return
		}
		var invitation struct {
			Token string `json:"token"`
		}
		err = target.control(ctx, http.MethodPost, "invite", input.Route, &invitation)
		if err != nil || !archiveDigest.MatchString(invitation.Token) {
			http.Error(w, "Could not issue an invitation. If the entry is already enrolled, continue to Apply.", http.StatusConflict)
			return
		}
		writeJSON(w, http.StatusOK, invitation)
	case "apply":
		err = p.verifyReconnect(ctx, target, paths)
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
		p.writeRoute(w, []string{"route", "reconnect", endpoint.String(), input.ExitID, topology.Revision})
	default:
		http.NotFound(w, r)
	}
}

func (p *panel) verifyReconnect(ctx context.Context, target relayExit, paths []reconnectPath) error {
	failures := make([]error, len(paths))
	var checks sync.WaitGroup
	for i, path := range paths {
		checks.Go(func() {
			err := p.verifyManagedEntry(ctx, target, path.ID, path.Hops[0])
			if err != nil {
				failures[i] = fmt.Errorf("%s: %w", path.ID, err)
			}
		})
	}
	checks.Wait()
	return errors.Join(failures...)
}
