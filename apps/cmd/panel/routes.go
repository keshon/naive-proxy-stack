package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"unicode"

	"naive-proxy-stack/internal/enrollment"
)

var routeID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)

func (p *panel) setUserRoutes(w http.ResponseWriter, r *http.Request) {
	var input struct {
		All bool     `json:"all"`
		IDs []string `json:"ids"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF || input.All == (len(input.IDs) > 0) {
		http.Error(w, "Choose all routes or select at least one route.", http.StatusBadRequest)
		return
	}
	for _, id := range input.IDs {
		if !routeID.MatchString(id) {
			http.Error(w, "Invalid route ID.", http.StatusBadRequest)
			return
		}
	}

	if input.All {
		input.IDs = []string{"--all"}
	}
	p.change(w, r, "routes", r.PathValue("name"), input.IDs...)
}

func (p *panel) saveRoute(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Action string   `json:"action"`
		ID     string   `json:"id"`
		Label  string   `json:"label"`
		Hops   []string `json:"hops"`
	}
	body := http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(body)
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid route data.", http.StatusBadRequest)
		return
	}

	label := strings.TrimSpace(input.Label)
	validAction := input.Action == "create" || input.Action == "edit" || input.Action == "rename"
	validLabel := label != "" && len(label) <= 192 && strings.IndexFunc(label, unicode.IsControl) == -1
	if !validAction || !validLabel || !routeID.MatchString(input.ID) || len(input.Hops) > 8 {
		http.Error(w, "Invalid route action, ID, name or hop count.", http.StatusBadRequest)
		return
	}

	// Let ctl complete publication or recovery even if the browser disconnects.
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()

	verify := p.enrollment != nil && input.Action == "create"
	if p.enrollment != nil && input.Action == "edit" {
		_, lookupErr := p.enrollment.store.Lookup(enrollment.Address(input.ID))
		if lookupErr != nil && !errors.Is(lookupErr, os.ErrNotExist) {
			http.Error(w, "Unable to check the enrolled relay.", http.StatusServiceUnavailable)
			return
		}
		verify = lookupErr == nil
	}
	if verify {
		if len(input.Hops) == 0 {
			http.Error(w, "Enter a relay address.", http.StatusBadRequest)
			return
		}
		err = p.enrollment.verify(ctx, input.ID, input.Hops[0])
		if err != nil {
			http.Error(w, err.Error(), http.StatusConflict)
			return
		}
	}
	args := append([]string{"route", input.Action, input.ID, label}, input.Hops...)
	cmd := p.ctlCommand(ctx, args...)
	_, err = cmd.Output()
	if err == nil {
		w.WriteHeader(http.StatusNoContent)
		return
	}

	var exit *exec.ExitError
	if errors.As(err, &exit) {
		message := strings.TrimSpace(string(exit.Stderr))
		if strings.HasPrefix(message, "Error: ") {
			http.Error(w, strings.TrimPrefix(message, "Error: "), http.StatusConflict)
			return
		}
	}
	http.Error(w, "Unable to save the route. Refresh Setup before retrying.", http.StatusServiceUnavailable)
}
