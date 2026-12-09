package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"unicode"

	"naive-proxy-stack/internal/enrollment"
)

var topologyNodeID = regexp.MustCompile(`^(exit:[a-z][a-z0-9-]{0,62}|relay:[0-9.]+:[0-9]{1,5})$`)
var exitHostname = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]*[a-z0-9]$`)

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
		ExitID string   `json:"exitId"`
		Host   string   `json:"host"`
	}
	body := http.MaxBytesReader(w, r.Body, 4096)
	decoder := json.NewDecoder(body)
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF {
		http.Error(w, "Invalid route data.", http.StatusBadRequest)
		return
	}

	label := strings.TrimSpace(input.Label)
	validAction := input.Action == "exit" || input.Action == "create" || input.Action == "edit" || input.Action == "rename"
	validLabel := label != "" && len(label) <= 192 && strings.IndexFunc(label, unicode.IsControl) == -1
	if !validAction || !validLabel || !routeID.MatchString(input.ID) || len(input.Hops) > 8 {
		http.Error(w, "Invalid route action, ID, name or hop count.", http.StatusBadRequest)
		return
	}

	if input.Action == "exit" {
		host := strings.ToLower(strings.TrimSpace(input.Host))
		if p.exits == nil || !exitID.MatchString(input.ExitID) || input.ExitID == "local" ||
			len(input.Hops) != 0 || !validExitHostname(host) {
			http.Error(w, "Choose a registered exit and enter its DNS hostname.", http.StatusBadRequest)
			return
		}
		record, err := p.exits.load(input.ExitID)
		if err != nil || len(record.Logins) == 0 {
			http.Error(w, "Register the exit and grant access first.", http.StatusConflict)
			return
		}
		p.writeRoute(w, []string{"route", "exit", input.ID, label, input.ExitID, host, strings.Join(record.Logins, ",")})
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
	p.writeRoute(w, args)
}

func (p *panel) renameNode(w http.ResponseWriter, r *http.Request) {
	var input struct {
		ID    string `json:"id"`
		Label string `json:"label"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096))
	err := decoder.Decode(&input)
	label := strings.TrimSpace(input.Label)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !topologyNodeID.MatchString(input.ID) ||
		label == "" || len(label) > 192 || strings.IndexFunc(label, unicode.IsControl) != -1 {
		http.Error(w, "Enter a valid node name.", http.StatusBadRequest)
		return
	}
	p.writeRoute(w, []string{"route", "node-label", input.ID, label})
}

func (p *panel) writeRoute(w http.ResponseWriter, args []string) {
	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := p.ctlCommand(ctx, args...)
	_, err := cmd.Output()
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

func validExitHostname(host string) bool {
	if len(host) > 253 || !strings.Contains(host, ".") || !exitHostname.MatchString(host) {
		return false
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

// A managed exit's listener enforces direct access locally. The master
// translates the selected route grant to that local capability.
func exitRouteRegistry(path, node, registry string) (string, error) {
	file, err := os.ReadFile(filepath.Join(filepath.Dir(path), "routes.conf"))
	if errors.Is(err, os.ErrNotExist) {
		file, err = os.ReadFile(filepath.Join(filepath.Dir(filepath.Dir(path)), "routes.conf"))
	}
	if errors.Is(err, os.ErrNotExist) {
		return registry, nil
	}
	if err != nil {
		return "", err
	}

	for _, line := range strings.Split(string(file), "\n") {
		entry := strings.Fields(line)
		if len(entry) != 6 || entry[0] != "#" || entry[1] != "exit-route" || entry[3] != node {
			continue
		}
		allowed := "," + entry[5] + ","
		route := "," + entry[2] + ","
		var selected strings.Builder
		for _, row := range strings.Split(registry, "\n") {
			fields := strings.Split(row, ":")
			if len(fields) < 3 || !strings.Contains(allowed, ","+fields[1]+",") {
				continue
			}
			if len(fields) == 7 {
				if !strings.Contains(","+fields[6]+",", route) {
					continue
				}
				fields[6] = "direct"
			}
			selected.WriteString(strings.Join(fields, ":") + "\n")
		}
		return selected.String(), nil
	}
	return registry, nil
}
