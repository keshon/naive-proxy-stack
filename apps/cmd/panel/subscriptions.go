package main

import (
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"regexp"
	"strings"
	"time"
)

var subscriptionToken = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (p *panel) subscription(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	action := r.PathValue("action")
	if !username.MatchString(name) {
		http.Error(w, "Invalid username.", http.StatusBadRequest)
		return
	}

	var command string
	switch action {
	case "copy":
		command = "subscription"
	case "rotate":
		command = "subscription-rotate"
	case "revoke":
		command = "subscription-revoke"
	default:
		http.NotFound(w, r)
		return
	}

	output, err := p.command(command, name)
	if err != nil {
		writeError(w, err)
		return
	}
	if action == "revoke" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Link string `json:"link"`
	}{Link: strings.TrimSpace(output)})
}

func (p *panel) subscriptionFeed(w http.ResponseWriter, r *http.Request, slots chan struct{}) {
	token := r.PathValue("token")
	if !subscriptionToken.MatchString(token) {
		http.NotFound(w, r)
		return
	}
	select {
	case slots <- struct{}{}:
		defer func() { <-slots }()
	default:
		w.Header().Set("Retry-After", "1")
		http.Error(w, "Subscription service busy.", http.StatusServiceUnavailable)
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
	defer cancel()

	cmd := p.ctlCommand(ctx, "subscription-feed")
	cmd.Stdin = strings.NewReader(token + "\n")
	links, err := cmd.Output()
	if err != nil {
		http.NotFound(w, r)
		return
	}

	payload := base64.StdEncoding.EncodeToString(links)
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Referrer-Policy", "no-referrer")
	io.WriteString(w, payload)
}
