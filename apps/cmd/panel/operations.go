package main

import (
	"net/http"
	"regexp"
	"sync"
	"time"
)

var operationID = regexp.MustCompile("^[a-f0-9-]{36}$")

type operation struct {
	Done     bool   `json:"done"`
	Error    string `json:"error,omitempty"`
	finished time.Time
}

type operationKey struct {
	session string
	id      string
}

type changes struct {
	mu      sync.Mutex
	byID    map[operationKey]operation
	running bool
}

func (p *panel) startOperation(w http.ResponseWriter, r *http.Request, id string, args []string) {
	if !operationID.MatchString(id) {
		http.Error(w, "Invalid operation ID.", http.StatusBadRequest)
		return
	}
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		http.Error(w, "Sign in to manage users.", http.StatusUnauthorized)
		return
	}
	key := operationKey{session: cookie.Value, id: id}

	p.changes.mu.Lock()
	if _, exists := p.changes.byID[key]; exists {
		p.changes.mu.Unlock()
		w.WriteHeader(http.StatusAccepted)
		return
	}
	if p.changes.running {
		p.changes.mu.Unlock()
		http.Error(w, "Another user change is running.", http.StatusConflict)
		return
	}
	if p.changes.byID == nil {
		p.changes.byID = make(map[operationKey]operation)
	}
	expired := time.Now().Add(-15 * time.Minute)
	for oldKey, result := range p.changes.byID {
		if result.Done && result.finished.Before(expired) {
			delete(p.changes.byID, oldKey)
		}
	}
	p.changes.byID[key] = operation{}
	p.changes.running = true
	p.changes.mu.Unlock()

	w.WriteHeader(http.StatusAccepted)
	go p.finishOperation(key, args)
}

func (p *panel) finishOperation(key operationKey, args []string) {
	_, err := p.command(args...)
	result := operation{Done: true, finished: time.Now()}
	if err != nil {
		result.Error = err.Error()
	}
	p.changes.mu.Lock()
	p.changes.byID[key] = result
	p.changes.running = false
	p.changes.mu.Unlock()
}

func (p *panel) operation(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie(sessionCookie)
	if err != nil {
		http.Error(w, "Sign in to manage users.", http.StatusUnauthorized)
		return
	}
	key := operationKey{session: cookie.Value, id: r.PathValue("id")}
	p.changes.mu.Lock()
	result, exists := p.changes.byID[key]
	p.changes.mu.Unlock()
	if !exists {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, result)
}
