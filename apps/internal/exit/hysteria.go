package exit

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"net/http"
	"sync/atomic"
)

// Hysteria is the HTTP auth endpoint for an official Hysteria server.
type Hysteria struct {
	users atomic.Pointer[map[[sha256.Size]byte]string]
}

func (h *Hysteria) Apply(_ context.Context, users map[string]string) error {
	byPassword := make(map[[sha256.Size]byte]string, len(users))
	for login, password := range users {
		digest := sha256.Sum256([]byte(password))
		byPassword[digest] = login
	}
	h.users.Store(&byPassword)
	return nil
}

func (h *Hysteria) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost || r.URL.Path != "/auth" {
		http.NotFound(w, r)
		return
	}
	var request struct {
		Auth string `json:"auth"`
	}
	body := http.MaxBytesReader(w, r.Body, 4096)
	err := json.NewDecoder(body).Decode(&request)
	if err != nil {
		http.Error(w, "invalid auth request", http.StatusBadRequest)
		return
	}

	var login string
	users := h.users.Load()
	if users != nil && request.Auth != "" {
		digest := sha256.Sum256([]byte(request.Auth))
		login = (*users)[digest]
	}
	response := struct {
		OK bool   `json:"ok"`
		ID string `json:"id"`
	}{OK: login != "", ID: login}
	w.Header().Set("Content-Type", "application/json")
	err = json.NewEncoder(w).Encode(response)
	if err != nil {
		// A disconnected caller has already lost this authentication request.
		return
	}
}
