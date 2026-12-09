package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"

	"naive-proxy-stack/internal/nodepolicy"
)

var exitID = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type exitPolicies struct {
	mu         sync.Mutex
	dir        string
	registry   string
	publicHost string
	key        ed25519.PrivateKey
}

type registeredExit struct {
	TokenHash    string
	Logins       []string
	Applied      uint64
	Published    uint64
	RelayPort    uint16
	RelayVersion uint64
	RelayControl string
}

func configureExitPolicies(root, keyPath, publicHost string) (*exitPolicies, error) {
	if keyPath == "" {
		return nil, nil
	}
	raw, err := os.ReadFile(keyPath)
	if err != nil {
		return nil, err
	}
	key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
	if err != nil || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid exit policy signing key")
	}
	dir := filepath.Join(root, ".state", "exit-policy")
	err = os.MkdirAll(dir, 0700)
	if err != nil {
		return nil, err
	}
	return &exitPolicies{dir: dir, publicHost: publicHost, registry: filepath.Join(root, ".state", "users"), key: key}, nil
}

func (p *exitPolicies) register(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !exitID.MatchString(id) {
		http.Error(w, "Invalid exit ID.", http.StatusBadRequest)
		return
	}
	var request struct {
		Users []string `json:"users"`
	}
	decoder := json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192))
	err := decoder.Decode(&request)
	if err != nil || decoder.Decode(new(any)) != io.EOF || len(request.Users) == 0 {
		http.Error(w, "Select users for this exit.", http.StatusBadRequest)
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	path := p.registration(id)
	_, err = os.Stat(path)
	if !errors.Is(err, os.ErrNotExist) {
		http.Error(w, "Exit already registered or registry unavailable.", http.StatusConflict)
		return
	}
	rows, err := os.ReadFile(p.registry)
	if err != nil {
		http.Error(w, "Registry unavailable.", http.StatusServiceUnavailable)
		return
	}
	logins := usernamesForExit(string(rows), request.Users)
	if len(logins) != len(request.Users) {
		http.Error(w, "Unknown or duplicate user.", http.StatusBadRequest)
		return
	}
	random := make([]byte, 32)
	_, err = rand.Read(random)
	if err != nil {
		http.Error(w, "Could not create an exit token.", http.StatusInternalServerError)
		return
	}
	token := hex.EncodeToString(random)
	data, err := json.Marshal(registeredExit{TokenHash: hashExitToken(token), Logins: logins})
	if err != nil || nodepolicy.WritePrivate(path, data) != nil {
		http.Error(w, "Could not register the exit.", http.StatusInternalServerError)
		return
	}
	public := p.key.Public().(ed25519.PublicKey)
	policyURL := ""
	if p.publicHost != "" {
		policyURL = "https://" + p.publicHost + "/exit-policy/" + id
	}
	writeJSON(w, http.StatusCreated, struct {
		ID        string `json:"id"`
		Token     string `json:"token"`
		PublicKey string `json:"publicKey"`
		PolicyURL string `json:"policyURL,omitempty"`
	}{id, token, hex.EncodeToString(public), policyURL})
}

type exitStatus struct {
	ID        string `json:"id"`
	Applied   uint64 `json:"applied"`
	Published uint64 `json:"published"`
	RelayPort uint16 `json:"relayPort,omitempty"`
}

func (p *exitPolicies) list(w http.ResponseWriter, _ *http.Request) {
	p.mu.Lock()
	defer p.mu.Unlock()
	files, err := os.ReadDir(p.dir)
	if err != nil {
		http.Error(w, "Exit registry unavailable.", http.StatusServiceUnavailable)
		return
	}
	exits := []exitStatus{}
	for _, file := range files {
		id, matches := strings.CutSuffix(file.Name(), ".registration")
		if !matches || !exitID.MatchString(id) {
			continue
		}
		record, err := p.load(id)
		if err != nil {
			http.Error(w, "Exit registry unavailable.", http.StatusServiceUnavailable)
			return
		}
		status := exitStatus{ID: id, Applied: record.Applied, Published: record.Published}
		if record.RelayVersion > 0 && record.Applied >= record.RelayVersion {
			status.RelayPort = record.RelayPort
		}
		exits = append(exits, status)
	}
	writeJSON(w, http.StatusOK, exits)
}

func (p *exitPolicies) status(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if !exitID.MatchString(id) {
		http.NotFound(w, r)
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := p.load(id)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	writeJSON(w, http.StatusOK, struct {
		Applied uint64 `json:"applied"`
	}{record.Applied})
}

func (p *exitPolicies) serve(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	auth := r.Header.Values("Authorization")
	if !exitID.MatchString(id) || len(auth) != 1 || !strings.HasPrefix(auth[0], "Bearer ") {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}

	p.mu.Lock()
	defer p.mu.Unlock()
	record, err := p.load(id)
	presented := hashExitToken(strings.TrimPrefix(auth[0], "Bearer "))
	if err != nil || subtle.ConstantTimeCompare([]byte(record.TokenHash), []byte(presented)) != 1 {
		http.Error(w, "Forbidden.", http.StatusForbidden)
		return
	}
	rows, err := os.ReadFile(p.registry)
	if err != nil {
		http.Error(w, "Registry unavailable.", http.StatusServiceUnavailable)
		return
	}
	routes, err := readExitRoutes(p.registry)
	if err != nil {
		http.Error(w, "Exit routing unavailable.", http.StatusServiceUnavailable)
		return
	}
	port, _ := strconv.ParseUint(r.Header.Get("X-Relay-Gateway-Port"), 10, 16)
	portChanged := record.RelayPort != uint16(port)
	if port != 0 && record.RelayControl == "" {
		var secret [32]byte
		_, err = rand.Read(secret[:])
		if err != nil {
			http.Error(w, "Could not provision relay control.", http.StatusServiceUnavailable)
			return
		}
		record.RelayControl = hex.EncodeToString(secret[:])
	}
	route := routes[id]
	registry := string(rows)
	if route.ID == "" {
		registry = filterExitRegistry(registry, record.Logins)
	}
	snapshot := nodepolicy.Snapshot{Node: id, Registry: route.project(registry, port != 0)}
	if port != 0 {
		snapshot.RelayControl = record.RelayControl
		snapshot.RelayRoutes = route.Relays
	}
	signed, version, err := nodepolicy.UpdateSnapshot(filepath.Join(p.dir, id+".policy"), snapshot, p.key)
	if err != nil {
		http.Error(w, "Could not publish exit policy.", http.StatusServiceUnavailable)
		return
	}
	ack, err := strconv.ParseUint(r.Header.Get("X-Applied-Policy"), 10, 64)
	changed := record.Published != version || portChanged
	record.Published = version
	record.RelayPort = uint16(port)
	if portChanged {
		record.RelayVersion = version
	}
	if err == nil && ack <= version && ack > record.Applied {
		record.Applied = ack
		changed = true
	}
	if changed {
		data, err := json.Marshal(record)
		if err != nil || nodepolicy.WritePrivate(p.registration(id), data) != nil {
			http.Error(w, "Could not save exit acknowledgement.", http.StatusServiceUnavailable)
			return
		}
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(signed)
}

func (p *exitPolicies) registration(id string) string {
	return filepath.Join(p.dir, id+".registration")
}

func (p *exitPolicies) load(id string) (registeredExit, error) {
	var record registeredExit
	data, err := os.ReadFile(p.registration(id))
	if err != nil {
		return record, err
	}
	err = json.Unmarshal(data, &record)
	return record, err
}

func usernamesForExit(registry string, names []string) []string {
	var logins []string
	for _, row := range strings.Split(registry, "\n") {
		fields := strings.Split(row, ":")
		if len(fields) >= 3 && slices.Contains(names, fields[0]) {
			logins = append(logins, fields[1])
		}
	}
	return logins
}

func filterExitRegistry(registry string, logins []string) string {
	var rows []string
	for _, row := range strings.Split(registry, "\n") {
		fields := strings.Split(row, ":")
		if len(fields) >= 3 && slices.Contains(logins, fields[1]) {
			rows = append(rows, row+"\n")
		}
	}
	return strings.Join(rows, "")
}

func hashExitToken(token string) string {
	digest := sha256.Sum256([]byte(token))
	return hex.EncodeToString(digest[:])
}
