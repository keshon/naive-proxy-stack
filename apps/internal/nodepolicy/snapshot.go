// Package nodepolicy authenticates and installs a node's local access registry.
package nodepolicy

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const MaxSnapshot = 4 << 20

var nodeName = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

type Snapshot struct {
	Node     string `json:"node"`
	Version  uint64 `json:"version"`
	Registry string `json:"registry"`
}

type signedSnapshot struct {
	Payload   json.RawMessage `json:"payload"`
	Signature []byte          `json:"signature"`
}

// Update requires the caller to serialize publication for a node.
func Update(path, node string, registry []byte, key ed25519.PrivateKey) ([]byte, uint64, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, 0, errors.New("invalid policy signing key")
	}
	candidate, err := Sign(node, 1, registry, key)
	if err != nil {
		return nil, 0, err
	}
	public := key.Public().(ed25519.PublicKey)
	next, err := verify(candidate, node, public)
	if err != nil {
		return nil, 0, err
	}

	previous, err := os.ReadFile(path)
	if err == nil {
		current, err := verify(previous, node, public)
		if err != nil {
			return nil, 0, err
		}
		if current.Registry == next.Registry {
			return previous, current.Version, nil
		}
		if current.Version == ^uint64(0) {
			return nil, 0, errors.New("policy version exhausted")
		}
		next.Version = current.Version + 1
		candidate, err = Sign(node, next.Version, registry, key)
		if err != nil {
			return nil, 0, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, 0, err
	}
	err = WritePrivate(path, candidate)
	if err != nil {
		return nil, 0, err
	}
	return candidate, next.Version, nil
}

func Sign(node string, version uint64, registry []byte, key ed25519.PrivateKey) ([]byte, error) {
	if !nodeName.MatchString(node) || version == 0 || len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid policy node, version, registry or signing key")
	}
	if len(registry) > MaxSnapshot/2 {
		return nil, errors.New("registry exceeds policy size limit")
	}
	// Subscription tokens grant feed access and belong only on the master.
	lines := strings.Split(string(registry), "\n")
	for i, line := range lines {
		fields := strings.Split(line, ":")
		if len(fields) >= 6 {
			fields[5] = ""
			lines[i] = strings.Join(fields, ":")
		}
	}
	snapshot := Snapshot{Node: node, Version: version, Registry: strings.Join(lines, "\n")}
	payload, err := json.Marshal(snapshot)
	if err != nil {
		return nil, err
	}
	return json.Marshal(signedSnapshot{Payload: payload, Signature: ed25519.Sign(key, signedBytes(payload))})
}

func verify(data []byte, node string, key ed25519.PublicKey) (Snapshot, error) {
	var snapshot Snapshot
	var signed signedSnapshot
	if len(data) > MaxSnapshot || len(key) != ed25519.PublicKeySize {
		return snapshot, errors.New("invalid policy size or public key")
	}
	err := json.Unmarshal(data, &signed)
	if err != nil {
		return snapshot, err
	}
	if !ed25519.Verify(key, signedBytes(signed.Payload), signed.Signature) {
		return snapshot, errors.New("invalid policy signature")
	}
	err = json.Unmarshal(signed.Payload, &snapshot)
	if err != nil || snapshot.Node != node || snapshot.Version == 0 {
		return Snapshot{}, errors.New("invalid policy snapshot or node")
	}
	return snapshot, nil
}

func signedBytes(payload []byte) []byte {
	return append([]byte("naive-proxy node policy v1\x00"), payload...)
}

// Restore finishes a previously interrupted apply before contacting the master.
func Restore(dir, node string, key ed25519.PublicKey) (Snapshot, error) {
	data, err := os.ReadFile(filepath.Join(dir, "node-policy.json"))
	if errors.Is(err, os.ErrNotExist) {
		return Snapshot{}, nil
	}
	if err != nil {
		return Snapshot{}, err
	}
	return Apply(dir, node, key, data)
}

// Apply uses the signed snapshot as the high-water mark. After a partial write,
// retrying the same version finishes installing the registry.
func Apply(dir, node string, key ed25519.PublicKey, data []byte) (Snapshot, error) {
	next, err := verify(data, node, key)
	if err != nil {
		return Snapshot{}, err
	}
	savedPath := filepath.Join(dir, "node-policy.json")
	saved, err := os.ReadFile(savedPath)
	switch {
	case err == nil:
		current, err := verify(saved, node, key)
		if err != nil {
			return Snapshot{}, fmt.Errorf("verify saved policy: %w", err)
		}
		if next.Version < current.Version {
			return Snapshot{}, errors.New("policy version moved backwards")
		}
		if next.Version == current.Version && next.Registry != current.Registry {
			return Snapshot{}, errors.New("conflicting payload for policy version")
		}
	case !errors.Is(err, os.ErrNotExist):
		return Snapshot{}, err
	}
	if !bytes.Equal(saved, data) {
		err = WritePrivate(savedPath, data)
		if err != nil {
			return Snapshot{}, err
		}
	}
	path := filepath.Join(dir, "users")
	current, err := os.ReadFile(path)
	if err == nil && bytes.Equal(current, []byte(next.Registry)) {
		return next, nil
	}
	err = WritePrivate(path, []byte(next.Registry))
	if err != nil {
		return Snapshot{}, err
	}
	return next, nil
}

func WritePrivate(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".node-policy-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(data)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(file.Name(), path)
}
