// Package enrollment binds a relay key to a stable route through a single-use invitation.
package enrollment

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var routePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}$`)
var tokenPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)

func ValidRoute(route string) bool {
	return route != "direct" && route != "routes" && routePattern.MatchString(route)
}

type Store string

type Invitation struct {
	Route   string    `json:"route"`
	Expires time.Time `json:"expires"`
}

type Peer struct {
	Route string `json:"route"`
	Key   string `json:"key"`
}

func (s Store) Invite(route string, now time.Time) (string, error) {
	if !ValidRoute(route) {
		return "", errors.New("invalid relay route")
	}
	_, err := os.Stat(s.peerPath(Address(route)))
	if err == nil {
		return "", errors.New("route already has an enrolled key")
	}
	if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	secret := make([]byte, 32)
	_, err = rand.Read(secret)
	if err != nil {
		return "", err
	}
	token := hex.EncodeToString(secret)
	err = publish(s.tokenPath(token), Invitation{Route: route, Expires: now.Add(10 * time.Minute)})
	if err != nil {
		return "", err
	}
	return token, nil
}

func (s Store) Claim(token string, now time.Time) (Invitation, error) {
	var invite Invitation
	if !tokenPattern.MatchString(token) {
		return invite, errors.New("invalid invitation")
	}
	file := s.tokenPath(token)
	data, err := os.ReadFile(file)
	if err != nil {
		return invite, err
	}
	err = json.Unmarshal(data, &invite)
	if err != nil || !ValidRoute(invite.Route) || !now.Before(invite.Expires) {
		return Invitation{}, errors.New("invalid or expired invitation")
	}
	// Only one request can remove this invitation. A failed issuance needs a fresh token.
	err = os.Remove(file)
	if err != nil {
		return Invitation{}, err
	}
	return invite, nil
}

func (s Store) Register(route string, publicKey []byte) error {
	if !ValidRoute(route) {
		return errors.New("invalid relay route")
	}
	return publish(s.peerPath(Address(route)), Peer{Route: route, Key: digest(publicKey)})
}

func (s Store) Lookup(address netip.Addr) (Peer, error) {
	var peer Peer
	if !address.Is6() || address.Is4In6() {
		return peer, errors.New("invalid enrolled peer address")
	}
	data, err := os.ReadFile(s.peerPath(address))
	if err != nil {
		return peer, err
	}
	err = json.Unmarshal(data, &peer)
	if err != nil || !ValidRoute(peer.Route) || Address(peer.Route) != address || !tokenPattern.MatchString(peer.Key) {
		return Peer{}, errors.New("invalid enrolled peer")
	}
	return peer, nil
}

func (s Store) Peers() ([]Peer, error) {
	entries, err := os.ReadDir(filepath.Join(string(s), "peers"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}

	var peers []Peer
	for _, entry := range entries {
		name, ok := strings.CutSuffix(entry.Name(), ".json")
		if !ok {
			continue
		}
		raw, err := hex.DecodeString(name)
		if err != nil || len(raw) != 16 {
			return nil, errors.New("invalid enrolled peer filename")
		}
		peer, err := s.Lookup(netip.AddrFrom16([16]byte(raw)))
		if err != nil {
			return nil, err
		}
		peers = append(peers, peer)
	}
	return peers, nil
}

func (s Store) Check(route string, publicKey []byte) bool {
	if !ValidRoute(route) {
		return false
	}
	peer, err := s.Lookup(Address(route))
	return err == nil && peer.Route == route && peer.Key == digest(publicKey)
}

func Address(route string) netip.Addr {
	sum := sha256.Sum256([]byte("naive-route:" + route))
	var address [16]byte
	copy(address[:], sum[:])
	address[0] = 0xfd
	return netip.AddrFrom16(address)
}

func (s Store) tokenPath(token string) string {
	return filepath.Join(string(s), "tokens", digest([]byte(token))+".json")
}

func (s Store) peerPath(address netip.Addr) string {
	key := address.As16()
	return filepath.Join(string(s), "peers", hex.EncodeToString(key[:])+".json")
}

func digest(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func publish(path string, value any) error {
	dir := filepath.Dir(path)
	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		return err
	}
	file, err := os.CreateTemp(dir, ".publish-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(value)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(file.Name(), path)
}
