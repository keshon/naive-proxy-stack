package nodepolicy

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
)

// Source exchanges the applied version for the next signed state.
type Source struct {
	URL           *url.URL
	Token         string
	Dir           string
	Node          string
	Key           ed25519.PublicKey
	RelayPort     uint16
	RelayRoute    string
	ListenerPorts string
	MultiListener bool
}

func (s Source) Fetch(ctx context.Context, client *http.Client, applied uint64) (Snapshot, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL.String(), nil)
	if err != nil {
		return Snapshot{}, errors.New("invalid policy request")
	}
	request.Header.Set("Authorization", "Bearer "+s.Token)
	request.Header.Set("X-Applied-Policy", fmt.Sprint(applied))
	if s.ListenerPorts != "" {
		request.Header.Set("X-Relay-Listen-Ports", s.ListenerPorts)
	}
	if s.MultiListener {
		request.Header.Set("X-Relay-Multi-Listener", "1")
	}
	if s.RelayPort != 0 {
		request.Header.Set("X-Relay-Gateway-Port", fmt.Sprint(s.RelayPort))
	}
	response, err := client.Do(request)
	if err != nil {
		return Snapshot{}, errors.New("policy master unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return Snapshot{}, fmt.Errorf("policy master returned HTTP %d", response.StatusCode)
	}

	signed, err := io.ReadAll(io.LimitReader(response.Body, MaxSnapshot+1))
	if err != nil {
		return Snapshot{}, err
	}
	snapshot, err := verify(signed, s.Node, s.Key)
	if err != nil {
		return Snapshot{}, err
	}
	if s.RelayRoute == "" && snapshot.Relay != nil {
		return Snapshot{}, errors.New("received relay configuration on an exit policy channel")
	}
	if s.RelayRoute != "" && (snapshot.Relay == nil || snapshot.Relay.Route != s.RelayRoute ||
		snapshot.Registry != "" || snapshot.RelayControl != "" || len(snapshot.RelayRoutes) != 0) {
		return Snapshot{}, errors.New("policy does not belong to this relay route")
	}
	return Apply(s.Dir, s.Node, s.Key, signed)
}
