package exit

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"

	"naive-proxy-stack/internal/nodepolicy"
)

// Adapter reconciles the complete set of allowed logins and their passwords.
type Adapter interface {
	Apply(context.Context, map[string]string) error
}

type Protocol struct {
	Name    string
	Adapter Adapter
}

// Apply visits every protocol even if one engine is temporarily unavailable.
func Apply(ctx context.Context, policy nodepolicy.Snapshot, protocols []Protocol) error {
	return ApplyRoute(ctx, policy, "direct", protocols)
}

// ApplyRoute reconciles the engines dedicated to one ingress route.
func ApplyRoute(ctx context.Context, policy nodepolicy.Snapshot, route string, protocols []Protocol) error {
	if route == "" {
		return errors.New("an ingress route is required")
	}
	if len(protocols) == 0 {
		return nil
	}
	users, err := routeUsers(policy.Registry, route)
	if err != nil {
		return err
	}
	var failures []error
	for _, protocol := range protocols {
		err = protocol.Adapter.Apply(ctx, users)
		if err != nil {
			failures = append(failures, fmt.Errorf("%s: %w", protocol.Name, err))
		}
	}
	return errors.Join(failures...)
}

func routeUsers(registry, route string) (map[string]string, error) {
	users := make(map[string]string)
	passwords := make(map[string]bool)
	for _, row := range strings.Split(strings.TrimSpace(registry), "\n") {
		if row == "" {
			continue
		}
		fields := strings.Split(row, ":")
		switch len(fields) {
		case 3:
		case 5, 6, 7:
			if fields[3] != "enabled" && fields[3] != "disabled" {
				return nil, errors.New("invalid registry state")
			}
			if fields[3] != "enabled" {
				continue
			}
		default:
			return nil, errors.New("invalid registry record")
		}
		if len(fields) == 7 && fields[6] != "" && !slices.Contains(strings.Split(fields[6], ","), route) {
			continue
		}
		login, password := fields[1], fields[2]
		if login == "" || password == "" || users[login] != "" || passwords[password] {
			return nil, errors.New("empty or duplicate registry credentials")
		}
		users[login] = password
		passwords[password] = true
	}
	return users, nil
}
