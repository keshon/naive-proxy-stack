package exit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os/exec"
	"slices"
	"strings"
)

// Trojan owns the users of a dedicated Xray inbound. Its API must be private.
type Trojan struct {
	Binary  string
	Address string
	Tag     string
}

type xrayUser struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

func (t Trojan) Apply(ctx context.Context, users map[string]string) error {
	current, err := t.currentUsers(ctx)
	if err != nil {
		return err
	}

	for _, login := range slices.Sorted(maps.Keys(current)) {
		if current[login] == users[login] {
			continue
		}
		args := []string{"api", "rmu", "-server=" + t.Address, "-tag=" + t.Tag, "--", login}
		output, err := exec.CommandContext(ctx, t.Binary, args...).Output()
		if err != nil || !strings.Contains(string(output), "Removed 1 user(s) in total.") {
			return errors.New("removing user from xray inbound")
		}
		delete(current, login)
	}
	for _, login := range slices.Sorted(maps.Keys(users)) {
		if current[login] == users[login] {
			continue
		}
		err = t.add(ctx, xrayUser{Email: login, Password: users[login]})
		if err != nil {
			return err
		}
	}
	return nil
}

func (t Trojan) currentUsers(ctx context.Context) (map[string]string, error) {
	cmd := exec.CommandContext(ctx, t.Binary, "api", "inbounduser", "-server="+t.Address, "-tag="+t.Tag)
	output, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("listing xray inbound users: %w", err)
	}

	var response struct {
		Users []struct {
			Email   string `json:"email"`
			Account struct {
				Password string `json:"password"`
			} `json:"account"`
		} `json:"users"`
	}
	err = json.Unmarshal(output, &response)
	if err != nil {
		return nil, errors.New("decoding xray inbound users")
	}
	current := make(map[string]string, len(response.Users))
	for _, user := range response.Users {
		if user.Email == "" || user.Account.Password == "" {
			return nil, errors.New("unexpected xray inbound user")
		}
		current[user.Email] = user.Account.Password
	}
	return current, nil
}

func (t Trojan) add(ctx context.Context, user xrayUser) error {
	type settings struct {
		Clients []xrayUser `json:"clients"`
	}
	type inbound struct {
		Tag      string   `json:"tag"`
		Protocol string   `json:"protocol"`
		Port     int      `json:"port"`
		Settings settings `json:"settings"`
	}
	request := struct {
		Inbounds []inbound `json:"inbounds"`
	}{
		Inbounds: []inbound{{Tag: t.Tag, Protocol: "trojan", Port: 1, Settings: settings{Clients: []xrayUser{user}}}},
	}
	payload, err := json.Marshal(request)
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, t.Binary, "api", "adu", "-server="+t.Address, "stdin:")
	cmd.Stdin = bytes.NewReader(payload)
	output, err := cmd.Output()
	if err != nil || !strings.Contains(string(output), "Added 1 user(s) in total.") {
		return errors.New("adding user to xray inbound")
	}
	return nil
}
