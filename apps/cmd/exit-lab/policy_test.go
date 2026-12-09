package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSharedRegistryDisablesOnlyOneAccount(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "exit")
	err := prepare(dir)
	if err != nil {
		t.Fatal(err)
	}
	registry := filepath.Join(dir, ".state", "users")
	data, err := os.ReadFile(registry)
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(data), "\n")
	first := strings.Split(lines[0], ":")
	second := strings.Split(lines[1], ":")
	accounts := []labAccount{{first[0], first[1], first[2]}, {second[0], second[1], second[2]}}
	lines[0] = strings.Replace(lines[0], ":enabled:", ":disabled:", 1)
	err = os.WriteFile(registry, []byte(strings.Join(lines, "\n")), 0600)
	if err != nil {
		t.Fatal(err)
	}
	err = syncPolicy(dir, accounts)
	if err != nil {
		t.Fatal(err)
	}
	for i, account := range accounts {
		data, err := os.ReadFile(filepath.Join(dir, "policy", account.Login+".json"))
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), "invert") != (i == 0) {
			t.Fatalf("wrong policy for %s", account.Name)
		}
	}
}
