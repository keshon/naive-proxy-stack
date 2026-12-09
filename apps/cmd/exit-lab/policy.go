package main

import (
	"bytes"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"log"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"
)

func watchPolicy(dir string) {
	data, err := os.ReadFile(filepath.Join(dir, "policy-accounts.json"))
	if err != nil {
		log.Fatal(err)
	}
	var accounts []labAccount
	err = json.Unmarshal(data, &accounts)
	if err != nil {
		log.Fatal(err)
	}
	for {
		err = syncPolicy(dir, accounts)
		if err != nil {
			log.Print(err)
		}
		time.Sleep(time.Second)
	}
}

func syncPolicy(dir string, accounts []labAccount) error {
	data, registryErr := os.ReadFile(filepath.Join(dir, ".state", "users"))
	for _, account := range accounts {
		allow := registryErr == nil && labAllowed(string(data), account)
		rules := []byte("{\"version\":3,\"rules\":[{\"network\":[\"tcp\",\"udp\"],\"invert\":true}]}\n")
		if allow {
			rules = []byte("{\"version\":3,\"rules\":[{\"network\":[\"tcp\",\"udp\"]}]}\n")
		}
		path := filepath.Join(dir, "policy", account.Login+".json")
		current, err := os.ReadFile(path)
		if err == nil && bytes.Equal(current, rules) {
			continue
		}
		err = publishPolicy(path, rules)
		if err != nil {
			return errors.Join(registryErr, err)
		}
	}
	return registryErr
}

func labAllowed(registry string, account labAccount) bool {
	for _, line := range strings.Split(registry, "\n") {
		fields := strings.Split(line, ":")
		if len(fields) < 3 || fields[1] != account.Login {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(fields[2]), []byte(account.Password)) != 1 {
			return false
		}
		switch len(fields) {
		case 3:
			return true
		case 5, 6:
			return fields[3] == "enabled"
		case 7:
			return fields[3] == "enabled" && slices.Contains(strings.Split(fields[6], ","), "direct")
		default:
			return false
		}
	}
	return false
}

func publishPolicy(path string, data []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".policy-*")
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
