package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "watch" {
		watchPolicy(os.Args[2])
		return
	}
	if len(os.Args) != 2 {
		log.Fatal("usage: exit-lab STATE_DIR")
	}
	err := prepare(os.Args[1])
	if err != nil {
		log.Fatal(err)
	}
}

func prepare(dir string) error {
	// Refuse to overwrite an existing identity or credentials.
	err := os.Mkdir(dir, 0700)
	if err != nil {
		return err
	}
	accounts, err := makeLabAccounts()
	if err != nil {
		return err
	}
	cert, key, err := labIdentity()
	if err != nil {
		return err
	}
	config, err := json.MarshalIndent(labConfig(accounts), "", "  ")
	if err != nil {
		return err
	}
	var registry string
	for _, account := range accounts {
		registry += fmt.Sprintf("%s:%s:%s:enabled:%s\n", account.Name, account.Login, account.Password, time.Now().Format(time.DateOnly))
	}
	snapshot, err := json.Marshal(accounts)
	if err != nil {
		return err
	}
	for _, name := range []string{".state", "clients", "policy"} {
		err = os.Mkdir(filepath.Join(dir, name), 0700)
		if err != nil {
			return err
		}
	}
	for name, data := range map[string][]byte{
		"cert.pem": cert, "key.pem": key, "config.json": config, "policy-accounts.json": snapshot,
		".state/users": []byte(registry),
		".env":         []byte("NAIVE_DOMAIN=lab.example.com\nACME_EMAIL=lab@example.com\nEXIT_LAB=on\n"),
	} {
		err = os.WriteFile(filepath.Join(dir, name), data, 0600)
		if err != nil {
			return err
		}
	}
	return syncPolicy(dir, accounts)
}

func labIdentity() ([]byte, []byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: "NaiveProxy Exit Lab"},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: []string{"localhost", "lab.example.com"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
	}
	cert, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private}), nil
}

func labConfig(accounts []labAccount) map[string]any {
	users := make([]map[string]string, 0, len(accounts))
	var rules []map[string]any
	var sets []map[string]any
	rules = append(rules,
		map[string]any{"action": "resolve", "server": "public"},
		map[string]any{"ip_is_private": true, "action": "reject"},
		map[string]any{"ip_cidr": []string{"0.0.0.0/8", "100.64.0.0/10", "169.254.0.0/16", "224.0.0.0/3", "::/96", "ff00::/8"}, "action": "reject"},
	)
	for _, account := range accounts {
		users = append(users, map[string]string{"name": account.Login, "password": account.Password})
		tag := account.Login
		rules = append(rules, map[string]any{"auth_user": []string{tag}, "rule_set": []string{tag}, "action": "route", "outbound": "internet"})
		sets = append(sets, map[string]any{"type": "local", "tag": tag, "format": "source", "path": "/lab/policy/" + tag + ".json"})
	}
	rules = append(rules, map[string]any{"network": []string{"tcp", "udp"}, "action": "reject"})
	inbounds := make([]map[string]any, 0, 3)
	for index, protocol := range []string{"trojan", "anytls", "hysteria2"} {
		inbound := map[string]any{
			"type": protocol, "tag": protocol, "listen": "0.0.0.0", "listen_port": 18443 + index,
			"users": users,
			"tls": map[string]any{
				"enabled": true, "certificate_path": "/lab/cert.pem", "key_path": "/lab/key.pem",
			},
		}
		switch protocol {
		case "trojan":
			inbound["fallback"] = map[string]any{"server": "site", "server_port": 8080}
			inbound["tls"].(map[string]any)["alpn"] = []string{"http/1.1"}
		case "hysteria2":
			inbound["masquerade"] = "http://site:8080"
		}
		inbounds = append(inbounds, inbound)
	}
	return map[string]any{
		"inbounds": inbounds,
		"dns": map[string]any{
			"servers": []map[string]string{{"type": "udp", "tag": "public", "server": "1.1.1.1"}},
		},
		"outbounds": []map[string]string{{"type": "direct", "tag": "internet"}},
		"route":     map[string]any{"final": "internet", "rules": rules, "rule_set": sets},
	}
}

type labAccount struct {
	Name     string
	Login    string
	Password string
}

func makeLabAccounts() ([]labAccount, error) {
	var accounts []labAccount
	for _, name := range []string{"lab", "control"} {
		var entropy [40]byte
		_, err := rand.Read(entropy[:])
		if err != nil {
			return nil, err
		}
		accounts = append(accounts, labAccount{Name: name, Login: "u" + hex.EncodeToString(entropy[:8]),
			Password: hex.EncodeToString(entropy[8:])})
	}
	return accounts, nil
}
