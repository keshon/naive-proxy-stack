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
	var password [32]byte
	_, err = rand.Read(password[:])
	if err != nil {
		return err
	}
	secret := hex.EncodeToString(password[:])

	cert, key, err := labIdentity()
	if err != nil {
		return err
	}
	config, err := json.MarshalIndent(labConfig(secret), "", "  ")
	if err != nil {
		return err
	}
	profiles := fmt.Sprintf("trojan://%s@127.0.0.1:18443?sni=localhost#Trojan-lab\n"+
		"anytls://%s@127.0.0.1:18444?sni=localhost#AnyTLS-lab\n"+
		"hysteria2://%s@127.0.0.1:18445?sni=localhost#Hysteria2-lab\n", secret, secret, secret)
	for name, data := range map[string][]byte{
		"cert.pem": cert, "key.pem": key, "config.json": config, "profiles.txt": []byte(profiles),
	} {
		err = os.WriteFile(filepath.Join(dir, name), data, 0600)
		if err != nil {
			return err
		}
	}
	return nil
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
		DNSNames: []string{"localhost"}, IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)},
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

func labConfig(secret string) map[string]any {
	inbounds := make([]map[string]any, 0, 3)
	for index, protocol := range []string{"trojan", "anytls", "hysteria2"} {
		inbound := map[string]any{
			"type": protocol, "tag": protocol, "listen": "0.0.0.0", "listen_port": 18443 + index,
			"users": []map[string]string{{"name": "lab", "password": secret}},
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
		"inbounds":  inbounds,
		"outbounds": []map[string]string{{"type": "direct", "tag": "internet"}},
		"route": map[string]any{"final": "internet", "rules": []map[string]any{
			{"ip_is_private": true, "action": "reject"},
		}},
	}
}
