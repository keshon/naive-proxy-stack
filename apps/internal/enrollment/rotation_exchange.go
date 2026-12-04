package enrollment

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type RotationExchange struct {
	Directory string
}

type RotationProof struct {
	Key         string
	Trust       string
	Certificate string
	Received    time.Time
}

type SignedTrust struct {
	Bundle    []byte
	Signature []byte
}

func SignTrust(bundle []byte, pair tls.Certificate) (SignedTrust, error) {
	signer, ok := pair.PrivateKey.(crypto.Signer)
	if !ok {
		return SignedTrust{}, errors.New("rotation signer has no private key")
	}
	message := trustMessage(bundle)
	var options crypto.SignerOpts = crypto.Hash(0)
	if _, ok := signer.Public().(ed25519.PublicKey); !ok {
		hash := sha256.Sum256(message)
		message = hash[:]
		options = crypto.SHA256
	}
	signature, err := signer.Sign(rand.Reader, message, options)
	if err != nil {
		return SignedTrust{}, err
	}
	return SignedTrust{Bundle: bundle, Signature: signature}, nil
}

func (s SignedTrust) Verify(localRoots []byte) error {
	message := trustMessage(s.Bundle)
	for len(localRoots) != 0 {
		block, rest := pem.Decode(localRoots)
		if block == nil {
			break
		}
		localRoots = rest
		root, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		var algorithm x509.SignatureAlgorithm
		switch root.PublicKey.(type) {
		case ed25519.PublicKey:
			algorithm = x509.PureEd25519
		case *ecdsa.PublicKey:
			algorithm = x509.ECDSAWithSHA256
		case *rsa.PublicKey:
			algorithm = x509.SHA256WithRSA
		}
		if root.IsCA && root.CheckSignature(algorithm, message, s.Signature) == nil {
			return nil
		}
	}
	return errors.New("rotation trust is not signed by a locally trusted CA")
}

func trustMessage(bundle []byte) []byte {
	return append([]byte("naive-proxy CA rotation v1\x00"), bundle...)
}

// RotationStatus is placed in the signed CSR subject, not in the request envelope.
func RotationStatus(trust []byte, leaf *x509.Certificate) string {
	return digest(trust) + ":" + digest(leaf.Raw)
}

func (i Issuer) rotationRenew(w http.ResponseWriter, csr *x509.CertificateRequest, route string, now time.Time) {
	trust, certificate, ok := strings.Cut(csr.Subject.SerialNumber, ":")
	if !ok || !tokenPattern.MatchString(trust) || !tokenPattern.MatchString(certificate) {
		http.Error(w, "Invalid rotation status.", http.StatusBadRequest)
		return
	}
	exchange := i.Rotation.Directory
	raw, err := os.ReadFile(filepath.Join(exchange, "trust.json"))
	if errors.Is(err, os.ErrNotExist) {
		identity, err := i.issue(route, csr, now)
		if err != nil {
			http.Error(w, "Could not renew the certificate.", http.StatusServiceUnavailable)
			return
		}
		writeIdentity(w, identity)
		return
	}
	if err != nil {
		http.Error(w, "Rotation trust unavailable.", http.StatusServiceUnavailable)
		return
	}

	var signed SignedTrust
	err = json.Unmarshal(raw, &signed)
	if err != nil || len(signed.Bundle) == 0 || len(signed.Signature) == 0 {
		http.Error(w, "Rotation trust unavailable.", http.StatusServiceUnavailable)
		return
	}

	proof := RotationProof{Key: digest(csr.RawSubjectPublicKeyInfo), Trust: trust, Certificate: certificate, Received: now.UTC()}
	err = publishRotationProof(exchange, route, proof)
	if err != nil {
		http.Error(w, "Could not save rotation status.", http.StatusServiceUnavailable)
		return
	}
	identity, err := i.issue(route, csr, now)
	if err != nil {
		http.Error(w, "Could not renew the certificate.", http.StatusServiceUnavailable)
		return
	}
	identity.Trust = &signed
	writeIdentity(w, identity)
}

func publishRotationProof(dir, route string, proof RotationProof) error {
	file, err := os.CreateTemp(dir, ".proof-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	err = json.NewEncoder(file).Encode(proof)
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		return errors.Join(err, closeErr)
	}
	return os.Rename(file.Name(), filepath.Join(dir, route+".json"))
}
