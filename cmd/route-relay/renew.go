package main

import (
	"crypto"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"naive-proxy-stack/internal/enrollment"
)

type renewal struct {
	route, endpoint, httpsCA, certPath string
	key                                crypto.Signer
	keyPEM                             []byte
	caPath, triggerPath                string
	lastTrigger                        string
	current                            atomic.Pointer[tls.Certificate]
}

func startRenewal(config *tls.Config, route, cert, key, ca, endpoint, httpsCA string, interval time.Duration) error {
	address, err := url.Parse(endpoint)
	if err != nil || address.Scheme != "https" || address.Host == "" || address.User != nil {
		return errors.New("renewal requires an HTTPS endpoint")
	}
	initial := config.Certificates[0]
	signingKey, ok := initial.PrivateKey.(crypto.Signer)
	if !ok || enrollment.CertificateRoute(initial.Leaf) != route {
		return errors.New("entry identity does not match the renewal route")
	}
	keyPEM, err := os.ReadFile(key)
	if err != nil {
		return err
	}
	r := &renewal{route: route, endpoint: endpoint, httpsCA: httpsCA, certPath: cert,
		key: signingKey, keyPEM: keyPEM, caPath: ca, triggerPath: filepath.Join(filepath.Dir(cert), "renew-now")}
	r.current.Store(&initial)
	config.Certificates = nil
	config.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
		return r.current.Load(), nil
	}
	go r.run(interval)
	return nil
}

func (r *renewal) run(interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		err := r.check(time.Now())
		if err != nil {
			log.Printf("renew relay certificate for %s: %v", r.route, err)
		}
		<-ticker.C
	}
}

func (r *renewal) check(now time.Time) error {
	trigger, err := os.ReadFile(r.triggerPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	forced := len(trigger) > 0 && string(trigger) != r.lastTrigger
	previous := r.current.Load()
	if !forced && previous.Leaf.NotAfter.Sub(now) > 30*24*time.Hour {
		return nil
	}
	template := &x509.CertificateRequest{Subject: pkix.Name{CommonName: enrollment.RenewalSubject(r.route, now)}}
	csr, err := x509.CreateCertificateRequest(rand.Reader, template, r.key)
	if err != nil {
		return err
	}
	identity, err := requestEnrollment(r.endpoint, r.httpsCA, enrollment.Renewal{Route: r.route, CSR: csr})
	if err != nil {
		return err
	}
	pair, err := tls.X509KeyPair(identity.Certificate, r.keyPEM)
	if err != nil || identity.Route != r.route || enrollment.CertificateRoute(pair.Leaf) != r.route {
		return errors.New("issuer returned an identity for a different route or key")
	}
	roots, err := loadRoots(r.caPath)
	if err != nil {
		return err
	}
	_, err = pair.Leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return err
	}
	if !forced && !pair.Leaf.NotAfter.After(previous.Leaf.NotAfter) {
		return nil
	}

	err = publishCertificate(r.certPath, identity.Certificate)
	if err != nil {
		return err
	}
	r.current.Store(&pair)
	if forced {
		r.lastTrigger = string(trigger)
	}
	log.Printf("renewed relay certificate for %s; expires %s", r.route, pair.Leaf.NotAfter.UTC().Format(time.RFC3339))
	return nil
}

func publishCertificate(path string, pem []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".renew-*")
	if err != nil {
		return err
	}
	defer os.Remove(file.Name())
	_, err = file.Write(pem)
	closeErr := file.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(file.Name(), path)
}
