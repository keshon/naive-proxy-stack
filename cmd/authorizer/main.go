package main

import (
	"bufio"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"flag"
	"log"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"
)

var registryCredentials = regexp.MustCompile(`^u[0-9a-f]{16}:[0-9a-f]{64}$`)

var registryRoutes = regexp.MustCompile(`^[a-z][a-z0-9-]{0,31}(,[a-z][a-z0-9-]{0,31})*$`)

func main() {
	listen := flag.String("listen", "127.0.0.1:8081", "private HTTP listener")
	registry := flag.String("registry", ".state/users", "path to the ctl user registry")
	flag.Parse()

	mux := http.NewServeMux()
	a := authorizer{registry: *registry}
	mux.Handle("GET /authorize", a)
	mux.HandleFunc("GET /healthz", a.health)
	server := http.Server{
		Addr:              *listen,
		Handler:           mux,
		ReadHeaderTimeout: 3 * time.Second,
		WriteTimeout:      5 * time.Second,
		IdleTimeout:       30 * time.Second,
		MaxHeaderBytes:    8192,
	}

	err := server.ListenAndServe()
	if err != nil {
		log.Fatal(err)
	}
}

type authorizer struct {
	registry string
}

func (a authorizer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	scheme, token, _ := strings.Cut(values[0], " ")
	if !strings.EqualFold(scheme, "Basic") {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	credentials, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		w.WriteHeader(http.StatusForbidden)
		return
	}

	ingress := r.Header.Values("X-Naive-Ingress")
	route := ""
	if len(ingress) == 1 {
		route = ingress[0]
	}
	allowed, err := a.authorize(credentials, route)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if !allowed {
		w.WriteHeader(http.StatusForbidden)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a authorizer) health(w http.ResponseWriter, _ *http.Request) {
	_, err := a.authorize(nil, "")
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a authorizer) authorize(credentials []byte, route string) (bool, error) {
	// ctl publishes a complete registry by rename. Each CONNECT opens the current file.
	file, err := os.Open(a.registry)
	if err != nil {
		return false, err
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	matched := 0
	active := false
	for scanner.Scan() {
		fields := strings.Split(scanner.Text(), ":")
		switch {
		case len(fields) == 3:
		case (len(fields) >= 5 && len(fields) <= 7) && fields[3] == "enabled":
		case (len(fields) >= 5 && len(fields) <= 7) && fields[3] == "disabled":
			continue
		default:
			return false, errors.New("invalid registry row")
		}

		saved := fields[1] + ":" + fields[2]
		if !registryCredentials.MatchString(saved) {
			return false, errors.New("invalid registry credentials")
		}
		active = true
		routeAllowed := true
		if len(fields) == 7 {
			if !registryRoutes.MatchString(fields[6]) {
				return false, errors.New("invalid registry route policy")
			}
			routeAllowed = slices.Contains(strings.Split(fields[6], ","), route)
		}
		if routeAllowed {
			matched |= subtle.ConstantTimeCompare(credentials, []byte(saved))
		}
	}

	err = scanner.Err()
	if err != nil {
		return false, err
	}
	if !active {
		return false, errors.New("no enabled accounts")
	}
	return matched == 1, nil
}
