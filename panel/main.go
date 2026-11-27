package main

import (
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

//go:embed index.html panel.css panel.js
var assets embed.FS

var username = regexp.MustCompile("^[a-z][a-z0-9_-]{0,31}$")

type panel struct {
	root  string
	shell string
	mu    sync.Mutex
}

func main() {
	root := flag.String("stack", ".", "directory containing stack.sh")
	shell := flag.String("shell", "sh", "shell executable")
	port := flag.Uint("port", 8090, "IPv4 loopback port (0 picks a free port)")
	publicHost := flag.String("public-host", "", "optional public hostname used by the HTTPS reverse proxy")
	flag.Parse()

	rootPath, err := filepath.Abs(*root)
	if err != nil {
		log.Fatal(err)
	}
	_, err = os.Stat(filepath.Join(rootPath, "stack.sh"))
	if err != nil {
		log.Fatal(err)
	}
	shellPath, err := exec.LookPath(*shell)
	if err != nil {
		log.Fatal(err)
	}

	listener, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", *port))
	if err != nil {
		log.Fatal(err)
	}
	address := listener.Addr().String()
	app := &panel{root: rootPath, shell: shellPath}
	server := &http.Server{
		Handler:           app.handler(address, *publicHost),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		IdleTimeout:       time.Minute,
	}
	log.Printf("Users panel at http://%s", address)
	log.Fatal(server.Serve(listener))
}

func (p *panel) handler(host, publicHost string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", serveAsset("index.html", "text/html; charset=utf-8"))
	mux.HandleFunc("GET /panel.css", serveAsset("panel.css", "text/css; charset=utf-8"))
	mux.HandleFunc("GET /panel.js", serveAsset("panel.js", "text/javascript; charset=utf-8"))
	mux.HandleFunc("GET /users", p.users)
	mux.HandleFunc("POST /users", p.add)
	mux.HandleFunc("POST /users/{name}/revoke", p.revoke)
	mux.HandleFunc("POST /users/{name}/link/{route}", p.link)

	checked := http.NewCrossOriginProtection().Handler(mux)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'self'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'")
		if r.Host != host && (publicHost == "" || r.Host != publicHost) {
			http.Error(w, "Use the panel's loopback address.", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost && r.Header.Get("Content-Type") != "application/json" {
			http.Error(w, "Expected JSON.", http.StatusUnsupportedMediaType)
			return
		}
		checked.ServeHTTP(w, r)
	})
}

func serveAsset(name, contentType string) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		data, err := assets.ReadFile(name)
		if err != nil {
			http.Error(w, "Page unavailable.", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.Write(data)
	}
}

func (p *panel) users(w http.ResponseWriter, _ *http.Request) {
	output, err := p.command("list")
	if err != nil {
		writeError(w, err)
		return
	}
	lines := strings.Fields(output)
	names := []string{}
	if len(lines) > 0 && lines[0] == "USER" {
		names = lines[1:]
	}
	writeJSON(w, http.StatusOK, names)
}

func (p *panel) add(w http.ResponseWriter, r *http.Request) {
	var input struct{ Name string }
	body := http.MaxBytesReader(w, r.Body, 1024)
	decoder := json.NewDecoder(body)
	err := decoder.Decode(&input)
	if err != nil || decoder.Decode(new(any)) != io.EOF || !username.MatchString(input.Name) {
		http.Error(w, "Use a lowercase username of 1–32 characters.", http.StatusBadRequest)
		return
	}
	p.change(w, "add", input.Name)
}

func (p *panel) revoke(w http.ResponseWriter, r *http.Request) {
	p.change(w, "remove", r.PathValue("name"))
}

func (p *panel) change(w http.ResponseWriter, action, name string) {
	if !username.MatchString(name) {
		http.Error(w, "Invalid username.", http.StatusBadRequest)
		return
	}
	_, err := p.command(action, name)
	if err != nil {
		writeError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (p *panel) link(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	route := r.PathValue("route")
	if !username.MatchString(name) || (route != "direct" && route != "relay" && route != "routes") {
		http.Error(w, "Invalid user or route.", http.StatusBadRequest)
		return
	}
	output, err := p.command("link", name)
	if err != nil {
		writeError(w, err)
		return
	}
	links := strings.Fields(output)
	if len(links) < 1 || len(links) > 2 {
		http.Error(w, "Unexpected link export.", http.StatusInternalServerError)
		return
	}

	if route == "routes" {
		writeJSON(w, http.StatusOK, map[string]bool{"relay": len(links) == 2})
		return
	}
	if route == "relay" && len(links) == 1 {
		http.Error(w, "Relay links are disabled.", http.StatusNotFound)
		return
	}
	index := 0
	if route == "relay" {
		index = 1
	}
	writeJSON(w, http.StatusOK, map[string]string{"link": links[index]})
}

func (p *panel) command(args ...string) (string, error) {
	// Allow stack.sh to finish its transaction even if the browser disconnects.
	p.mu.Lock()
	defer p.mu.Unlock()
	cmd := exec.Command(p.shell, append([]string{"stack.sh", "user"}, args...)...)
	cmd.Dir = p.root
	output, err := cmd.Output()
	if err == nil {
		return string(output), nil
	}

	var exit *exec.ExitError
	if errors.As(err, &exit) {
		message := strings.TrimSpace(string(exit.Stderr))
		for _, prefix := range []string{"Error: User already exists:", "Error: Unknown user:", "Error: Cannot remove the last user", "Error: Another setup is running"} {
			if strings.HasPrefix(message, prefix) {
				return "", errors.New(strings.TrimPrefix(message, "Error: "))
			}
		}
	}
	log.Printf("stack.sh user %s: %v", args[0], err)
	return "", errors.New("The stack command failed. Check the stack from its terminal.")
}

func writeError(w http.ResponseWriter, err error) {
	http.Error(w, err.Error(), http.StatusConflict)
}

func writeJSON(w http.ResponseWriter, code int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(value)
}
