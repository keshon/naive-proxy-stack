package main

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestTelegramAlert(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.FormValue("chat_id") != "-42" || r.FormValue("text") != "gateway check failed" {
			t.Error("unexpected Telegram request")
		}
		w.WriteHeader(http.StatusBadRequest)
	}))
	defer server.Close()

	err := sendRenewalTelegram(context.Background(), server.URL+"/bot-test-secret/sendMessage", "-42", "gateway check failed")
	if err == nil || !strings.Contains(err.Error(), "HTTP 400") || strings.Contains(err.Error(), "secret") {
		t.Fatalf("unexpected Telegram result: %v", err)
	}
}

func TestAlertReportsBothChannelFailures(t *testing.T) {
	t.Setenv("SMTP_URL", "smtp://mail.example.com")
	t.Setenv("SMTP_FROM", "")
	t.Setenv("TELEGRAM_TOKEN", "test-token")
	t.Setenv("TELEGRAM_CHAT_ID", "")
	err := sendRenewalAlert(context.Background(), "gateway check failed")
	if err == nil || !strings.Contains(err.Error(), "SMTP_FROM") || !strings.Contains(err.Error(), "TELEGRAM_CHAT_ID") {
		t.Fatalf("want independent channel errors, got %v", err)
	}
}

func TestSMTPDoesNotSendCredentialsWithoutTLS(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	t.Setenv("SMTP_FROM", "alerts@example.com")
	t.Setenv("SMTP_TO", "ops@example.com")
	t.Setenv("SMTP_USER", "alerts@example.com")
	t.Setenv("SMTP_PASSWORD", "test-password")
	commands := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			commands <- err.Error()
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(time.Second))
		scanner := bufio.NewScanner(conn)
		fmt.Fprint(conn, "220 test SMTP\r\n")
		if !scanner.Scan() || !strings.HasPrefix(scanner.Text(), "EHLO ") {
			commands <- scanner.Text()
			return
		}
		fmt.Fprint(conn, "250-test\r\n250 AUTH PLAIN\r\n")
		if !scanner.Scan() {
			commands <- scanner.Text()
			return
		}
		command := scanner.Text()
		fmt.Fprint(conn, "454 TLS unavailable\r\n")
		if scanner.Scan() {
			command += " then " + scanner.Text()
		}
		commands <- command
	}()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = sendRenewalMail(ctx, "smtp://"+listener.Addr().String(), "gateway check failed")
	if err == nil || strings.Contains(err.Error(), "test-password") {
		t.Fatalf("want sanitized TLS failure, got %v", err)
	}
	if command := <-commands; command != "STARTTLS" {
		t.Fatalf("unexpected SMTP command before TLS: %q", command)
	}
}
