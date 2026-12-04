package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"os"
	"strings"
	"time"
)

const deliveryTimeout = 15 * time.Second

func sendRenewalAlert(ctx context.Context, message string) error {
	var emailErr, telegramErr error
	if endpoint := os.Getenv("SMTP_URL"); endpoint != "" {
		ctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
		emailErr = sendRenewalMail(ctx, endpoint, message)
		cancel()
	}
	if token := os.Getenv("TELEGRAM_TOKEN"); token != "" {
		ctx, cancel := context.WithTimeout(ctx, deliveryTimeout)
		endpoint := "https://api.telegram.org/bot" + url.PathEscape(token) + "/sendMessage"
		telegramErr = sendRenewalTelegram(ctx, endpoint, os.Getenv("TELEGRAM_CHAT_ID"), message)
		cancel()
	}
	return errors.Join(emailErr, telegramErr)
}

func sendRenewalMail(ctx context.Context, endpoint, message string) error {
	address, err := url.Parse(endpoint)
	if err != nil || address.Hostname() == "" || address.User != nil ||
		(address.Scheme != "smtp" && address.Scheme != "smtps") {
		return errors.New("set SMTP_URL to an SMTP or SMTPS URL")
	}
	from, err := mail.ParseAddress(os.Getenv("SMTP_FROM"))
	if err != nil {
		return errors.New("invalid SMTP_FROM")
	}
	to, err := mail.ParseAddress(os.Getenv("SMTP_TO"))
	if err != nil {
		return errors.New("invalid SMTP_TO")
	}

	err = deliverRenewalMail(ctx, address, from, to, message)
	if err != nil {
		// SMTP replies can contain mailbox or authentication details.
		return errors.New("SMTP delivery failed")
	}
	return nil
}

func deliverRenewalMail(ctx context.Context, endpoint *url.URL, from, to *mail.Address, message string) error {
	host := endpoint.Hostname()
	port := endpoint.Port()
	implicitTLS := endpoint.Scheme == "smtps"
	if port == "" {
		port = "587"
		if implicitTLS {
			port = "465"
		}
	}
	dialer := net.Dialer{}
	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return err
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()

	config := &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
	transport := conn
	if implicitTLS {
		transport = tls.Client(conn, config)
	}
	client, err := smtp.NewClient(transport, host)
	if err != nil {
		return err
	}

	if !implicitTLS {
		err = client.StartTLS(config)
		if err != nil {
			return err
		}
	}
	if user := os.Getenv("SMTP_USER"); user != "" {
		auth := smtp.PlainAuth("", user, os.Getenv("SMTP_PASSWORD"), host)
		err = client.Auth(auth)
		if err != nil {
			return err
		}
	}
	return submitRenewalMail(client, from, to, message)
}

func submitRenewalMail(client *smtp.Client, from, to *mail.Address, message string) error {
	err := client.Mail(from.Address)
	if err != nil {
		return err
	}
	err = client.Rcpt(to.Address)
	if err != nil {
		return err
	}
	body, err := client.Data()
	if err != nil {
		return err
	}
	_, err = fmt.Fprintf(body, "From: %s\r\nTo: %s\r\nDate: %s\r\nSubject: NaiveProxy gateway renewal\r\n\r\n%s\r\n",
		from, to, time.Now().Format(time.RFC1123Z), message)
	if err != nil {
		return err
	}
	err = body.Close()
	if err != nil {
		return err
	}
	return client.Quit()
}

func sendRenewalTelegram(ctx context.Context, endpoint, chatID, message string) error {
	if chatID == "" {
		return errors.New("missing TELEGRAM_CHAT_ID")
	}
	form := url.Values{"chat_id": {chatID}, "text": {message}}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return errors.New("invalid Telegram request")
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}}
	response, err := client.Do(request)
	if err != nil {
		// A transport error may contain the bot token in the URL.
		return errors.New("Telegram delivery failed")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("Telegram delivery failed with HTTP %d", response.StatusCode)
	}
	var result struct{ OK bool }
	err = json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&result)
	if err != nil || !result.OK {
		return errors.New("Telegram did not confirm delivery")
	}
	return nil
}
