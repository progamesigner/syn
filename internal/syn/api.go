package syn

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

type statusError int

func (s statusError) Error() string { return fmt.Sprintf("HTTP %d", int(s)) }

type api struct {
	url, keyFile, machineFile string
	client                    *http.Client
}

func readKey(file string) (string, error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(raw))
	if key == "" || strings.ContainsAny(key, "\r\n") {
		return "", errors.New("invalid credential file")
	}
	return key, nil
}

func newAPI(endpoint, keyFile, caFile string) (api, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return api{}, errors.New("expected an HTTPS endpoint")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	// Without pings, HTTP/2 keeps reusing a connection that died silently.
	tr.HTTP2 = &http.HTTP2Config{SendPingTimeout: 15 * time.Second, PingTimeout: 15 * time.Second}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return api{}, err
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return api{}, errors.New("invalid CA bundle")
		}
		tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	}
	return api{url: strings.TrimRight(endpoint, "/"), keyFile: keyFile, client: &http.Client{
		Transport: tr, Timeout: 155 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}, nil
}

func (a api) call(ctx context.Context, method, path string, body, out any) error {
	key, err := readKey(a.keyFile)
	if err != nil {
		return err
	}
	return a.bearer(ctx, key, method, path, body, out)
}

func (a api) bearer(ctx context.Context, key, method, path string, body, out any) error {
	var in io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		in = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, a.url+path, in)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+key)
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := a.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 201 {
		return statusError(resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if json.Unmarshal(data, out) != nil {
		return errors.New("invalid response")
	}
	return nil
}
