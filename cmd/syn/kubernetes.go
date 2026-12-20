package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"time"
)

type kubernetes struct {
	api
	namespace string
}

func (k kubernetes) issue(ctx context.Context, role string, ttl time.Duration) (credential, error) {
	path := fmt.Sprintf("/api/v1/namespaces/%s/serviceaccounts/%s/token", k.namespace, role)
	body := map[string]any{"apiVersion": "authentication.k8s.io/v1", "kind": "TokenRequest",
		"spec": map[string]int64{"expirationSeconds": int64(ttl / time.Second)}}
	var result struct{ Status credential }
	err := k.call(ctx, http.MethodPost, path, "", body, &result)
	return result.Status, err
}

func execCredential(ctx context.Context, a api, role string, out io.Writer) error {
	var c credential
	if err := a.call(ctx, http.MethodPost, "/v1/credentials", "", map[string]string{"role": role}, &c); err != nil {
		return err
	}
	maxTTL := time.Hour
	if role == "operator" {
		maxTTL = 30 * time.Minute
	}
	if !valid(c, maxTTL) {
		return fmt.Errorf("invalid %s credential", role)
	}
	return json.NewEncoder(out).Encode(map[string]any{
		"apiVersion": "client.authentication.k8s.io/v1", "kind": "ExecCredential", "status": c,
	})
}
