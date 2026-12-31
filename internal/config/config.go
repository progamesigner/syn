// Package config reads Syn's YAML files: one for the server, one for a workstation.
package config

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strconv"

	"go.yaml.in/yaml/v3"
)

type Server struct {
	Version     string `yaml:"version"`
	URL         string `yaml:"url"`
	Issuer      string `yaml:"issuer"`
	PrivateKey  string `yaml:"private_key"`
	DatabaseURL string `yaml:"database_url"`
	TLS         struct {
		CertFile string `yaml:"cert_file"`
		KeyFile  string `yaml:"key_file"`
	} `yaml:"tls"`
	Telegram struct {
		TokenFile string `yaml:"token_file"`
		ChatID    int64  `yaml:"chat_id"`
		UserID    int64  `yaml:"user_id"`
	} `yaml:"telegram"`
	Sealing struct {
		KID        string `yaml:"kid"`
		PrivateKey string `yaml:"private_key"`
	} `yaml:"sealing"`
	TokenIssuer string   `yaml:"token_issuer"`
	Tenants     []Tenant `yaml:"tenants"`
	Targets     []Target `yaml:"targets"`
}

// Tenant has its own approver and token issuer.
type Tenant struct {
	ID          string   `yaml:"id"`
	ChatID      int64    `yaml:"chat_id"`
	UserID      int64    `yaml:"user_id"`
	SigningKeys []string `yaml:"signing_keys"`
}

// Target is a system that Syn issues credentials for.
type Target struct {
	Tenant           string   `yaml:"tenant"`
	Kind             string   `yaml:"kind"`
	Name             string   `yaml:"name"`
	Credential       string   `yaml:"credential"`
	AccountNamespace string   `yaml:"account_namespace"`
	Namespace        string   `yaml:"namespace"`
	Roles            []string `yaml:"roles"`
}

type Workstation struct {
	Version   string   `yaml:"version"`
	URL       string   `yaml:"url"`
	CAFile    string   `yaml:"ca_file"`
	PublicKey string   `yaml:"public_key"`
	KID       string   `yaml:"kid"`
	Tenant    string   `yaml:"tenant"`
	Fetch     []string `yaml:"fetch"`
}

var namespaceName = regexp.MustCompile("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")

func LoadServer(path string) (Server, error) {
	c, err := load[Server](path)
	if err != nil {
		return c, err
	}
	for name, value := range map[string]string{
		"url": c.URL, "issuer": c.Issuer, "private_key": c.PrivateKey, "database_url": c.DatabaseURL,
		"tls.cert_file": c.TLS.CertFile, "tls.key_file": c.TLS.KeyFile, "telegram.token_file": c.Telegram.TokenFile,
		"sealing.kid": c.Sealing.KID, "sealing.private_key": c.Sealing.PrivateKey,
	} {
		if value == "" {
			return c, fmt.Errorf("%s: missing %s", path, name)
		}
	}
	if len(c.Tenants) == 0 {
		if len(c.Targets) != 1 {
			return c, fmt.Errorf("%s: expected one target", path)
		}
		t := &c.Targets[0]
		t.Credential = cmp.Or(t.Credential, "service_account")
		c.Tenants = []Tenant{{ID: t.Tenant, ChatID: c.Telegram.ChatID, UserID: c.Telegram.UserID}}
	} else if c.Telegram.ChatID != 0 || c.Telegram.UserID != 0 {
		return c, fmt.Errorf("%s: with tenants, set chat_id and user_id there", path)
	}
	tenants := map[string]Tenant{}
	for _, t := range c.Tenants {
		if t.ChatID == 0 || t.UserID <= 0 {
			return c, fmt.Errorf("%s: invalid chat_id or user_id", path)
		}
		tenants[t.ID] = t
	}
	accounts := 0
	for i := range c.Targets {
		t := &c.Targets[i]
		for _, ns := range []*string{&t.AccountNamespace, &t.Namespace} {
			if *ns == "" {
				*ns = "default"
			}
			if !namespaceName.MatchString(*ns) {
				return c, fmt.Errorf("%s: invalid namespace %q", path, *ns)
			}
		}
		other := func(role string) bool { return role != "user" && role != "operator" }
		if t.Tenant == "" || t.Kind != "kubernetes" || t.Name == "" || len(t.Roles) == 0 || slices.ContainsFunc(t.Roles, other) {
			return c, fmt.Errorf("%s: a target needs a tenant, kind kubernetes, a name and roles user or operator", path)
		}
		tenant, known := tenants[t.Tenant]
		switch {
		case !known:
			return c, fmt.Errorf("%s: target %s has an unknown tenant", path, t.Name)
		case t.Credential == "service_account":
			accounts++
		case t.Credential != "signed":
			return c, fmt.Errorf("%s: target %s needs credential service_account or signed", path, t.Name)
		case c.TokenIssuer == "" || len(tenant.SigningKeys) == 0:
			return c, fmt.Errorf("%s: target %s needs token_issuer and its tenant's signing_keys", path, t.Name)
		}
	}
	// Every tenant would get the same accounts in Syn's own cluster.
	if accounts > 1 {
		return c, fmt.Errorf("%s: only one target can use credential service_account", path)
	}
	return c, nil
}

func LoadWorkstation(path string) (Workstation, error) {
	c, err := load[Workstation](path)
	if err == nil && (c.URL == "" || c.PublicKey == "" || c.KID == "" || c.Tenant == "" || len(c.Fetch) == 0) {
		err = fmt.Errorf("%s: url, public_key, kid, tenant and fetch are required", path)
	}
	return c, err
}

func load[T any](path string) (c T, err error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	var doc yaml.Node
	if err = yaml.Unmarshal(data, &doc); err == nil {
		err = checkVersion(&doc)
	}
	if err == nil {
		err = expand(&doc)
	}
	if err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	if data, err = yaml.Marshal(&doc); err != nil {
		return c, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err = dec.Decode(&c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func checkVersion(doc *yaml.Node) error {
	var head struct{ Version string }
	if err := doc.Decode(&head); err != nil {
		return err
	}
	if head.Version != "1" {
		return fmt.Errorf("unsupported config version %s; expected 1", cmp.Or(head.Version, "(none)"))
	}
	return nil
}

var reference = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)\}`)

func expand(n *yaml.Node) error {
	for i, child := range n.Content {
		if n.Kind == yaml.MappingNode && i%2 == 0 {
			continue
		}
		if err := expand(child); err != nil {
			return err
		}
	}
	if n.Kind != yaml.ScalarNode || n.Tag != "!!str" {
		return nil
	}
	var missing error
	n.Value = reference.ReplaceAllStringFunc(n.Value, func(s string) string {
		name := reference.FindStringSubmatch(s)[1]
		value, ok := os.LookupEnv(name)
		if !ok {
			missing = errors.Join(missing, fmt.Errorf("%s is not set", name))
		}
		return value
	})
	// A string field still gets the exact text, because only a canonical number changes its tag.
	if i, err := strconv.ParseInt(n.Value, 10, 64); err == nil && n.Style == 0 && strconv.FormatInt(i, 10) == n.Value {
		n.Tag = "!!int"
	}
	return missing
}
