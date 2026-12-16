package main

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"reflect"
	"strconv"
	"strings"
	"time"
)

const (
	headerAppliedRevision  = "X-Tailgate-Applied-Revision"
	headerClientState      = "X-Tailgate-Client-State"
	headerPermittedDevices = "X-Tailgate-Permitted-Devices"
)

type gatewayTelemetry struct {
	AppliedRevision  uint64
	ClientState      string
	PermittedDevices int
}

type configSource struct {
	URL       string `json:"url"`
	Gateway   string `json:"gateway"`
	TokenFile string `json:"token_file"`
}

func (c configSource) validate() error {
	u, err := url.Parse(c.URL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.Path != "/gateway-config/v1/"+c.Gateway || u.RawPath != "" || u.RawQuery != "" || u.Fragment != "" || u.ForceQuery || !label.MatchString(c.Gateway) || c.TokenFile != "/secrets/config-token" {
		return errors.New("config_service requires an exact HTTPS gateway endpoint, gateway ID and /secrets/config-token")
	}
	return nil
}

type remoteRule struct {
	Version      int      `json:"version"`
	Gateway      string   `json:"gateway"`
	Revision     uint64   `json:"revision"`
	Enabled      bool     `json:"enabled"`
	AllowedUsers []string `json:"allowed_users"`
}
type configReader struct {
	source    configSource
	client    *http.Client
	last      *remoteRule
	telemetry gatewayTelemetry
	// problem is the last reported failure; logged only when it changes so a
	// persistent failure is visible without flooding the once-a-second loop.
	problem string
}

func newConfigReader(source *configSource) *configReader {
	if source == nil {
		return nil
	}
	return &configReader{source: *source, client: &http.Client{Timeout: 2 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}
}

func (r *configReader) setTelemetry(t gatewayTelemetry) {
	if r == nil {
		return
	}
	if t.PermittedDevices < 0 {
		t.PermittedDevices = 0
	}
	r.telemetry = t
}

func (r *configReader) users(ctx context.Context) []string {
	users, _, _ := r.poll(ctx)
	return users
}

func (r *configReader) poll(ctx context.Context) ([]string, uint64, bool) {
	users, err := r.read(ctx)
	problem := ""
	if err != nil {
		problem = err.Error()
	}
	if problem != r.problem {
		if problem != "" {
			// Fail closed: the bridge admits nobody until a valid rule is read.
			// A regressed revision (for example after restoring an older
			// administrator backup) needs a gateway restart once confirmed.
			log.Printf("gateway_config_error: %s; bridge admits nobody", problem)
		} else if r.last != nil {
			log.Printf("gateway_config_ok: revision %d", r.last.Revision)
		}
		r.problem = problem
	}
	if err != nil || r.last == nil {
		return nil, 0, false
	}
	return users, r.last.Revision, true
}

func (r *configReader) read(ctx context.Context) ([]string, error) {
	// A credential is a separate, root-owned read-only secret mount. Read each
	// request so rotation does not require keeping credentials in a config file.
	f, err := os.Open(r.source.TokenFile)
	if err != nil {
		return nil, errors.New("configuration token unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return nil, errors.New("configuration token must be a private regular file")
	}
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(b) > 4096 {
		return nil, errors.New("configuration token unreadable")
	}
	token := strings.TrimSpace(string(b))
	if len(token) < 32 || strings.ContainsAny(token, "\r\n") {
		return nil, errors.New("configuration token malformed")
	}
	return r.fetch(ctx, token)
}
func (r *configReader) fetch(ctx context.Context, token string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", r.source.URL, nil)
	if err != nil {
		return nil, errors.New("invalid configuration endpoint")
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Cache-Control", "no-cache, no-store")
	req.Header.Set(headerAppliedRevision, strconv.FormatUint(r.telemetry.AppliedRevision, 10))
	if r.telemetry.ClientState != "" {
		req.Header.Set(headerClientState, r.telemetry.ClientState)
	}
	permitted := r.telemetry.PermittedDevices
	if permitted < 0 {
		permitted = 0
	}
	req.Header.Set(headerPermittedDevices, strconv.Itoa(permitted))
	response, err := r.client.Do(req)
	if err != nil {
		return nil, errors.New("configuration service unavailable")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, errors.New("configuration read denied")
	}
	b, err := io.ReadAll(io.LimitReader(response.Body, 131073))
	if err != nil || len(b) > 131072 {
		return nil, errors.New("invalid configuration response size")
	}
	var rule remoteRule
	d := json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if d.Decode(&rule) != nil || d.Decode(&struct{}{}) != io.EOF || rule.Version != 1 || rule.Gateway != r.source.Gateway || rule.Revision == 0 || len(rule.AllowedUsers) > 256 {
		return nil, errors.New("invalid remote rule")
	}
	seen := map[string]bool{}
	for _, user := range rule.AllowedUsers {
		if !validLogin(user) || seen[user] {
			return nil, errors.New("invalid remote account")
		}
		seen[user] = true
	}
	if r.last != nil && (rule.Revision < r.last.Revision || rule.Revision == r.last.Revision && !reflect.DeepEqual(rule, *r.last)) {
		return nil, errors.New("configuration revision regressed or changed in place")
	}
	r.last = &rule
	if !rule.Enabled {
		return nil, nil
	}
	return append([]string(nil), rule.AllowedUsers...), nil
}
