// Tailgate administration: a private, loopback-only UI and narrow Headscale API adapter.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"
)

//go:embed web/*
var assets embed.FS

const maxResponse = 2 << 20

type options struct {
	activityFile                                                                                string
	assetInventoryFile                                                                          string
	listen, origin, upstream, keyFile, loginFile, configFile, googleFile                        string
	workflowFile, operationsFile, publicSite, configServiceFile                                 string
	deviceMetadataFile, deviceAuditFile, operatorSocket                                         string
	verifyLease, withdrawOnly, demo, writes, keyWrites, accessWrites, configWrites, trustRealIP bool
}
type session struct {
	id      string
	csrf    string
	expires time.Time
	email   string
	subject string
	member  bool
}
type attempt struct {
	count int
	until time.Time
}
type user struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	Role        string `json:"role,omitempty"`
	Provider    string `json:"provider"`
	CreatedAt   string `json:"createdAt"`
}

// Explicit projection excludes preAuthKey, machineKey, nodeKey and discoKey.
type node struct {
	AssetLabels
	TaxonomySource      string   `json:"taxonomySource,omitempty"`
	TaxonomyDrift       bool     `json:"taxonomyDrift,omitempty"`
	Environment         string   `json:"environment,omitempty"`
	Projects            []string `json:"projects,omitempty"`
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	GivenName           string   `json:"givenName"`
	IPs                 []string `json:"ipAddresses"`
	User                user     `json:"user"`
	LastSeen            string   `json:"lastSeen"`
	Expiry              string   `json:"expiry"`
	CreatedAt           string   `json:"createdAt"`
	Online              bool     `json:"online"`
	Tags                []string `json:"tags"`
	Routes              []string `json:"approvedRoutes"`
	AvailableRoutes     []string `json:"availableRoutes"`
	OS                  string   `json:"os,omitempty"`
	OSVersion           string   `json:"osVersion,omitempty"`
	Model               string   `json:"model,omitempty"`
	Architecture        string   `json:"architecture,omitempty"`
	MetadataCollectedAt string   `json:"metadataCollectedAt,omitempty"`
	Version             string   `json:"version,omitempty"`
}
type record struct {
	Name  string `json:"name"`
	Type  string `json:"type"`
	Value string `json:"value"`
}
type settings struct {
	ControlURL    string              `json:"controlURL"`
	DeviceDomain  string              `json:"deviceDomain"`
	MagicDNS      bool                `json:"magicDNS"`
	OverrideDNS   bool                `json:"overrideDNS"`
	Global        []string            `json:"globalNameservers"`
	Split         map[string][]string `json:"splitNameservers"`
	Search        []string            `json:"searchDomains"`
	Records       []record            `json:"records"`
	PolicyMode    string              `json:"policyMode"`
	OwnRelaysOnly bool                `json:"ownRelaysOnly"`
}
type snapshot struct {
	Bridge          json.RawMessage   `json:"bridge,omitempty"`
	Demo            bool              `json:"demo"`
	Writes          bool              `json:"writes"`
	KeyWrites       bool              `json:"keyWrites"`
	Nodes           []node            `json:"nodes"`
	Users           []user            `json:"users"`
	Settings        settings          `json:"settings"`
	Policy          string            `json:"policy"`
	ConfigAvailable bool              `json:"configAvailable"`
	UpdatedAt       string            `json:"updatedAt"`
	Workflow        *workflowView     `json:"workflow,omitempty"`
	Operations      *operationsStatus `json:"operations,omitempty"`
}
type app struct {
	o               options
	loginHash       [32]byte
	google          *googleAuth
	workflow        *workflow
	bridge          *bridgeService
	deviceAudit     *deviceAuditService
	demoAccessAudit []workflowAudit
	client          *http.Client
	mu              sync.Mutex
	sessions        map[string]session
	attempts        map[string]attempt
	demo            snapshot
	demoKeys        []preAuthKeyMeta
	demoKeySeq      int
}

func secret(path string, minimum int) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", errors.New("credential file is unavailable")
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0077 != 0 {
		return "", errors.New("credential file must be regular and accessible only to its owner")
	}
	b, err := io.ReadAll(io.LimitReader(f, 8193))
	if err != nil || len(b) > 8192 {
		return "", errors.New("invalid credential file")
	}
	s := strings.TrimSpace(string(b))
	if len(s) < minimum || strings.ContainsAny(s, "\r\n") {
		return "", errors.New("credential is too short or contains newlines")
	}
	return s, nil
}
func newApp(o options) (*app, error) {
	host, _, err := net.SplitHostPort(o.listen)
	if err != nil || net.ParseIP(host) == nil || !net.ParseIP(host).IsLoopback() {
		return nil, errors.New("admin listener must use a numeric loopback address")
	}
	u, err := url.Parse(o.origin)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.Path != "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("origin must be an exact HTTP(S) origin")
	}
	a := &app{o: o, sessions: map[string]session{}, attempts: map[string]attempt{}, demo: demoData(), demoKeys: demoPreAuthKeys(), demoKeySeq: 3}
	if o.publicSite != "" {
		public, err := url.Parse(o.publicSite)
		if err != nil || public.Scheme != "https" || public.Host == "" || public.User != nil || (public.Path != "" && public.Path != "/") || public.RawQuery != "" || public.Fragment != "" || !publicSiteDomain.MatchString(public.Hostname()) || net.ParseIP(public.Hostname()) != nil || strings.HasSuffix(public.Hostname(), ".localhost") || (public.Port() != "" && public.Port() != "443") {
			return nil, errors.New("public site must be an exact HTTPS DNS origin")
		}
		a.o.publicSite = "https://" + public.Hostname()
		if u.Scheme == "https" && u.Hostname() == public.Hostname() && (u.Port() == "" || u.Port() == "443") {
			return nil, errors.New("public information site requires a separate origin")
		}
	}
	a.client = &http.Client{Timeout: 8 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	if o.demo && o.googleFile != "" {
		return nil, errors.New("Google authentication cannot be combined with preview mode")
	}
	if !o.demo {
		v, e := url.Parse(o.upstream)
		if e != nil || (v.Scheme != "http" && v.Scheme != "https") || v.Host == "" || v.User != nil || v.Path != "" || v.RawQuery != "" || v.Fragment != "" {
			return nil, errors.New("Headscale URL must be an exact HTTP(S) origin")
		}
		if v.Scheme == "http" {
			ip := net.ParseIP(v.Hostname())
			if ip == nil || !ip.IsLoopback() {
				return nil, errors.New("unencrypted Headscale API must be on numeric loopback")
			}
		}
		_, e = secret(o.keyFile, 16)
		if e != nil {
			return nil, e
		}
		if o.googleFile != "" {
			if o.loginFile != "" {
				return nil, errors.New("Google authentication cannot have a token-login fallback")
			}
			a.google, e = loadGoogle(o.googleFile, o.origin)
			if a.google != nil {
				a.google.trustRealIP = o.trustRealIP
				if !o.trustRealIP {
					log.Printf("auth_rate_limit_warning: --trust-proxy-real-ip is off; every caller through the loopback reverse proxy shares one sign-in budget")
				}
			}
			if e != nil {
				return nil, e
			}
			if settings, _, available := a.config(); available && settings.ControlURL == o.origin {
				return nil, errors.New("Google administration requires a dedicated origin separate from the controller")
			}
		} else if !o.withdrawOnly && !o.verifyLease {
			login, e := secret(o.loginFile, 32)
			if e != nil {
				return nil, e
			}
			a.loginHash = sha256.Sum256([]byte(login))
		}
	}
	if o.workflowFile != "" {
		if o.demo {
			return nil, errors.New("approval workflow requires a real private controller")
		}
		s, _, available := a.config()
		if !available || s.PolicyMode != "database" {
			return nil, errors.New("approval workflow requires database policy mode")
		}
		a.workflow, err = loadWorkflow(o.workflowFile)
		if err != nil {
			return nil, err
		}
		if a.google != nil {
			a.google.memberDomains = a.workflow.domains
		}
	} else if o.accessWrites {
		return nil, errors.New("access changes require workflow configuration")
	}
	if o.configWrites && o.configServiceFile == "" && !o.demo {
		return nil, errors.New("configuration changes require a configuration service")
	}
	if o.configServiceFile != "" {
		if o.demo || !strings.HasPrefix(o.origin, "https://") {
			return nil, errors.New("configuration service requires a real HTTPS console")
		}
		a.bridge, err = loadBridgeService(o.configServiceFile)
		if err != nil {
			return nil, err
		}
	} else if o.demo {
		seedDemoAudit(a)
	}
	if !o.demo {
		a.deviceAudit, err = loadDeviceAuditService(o.deviceAuditFile)
		if err != nil {
			if a.workflow != nil && a.workflow.store != nil {
				a.workflow.store.close()
			}
			if a.bridge != nil && a.bridge.store != nil {
				a.bridge.store.close()
			}
			return nil, err
		}
	}
	return a, nil
}
func randomToken() string {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic("secure randomness unavailable")
	}
	return base64.RawURLEncoding.EncodeToString(b)
}
func respond(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}
func fail(w http.ResponseWriter, status int, message string) {
	respond(w, status, map[string]string{"error": message})
}
func body(w http.ResponseWriter, r *http.Request, v any) bool {
	return bodyLimit(w, r, v, 8192)
}
func bodyLimit(w http.ResponseWriter, r *http.Request, v any, limit int64) bool {
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		fail(w, 415, "Expected JSON")
		return false
	}
	d := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	d.DisallowUnknownFields()
	if d.Decode(v) != nil || d.Decode(&struct{}{}) != io.EOF {
		fail(w, 400, "Invalid request")
		return false
	}
	return true
}
func (a *app) auth(r *http.Request) (session, bool) {
	if a.o.demo {
		return session{csrf: "local-demo"}, true
	}
	c, e := r.Cookie(a.sessionCookieName())
	if e != nil {
		return session{}, false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	s, ok := a.sessions[c.Value]
	allowed := a.google == nil
	if a.google != nil {
		allowed = a.google.allowed(s.email)
		if s.member {
			allowed = a.google.memberAllowed(s.email)
		}
	}
	if ok && time.Now().Before(s.expires) && allowed {
		return s, true
	}
	delete(a.sessions, c.Value)
	return session{}, false
}
func (a *app) handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; font-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		u, _ := url.Parse(a.o.origin)
		if r.Host != u.Host {
			fail(w, 403, "Invalid host")
			return
		}
		if r.Method != "GET" && r.Method != "POST" {
			fail(w, 405, "Method not allowed")
			return
		}
		if r.Method == "POST" && r.Header.Get("Origin") != a.o.origin {
			fail(w, 403, "Invalid origin")
			return
		}
		if r.URL.Path == "/api/login" && r.Method == "POST" {
			if a.google != nil {
				fail(w, 404, "Token login is unavailable")
				return
			}
			a.login(w, r)
			return
		}
		if a.google != nil && r.Method == "GET" {
			switch r.URL.Path {
			case "/auth/google/start", "/auth/google/member/start":
				if r.URL.Path == "/auth/google/member/start" && a.workflow == nil {
					fail(w, 503, "Company requests are unavailable")
					return
				}
				a.googleStart(w, r)
				return
			case "/auth/google/callback":
				a.googleCallback(w, r)
				return
			case "/auth/google/error":
				a.googleErrorPage(w, r)
				return
			}
		}
		if strings.HasPrefix(r.URL.Path, "/gateway-config/") {
			a.gatewayConfig(w, r)
			return
		}
		s, ok := a.auth(r)
		if r.URL.Path == "/api/session" && r.Method == "GET" {
			mode := "token"
			if a.google != nil {
				mode = "google"
			} else if a.o.demo {
				mode = "demo"
			}
			role := ""
			if ok {
				role = "admin"
				if s.member {
					role = "member"
				}
			}
			respond(w, 200, map[string]any{"authenticated": ok, "demo": a.o.demo, "csrf": s.csrf, "authMode": mode, "role": role, "publicSiteURL": a.o.publicSite})
			return
		}
		if r.URL.Path == "/health" && r.Method == "GET" {
			respond(w, 200, map[string]bool{"ok": true})
			return
		}
		if strings.HasPrefix(r.URL.Path, "/api/") {
			ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
			defer cancel()
			r = r.WithContext(ctx)
			if !ok {
				fail(w, 401, "Sign in to continue")
				return
			}
			if r.Method == "POST" && subtle.ConstantTimeCompare([]byte(r.Header.Get("X-CSRF-Token")), []byte(s.csrf)) != 1 {
				fail(w, 403, "Invalid request token")
				return
			}
			if r.URL.Path == "/api/logout" && r.Method == "POST" {
				if c, e := r.Cookie(a.sessionCookieName()); e == nil {
					a.mu.Lock()
					delete(a.sessions, c.Value)
					a.mu.Unlock()
				}
				if a.google != nil {
					if id := a.google.cancel(r); id != "" {
						a.mu.Lock()
						delete(a.sessions, id)
						a.mu.Unlock()
					}
					a.google.flowCookie(w, "", -1)
				}
				a.cookie(w, "", -1)
				respond(w, 200, map[string]bool{"ok": true})
				return
			}
			if r.URL.Path == "/api/member" || strings.HasPrefix(r.URL.Path, "/api/member/") {
				a.memberRequest(w, r, s)
				return
			}
			if s.member {
				fail(w, 403, "Administrator access required")
				return
			}
			if r.URL.Path == "/api/activity" {
				a.activity(w, r)
				return
			}
			if r.URL.Path == "/api/audit" {
				a.auditList(w, r)
				return
			}
			if r.URL.Path == "/api/audit/export" {
				a.auditExport(w, r)
				return
			}
			if r.URL.Path == "/api/bridge-config" {
				a.bridgeConfig(w, r, s)
				return
			}
			if r.URL.Path == "/api/requests/review" {
				a.reviewRequest(w, r, s)
				return
			}
			if r.URL.Path == "/api/requests/invite" {
				a.inviteUser(w, r, s)
				return
			}
			if r.URL.Path == "/api/requests/invite/cancel" {
				a.cancelInvite(w, r, s)
				return
			}
			if r.URL.Path == "/api/snapshot" && r.Method == "GET" {
				a.getSnapshot(w, r)
				return
			}
			if strings.HasPrefix(r.URL.Path, "/api/workflow") {
				a.workflowRequest(w, r, s)
				return
			}
			if r.URL.Path == "/api/preauth-keys" {
				a.preAuthKeys(w, r, s)
				return
			}
			if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/preauth-keys/") {
				a.preAuthKeyAction(w, r, s)
				return
			}
			if r.Method == "POST" && r.URL.Path == "/api/machines/bulk" {
				a.bulkMachines(w, r, s)
				return
			}
			if r.Method == "POST" && strings.HasPrefix(r.URL.Path, "/api/machines/") {
				a.machine(w, r, s)
				return
			}
			fail(w, 404, "Unknown action")
			return
		}
		if r.Method != "GET" {
			fail(w, 405, "Method not allowed")
			return
		}
		if r.URL.Path == "/" && ok && s.member {
			http.Redirect(w, r, "/start", http.StatusSeeOther)
			return
		}
		files := map[string]string{"/": "index.html", "/start": "member.html", "/onboarding.js": "onboarding.js", "/member.js": "member.js", "/app.js": "app.js", "/style.css": "style.css", "/favicon.svg": "favicon.svg", "/google-sign-in.png": "google-sign-in.png"}
		name, found := files[r.URL.Path]
		if !found {
			http.NotFound(w, r)
			return
		}
		data, _ := assets.ReadFile("web/" + name)
		types := map[string]string{"index.html": "text/html; charset=utf-8", "member.html": "text/html; charset=utf-8", "onboarding.js": "text/javascript; charset=utf-8", "member.js": "text/javascript; charset=utf-8", "app.js": "text/javascript; charset=utf-8", "style.css": "text/css; charset=utf-8", "favicon.svg": "image/svg+xml", "google-sign-in.png": "image/png"}
		w.Header().Set("Content-Type", types[name])
		_, _ = w.Write(data)
	})
}
func (a *app) cookie(w http.ResponseWriter, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: a.sessionCookieName(), Value: value, Path: "/", HttpOnly: true, Secure: strings.HasPrefix(a.o.origin, "https://"), SameSite: http.SameSiteStrictMode, MaxAge: age})
}
func (a *app) sessionCookieName() string {
	if strings.HasPrefix(a.o.origin, "https://") {
		return "__Host-tailgate_session"
	}
	return "tailgate_session"
}

// clientIP returns the caller's address for rate limiting. The admin service
// only listens on loopback behind a reverse proxy. With trustRealIP (opt-in,
// for a proxy that overwrites X-Real-IP with its peer address) that header is
// used when the direct peer is loopback; it is never used from a remote peer.
func clientIP(r *http.Request, trustRealIP bool) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	peer := net.ParseIP(host)
	if err != nil || peer == nil {
		return ""
	}
	if trustRealIP && peer.IsLoopback() {
		if values := r.Header.Values("X-Real-IP"); len(values) == 1 {
			if real := net.ParseIP(strings.TrimSpace(values[0])); real != nil {
				return real.String()
			}
		}
	}
	return peer.String()
}

func (a *app) login(w http.ResponseWriter, r *http.Request) {
	var in struct {
		Token string `json:"token"`
	}
	if !body(w, r, &in) {
		return
	}
	ip := clientIP(r, a.o.trustRealIP)
	now := time.Now()
	a.mu.Lock()
	for k, v := range a.attempts {
		if now.After(v.until) {
			delete(a.attempts, k)
		}
	}
	// Reserve an attempt before the token is tested, so an exhausted client
	// cannot keep guessing and concurrent requests cannot overspend the budget.
	// When the client table is full, new clients share one overflow budget, so
	// every token test is still charged and a correct token is not refused
	// merely because many other clients failed.
	key := ip
	if a.attempts[key].count == 0 && len(a.attempts) >= 256 {
		key = loginOverflowKey
	}
	v := a.attempts[key]
	if v.count >= 5 {
		a.mu.Unlock()
		fail(w, 429, "Too many sign-in attempts. Try again in a minute.")
		return
	}
	if v.count == 0 {
		v.until = now.Add(time.Minute)
	}
	v.count++
	a.attempts[key] = v
	a.mu.Unlock()
	h := sha256.Sum256([]byte(in.Token))
	if !a.o.demo && subtle.ConstantTimeCompare(h[:], a.loginHash[:]) == 1 {
		// A correct token returns its reservation; failed guesses keep theirs.
		a.mu.Lock()
		if v, ok := a.attempts[key]; ok {
			if v.count--; v.count <= 0 {
				delete(a.attempts, key)
			} else {
				a.attempts[key] = v
			}
		}
		a.mu.Unlock()
		if s, ok := a.issueSession(w, "", "", time.Now().Add(8*time.Hour)); ok {
			respond(w, 200, map[string]string{"csrf": s.csrf})
		}
		return
	}
	fail(w, 401, "Sign-in failed")
}

// loginOverflowKey is not a valid IP, so no client can be keyed onto it directly.
const loginOverflowKey = "*overflow*"

func (a *app) issueSession(w http.ResponseWriter, email, subject string, expires time.Time) (session, bool) {
	return a.issueRoleSession(w, email, subject, expires, false)
}
func (a *app) issueRoleSession(w http.ResponseWriter, email, subject string, expires time.Time, member bool) (session, bool) {
	now := time.Now()
	if !expires.After(now) {
		if a.google == nil {
			fail(w, 403, "Sign-in expired")
		}
		return session{}, false
	}
	token := randomToken()
	s := session{id: token, csrf: randomToken(), expires: expires, email: email, subject: subject, member: member}
	a.mu.Lock()
	for k, v := range a.sessions {
		if now.After(v.expires) {
			delete(a.sessions, k)
		}
	}
	if len(a.sessions) >= 1024 {
		a.mu.Unlock()
		if a.google == nil {
			fail(w, 503, "Sign-in temporarily unavailable")
		}
		return session{}, false
	}
	a.sessions[token] = s
	a.mu.Unlock()
	a.cookie(w, token, int(expires.Sub(now).Seconds()))
	return s, true
}
func (a *app) upstream(method, path string, input any, output any) error {
	return a.upstreamContext(context.Background(), method, path, input, output)
}
func (a *app) upstreamContext(ctx context.Context, method, path string, input any, output any) error {
	key, err := secret(a.o.keyFile, 16)
	if err != nil {
		return errors.New("Headscale API credential is unavailable")
	}
	var payload io.Reader
	if input != nil {
		b, _ := json.Marshal(input)
		payload = bytes.NewReader(b)
	}
	r, err := http.NewRequestWithContext(ctx, method, a.o.upstream+path, payload)
	if err != nil {
		return errors.New("invalid upstream request")
	}
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("Accept", "application/json")
	if input != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	response, err := a.client.Do(r)
	if err != nil {
		return errors.New("Headscale is unavailable")
	}
	defer response.Body.Close()
	b, err := io.ReadAll(io.LimitReader(response.Body, maxResponse+1))
	if err != nil || len(b) > maxResponse {
		return errors.New("invalid Headscale response")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return fmt.Errorf("Headscale rejected the request (%d)", response.StatusCode)
	}
	if output != nil && json.Unmarshal(b, output) != nil {
		return errors.New("invalid Headscale response")
	}
	return nil
}
func readBounded(path string) ([]byte, error) {
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	b, e := io.ReadAll(io.LimitReader(f, maxResponse+1))
	if len(b) > maxResponse {
		return nil, errors.New("configuration too large")
	}
	return b, e
}
func (a *app) config() (settings, string, bool) {
	var c struct {
		URL string `json:"server_url"`
		DNS struct {
			Magic    bool     `json:"magic_dns"`
			Base     string   `json:"base_domain"`
			Override bool     `json:"override_local_dns"`
			Search   []string `json:"search_domains"`
			Records  string   `json:"extra_records_path"`
			Names    struct {
				Global []string            `json:"global"`
				Split  map[string][]string `json:"split"`
			} `json:"nameservers"`
		} `json:"dns"`
		Policy struct {
			Mode string `json:"mode"`
			Path string `json:"path"`
		} `json:"policy"`
		DERP struct {
			URLs   []string `json:"urls"`
			Server struct {
				Enabled bool `json:"enabled"`
			} `json:"server"`
			Paths []string `json:"paths"`
		} `json:"derp"`
	}
	b, e := readBounded(a.o.configFile)
	if e != nil || json.Unmarshal(b, &c) != nil {
		return settings{}, "", false
	}
	s := settings{ControlURL: c.URL, DeviceDomain: c.DNS.Base, MagicDNS: c.DNS.Magic, OverrideDNS: c.DNS.Override, Global: c.DNS.Names.Global, Split: c.DNS.Names.Split, Search: c.DNS.Search, PolicyMode: c.Policy.Mode, OwnRelaysOnly: len(c.DERP.URLs) == 0 && (c.DERP.Server.Enabled || len(c.DERP.Paths) > 0)}
	if b, e := readBounded(c.DNS.Records); e == nil {
		_ = json.Unmarshal(b, &s.Records)
	}
	policy := ""
	if c.Policy.Mode == "file" {
		if b, e := readBounded(c.Policy.Path); e == nil {
			policy = string(b)
		}
	}
	return s, policy, true
}
func snapshotETag(s snapshot) string {
	s.UpdatedAt = ""
	if s.Workflow != nil && s.Workflow.InventoryStatus != nil {
		wfCopy := *s.Workflow
		statusCopy := *s.Workflow.InventoryStatus
		statusCopy.GuardHeartbeatAt = ""
		wfCopy.InventoryStatus = &statusCopy
		s.Workflow = &wfCopy
	}
	if len(s.Bridge) > 0 {
		var bridgeObj map[string]any
		if json.Unmarshal(s.Bridge, &bridgeObj) == nil {
			if tel, ok := bridgeObj["telemetry"].(map[string]any); ok {
				for _, v := range tel {
					if entry, ok := v.(map[string]any); ok {
						delete(entry, "last_poll_at")
					}
				}
				if stripped, err := json.Marshal(bridgeObj); err == nil {
					s.Bridge = stripped
				}
			}
		}
	}
	b, err := json.Marshal(s)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(b)
	return fmt.Sprintf(`"%x"`, sum)
}

func stripWeakETag(tag string) string {
	tag = strings.TrimSpace(tag)
	if strings.HasPrefix(tag, "W/") {
		return strings.TrimSpace(tag[2:])
	}
	return tag
}

func etagMatches(values []string, etag string) bool {
	if etag == "" {
		return false
	}
	target := stripWeakETag(etag)
	for _, header := range values {
		for _, part := range strings.Split(header, ",") {
			candidate := strings.TrimSpace(part)
			if candidate == "" {
				continue
			}
			if candidate == "*" || stripWeakETag(candidate) == target {
				return true
			}
		}
	}
	return false
}

func respondSnapshot(w http.ResponseWriter, r *http.Request, data snapshot) {
	etag := snapshotETag(data)
	if etag != "" {
		w.Header().Set("ETag", etag)
		if etagMatches(r.Header.Values("If-None-Match"), etag) {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	respond(w, 200, data)
}

func (a *app) getSnapshot(w http.ResponseWriter, r *http.Request) {
	if a.o.demo {
		a.mu.Lock()
		defer a.mu.Unlock()
		data := a.demo
		data.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
		data.Bridge = a.bridgeSnapshot()
		respondSnapshot(w, r, data)
		return
	}
	s, p, ok := a.config()
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	var (
		wg            sync.WaitGroup
		approvalNodes []approvalNode
		publicNodes   []node
		nodeErr       error
		users         struct {
			Users []user `json:"users"`
		}
		userErr error
	)

	wg.Add(1)
	go func() {
		defer wg.Done()
		if a.workflow != nil {
			approvalNodes, nodeErr = a.approvalInventory(ctx)
		} else {
			var v struct {
				Nodes []node `json:"nodes"`
			}
			nodeErr = a.upstreamContext(ctx, "GET", "/api/v1/node", nil, &v)
			publicNodes = v.Nodes
		}
		if nodeErr != nil {
			cancel()
		}
	}()

	wg.Add(1)
	go func() {
		defer wg.Done()
		userErr = a.upstreamContext(ctx, "GET", "/api/v1/user", nil, &users)
		if userErr != nil {
			cancel()
		}
	}()

	var policyPrefetch *prefetchedPolicy
	if s.PolicyMode == "database" {
		policyPrefetch = &prefetchedPolicy{}
		wg.Add(1)
		go func() {
			defer wg.Done()
			var v struct {
				Policy string `json:"policy"`
			}
			if err := a.upstreamContext(ctx, "GET", "/api/v1/policy", nil, &v); err == nil {
				p = v.Policy
				policyPrefetch.raw = v.Policy
			} else {
				policyPrefetch.err = err
			}
		}()
	}

	wg.Wait()

	if nodeErr != nil {
		fail(w, 502, nodeErr.Error())
		return
	}
	if userErr != nil {
		fail(w, 502, userErr.Error())
		return
	}

	var workflowData *workflowView
	if a.workflow != nil {
		var err error
		workflowData, err = a.workflowSnapshotFromNodes(r.Context(), approvalNodes, policyPrefetch)
		if err != nil {
			fail(w, 502, err.Error())
			return
		}
		publicNodes = projectApprovalNodes(approvalNodes)
	}
	if publicNodes == nil {
		publicNodes = []node{}
	}
	applyDeviceMetadata(a.o.deviceMetadataFile, publicNodes)
	applyAssetInventory(a.o.assetInventoryFile, approvalNodes, publicNodes)
	if a.workflow != nil {
		a.workflow.mu.RLock()
		receiptsCopy := make(map[string]deviceReceipt, len(a.workflow.state.Receipts))
		for id, rec := range a.workflow.state.Receipts {
			rec.Taxonomy = cloneTaxonomy(rec.Taxonomy)
			receiptsCopy[id] = rec
		}
		a.workflow.mu.RUnlock()
		applyLedgerTaxonomy(receiptsCopy, approvalNodes, publicNodes)
	}
	if workflowData != nil {
		for i := range publicNodes {
			if original, ok := workflowData.Owners[publicNodes[i].ID]; ok {
				publicNodes[i].User = original
			}
		}
	}
	if users.Users == nil {
		users.Users = []user{}
	}
	for i := range users.Users {
		users.Users[i].Role = a.userRole(users.Users[i].Email)
	}
	respondSnapshot(w, r, snapshot{Bridge: a.bridgeSnapshot(), Nodes: publicNodes, Users: users.Users, Settings: s, Policy: p, ConfigAvailable: ok, Writes: a.o.writes, KeyWrites: a.o.keyWrites, UpdatedAt: time.Now().UTC().Format(time.RFC3339), Workflow: workflowData, Operations: readOperations(a.o.operationsFile)})
}

var idPattern = regexp.MustCompile(`^[1-9][0-9]{0,19}$`)
var publicSiteDomain = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$`)
var namePattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

func validateKeyExpiryChange(currentExpiry, mode string) string {
	if expiredAt(currentExpiry) {
		return "Cannot change key expiry for an expired device; re-authenticate or re-enroll the device instead"
	}
	if mode == "enable" && currentExpiry != "" && !strings.HasPrefix(currentExpiry, "0001-") {
		return "Key expiry is already enabled; re-authenticate the device instead of extending its expiry"
	}
	return ""
}

func (w *workflow) keyExpiryChangeAllowed(id, mode string) (string, int) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused {
		return "Access changes are temporarily paused while an administrator reconciles the workflow", 409
	}
	if mode == "enable" {
		_, isWorkload := w.workloads[id]
		if !isWorkload {
			if r, ok := w.state.Receipts[id]; ok && r.Workload {
				isWorkload = true
			}
		}
		if isWorkload {
			return "Cannot enable key expiry for a pinned workload; workload lifetime is governed by workflow.json pins", 409
		}
	}
	return "", 0
}

func (w *workflow) cappedEnableKeyExpiry(id string, now time.Time) time.Time {
	target := now.Add(humanReceiptTTL)
	if w == nil {
		return target
	}
	w.mu.RLock()
	defer w.mu.RUnlock()
	if r, ok := w.state.Receipts[id]; ok && !r.ExpiryDisabled {
		if parsed, err := time.Parse(time.RFC3339Nano, r.Expiry); err == nil && parsed.After(now) && parsed.Before(target) {
			return parsed.UTC()
		}
	}
	return target
}

func (a *app) machine(w http.ResponseWriter, r *http.Request, s session) {
	if !a.o.demo && !a.o.writes {
		fail(w, 403, "Device changes are disabled")
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/machines/"), "/")
	if len(parts) != 2 || !idPattern.MatchString(parts[0]) {
		fail(w, 400, "Invalid device")
		return
	}
	id, action := parts[0], parts[1]
	if action == "routes" {
		a.machineRoutes(w, r, s, id)
		return
	}
	if action != "rename" && action != "expire" && action != "expiry" && action != "delete" {
		fail(w, 404, "Unknown action")
		return
	}
	if !a.o.demo && a.workflow != nil && action == "expiry" && !a.o.accessWrites {
		fail(w, 403, "Access changes are disabled")
		return
	}
	var in struct {
		Name         string `json:"name"`
		Confirmation string `json:"confirmation"`
		Mode         string `json:"mode"`
	}
	if !body(w, r, &in) {
		return
	}
	if action == "rename" && !namePattern.MatchString(in.Name) {
		fail(w, 400, "Use a lowercase device name with letters, numbers and hyphens (up to 63 characters)")
		return
	}
	if action == "expiry" && in.Mode != "disable" && in.Mode != "enable" {
		fail(w, 400, "Use mode \"disable\" or \"enable\"")
		return
	}
	if !a.o.demo && a.workflow != nil && action == "expiry" {
		a.workflow.opMu.Lock()
		defer a.workflow.opMu.Unlock()
		if msg, code := a.workflow.keyExpiryChangeAllowed(id, in.Mode); msg != "" {
			fail(w, code, msg)
			return
		}
	}
	var n node
	var prevName string
	if a.o.demo {
		a.mu.Lock()
		index := -1
		for i, v := range a.demo.Nodes {
			if v.ID == id {
				index = i
				n = v
				break
			}
		}
		if index < 0 {
			a.mu.Unlock()
			fail(w, 404, "Device not found")
			return
		}
		prevName = n.GivenName
		if prevName == "" {
			prevName = n.Name
		}
		if action != "rename" && in.Confirmation != n.GivenName {
			a.mu.Unlock()
			fail(w, 409, "Device name confirmation does not match")
			return
		}
		switch action {
		case "rename":
			a.demo.Nodes[index].GivenName = in.Name
		case "expire":
			a.demo.Nodes[index].Online = false
			a.demo.Nodes[index].Expiry = time.Now().UTC().Format(time.RFC3339)
		case "expiry":
			if msg := validateKeyExpiryChange(n.Expiry, in.Mode); msg != "" {
				a.mu.Unlock()
				fail(w, 409, msg)
				return
			}
			if in.Mode == "disable" {
				a.demo.Nodes[index].Expiry = ""
			} else {
				a.demo.Nodes[index].Expiry = time.Now().UTC().Add(humanReceiptTTL).Format(time.RFC3339)
			}
		case "delete":
			a.demo.Nodes = append(a.demo.Nodes[:index], a.demo.Nodes[index+1:]...)
		}
		a.mu.Unlock()
	} else {
		var v struct {
			Node node `json:"node"`
		}
		if e := a.upstreamContext(r.Context(), "GET", "/api/v1/node/"+id, nil, &v); e != nil {
			fail(w, 502, e.Error())
			return
		}
		n = v.Node
		name := n.GivenName
		if name == "" {
			name = n.Name
		}
		prevName = name
		if action != "rename" && in.Confirmation != name {
			fail(w, 409, "Device name confirmation does not match")
			return
		}
		if action == "expiry" {
			if msg := validateKeyExpiryChange(n.Expiry, in.Mode); msg != "" {
				fail(w, 409, msg)
				return
			}
		}
		// Confirm the current device name before withdrawing access. Grants must
		// be removed and read back before any managed expiry or deletion.
		if a.workflow != nil && (action == "expire" || action == "delete") {
			if !a.o.accessWrites {
				fail(w, 403, "Access changes are disabled")
				return
			}
			if err := a.withdrawDevice(r.Context(), id); err != nil {
				fail(w, 409, err.Error())
				return
			}
		}
		path := "/api/v1/node/" + id
		method := "POST"
		switch action {
		case "rename":
			path += "/rename/" + url.PathEscape(in.Name)
		case "expire":
			path += "/expire"
		case "expiry":
			if in.Mode == "disable" {
				path += "/expire?disableExpiry=true"
			} else {
				now := time.Now().UTC()
				expiry := now.Add(humanReceiptTTL)
				if a.workflow != nil {
					expiry = a.workflow.cappedEnableKeyExpiry(id, now)
				}
				path += "/expire?expiry=" + url.QueryEscape(expiry.Format(time.RFC3339))
			}
		case "delete":
			method = "DELETE"
		}
		if e := a.upstreamContext(r.Context(), method, path, nil, nil); e != nil {
			fail(w, 502, e.Error())
			return
		}
	}
	actorLabel := a.auditActor(s)
	auditAction := map[string]string{
		"rename": "device-renamed",
		"expire": "device-expired",
		"delete": "device-deleted",
	}[action]
	if action == "expiry" {
		if in.Mode == "disable" {
			auditAction = "device-expiry-disabled"
		} else {
			auditAction = "device-expiry-enabled"
		}
	}
	entry := deviceAudit{
		At:       time.Now().UTC().Format(time.RFC3339),
		Actor:    actorLabel,
		Action:   auditAction,
		DeviceID: id,
		Device:   prevName,
	}
	if action == "rename" {
		entry.NewName = in.Name
	}
	if err := a.deviceAudit.record(entry); err != nil {
		log.Printf("device_audit_error action=%s id=%s actor=%q err=%v", action, id, actorLabel, err)
	}
	log.Printf("device_action action=%s id=%s actor=%q result=success demo=%t", action, id, actorLabel, a.o.demo)
	respond(w, 200, map[string]bool{"ok": true})
}

const (
	maxBulkDevices     = 50
	bulkRequestTimeout = 15 * time.Second
)

type bulkDevice struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

type bulkResult struct {
	ID    string `json:"id"`
	Name  string `json:"name"`
	Error string `json:"error,omitempty"`
}

func expectedBulkConfirmation(action string, devices []bulkDevice) string {
	if len(devices) == 1 {
		return devices[0].Name
	}
	verb := "expire"
	if action == "delete" {
		verb = "remove"
	}
	return fmt.Sprintf("%s %d", verb, len(devices))
}

func (a *app) bulkMachines(w http.ResponseWriter, r *http.Request, s session) {
	if !a.o.demo && !a.o.writes {
		fail(w, 403, "Device changes are disabled")
		return
	}
	var in struct {
		Action       string       `json:"action"`
		Devices      []bulkDevice `json:"devices"`
		Confirmation string       `json:"confirmation"`
	}
	if !body(w, r, &in) {
		return
	}
	if in.Action != "expire" && in.Action != "delete" {
		fail(w, 400, "Unknown action")
		return
	}
	if len(in.Devices) == 0 {
		fail(w, 400, "Select at least one device")
		return
	}
	if len(in.Devices) > maxBulkDevices {
		fail(w, 400, "Bulk actions are limited to 50 devices at a time")
		return
	}
	seen := make(map[string]struct{}, len(in.Devices))
	for _, d := range in.Devices {
		if !idPattern.MatchString(d.ID) {
			fail(w, 400, "Invalid device")
			return
		}
		if _, dup := seen[d.ID]; dup {
			fail(w, 400, "Duplicate device in request")
			return
		}
		seen[d.ID] = struct{}{}
		if d.Name == "" {
			fail(w, 400, "Device name confirmation is required")
			return
		}
	}
	if in.Confirmation != expectedBulkConfirmation(in.Action, in.Devices) {
		fail(w, 409, "Bulk confirmation does not match")
		return
	}
	if !a.o.demo && a.workflow != nil && !a.o.accessWrites {
		fail(w, 403, "Access changes are disabled")
		return
	}

	succeeded := []bulkResult{}
	failed := []bulkResult{}

	if a.o.demo {
		a.mu.Lock()
		for _, d := range in.Devices {
			index := -1
			var n node
			for i, v := range a.demo.Nodes {
				if v.ID == d.ID {
					index = i
					n = v
					break
				}
			}
			if index < 0 {
				failed = append(failed, bulkResult{ID: d.ID, Name: d.Name, Error: "Device not found"})
				log.Printf("device_action action=%s id=%s result=failed demo=%t", in.Action, d.ID, a.o.demo)
				continue
			}
			name := n.GivenName
			if name == "" {
				name = n.Name
			}
			if d.Name != name {
				failed = append(failed, bulkResult{ID: d.ID, Name: d.Name, Error: "Device name confirmation does not match"})
				log.Printf("device_action action=%s id=%s result=failed demo=%t", in.Action, d.ID, a.o.demo)
				continue
			}
			switch in.Action {
			case "expire":
				a.demo.Nodes[index].Online = false
				a.demo.Nodes[index].Expiry = time.Now().UTC().Format(time.RFC3339)
			case "delete":
				a.demo.Nodes = append(a.demo.Nodes[:index], a.demo.Nodes[index+1:]...)
			}
			succeeded = append(succeeded, bulkResult{ID: d.ID, Name: name})
			log.Printf("device_action action=%s id=%s result=success demo=%t", in.Action, d.ID, a.o.demo)
		}
		a.mu.Unlock()
	} else {
		ctx, cancel := context.WithTimeout(r.Context(), bulkRequestTimeout)
		defer cancel()

		// Confirm every requested device's current name before withdrawing
		// workflow access or mutating Headscale.
		verified := make([]bulkDevice, 0, len(in.Devices))
		for _, d := range in.Devices {
			if ctx.Err() != nil {
				failed = append(failed, bulkResult{ID: d.ID, Name: d.Name, Error: "Bulk request timed out"})
				log.Printf("device_action action=%s id=%s result=failed demo=%t", in.Action, d.ID, a.o.demo)
				continue
			}
			var v struct {
				Node node `json:"node"`
			}
			if e := a.upstreamContext(ctx, "GET", "/api/v1/node/"+d.ID, nil, &v); e != nil {
				errMsg := e.Error()
				if ctx.Err() != nil {
					errMsg = "Bulk request timed out"
				}
				failed = append(failed, bulkResult{ID: d.ID, Name: d.Name, Error: errMsg})
				log.Printf("device_action action=%s id=%s result=failed demo=%t", in.Action, d.ID, a.o.demo)
				continue
			}
			n := v.Node
			name := n.GivenName
			if name == "" {
				name = n.Name
			}
			if d.Name != name {
				failed = append(failed, bulkResult{ID: d.ID, Name: d.Name, Error: "Device name confirmation does not match"})
				log.Printf("device_action action=%s id=%s result=failed demo=%t", in.Action, d.ID, a.o.demo)
				continue
			}
			verified = append(verified, bulkDevice{ID: d.ID, Name: name})
		}

		// Withdraw workflow grants for all verified devices in a single
		// combined policy update and revision bump.
		if a.workflow != nil && len(verified) > 0 {
			ids := make([]string, len(verified))
			for i, d := range verified {
				ids[i] = d.ID
			}
			if err := a.withdrawDevices(ctx, ids); err != nil {
				errMsg := err.Error()
				if ctx.Err() != nil {
					errMsg = "Bulk request timed out"
				}
				for _, d := range verified {
					failed = append(failed, bulkResult{ID: d.ID, Name: d.Name, Error: errMsg})
					log.Printf("device_action action=%s id=%s result=failed demo=%t", in.Action, d.ID, a.o.demo)
				}
				verified = nil
			}
		}

		for _, d := range verified {
			if ctx.Err() != nil {
				failed = append(failed, bulkResult{ID: d.ID, Name: d.Name, Error: "Bulk request timed out"})
				log.Printf("device_action action=%s id=%s result=failed demo=%t", in.Action, d.ID, a.o.demo)
				continue
			}
			path := "/api/v1/node/" + d.ID
			method := "POST"
			if in.Action == "expire" {
				path += "/expire"
			} else {
				method = "DELETE"
			}
			if e := a.upstreamContext(ctx, method, path, nil, nil); e != nil {
				errMsg := e.Error()
				if ctx.Err() != nil {
					errMsg = "Bulk request timed out"
				}
				failed = append(failed, bulkResult{ID: d.ID, Name: d.Name, Error: errMsg})
				log.Printf("device_action action=%s id=%s result=failed demo=%t", in.Action, d.ID, a.o.demo)
				continue
			}
			succeeded = append(succeeded, bulkResult{ID: d.ID, Name: d.Name})
			log.Printf("device_action action=%s id=%s result=success demo=%t", in.Action, d.ID, a.o.demo)
		}
	}

	if len(succeeded) > 0 {
		actorLabel := a.auditActor(s)
		auditAction := "device-expired"
		if in.Action == "delete" {
			auditAction = "device-deleted"
		}
		now := time.Now().UTC().Format(time.RFC3339)
		for _, d := range succeeded {
			entry := deviceAudit{
				At:       now,
				Actor:    actorLabel,
				Action:   auditAction,
				DeviceID: d.ID,
				Device:   d.Name,
			}
			if err := a.deviceAudit.record(entry); err != nil {
				log.Printf("device_audit_error action=%s id=%s actor=%q err=%v", in.Action, d.ID, actorLabel, err)
			}
		}
	}

	respond(w, 200, map[string]any{"succeeded": succeeded, "failed": failed})
}

// routeChangeAllowed reports why a route change must be refused under the
// approval workflow. The caller must hold opMu.
func (w *workflow) routeChangeAllowed(id string) (string, int) {
	w.mu.RLock()
	defer w.mu.RUnlock()
	if w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused {
		return "Access changes are temporarily paused while an administrator reconciles the workflow", 409
	}
	if !slices.Contains(w.state.Plan.Devices, id) {
		return "Routes can only be approved for approved devices", 403
	}
	return "", 0
}

func hasExitRoute(routes []string) bool {
	return slices.Contains(routes, "0.0.0.0/0") || slices.Contains(routes, "::/0")
}

func validateRoutes(submitted, available, approved []string) ([]string, error) {
	if submitted == nil {
		return nil, errors.New("Route selection is required")
	}
	if len(submitted) > 256 {
		return nil, errors.New("Too many routes selected")
	}
	allowed := make(map[string]bool, len(available)+len(approved))
	for _, r := range available {
		allowed[r] = true
	}
	for _, r := range approved {
		allowed[r] = true
	}
	clean := make([]string, 0, len(submitted))
	seen := make(map[string]bool, len(submitted))
	for _, raw := range submitted {
		p, err := netip.ParsePrefix(raw)
		if err != nil || !p.IsValid() || p.Addr().Is4In6() || p.Masked() != p || p.String() != raw {
			return nil, errors.New("Invalid route CIDR")
		}
		if !allowed[raw] {
			return nil, errors.New("Route is not advertised by this device")
		}
		if !seen[raw] {
			seen[raw] = true
			clean = append(clean, raw)
		}
	}
	return clean, nil
}

func (a *app) machineRoutes(w http.ResponseWriter, r *http.Request, s session, id string) {
	if !a.o.demo && a.workflow != nil && !a.o.accessWrites {
		fail(w, 403, "Access changes are disabled")
		return
	}
	var in struct {
		Routes []string `json:"routes"`
	}
	if !body(w, r, &in) {
		return
	}
	var (
		clean      []string
		previous   []string
		deviceName string
	)
	if a.o.demo {
		a.mu.Lock()
		index := -1
		for i, v := range a.demo.Nodes {
			if v.ID == id {
				index = i
				break
			}
		}
		if index < 0 {
			a.mu.Unlock()
			fail(w, 404, "Device not found")
			return
		}
		var err error
		clean, err = validateRoutes(in.Routes, a.demo.Nodes[index].AvailableRoutes, a.demo.Nodes[index].Routes)
		if err != nil {
			a.mu.Unlock()
			fail(w, 400, err.Error())
			return
		}
		previous = append([]string(nil), a.demo.Nodes[index].Routes...)
		deviceName = a.demo.Nodes[index].GivenName
		if deviceName == "" {
			deviceName = a.demo.Nodes[index].Name
		}
		a.demo.Nodes[index].Routes = clean
		a.mu.Unlock()
	} else {
		if a.workflow != nil {
			// Route approval changes the effective network, so it follows the same
			// serialization, lockdown, and approved-device rules as access changes.
			a.workflow.opMu.Lock()
			defer a.workflow.opMu.Unlock()
			if msg, code := a.workflow.routeChangeAllowed(id); msg != "" {
				fail(w, code, msg)
				return
			}
		}
		var v struct {
			Node node `json:"node"`
		}
		if e := a.upstreamContext(r.Context(), "GET", "/api/v1/node/"+id, nil, &v); e != nil {
			log.Printf("device_action action=routes id=%s routes=%d result=error demo=false", id, len(in.Routes))
			fail(w, 502, e.Error())
			return
		}
		var err error
		clean, err = validateRoutes(in.Routes, v.Node.AvailableRoutes, v.Node.Routes)
		if err != nil {
			fail(w, 400, err.Error())
			return
		}
		if a.workflow != nil && hasExitRoute(clean) && !hasExitRoute(v.Node.Routes) {
			a.workflow.mu.RLock()
			pinned := a.workflow.workloads[id].ID != ""
			a.workflow.mu.RUnlock()
			if !pinned {
				fail(w, 403, "Exit-node routes require an approved pinned workload")
				return
			}
		}
		previous = append([]string(nil), v.Node.Routes...)
		deviceName = v.Node.GivenName
		if deviceName == "" {
			deviceName = v.Node.Name
		}
		payload := struct {
			Routes []string `json:"routes"`
		}{Routes: clean}
		if e := a.upstreamContext(r.Context(), "POST", "/api/v1/node/"+id+"/approve_routes", payload, nil); e != nil {
			log.Printf("device_action action=routes id=%s routes=%d result=error demo=false", id, len(clean))
			fail(w, 502, e.Error())
			return
		}
	}
	actorLabel := a.auditActor(s)
	added, removed := diffAccounts(previous, clean)
	entry := deviceAudit{
		At:            time.Now().UTC().Format(time.RFC3339),
		Actor:         actorLabel,
		Action:        "device-routes-updated",
		DeviceID:      id,
		Device:        deviceName,
		AddedRoutes:   added,
		RemovedRoutes: removed,
	}
	if a.workflow != nil && !a.o.demo && (a.deviceAudit == nil || a.deviceAudit.store == nil) {
		// Preserve durable persistence across restarts when workflow mode runs
		// without a dedicated --device-audit-file.
		a.workflow.mu.Lock()
		prevAudit := append([]workflowAudit{}, a.workflow.state.Audit...)
		a.workflow.state.Audit = append(a.workflow.state.Audit, workflowAudit{
			At:       entry.At,
			Actor:    actorLabel,
			Action:   "device-routes-updated",
			Proposal: id,
			Revision: a.workflow.state.Revision,
			Detail:   formatDeviceDetails(entry),
		})
		if len(a.workflow.state.Audit) > 512 {
			a.workflow.state.Audit = a.workflow.state.Audit[len(a.workflow.state.Audit)-512:]
		}
		if a.workflow.store != nil {
			if err := a.workflow.store.write(a.workflow.state); err != nil {
				a.workflow.state.Audit = prevAudit
				log.Printf("device_audit_error action=routes id=%s actor=%q err=%v", id, actorLabel, err)
			}
		}
		a.workflow.mu.Unlock()
	} else if err := a.deviceAudit.record(entry); err != nil {
		log.Printf("device_audit_error action=routes id=%s actor=%q err=%v", id, actorLabel, err)
	}
	log.Printf("device_action action=routes id=%s routes=%d result=success demo=%t", id, len(clean), a.o.demo)
	respond(w, 200, map[string]bool{"ok": true})
}
func (a *app) userRole(email string) string {
	if a == nil || a.google == nil {
		return "member"
	}
	return roleForEmail(a.google.admins, email)
}

func demoData() snapshot {
	now := time.Now().UTC()
	alice := user{ID: "1", Name: "alice", DisplayName: "Alice Chen", Email: "alice@example.com", Role: "admin", Provider: "oidc", CreatedAt: now.Add(-30 * 24 * time.Hour).Format(time.RFC3339)}
	bob := user{ID: "2", Name: "bob", DisplayName: "Bob Rivera", Email: "bob@example.com", Role: "member", Provider: "oidc", CreatedAt: alice.CreatedAt}
	nodes := []node{
		{ID: "1", GivenName: "alice-macbook", Name: "Alice’s MacBook", IPs: []string{"100.64.0.2"}, User: alice, Online: true, OS: "macOS", Version: "1.102.5"},
		{ID: "2", GivenName: "build-01", Name: "build-01", IPs: []string{"100.64.0.10"}, User: alice, Online: true, OS: "Linux", Version: "1.102.5", Tags: []string{"tag:build"}, Routes: []string{}, AvailableRoutes: []string{"0.0.0.0/0", "::/0", "10.40.0.0/16"}},
		{ID: "3", GivenName: "design-desktop", Name: "design-desktop", IPs: []string{"100.64.0.12"}, User: bob, Online: false, OS: "Windows", Version: "1.102.5", LastSeen: now.Add(-2 * time.Hour).Format(time.RFC3339)},
		{ID: "4", GivenName: "exit-london", Name: "exit-london", IPs: []string{"100.64.0.20"}, User: alice, Online: true, OS: "Linux", Version: "1.102.5", Tags: []string{"tag:exit"}, Routes: []string{"0.0.0.0/0", "::/0", "10.20.0.0/16"}, AvailableRoutes: []string{"0.0.0.0/0", "::/0", "10.20.0.0/16", "10.30.0.0/16"}},
		{ID: "5", GivenName: "bob-iphone", Name: "Bob’s iPhone", IPs: []string{"100.64.0.30"}, User: bob, Online: true, OS: "iOS", OSVersion: "18.0", Model: "iPhone14,7", Architecture: "arm64", Version: "1.102.5"},
		{ID: "6", GivenName: "dev-workstation", Name: "dev-workstation", IPs: []string{"100.64.0.40"}, User: alice, Online: false, OS: "Linux", Version: "1.102.5", Tags: []string{"tag:dev"}, LastSeen: now.Add(-22 * time.Hour).Format(time.RFC3339)},
	}
	for i := range nodes {
		nodes[i].CreatedAt = alice.CreatedAt
		if len(nodes[i].Tags) == 0 {
			switch nodes[i].ID {
			case "1":
				nodes[i].Expiry = now.Add(14 * 24 * time.Hour).Format(time.RFC3339)
			case "3":
				nodes[i].Expiry = now.Add(6 * 24 * time.Hour).Format(time.RFC3339)
			default:
				nodes[i].Expiry = now.Add(60 * 24 * time.Hour).Format(time.RFC3339)
			}
		}
	}
	return snapshot{Demo: true, Writes: true, KeyWrites: true, ConfigAvailable: true, Nodes: nodes, Users: []user{alice, bob}, Policy: "{\n  \"grants\": []\n}\n", Settings: settings{ControlURL: "https://control.example.com", DeviceDomain: "mesh.example.com", MagicDNS: true, PolicyMode: "file", OwnRelaysOnly: true, Records: []record{{Name: "dashboard.apps.example.com", Type: "A", Value: "100.64.0.10"}}}}
}
func (a *app) close() {
	if a == nil {
		return
	}
	if a.workflow != nil && a.workflow.store != nil {
		a.workflow.store.close()
	}
	if a.google != nil && a.google.identityStore != nil {
		a.google.identityStore.close()
	}
	if a.bridge != nil && a.bridge.store != nil {
		a.bridge.store.close()
	}
	if a.deviceAudit != nil {
		a.deviceAudit.close()
	}
}

func runOperatorCLI(o options, operatorFile string, operatorApply, offlineEmergency bool, defaultSocket string, out io.Writer) error {
	if operatorFile == "" {
		return errors.New("operator request file is required")
	}
	if offlineEmergency {
		if o.operatorSocket != "" {
			return errors.New("--offline-emergency cannot be combined with --operator-socket")
		}
		if o.origin == "" {
			o.origin = "http://" + o.listen
		}
		a, err := newApp(o)
		if err != nil {
			if strings.Contains(err.Error(), "already in use") {
				return fmt.Errorf("offline emergency mode failed (is tailgate-admin still running?): %w", err)
			}
			return err
		}
		defer a.close()
		if o.googleFile == "" || o.loginFile != "" {
			return errors.New("operator mode requires the existing Google administrator configuration")
		}
		return a.operatorApproval(operatorFile, operatorApply, out)
	}
	sockPath := o.operatorSocket
	if sockPath == "" {
		if operatorSocketExists(defaultSocket) {
			sockPath = defaultSocket
		} else {
			return errors.New("operator mode requires --operator-socket (or --offline-emergency when tailgate-admin is stopped)")
		}
	}
	return sendOperatorSocketRequest(sockPath, operatorFile, operatorApply, out)
}

func main() {
	var o options
	o.activityFile = os.Getenv("TAILGATE_ACTIVITY_FILE")
	var operatorFile, withdrawLedger string
	var operatorApply, offlineEmergency bool
	flag.StringVar(&operatorFile, "operator-request-file", "", "private reviewed access request; sent over --operator-socket or run offline with --offline-emergency")
	flag.BoolVar(&operatorApply, "operator-apply", false, "apply the reviewed operator request; default is review only")
	flag.StringVar(&o.operatorSocket, "operator-socket", "", "root/service-only Unix domain control socket path for non-disruptive operator CLI requests")
	flag.BoolVar(&offlineEmergency, "offline-emergency", false, "disaster-recovery offline operator execution using exclusive state locks (requires tailgate-admin to be stopped)")
	flag.StringVar(&o.listen, "listen", "127.0.0.1:18100", "numeric loopback listener")
	flag.StringVar(&o.origin, "origin", "", "exact browser origin (defaults to http://listen)")
	flag.BoolVar(&o.demo, "demo", false, "local, fictitious in-memory preview")
	flag.BoolVar(&o.writes, "allow-device-changes", false, "enable authenticated rename/expire/remove")
	flag.BoolVar(&o.keyWrites, "allow-key-changes", false, "enable authenticated pre-auth key creation and revocation")
	flag.StringVar(&o.upstream, "headscale-url", "", "private Headscale HTTP(S) origin")
	flag.StringVar(&o.keyFile, "api-key-file", "", "owner-only Headscale API credential file")
	flag.BoolVar(&o.trustRealIP, "trust-proxy-real-ip", false, "key sign-in rate limits on X-Real-IP from a loopback reverse proxy that overwrites it with the client address")
	flag.StringVar(&o.loginFile, "login-token-file", "", "owner-only separate admin login token (at least 32 characters)")
	flag.StringVar(&o.configFile, "config-file", "", "read-only JSON Headscale configuration")
	flag.StringVar(&o.googleFile, "google-config-file", "", "Google-only administrator authentication JSON configuration")
	flag.BoolVar(&o.configWrites, "allow-config-changes", false, "enable authenticated central bridge rule changes")
	flag.StringVar(&o.configServiceFile, "config-service-file", "", "private common configuration service registry and durable state path")
	flag.StringVar(&o.workflowFile, "workflow-config-file", "", "private durable device and access approval configuration")
	flag.BoolVar(&o.accessWrites, "allow-access-changes", false, "enable explicit proposal approval, revocation and reconciliation")
	flag.StringVar(&o.assetInventoryFile, "asset-inventory-file", "", "admin-only descriptive asset inventory")
	flag.StringVar(&o.deviceMetadataFile, "device-metadata-file", "", "read-only device metadata projection")
	flag.StringVar(&o.deviceAuditFile, "device-audit-file", "", "private durable device lifecycle audit log path")
	flag.StringVar(&o.operationsFile, "operations-status-file", "", "read-only safe operational status JSON projection")
	flag.StringVar(&o.publicSite, "public-site-url", "", "public HTTPS information-site origin for privacy, terms and support links")
	flag.BoolVar(&o.withdrawOnly, "withdraw-inventory", false, "withdraw installed inventory grants under the ledger lock and exit")
	flag.BoolVar(&o.verifyLease, "verify-inventory-baseline", false, "verify the pinned ledger and installed baseline without taking the writer lock")
	flag.StringVar(&withdrawLedger, "inventory-ledger", "", "absolute installed ledger path for independent withdrawal")
	flag.Parse()
	if operatorApply && operatorFile == "" {
		log.Fatal("operator apply requires a reviewed request file")
	}
	if offlineEmergency && operatorFile == "" {
		log.Fatal("--offline-emergency requires --operator-request-file")
	}
	if (o.withdrawOnly || o.verifyLease) && (withdrawLedger == "" || operatorFile != "" || o.workflowFile != "" || o.demo) {
		log.Fatal("withdrawal requires the pinned ledger and no workflow or operator request")
	}
	if operatorFile != "" {
		if err := runOperatorCLI(o, operatorFile, operatorApply, offlineEmergency, defaultOperatorSocket, os.Stdout); err != nil {
			log.Fatal(err)
		}
		return
	}
	if o.origin == "" {
		o.origin = "http://" + o.listen
	}
	a, e := newApp(o)
	if e != nil {
		log.Fatal(e)
	}
	defer a.close()
	if o.withdrawOnly || o.verifyLease {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		if o.verifyLease {
			if err := a.verifyInventoryBaseline(ctx, withdrawLedger); err != nil {
				log.Fatal(err)
			}
			return
		}
		if err := a.withdrawFromLedger(ctx, withdrawLedger); err != nil {
			log.Fatal(err)
		}
		return
	}
	if a.workflow != nil && !o.accessWrites && len(a.workflow.state.InventoryGrants) > 0 {
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
		defer cancel()
		if e = a.withdrawInventory(ctx); e != nil {
			log.Fatal(e)
		}
	}
	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	var opSock *operatorSocketServer
	if o.operatorSocket != "" {
		opSock, e = a.startOperatorSocket(sigCtx, o.operatorSocket)
		if e != nil {
			log.Fatal(e)
		}
		defer opSock.Close()
		log.Printf("Tailgate admin operator socket listening on %s", o.operatorSocket)
	}
	if a.workflow != nil {
		go a.workflowMonitor()
	}
	s := &http.Server{Addr: o.listen, Handler: a.handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 16384}
	srvErr := make(chan error, 1)
	go func() {
		log.Printf("Tailgate admin listening on %s demo=%t device_changes=%t key_changes=%t", o.listen, o.demo, o.writes, o.keyWrites)
		if err := s.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
			srvErr <- err
		}
		close(srvErr)
	}()
	select {
	case err := <-srvErr:
		if err != nil {
			if opSock != nil {
				_ = opSock.Close()
			}
			log.Fatal(err)
		}
	case <-sigCtx.Done():
		log.Printf("Tailgate admin shutting down")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.Shutdown(shutdownCtx)
		cancel()
		if opSock != nil {
			_ = opSock.Close()
		}
	}
}
