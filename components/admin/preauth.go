package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"
)

const (
	preAuthKeySkewSlack  = time.Minute
	minPreAuthKeyTTL     = time.Hour - preAuthKeySkewSlack
	maxPreAuthKeyTTL     = 90 * 24 * time.Hour
	maxPreAuthKeyTags    = 16
	preAuthKeyPrefixKeep = 15
	preAuthKeyPrefixMax  = 23
)

// preAuthKeyMeta is the safe, non-secret metadata projection for pre-auth keys.
// Raw pre-auth key secrets must never be stored in or serialized by this type.
type preAuthKeyMeta struct {
	ID         string   `json:"id"`
	Prefix     string   `json:"prefix"`
	ACLTags    []string `json:"aclTags"`
	Reusable   bool     `json:"reusable"`
	Ephemeral  bool     `json:"ephemeral"`
	Used       bool     `json:"used"`
	Expiration string   `json:"expiration"`
	CreatedAt  string   `json:"createdAt"`
}

// upstreamPreAuthKey mirrors Headscale v0.29.7 v1PreAuthKey responses.
type upstreamPreAuthKey struct {
	ID         string   `json:"id"`
	Key        string   `json:"key"`
	Prefix     string   `json:"prefix"`
	Reusable   bool     `json:"reusable"`
	Ephemeral  bool     `json:"ephemeral"`
	Used       bool     `json:"used"`
	Expiration string   `json:"expiration"`
	CreatedAt  string   `json:"createdAt"`
	ACLTags    []string `json:"aclTags"`
}

func preAuthKeyPrefix(prefix, rawKey string) string {
	p := strings.TrimSpace(prefix)
	k := strings.TrimSpace(rawKey)
	if p != "" && (k == "" || (p != k && len(p) < len(k))) {
		p = strings.TrimSuffix(p, "…")
		if len(p) > preAuthKeyPrefixMax {
			return p[:preAuthKeyPrefixMax] + "…"
		}
		return p + "…"
	}
	if k == "" {
		return "key…"
	}
	// Headscale v0.29.7 list responses return masked keys like "hskey-auth-<12chars>-***".
	if strings.HasSuffix(k, "-***") {
		base := strings.TrimSuffix(k, "-***")
		if base == "" {
			return "key…"
		}
		if len(base) > preAuthKeyPrefixMax {
			return base[:preAuthKeyPrefixMax] + "…"
		}
		return base + "…"
	}
	// Headscale v0.29 create responses return "<kind>-auth-<12chars>-<secret>",
	// where the 12-char prefix is URL-safe base64 and may itself contain '-'.
	// Check the fixed 12-char boundary first before falling back to first '-'.
	for _, kind := range []string{"hskey-auth-", "tskey-auth-"} {
		if strings.HasPrefix(k, kind) {
			rest := k[len(kind):]
			if len(rest) > 13 && rest[12] == '-' {
				return kind + rest[:12] + "…"
			}
			if sep := strings.IndexByte(rest, '-'); sep > 0 && sep <= 12 && sep < len(rest)-1 {
				return kind + rest[:sep] + "…"
			}
			break
		}
	}
	keep := preAuthKeyPrefixKeep
	if len(k) <= keep {
		keep = len(k) / 2
		if keep < 1 {
			return "key…"
		}
	}
	return k[:keep] + "…"
}

func projectPreAuthKey(raw upstreamPreAuthKey) preAuthKeyMeta {
	tags := raw.ACLTags
	if tags == nil {
		tags = []string{}
	}
	return preAuthKeyMeta{
		ID:         raw.ID,
		Prefix:     preAuthKeyPrefix(raw.Prefix, raw.Key),
		ACLTags:    append([]string(nil), tags...),
		Reusable:   raw.Reusable,
		Ephemeral:  raw.Ephemeral,
		Used:       raw.Used,
		Expiration: raw.Expiration,
		CreatedAt:  raw.CreatedAt,
	}
}

func validatePreAuthKeyRequest(tags []string, expiration string, now time.Time, workflowEnabled bool) ([]string, time.Time, error) {
	if len(tags) == 0 {
		return nil, time.Time{}, errors.New("At least one tag is required")
	}
	if len(tags) > maxPreAuthKeyTags {
		return nil, time.Time{}, errors.New("Too many tags")
	}
	clean := make([]string, 0, len(tags))
	seen := make(map[string]bool, len(tags))
	for _, raw := range tags {
		tag := strings.TrimSpace(raw)
		if !workloadTag.MatchString(tag) {
			return nil, time.Time{}, errors.New("Tags must use lowercase tag:name format with letters, numbers, and hyphens")
		}
		if strings.HasPrefix(tag, "tag:tailgate-") {
			return nil, time.Time{}, errors.New("Tags with the reserved tag:tailgate- prefix are not allowed")
		}
		if !seen[tag] {
			seen[tag] = true
			clean = append(clean, tag)
		}
	}
	if workflowEnabled && len(clean) != 1 {
		return nil, time.Time{}, errors.New("Exactly one tag is required when the approval workflow is enabled")
	}
	exp, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(expiration))
	if err != nil || strings.HasPrefix(strings.TrimSpace(expiration), "0001-") {
		return nil, time.Time{}, errors.New("Expiration must be a valid RFC3339 timestamp")
	}
	exp = exp.UTC()
	if exp.Before(now.Add(minPreAuthKeyTTL)) {
		return nil, time.Time{}, errors.New("Expiration must be at least 1 hour from now")
	}
	if exp.After(now.Add(maxPreAuthKeyTTL + preAuthKeySkewSlack)) {
		return nil, time.Time{}, errors.New("Expiration cannot exceed 90 days")
	}
	return clean, exp, nil
}

func demoPreAuthKeys() []preAuthKeyMeta {
	now := time.Now().UTC()
	return []preAuthKeyMeta{
		{
			ID:         "1",
			Prefix:     "tskey-auth-k9f2…",
			ACLTags:    []string{"tag:build"},
			Reusable:   true,
			Ephemeral:  false,
			Used:       false,
			Expiration: now.Add(29 * 24 * time.Hour).Format(time.RFC3339),
			CreatedAt:  now.Add(-24 * time.Hour).Format(time.RFC3339),
		},
		{
			ID:         "2",
			Prefix:     "tskey-auth-m4p8…",
			ACLTags:    []string{"tag:exit"},
			Reusable:   false,
			Ephemeral:  true,
			Used:       false,
			Expiration: now.Add(12 * time.Hour).Format(time.RFC3339),
			CreatedAt:  now.Add(-12 * time.Hour).Format(time.RFC3339),
		},
		{
			ID:         "3",
			Prefix:     "tskey-auth-r1x0…",
			ACLTags:    []string{"tag:relay"},
			Reusable:   false,
			Ephemeral:  false,
			Used:       false,
			Expiration: now.Add(-48 * time.Hour).Format(time.RFC3339),
			CreatedAt:  now.Add(-10 * 24 * time.Hour).Format(time.RFC3339),
		},
	}
}

func randomDemoPreAuthKey() string {
	b := make([]byte, 20)
	if _, err := rand.Read(b); err != nil {
		panic("secure randomness unavailable")
	}
	return "tskey-auth-" + hex.EncodeToString(b)
}

func (a *app) preAuthKeys(w http.ResponseWriter, r *http.Request, s session) {
	switch r.Method {
	case "GET":
		a.listPreAuthKeys(w, r)
	case "POST":
		a.createPreAuthKey(w, r, s)
	default:
		fail(w, 405, "Method not allowed")
	}
}

func (a *app) listPreAuthKeys(w http.ResponseWriter, r *http.Request) {
	if a.o.demo {
		a.mu.Lock()
		keys := make([]preAuthKeyMeta, len(a.demoKeys))
		for i, k := range a.demoKeys {
			k.ACLTags = append([]string(nil), k.ACLTags...)
			keys[i] = k
		}
		a.mu.Unlock()
		respond(w, 200, map[string]any{"preAuthKeys": keys})
		return
	}
	var resp struct {
		PreAuthKeys []upstreamPreAuthKey `json:"preAuthKeys"`
	}
	if err := a.upstreamContext(r.Context(), "GET", "/api/v1/preauthkey", nil, &resp); err != nil {
		fail(w, 502, err.Error())
		return
	}
	keys := make([]preAuthKeyMeta, 0, len(resp.PreAuthKeys))
	for _, raw := range resp.PreAuthKeys {
		keys = append(keys, projectPreAuthKey(raw))
	}
	respond(w, 200, map[string]any{"preAuthKeys": keys})
}

func (a *app) createPreAuthKey(w http.ResponseWriter, r *http.Request, s session) {
	if !a.o.demo && !a.o.keyWrites {
		fail(w, 403, "Pre-auth key changes are disabled")
		return
	}
	var in struct {
		ACLTags    []string `json:"aclTags"`
		Reusable   bool     `json:"reusable"`
		Ephemeral  bool     `json:"ephemeral"`
		Expiration string   `json:"expiration"`
	}
	if !body(w, r, &in) {
		return
	}
	now := time.Now().UTC()
	cleanTags, exp, err := validatePreAuthKeyRequest(in.ACLTags, in.Expiration, now, a.workflow != nil)
	if err != nil {
		fail(w, 400, err.Error())
		return
	}
	actorLabel := a.auditActor(s)
	if a.o.demo {
		rawKey := randomDemoPreAuthKey()
		a.mu.Lock()
		a.demoKeySeq++
		id := itoa(a.demoKeySeq)
		meta := preAuthKeyMeta{
			ID:         id,
			Prefix:     preAuthKeyPrefix("", rawKey),
			ACLTags:    cleanTags,
			Reusable:   in.Reusable,
			Ephemeral:  in.Ephemeral,
			Used:       false,
			Expiration: exp.Format(time.RFC3339),
			CreatedAt:  now.Format(time.RFC3339),
		}
		a.demoKeys = append([]preAuthKeyMeta{meta}, a.demoKeys...)
		a.mu.Unlock()
		a.recordPreAuthKeyAudit(actorLabel, "preauth-key-created", meta.ID, meta.Prefix, fmt.Sprintf("tags=%s reusable=%t ephemeral=%t", strings.Join(meta.ACLTags, ","), meta.Reusable, meta.Ephemeral))
		log.Printf("preauth_key_action action=create id=%s tags=%d reusable=%t ephemeral=%t actor=%q result=success demo=true", meta.ID, len(meta.ACLTags), meta.Reusable, meta.Ephemeral, actorLabel)
		respond(w, 200, map[string]any{"preAuthKey": meta, "key": rawKey})
		return
	}
	payload := struct {
		Reusable   bool     `json:"reusable"`
		Ephemeral  bool     `json:"ephemeral"`
		Expiration string   `json:"expiration"`
		ACLTags    []string `json:"aclTags"`
	}{
		Reusable:   in.Reusable,
		Ephemeral:  in.Ephemeral,
		Expiration: exp.Format(time.RFC3339),
		ACLTags:    cleanTags,
	}
	var resp struct {
		PreAuthKey upstreamPreAuthKey `json:"preAuthKey"`
	}
	if err := a.upstreamContext(r.Context(), "POST", "/api/v1/preauthkey", payload, &resp); err != nil {
		log.Printf("preauth_key_action action=create tags=%d reusable=%t ephemeral=%t actor=%q result=error demo=false", len(cleanTags), in.Reusable, in.Ephemeral, actorLabel)
		fail(w, 502, err.Error())
		return
	}
	if strings.TrimSpace(resp.PreAuthKey.Key) == "" {
		fail(w, 502, "Headscale did not return a pre-auth key")
		return
	}
	meta := projectPreAuthKey(resp.PreAuthKey)
	a.recordPreAuthKeyAudit(actorLabel, "preauth-key-created", meta.ID, meta.Prefix, fmt.Sprintf("tags=%s reusable=%t ephemeral=%t", strings.Join(meta.ACLTags, ","), meta.Reusable, meta.Ephemeral))
	log.Printf("preauth_key_action action=create id=%s tags=%d reusable=%t ephemeral=%t actor=%q result=success demo=false", meta.ID, len(meta.ACLTags), meta.Reusable, meta.Ephemeral, actorLabel)
	respond(w, 200, map[string]any{"preAuthKey": meta, "key": resp.PreAuthKey.Key})
}

func (a *app) recordPreAuthKeyAudit(actor, action, id, prefix, detail string) {
	if a.deviceAudit == nil {
		return
	}
	entry := deviceAudit{
		At:       time.Now().UTC().Format(time.RFC3339),
		Actor:    actor,
		Action:   action,
		DeviceID: id,
		Device:   prefix,
		Detail:   detail,
	}
	if err := a.deviceAudit.record(entry); err != nil {
		log.Printf("preauth_key_audit_error action=%s id=%s actor=%q err=%v", action, id, actor, err)
	}
}

func (a *app) preAuthKeyAction(w http.ResponseWriter, r *http.Request, s session) {
	if !a.o.demo && !a.o.keyWrites {
		fail(w, 403, "Pre-auth key changes are disabled")
		return
	}
	parts := strings.Split(strings.TrimPrefix(r.URL.Path, "/api/preauth-keys/"), "/")
	if len(parts) != 2 || !idPattern.MatchString(parts[0]) {
		fail(w, 400, "Invalid pre-auth key")
		return
	}
	id, action := parts[0], parts[1]
	if action != "expire" {
		fail(w, 404, "Unknown action")
		return
	}
	var in struct {
		Confirm bool `json:"confirm"`
	}
	if !body(w, r, &in) {
		return
	}
	if !in.Confirm {
		fail(w, 400, "Explicit confirmation is required")
		return
	}
	actorLabel := a.auditActor(s)
	if a.o.demo {
		a.mu.Lock()
		found := false
		prefix := ""
		for i := range a.demoKeys {
			if a.demoKeys[i].ID == id {
				a.demoKeys[i].Expiration = time.Now().UTC().Format(time.RFC3339)
				prefix = a.demoKeys[i].Prefix
				found = true
				break
			}
		}
		a.mu.Unlock()
		if !found {
			fail(w, 404, "Pre-auth key not found")
			return
		}
		a.recordPreAuthKeyAudit(actorLabel, "preauth-key-expired", id, prefix, "")
		log.Printf("preauth_key_action action=expire id=%s actor=%q result=success demo=true", id, actorLabel)
		respond(w, 200, map[string]bool{"ok": true})
		return
	}
	payload := struct {
		ID string `json:"id"`
	}{ID: id}
	if err := a.upstreamContext(r.Context(), "POST", "/api/v1/preauthkey/expire", payload, nil); err != nil {
		log.Printf("preauth_key_action action=expire id=%s actor=%q result=error demo=false", id, actorLabel)
		fail(w, 502, err.Error())
		return
	}
	a.recordPreAuthKeyAudit(actorLabel, "preauth-key-expired", id, "", "")
	log.Printf("preauth_key_action action=expire id=%s actor=%q result=success demo=false", id, actorLabel)
	respond(w, 200, map[string]bool{"ok": true})
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	return string(buf[i:])
}
