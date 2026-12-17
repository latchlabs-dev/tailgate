package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Company admission starts an exact-identity automatic device workflow.
// Request ownership always comes from the verified Google subject in the session.
type companyRequest struct {
	ID         string         `json:"id"`
	Subject    string         `json:"subject"`
	Email      string         `json:"email"`
	Reason     string         `json:"reason"`
	Status     string         `json:"status"`
	CreatedAt  string         `json:"created_at"`
	ReviewedAt string         `json:"reviewed_at,omitempty"`
	Reviewer   string         `json:"reviewer,omitempty"`
	Note       string         `json:"note,omitempty"`
	AutoAccess *companyAccess `json:"auto_access,omitempty"`
}

// An administrator selects one exact already-approved service for devices
// enrolled by this request's verified Google subject.
type companyAccess struct {
	Service       string `json:"service"`
	DestinationID string `json:"destination_id,omitempty"`
	Port          string `json:"port,omitempty"`
}

const inviteTTL = 7 * 24 * time.Hour

var errInviteRequestLimit = errors.New("Your invitation could not be redeemed because the company request limit has been reached; contact your company administrator")

// Invitations are pre-approvals restricted to configured company domains.
// They never grant device admission until redeemed by a verified Google sign-in
// at /start, which binds the resulting companyRequest to the verified Google subject.
type companyInvite struct {
	ID         string         `json:"id"`
	Email      string         `json:"email"`
	Note       string         `json:"note,omitempty"`
	AutoAccess *companyAccess `json:"auto_access,omitempty"`
	InvitedBy  string         `json:"invited_by"`
	CreatedAt  string         `json:"created_at"`
	ExpiresAt  string         `json:"expires_at"`
}

func nowUTC() time.Time {
	return time.Now().UTC()
}

func normalizeInviteEmail(raw string) (string, string, bool) {
	email := strings.ToLower(strings.TrimSpace(raw))
	if email == "" || len(email) > 254 || strings.ContainsAny(email, " \t\r\n") {
		return "", "", false
	}
	parts := strings.Split(email, "@")
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" || !strings.Contains(parts[1], ".") {
		return "", "", false
	}
	return email, parts[1], true
}

func validateCompanyInvites(invites []companyInvite) error {
	seen := map[string]bool{}
	for _, inv := range invites {
		created, errC := time.Parse(time.RFC3339, inv.CreatedAt)
		expires, errE := time.Parse(time.RFC3339, inv.ExpiresAt)
		email, _, ok := normalizeInviteEmail(inv.Email)
		if len(inv.ID) != 43 || seen[inv.ID] || !ok || email != inv.Email || strings.TrimSpace(inv.InvitedBy) == "" || !requestText(inv.InvitedBy, 256) || !requestText(inv.Note, 1000) || !validCompanyAccess(inv.AutoAccess) || errC != nil || errE != nil || !expires.After(created) {
			return errors.New("invalid company invite ledger")
		}
		seen[inv.ID] = true
	}
	return nil
}

func activeCompanyInvites(invites []companyInvite, now time.Time) []companyInvite {
	active := []companyInvite{}
	for _, inv := range invites {
		expires, err := time.Parse(time.RFC3339, inv.ExpiresAt)
		if err != nil || !expires.After(now) {
			continue
		}
		active = append(active, inv)
	}
	return active
}

func validCompanyAccess(access *companyAccess) bool {
	if access == nil {
		return true
	}
	if strings.TrimSpace(access.Service) == "" || !requestText(access.Service, 64) || !idPattern.MatchString(access.DestinationID) {
		return false
	}
	m := exactPort.FindStringSubmatch(access.Port)
	if len(m) != 3 {
		return false
	}
	var port int
	_, _ = fmt.Sscanf(m[2], "%d", &port)
	return port <= 65535
}

func requestText(value string, limit int) bool {
	return len(value) <= limit && !strings.ContainsFunc(value, func(r rune) bool { return unicode.IsControl(r) && r != '\n' && r != '\t' })
}
func validateCompanyRequests(requests []companyRequest) error {
	seen := map[string]bool{}
	for _, r := range requests {
		_, err := time.Parse(time.RFC3339, r.CreatedAt)
		if len(r.ID) != 43 || seen[r.ID] || !googleMemberSubject.MatchString(r.Subject) || !strings.Contains(r.Email, "@") || strings.TrimSpace(r.Reason) == "" || !requestText(r.Reason, 1000) || !requestText(r.Note, 1000) || !validCompanyAccess(r.AutoAccess) || (r.Status != "approved" && r.AutoAccess != nil) || err != nil || (r.Status != "pending" && r.Status != "approved" && r.Status != "rejected" && r.Status != "revoked") {
			return errors.New("invalid company request ledger")
		}
		seen[r.ID] = true
	}
	return nil
}

func memberRequestAuditAction(action string) bool {
	return action == "company-requested" || action == "company-request-edited" || action == "company-request-cancelled"
}

func clearCompanyRevokedExclusions(state *workflowState, email, subject string) {
	if len(state.CompanyRevokedExcluded) == 0 {
		return
	}
	for devID, revokedFP := range state.CompanyRevokedExcluded {
		receipt, ok := state.Receipts[devID]
		if !ok || receipt.Workload || receipt.excludesUserGrants() {
			continue
		}
		if receipt.Original.Email != email || googleSubject(receipt.ProviderID) != subject {
			continue
		}
		if state.AutoExcluded[devID] == revokedFP {
			delete(state.AutoExcluded, devID)
		}
		delete(state.CompanyRevokedExcluded, devID)
		if state.CompanyReapprovalEligible == nil {
			state.CompanyReapprovalEligible = map[string]string{}
		}
		state.CompanyReapprovalEligible[devID] = revokedFP
	}
	if len(state.AutoExcluded) == 0 {
		state.AutoExcluded = nil
	}
	if len(state.CompanyRevokedExcluded) == 0 {
		state.CompanyRevokedExcluded = nil
	}
}

func (w *workflow) saveCompanyRequests(requests []companyRequest, who, action, id string) error {
	// Work on a detached ledger; a failed durable write cannot publish an in-memory approval.
	b, err := json.Marshal(w.state)
	var next workflowState
	if err != nil || json.Unmarshal(b, &next) != nil {
		return errors.New("request update unavailable")
	}
	next.Requests = requests
	for _, request := range requests {
		if request.ID != id {
			continue
		}
		uid := permissionIdentity("accounts.google.com/" + request.Subject)
		if action == "company-approved" {
			clearCompanyRevokedExclusions(&next, request.Email, request.Subject)
		}
		for i := range next.UserAccess {
			entry := &next.UserAccess[i]
			if request.Status == "revoked" {
				entry.Users = slices.DeleteFunc(entry.Users, func(value string) bool { return value == uid })
			}
			if action == "company-approved" && request.AutoAccess != nil && entry.Destination == request.AutoAccess.DestinationID && entry.Port == request.AutoAccess.Port && !isPrivilegedService(next.Services, entry.Destination, entry.Port) && !slices.Contains(entry.Users, uid) {
				entry.Users = append(entry.Users, uid)
			}
		}
		if request.Status == "revoked" {
			for i := range next.IdentityGroups {
				next.IdentityGroups[i].UserIDs = slices.DeleteFunc(next.IdentityGroups[i].UserIDs, func(value string) bool { return value == uid })
				if next.IdentityGroups[i].UserIDs == nil {
					next.IdentityGroups[i].UserIDs = []string{}
				}
			}
			for devID, rec := range next.Receipts {
				if !rec.Workload && rec.PrivilegedApproved && googleSubject(rec.ProviderID) == request.Subject {
					rec.PrivilegedApproved = false
					next.Receipts[devID] = rec
				}
			}
		}
	}
	igChanged := digest(next.IdentityGroups) != digest(w.state.IdentityGroups)
	recChanged := digest(next.Receipts) != digest(w.state.Receipts)
	if digest(next.UserAccess) != digest(w.state.UserAccess) || igChanged || recChanged || action == "company-revoked" {
		next.Revision++
	}
	auditEntry := workflowAudit{At: time.Now().UTC().Format(time.RFC3339), Actor: who, Action: action, Proposal: id, Revision: next.Revision}
	for _, request := range requests {
		if request.ID == id && action == "company-approved" && request.AutoAccess != nil {
			auditEntry.Detail = fmt.Sprintf("automatic access %s on %s %s", request.AutoAccess.Service, request.AutoAccess.DestinationID, request.AutoAccess.Port)
		}
	}
	if memberRequestAuditAction(action) {
		next.MemberAudit = append(next.MemberAudit, auditEntry)
		if len(next.MemberAudit) > 512 {
			next.MemberAudit = next.MemberAudit[len(next.MemberAudit)-512:]
		}
	} else {
		next.Audit = append(next.Audit, auditEntry)
		if len(next.Audit) > 512 {
			next.Audit = next.Audit[len(next.Audit)-512:]
		}
	}
	_ = pruneProposalsForLedgerBudget(&next, maxResponse)
	if err := w.store.write(next); err != nil {
		return err
	}
	if igChanged || recChanged || action == "company-revoked" {
		w.recordCheckpoint(next, who, action, id, "")
	}
	w.state = next
	return nil
}

type memberServiceSSH struct {
	User        string `json:"user"`
	Command     string `json:"command"`
	CheckPeriod string `json:"checkPeriod,omitempty"`
}

type memberService struct {
	Name   string            `json:"name"`
	Port   string            `json:"port"`
	Host   string            `json:"host,omitempty"`
	IP     string            `json:"ip,omitempty"`
	Online *bool             `json:"online,omitempty"`
	URL    string            `json:"url,omitempty"`
	SSH    *memberServiceSSH `json:"ssh,omitempty"`
}

func primaryNodeIP(ips []string) string {
	first := ""
	for _, raw := range ips {
		ip := strings.TrimSpace(raw)
		if ip == "" {
			continue
		}
		if first == "" {
			first = ip
		}
		if addr, err := netip.ParseAddr(ip); err == nil && addr.Is4() {
			return ip
		}
	}
	return first
}

func validServiceHost(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		return addr.Zone() == ""
	}
	labels := strings.Split(host, ".")
	for _, label := range labels {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			isAlphaNum := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9')
			if isAlphaNum {
				continue
			}
			if c == '-' && i > 0 && i < len(label)-1 {
				continue
			}
			return false
		}
	}
	return true
}

func resolveServiceHost(dst approvalNode, cfg settings, cfgAvailable bool) (string, string) {
	ip := primaryNodeIP(dst.IPs)
	if !validServiceHost(ip) {
		ip = ""
	}
	if cfgAvailable && len(dst.IPs) > 0 && len(cfg.Records) > 0 {
		ipSet := make(map[string]bool, len(dst.IPs))
		for _, raw := range dst.IPs {
			if trimmed := strings.TrimSpace(raw); trimmed != "" {
				ipSet[trimmed] = true
			}
		}
		matchedHosts := make(map[string]string)
		for _, rec := range cfg.Records {
			recType := strings.ToUpper(strings.TrimSpace(rec.Type))
			if recType != "" && recType != "A" && recType != "AAAA" {
				continue
			}
			if !ipSet[strings.TrimSpace(rec.Value)] {
				continue
			}
			name := strings.TrimSuffix(strings.TrimSpace(rec.Name), ".")
			if !validServiceHost(name) {
				continue
			}
			lower := strings.ToLower(name)
			if _, exists := matchedHosts[lower]; !exists || recType == "A" || recType == "" {
				matchedHosts[lower] = name
			}
		}
		// Only select a DNS extra record automatically when it uniquely identifies
		// this node; multiple distinct hostnames on one IP indicate multi-vhost
		// sharing where picking the first record would misroute other services.
		if len(matchedHosts) == 1 {
			for _, name := range matchedHosts {
				return name, ip
			}
		}
	}
	if cfgAvailable && cfg.MagicDNS {
		domain := strings.Trim(strings.TrimSpace(cfg.DeviceDomain), ".")
		label := strings.Trim(strings.TrimSpace(dst.GivenName), ".")
		if label == "" {
			label = strings.Trim(strings.TrimSpace(dst.Name), ".")
		}
		if domain != "" && label != "" {
			candidate := label
			if !strings.HasSuffix(strings.ToLower(candidate), "."+strings.ToLower(domain)) {
				candidate = label + "." + domain
			}
			if validServiceHost(candidate) {
				return candidate, ip
			}
		}
	}
	return ip, ip
}

func deriveServiceURL(host, port string) string {
	if !validServiceHost(host) {
		return ""
	}
	urlHost := host
	if addr, err := netip.ParseAddr(host); err == nil && addr.Is6() {
		urlHost = "[" + host + "]"
	}
	switch port {
	case "tcp:443":
		return "https://" + urlHost
	case "tcp:8443":
		return "https://" + net.JoinHostPort(host, "8443")
	case "tcp:80":
		return "http://" + urlHost
	default:
		return ""
	}
}

func (w *workflow) hasRevokedRequestLocked(subject string) bool {
	if subject == "" {
		return false
	}
	var latest *companyRequest
	for i := range w.state.Requests {
		r := &w.state.Requests[i]
		if r.Subject != subject || (r.Status != "approved" && r.Status != "revoked" && r.Status != "rejected") {
			continue
		}
		reviewed, _ := time.Parse(time.RFC3339Nano, r.ReviewedAt)
		if latest != nil {
			prev, _ := time.Parse(time.RFC3339Nano, latest.ReviewedAt)
			if reviewed.Before(prev) || (reviewed.Equal(prev) && latest.Status != "approved") {
				continue
			}
		}
		latest = r
	}
	return latest != nil && latest.Status == "revoked"
}

func (w *workflow) isRevokedUserIDLocked(uid string) bool {
	if uid == "" {
		return false
	}
	for i := range w.state.Requests {
		r := &w.state.Requests[i]
		if permissionIdentity("accounts.google.com/"+r.Subject) == uid {
			return w.hasRevokedRequestLocked(r.Subject)
		}
	}
	return false
}

func (w *workflow) hasSSHIdentityRuleLocked(subject, email, uid string) bool {
	if subject == "" || email == "" || uid == "" || w.hasRevokedRequestLocked(subject) {
		return false
	}
	effectivePlan := w.effectiveBaselinePlan()
	for _, rule := range w.allSSHIdentityAccess(nil) {
		if rule.Subject != subject || !strings.EqualFold(rule.Email, email) {
			continue
		}
		if _, quarantined := w.state.Quarantined[rule.Destination]; quarantined || !slices.Contains(effectivePlan.Devices, rule.Destination) {
			continue
		}
		receipt, hasReceipt := w.state.Receipts[rule.Destination]
		if !hasReceipt || !rule.matchesDestination(receipt) {
			continue
		}
		if isPrivilegedService(w.state.Services, rule.Destination, "tcp:22") {
			continue
		}
		for _, entry := range w.state.UserAccess {
			if entry.Destination == rule.Destination && entry.Port == "tcp:22" && slices.Contains(entry.Users, uid) {
				return true
			}
		}
	}
	return false
}

func (w *workflow) hasMemberAccessLocked(subject, email, uid string) bool {
	if w.hasSSHIdentityRuleLocked(subject, email, uid) {
		return true
	}
	if uid == "" {
		return false
	}
	for _, entry := range w.state.UserAccess {
		if slices.Contains(entry.Users, uid) {
			return true
		}
	}
	grantedTeams := make(map[string]bool, len(w.state.Plan.Grants))
	for _, g := range w.state.Plan.Grants {
		if len(g.Destinations) > 0 && len(g.Ports) > 0 {
			grantedTeams[g.Team] = true
		}
	}
	if len(grantedTeams) == 0 {
		return false
	}
	for _, team := range w.state.Plan.Teams {
		if !grantedTeams[team.Name] {
			continue
		}
		for _, devID := range team.Devices {
			receipt, ok := w.state.Receipts[devID]
			if ok && !receipt.Workload && permissionIdentity(receipt.ProviderID) == uid {
				return true
			}
		}
	}
	return false
}

func (w *workflow) resolveMemberSSHLocked(subject, email, destination, host string, effectiveDevices map[string]bool, memberApprovedDevices map[string]bool, activePins []sshAccessStatus) *memberServiceSSH {
	if !validServiceHost(host) || !effectiveDevices[destination] {
		return nil
	}
	if _, quarantined := w.state.Quarantined[destination]; quarantined {
		return nil
	}
	for _, st := range activePins {
		if st.Active && st.Destination == destination && memberApprovedDevices[st.Source] && st.User != "" {
			return &memberServiceSSH{
				User:        st.User,
				Command:     fmt.Sprintf("ssh %s@%s", st.User, host),
				CheckPeriod: st.CheckPeriod,
			}
		}
	}
	if subject != "" && email != "" && !w.hasRevokedRequestLocked(subject) && !isPrivilegedService(w.state.Services, destination, "tcp:22") {
		receipt, hasReceipt := w.state.Receipts[destination]
		if hasReceipt {
			for _, rule := range w.allSSHIdentityAccess(nil) {
				if rule.Subject == subject && strings.EqualFold(rule.Email, email) && rule.Destination == destination && rule.matchesDestination(receipt) && rule.User != "" {
					return &memberServiceSSH{
						User:    rule.User,
						Command: fmt.Sprintf("ssh %s@%s", rule.User, host),
					}
				}
			}
		}
	}
	return nil
}

type memberDevice struct {
	ID        string   `json:"id"`
	Name      string   `json:"name"`
	Status    string   `json:"status"`
	Online    bool     `json:"online"`
	IPs       []string `json:"ipAddresses"`
	LastSeen  string   `json:"lastSeen,omitempty"`
	Expiry    string   `json:"expiry,omitempty"`
	OS        string   `json:"os,omitempty"`
	OSVersion string   `json:"osVersion,omitempty"`
	Version   string   `json:"version,omitempty"`
}

func parseValidExpiry(raw string) (time.Time, bool) {
	if raw == "" {
		return time.Time{}, false
	}
	t, err := time.Parse(time.RFC3339Nano, raw)
	if err != nil || t.IsZero() {
		return time.Time{}, false
	}
	return t, true
}

func earlierExpiry(a, b string) string {
	ta, oka := parseValidExpiry(a)
	tb, okb := parseValidExpiry(b)
	switch {
	case oka && okb:
		if tb.Before(ta) {
			return b
		}
		return a
	case oka:
		return a
	case okb:
		return b
	default:
		return ""
	}
}

func memberRequestsView(requests []companyRequest, subject string) ([]companyRequest, bool) {
	mine := []companyRequest{}
	approved := false
	for _, entry := range requests {
		if entry.Subject == subject {
			// Reviewer identities and internal destination IDs are for the administrator view only.
			entry.Subject, entry.Reviewer = "", ""
			if entry.AutoAccess != nil {
				entry.AutoAccess = &companyAccess{Service: entry.AutoAccess.Service}
			}
			mine = append(mine, entry)
			approved = approved || entry.Status == "approved"
		}
	}
	return mine, approved
}

func (a *app) memberRequest(out http.ResponseWriter, r *http.Request, s session) {
	if a.workflow == nil || a.google == nil || s.subject == "" || !a.google.memberAllowed(s.email) {
		fail(out, 403, "Company sign-in required")
		return
	}
	w := a.workflow
	if r.Method == "GET" && r.URL.Path == "/api/member" {
		uid := permissionIdentity("accounts.google.com/" + s.subject)
		w.mu.RLock()
		mine, hasApprovedReq := memberRequestsView(w.state.Requests, s.subject)
		revoked := w.hasRevokedRequestLocked(s.subject)
		mayHaveAccess := !revoked && (hasApprovedReq || w.hasMemberAccessLocked(s.subject, s.email, uid))
		blocked := w.state.Blocked != ""
		w.mu.RUnlock()
		if !hasApprovedReq && !revoked && s.subject != "" {
			redeemed, err := a.redeemCompanyInvite(s.email, s.subject)
			if err != nil {
				if errors.Is(err, errInviteRequestLimit) {
					fail(out, 429, err.Error())
				} else {
					fail(out, 503, "Your invitation could not be redeemed right now; try again")
				}
				return
			}
			if redeemed {
				w.mu.RLock()
				mine, hasApprovedReq = memberRequestsView(w.state.Requests, s.subject)
				revoked = w.hasRevokedRequestLocked(s.subject)
				mayHaveAccess = !revoked && (hasApprovedReq || w.hasMemberAccessLocked(s.subject, s.email, uid))
				blocked = w.state.Blocked != ""
				w.mu.RUnlock()
			}
		}
		if !mayHaveAccess {
			respond(out, 200, map[string]any{
				"email":        s.email,
				"requests":     mine,
				"approved":     false,
				"writes":       a.o.accessWrites,
				"deviceWrites": a.o.writes && a.o.accessWrites,
				"blocked":      blocked,
			})
			return
		}
		ctx, cancel := context.WithTimeout(r.Context(), 5*time.Second)
		nodes, err := a.approvalInventory(ctx)
		cancel()
		var plainNodes []node
		var nodesByID map[string]approvalNode
		if err == nil {
			plainNodes = make([]node, len(nodes))
			nodesByID = make(map[string]approvalNode, len(nodes))
			for i := range nodes {
				plainNodes[i] = nodes[i].node
				nodesByID[nodes[i].ID] = nodes[i]
			}
			applyDeviceMetadata(a.o.deviceMetadataFile, plainNodes)
		}
		settings, _, available := a.config()
		w.mu.RLock()
		mine, hasApprovedReq = memberRequestsView(w.state.Requests, s.subject)
		hasSSHIdentity := w.hasSSHIdentityRuleLocked(s.subject, s.email, uid)
		var accessNodes []approvalNode
		if err == nil {
			accessNodes = nodes
		}
		effectivePlan := w.effectiveBaselinePlan()
		effectiveDevices := make(map[string]bool, len(effectivePlan.Devices))
		for _, devID := range effectivePlan.Devices {
			if _, quarantined := w.state.Quarantined[devID]; quarantined {
				continue
			}
			effectiveDevices[devID] = true
		}
		memberApprovedDevices := make(map[string]bool)
		for _, devID := range effectivePlan.Devices {
			if !effectiveDevices[devID] {
				continue
			}
			receipt, ok := w.state.Receipts[devID]
			if !ok || receipt.excludesUserGrants() || expiredAt(receipt.effectiveExpiry()) || receipt.Original.Email != s.email || googleSubject(receipt.ProviderID) != s.subject {
				continue
			}
			if err == nil {
				if n, found := nodesByID[devID]; !found || receipt.Fingerprint != nodeFingerprint(n) {
					continue
				}
			}
			memberApprovedDevices[devID] = true
		}
		activePins := sshAccessStatusFor(effectivePlan, w.state.Receipts, w.allSSHAccess(nil))
		services := []memberService{}
		hasActiveService := false
		if uid != "" {
			access := w.effectiveUserAccess(accessNodes)
			for _, svc := range serviceInventory(w.state) {
				for _, grant := range access {
					if grant.Destination == svc.Destination && grant.Port == svc.Port && slices.Contains(grant.Users, uid) {
						item := memberService{Name: svc.Name, Port: svc.Port}
						if effectiveDevices[svc.Destination] {
							hasActiveService = true
							if dst, ok := nodesByID[svc.Destination]; ok {
								online := dst.Online
								host, ip := resolveServiceHost(dst, settings, available)
								item.Host = host
								item.IP = ip
								item.Online = &online
								item.URL = deriveServiceURL(host, svc.Port)
								if svc.Port == "tcp:22" {
									item.SSH = w.resolveMemberSSHLocked(s.subject, s.email, svc.Destination, host, effectiveDevices, memberApprovedDevices, activePins)
								}
							}
						}
						services = append(services, item)
						break
					}
				}
			}
		}
		revoked = w.hasRevokedRequestLocked(s.subject)
		approved := !revoked && (hasApprovedReq || hasActiveService || hasSSHIdentity)
		result := map[string]any{
			"email":        s.email,
			"requests":     mine,
			"approved":     approved,
			"writes":       a.o.accessWrites,
			"deviceWrites": a.o.writes && a.o.accessWrites,
			"blocked":      w.state.Blocked != "",
		}
		if approved {
			result["services"] = services
			if err == nil {
				devices := []memberDevice{}
				for i, n := range nodes {
					owned := n.UserIdentity.Email == s.email && googleSubject(n.UserIdentity.ProviderID) == s.subject
					if _, isWorkload := w.workloads[n.ID]; isWorkload {
						owned = false
					}
					receipt, hasReceipt := w.state.Receipts[n.ID]
					if hasReceipt {
						owned = !receipt.Workload && receipt.Original.Email == s.email && googleSubject(receipt.ProviderID) == s.subject && receipt.Fingerprint == nodeFingerprint(n)
					}
					if !owned {
						continue
					}
					deviceExpiry := n.Expiry
					if hasReceipt && !receipt.Workload {
						deviceExpiry = earlierExpiry(n.Expiry, receipt.effectiveExpiry())
					}
					name := n.GivenName
					if name == "" {
						name = n.Name
					}
					status := "waiting"
					if slices.Contains(w.state.Plan.Devices, n.ID) {
						if _, quarantined := w.state.Quarantined[n.ID]; quarantined {
							status = "quarantined"
						} else if ok, _ := w.eligible(n); ok {
							status = "approved"
						} else {
							status = "quarantined"
						}
					}
					ips := append([]string{}, n.IPs...)
					if ips == nil {
						ips = []string{}
					}
					devices = append(devices, memberDevice{
						ID:        n.ID,
						Name:      name,
						Status:    status,
						Online:    n.Online,
						IPs:       ips,
						LastSeen:  n.LastSeen,
						Expiry:    deviceExpiry,
						OS:        plainNodes[i].OS,
						OSVersion: plainNodes[i].OSVersion,
						Version:   plainNodes[i].Version,
					})
				}
				result["devices"] = devices
				result["devicesAvailable"] = true
			} else {
				result["devicesAvailable"] = false
			}
			if available {
				result["controlURL"] = settings.ControlURL
			}
		}
		w.mu.RUnlock()
		respond(out, 200, result)
		return
	}
	if r.Method != "POST" {
		fail(out, 404, "Unknown request action")
		return
	}
	switch r.URL.Path {
	case "/api/member/request":
		a.memberCreateRequest(out, r, s)
	case "/api/member/request/edit":
		a.memberEditRequest(out, r, s)
	case "/api/member/request/cancel":
		a.memberCancelRequest(out, r, s)
	case "/api/member/devices/remove":
		a.memberRemoveDevice(out, r, s)
	default:
		fail(out, 404, "Unknown request action")
	}
}

func (a *app) memberCreateRequest(out http.ResponseWriter, r *http.Request, s session) {
	if !a.o.accessWrites {
		fail(out, 403, "Requests are temporarily unavailable")
		return
	}
	var in struct {
		Reason string `json:"reason"`
	}
	if !body(out, r, &in) {
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || !requestText(in.Reason, 1000) {
		fail(out, 400, "Describe the access you need in up to 1,000 characters")
		return
	}
	w := a.workflow
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.WritesPaused {
		fail(out, 409, "Access changes are temporarily paused while an administrator reconciles the workflow")
		return
	}
	count := 0
	for _, entry := range w.state.Requests {
		if entry.Subject == s.subject {
			count++
			if entry.Status == "pending" {
				respond(out, 200, map[string]string{"id": entry.ID, "status": entry.Status})
				return
			}
		}
	}
	if count >= 8 || len(w.state.Requests) >= 512 {
		fail(out, 429, "Request limit reached; contact your company administrator")
		return
	}
	entry := companyRequest{ID: randomToken(), Subject: s.subject, Email: s.email, Reason: in.Reason, Status: "pending", CreatedAt: time.Now().UTC().Format(time.RFC3339)}
	next := append(append([]companyRequest{}, w.state.Requests...), entry)
	if err := w.saveCompanyRequests(next, s.email, "company-requested", entry.ID); err != nil {
		fail(out, 503, "Your request could not be saved; try again")
		return
	}
	respond(out, 201, map[string]string{"id": entry.ID, "status": entry.Status})
}

func (a *app) memberEditRequest(out http.ResponseWriter, r *http.Request, s session) {
	if !a.o.accessWrites {
		fail(out, 403, "Requests are temporarily unavailable")
		return
	}
	var in struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	if !body(out, r, &in) {
		return
	}
	in.Reason = strings.TrimSpace(in.Reason)
	if in.Reason == "" || !requestText(in.Reason, 1000) {
		fail(out, 400, "Describe the access you need in up to 1,000 characters")
		return
	}
	w := a.workflow
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.WritesPaused {
		fail(out, 409, "Access changes are temporarily paused while an administrator reconciles the workflow")
		return
	}
	next := append([]companyRequest{}, w.state.Requests...)
	for i, entry := range next {
		if entry.ID != in.ID {
			continue
		}
		if entry.Subject != s.subject {
			fail(out, 403, "You can only edit your own request")
			return
		}
		if entry.Status != "pending" {
			fail(out, 409, "Only pending requests can be edited")
			return
		}
		next[i].Reason = in.Reason
		if err := w.saveCompanyRequests(next, s.email, "company-request-edited", entry.ID); err != nil {
			fail(out, 503, "Your request could not be updated; try again")
			return
		}
		respond(out, 200, map[string]string{"id": entry.ID, "status": next[i].Status, "reason": next[i].Reason})
		return
	}
	fail(out, 404, "Request not found")
}

func (a *app) memberCancelRequest(out http.ResponseWriter, r *http.Request, s session) {
	if !a.o.accessWrites {
		fail(out, 403, "Requests are temporarily unavailable")
		return
	}
	var in struct {
		ID string `json:"id"`
	}
	if !body(out, r, &in) {
		return
	}
	w := a.workflow
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.WritesPaused {
		fail(out, 409, "Access changes are temporarily paused while an administrator reconciles the workflow")
		return
	}
	next := append([]companyRequest{}, w.state.Requests...)
	for i, entry := range next {
		if entry.ID != in.ID {
			continue
		}
		if entry.Subject != s.subject {
			fail(out, 403, "You can only cancel your own request")
			return
		}
		if entry.Status != "pending" {
			fail(out, 409, "Only pending requests can be cancelled")
			return
		}
		// Remove the unreviewed pending request instead of introducing a new
		// ledger status so rolling back to an earlier binary stays compatible
		// and reauth/revocation checks are unaffected. The cancellation is
		// recorded durably in the separate bounded member request audit log.
		next = slices.Delete(next, i, i+1)
		if err := w.saveCompanyRequests(next, s.email, "company-request-cancelled", entry.ID); err != nil {
			fail(out, 503, "Your request could not be cancelled; try again")
			return
		}
		respond(out, 200, map[string]string{"id": entry.ID, "status": "cancelled"})
		return
	}
	fail(out, 404, "Request not found")
}

func (a *app) memberRemoveDevice(out http.ResponseWriter, r *http.Request, s session) {
	if !a.o.writes {
		fail(out, 403, "Device changes are disabled")
		return
	}
	if !a.o.accessWrites {
		fail(out, 403, "Access changes are disabled")
		return
	}
	var in struct {
		ID           string `json:"id"`
		Confirmation string `json:"confirmation"`
	}
	if !body(out, r, &in) {
		return
	}
	if !idPattern.MatchString(in.ID) {
		fail(out, 400, "Invalid device")
		return
	}
	w := a.workflow
	w.opMu.Lock()
	defer w.opMu.Unlock()
	w.mu.RLock()
	blocked := w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused
	w.mu.RUnlock()
	if blocked {
		fail(out, 409, "Access changes are temporarily paused while an administrator reconciles the workflow")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()
	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		fail(out, 502, err.Error())
		return
	}
	var target approvalNode
	found := false
	for _, n := range nodes {
		if n.ID == in.ID {
			target = n
			found = true
			break
		}
	}
	if !found {
		fail(out, 404, "Device not found")
		return
	}
	w.mu.RLock()
	if w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused {
		w.mu.RUnlock()
		fail(out, 409, "Access changes are temporarily paused while an administrator reconciles the workflow")
		return
	}
	_, isWorkload := w.workloads[in.ID]
	receipt, hasReceipt := w.state.Receipts[in.ID]
	w.mu.RUnlock()
	if isWorkload {
		fail(out, 403, "Workload devices cannot be removed from self-service")
		return
	}
	if hasReceipt {
		if receipt.Workload {
			fail(out, 403, "Workload devices cannot be removed from self-service")
			return
		}
		if receipt.Original.Email != s.email || googleSubject(receipt.ProviderID) != s.subject {
			fail(out, 403, "You can only remove your own devices")
			return
		}
		if receipt.Fingerprint != nodeFingerprint(target) {
			fail(out, 409, "Device identity verification failed; contact your administrator")
			return
		}
	} else if target.UserIdentity.Email != s.email || googleSubject(target.UserIdentity.ProviderID) != s.subject {
		fail(out, 403, "You can only remove your own devices")
		return
	}
	name := target.GivenName
	if name == "" {
		name = target.Name
	}
	if in.Confirmation != name {
		fail(out, 409, "Device name confirmation does not match")
		return
	}
	if err := a.withdrawDeviceLocked(ctx, in.ID, s.email); err != nil {
		fail(out, 409, err.Error())
		return
	}
	if err := a.upstreamContext(ctx, "DELETE", "/api/v1/node/"+in.ID, nil, nil); err != nil {
		fail(out, 502, err.Error())
		return
	}
	// Self-service removal is recorded like an administrator deletion; a device
	// that was still waiting for approval has no workflow audit entry otherwise.
	entry := deviceAudit{At: time.Now().UTC().Format(time.RFC3339), Actor: a.auditActor(s), Action: "device-deleted", DeviceID: in.ID, Device: name}
	if err := a.deviceAudit.record(entry); err != nil {
		log.Printf("device_audit_error action=member-delete id=%s actor=%q err=%v", in.ID, entry.Actor, err)
	}
	log.Printf("device_action action=member-delete id=%s actor=%q result=success", in.ID, entry.Actor)
	respond(out, 200, map[string]bool{"ok": true})
}

func (a *app) reviewRequest(out http.ResponseWriter, r *http.Request, s session) {
	if r.Method != "POST" || a.workflow == nil || !a.o.accessWrites || s.member {
		fail(out, 403, "Administrator review required")
		return
	}
	var in struct {
		ID         string         `json:"id"`
		Decision   string         `json:"decision"`
		Note       string         `json:"note"`
		AutoAccess *companyAccess `json:"auto_access"`
	}
	if !body(out, r, &in) {
		return
	}
	in.Note = strings.TrimSpace(in.Note)
	if (in.Decision != "approved" && in.Decision != "rejected" && in.Decision != "revoked") || !requestText(in.Note, 1000) || !validCompanyAccess(in.AutoAccess) || (in.Decision != "approved" && in.AutoAccess != nil) {
		fail(out, 400, "Choose approve, reject or revoke; use a note of up to 1,000 characters")
		return
	}
	w := a.workflow
	w.opMu.Lock()
	defer w.opMu.Unlock()
	w.mu.Lock()
	if w.state.WritesPaused || w.state.Pending != "" || (in.Decision == "approved" && w.state.Blocked != "") {
		w.mu.Unlock()
		fail(out, 409, "Access changes are temporarily paused while an administrator reconciles the workflow")
		return
	}
	next := append([]companyRequest{}, w.state.Requests...)
	var entry companyRequest
	found := false
	for i, candidate := range next {
		if candidate.ID != in.ID {
			continue
		}
		if (in.Decision == "revoked" && candidate.Status != "approved") ||
			(in.Decision == "rejected" && candidate.Status != "pending") ||
			(in.Decision == "approved" && candidate.Status != "pending" && candidate.Status != "revoked") {
			w.mu.Unlock()
			fail(out, 409, "This request has already been reviewed")
			return
		}
		if in.AutoAccess != nil && (!slices.Contains(w.state.Plan.Devices, in.AutoAccess.DestinationID) || w.state.Receipts[in.AutoAccess.DestinationID].ID != in.AutoAccess.DestinationID) {
			w.mu.Unlock()
			fail(out, 409, "Select a currently approved service device")
			return
		}
		if in.AutoAccess != nil && !slices.ContainsFunc(serviceInventory(w.state), func(s serviceDefinition) bool {
			return s.Destination == in.AutoAccess.DestinationID && s.Port == in.AutoAccess.Port
		}) {
			w.mu.Unlock()
			fail(out, 409, "Select a service from the approved service catalog")
			return
		}
		if in.AutoAccess != nil && isPrivilegedService(w.state.Services, in.AutoAccess.DestinationID, in.AutoAccess.Port) {
			w.mu.Unlock()
			fail(out, 409, "Privileged services require explicit per-device grants and cannot be assigned via company auto-access")
			return
		}
		reviewedAt := time.Now().UTC().Format(time.RFC3339)
		next[i].Status, next[i].Note = in.Decision, in.Note
		next[i].AutoAccess = in.AutoAccess
		next[i].Reviewer, next[i].ReviewedAt = actor(s), reviewedAt
		if in.Decision == "revoked" {
			for j := range next {
				if j != i && next[j].Subject == candidate.Subject && next[j].Status == "approved" {
					next[j].Status = "revoked"
					next[j].Note = in.Note
					next[j].AutoAccess = nil
					next[j].Reviewer = actor(s)
					next[j].ReviewedAt = reviewedAt
				}
			}
		}
		if err := w.saveCompanyRequests(next, actor(s), "company-"+in.Decision, candidate.ID); err != nil {
			w.mu.Unlock()
			fail(out, 503, "The decision could not be saved; try again")
			return
		}
		entry = candidate
		found = true
		break
	}
	if !found {
		w.mu.Unlock()
		fail(out, 404, "Request not found")
		return
	}
	var toWithdraw []string
	if in.Decision == "revoked" {
		for _, id := range w.state.Plan.Devices {
			receipt, ok := w.state.Receipts[id]
			if !ok || receipt.Original.Email != entry.Email || googleSubject(receipt.ProviderID) != entry.Subject {
				continue
			}
			toWithdraw = append(toWithdraw, id)
		}
	}
	w.mu.Unlock()
	if in.Decision == "revoked" && len(toWithdraw) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		for _, id := range toWithdraw {
			if err := a.withdrawCompanyRevokedDeviceLocked(ctx, id, actor(s)); err != nil {
				_ = a.blockWorkflow("Company access revocation could not be completed")
				fail(out, 503, "Company access was withdrawn; device enforcement needs administrator reconciliation")
				return
			}
		}
	}
	respond(out, 200, map[string]bool{"ok": true})
}

func (w *workflow) saveCompanyInvites(invites []companyInvite, who, action, id, detail string) error {
	b, err := json.Marshal(w.state)
	var next workflowState
	if err != nil || json.Unmarshal(b, &next) != nil {
		return errors.New("invite update unavailable")
	}
	next.Invites = invites
	auditEntry := workflowAudit{At: nowUTC().Format(time.RFC3339), Actor: who, Action: action, Proposal: id, Revision: next.Revision, Detail: detail}
	next.Audit = append(next.Audit, auditEntry)
	if len(next.Audit) > 512 {
		next.Audit = next.Audit[len(next.Audit)-512:]
	}
	if err := w.store.write(next); err != nil {
		return err
	}
	w.state = next
	return nil
}

func (a *app) inviteUser(out http.ResponseWriter, r *http.Request, s session) {
	if r.Method != "POST" || a.workflow == nil || !a.o.accessWrites || s.member {
		fail(out, 403, "Administrator review required")
		return
	}
	if a.google == nil {
		fail(out, 403, "Google sign-in must be enabled to invite users")
		return
	}
	var in struct {
		Email      string         `json:"email"`
		Note       string         `json:"note"`
		AutoAccess *companyAccess `json:"auto_access"`
	}
	if !body(out, r, &in) {
		return
	}
	email, domain, ok := normalizeInviteEmail(in.Email)
	in.Note = strings.TrimSpace(in.Note)
	if !ok || !requestText(in.Note, 1000) || !validCompanyAccess(in.AutoAccess) {
		fail(out, 400, "Enter a valid company email address and an optional note of up to 1,000 characters")
		return
	}
	w := a.workflow
	w.opMu.Lock()
	defer w.opMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused {
		fail(out, 409, "Access changes are temporarily paused while an administrator reconciles the workflow")
		return
	}
	if !w.domains[domain] {
		fail(out, 400, "Invitations are restricted to configured company domains")
		return
	}
	if in.AutoAccess != nil {
		if !slices.Contains(w.state.Plan.Devices, in.AutoAccess.DestinationID) || w.state.Receipts[in.AutoAccess.DestinationID].ID != in.AutoAccess.DestinationID {
			fail(out, 409, "Select a currently approved service device")
			return
		}
		if !slices.ContainsFunc(serviceInventory(w.state), func(svc serviceDefinition) bool {
			return svc.Destination == in.AutoAccess.DestinationID && svc.Port == in.AutoAccess.Port
		}) {
			fail(out, 409, "Select a service from the approved service catalog")
			return
		}
		if isPrivilegedService(w.state.Services, in.AutoAccess.DestinationID, in.AutoAccess.Port) {
			fail(out, 409, "Privileged services require explicit per-device grants and cannot be assigned via company auto-access")
			return
		}
	}
	now := nowUTC()
	active := activeCompanyInvites(w.state.Invites, now)
	for _, inv := range active {
		if inv.Email == email {
			fail(out, 409, "An active invitation already exists for this email address")
			return
		}
	}
	for _, req := range w.state.Requests {
		if !strings.EqualFold(req.Email, email) {
			continue
		}
		switch req.Status {
		case "approved":
			fail(out, 409, "This email address already has approved company access")
			return
		case "pending":
			fail(out, 409, "This email address already has a pending access request; review it instead")
			return
		case "revoked":
			fail(out, 409, "This email address has revoked company access; use Re-approve instead")
			return
		}
	}
	if len(w.state.Requests) >= 512 {
		fail(out, 429, "Company request limit reached; cannot create new invitations")
		return
	}
	if len(active) >= 512 || len(w.state.Requests)+len(active) >= 512 {
		fail(out, 429, "Invitation limit reached")
		return
	}
	inv := companyInvite{
		ID:         randomToken(),
		Email:      email,
		Note:       in.Note,
		AutoAccess: in.AutoAccess,
		InvitedBy:  actor(s),
		CreatedAt:  now.Format(time.RFC3339),
		ExpiresAt:  now.Add(inviteTTL).Format(time.RFC3339),
	}
	detail := "invited " + email
	if inv.AutoAccess != nil {
		detail += fmt.Sprintf(" with automatic access %s on %s %s", inv.AutoAccess.Service, inv.AutoAccess.DestinationID, inv.AutoAccess.Port)
	}
	next := append(active, inv)
	if err := w.saveCompanyInvites(next, actor(s), "company-invited", inv.ID, detail); err != nil {
		fail(out, 503, "The invitation could not be saved; try again")
		return
	}
	startURL := "/start"
	if a.o.origin != "" {
		startURL = strings.TrimRight(a.o.origin, "/") + "/start"
	}
	respond(out, 201, map[string]string{
		"id":         inv.ID,
		"email":      inv.Email,
		"expires_at": inv.ExpiresAt,
		"start_url":  startURL,
	})
}

func (a *app) cancelInvite(out http.ResponseWriter, r *http.Request, s session) {
	if r.Method != "POST" || a.workflow == nil || !a.o.accessWrites || s.member {
		fail(out, 403, "Administrator review required")
		return
	}
	var in struct {
		ID string `json:"id"`
	}
	if !body(out, r, &in) {
		return
	}
	w := a.workflow
	w.opMu.Lock()
	defer w.opMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused {
		fail(out, 409, "Access changes are temporarily paused while an administrator reconciles the workflow")
		return
	}
	now := nowUTC()
	next := make([]companyInvite, 0, len(w.state.Invites))
	var cancelled *companyInvite
	for _, inv := range w.state.Invites {
		if inv.ID == in.ID {
			copyInv := inv
			cancelled = &copyInv
			continue
		}
		if exp, err := time.Parse(time.RFC3339, inv.ExpiresAt); err == nil && exp.After(now) {
			next = append(next, inv)
		}
	}
	if cancelled == nil {
		fail(out, 404, "Invitation not found")
		return
	}
	if err := w.saveCompanyInvites(next, actor(s), "company-invite-cancelled", cancelled.ID, "cancelled invite for "+cancelled.Email); err != nil {
		fail(out, 503, "The invitation could not be cancelled; try again")
		return
	}
	respond(out, 200, map[string]bool{"ok": true})
}

// redeemCompanyInvite binds an active email invitation to the verified Google
// subject upon sign-in at /start, converting it into an approved companyRequest.
func (a *app) redeemCompanyInvite(email, subject string) (bool, error) {
	if a == nil || a.workflow == nil || a.google == nil || !a.o.accessWrites || !googleMemberSubject.MatchString(subject) {
		return false, nil
	}
	normalized, domain, ok := normalizeInviteEmail(email)
	if !ok {
		return false, nil
	}
	w := a.workflow
	w.opMu.Lock()
	defer w.opMu.Unlock()
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.Pending != "" || w.state.WritesPaused || !w.domains[domain] || len(w.state.Invites) == 0 {
		return false, nil
	}
	now := nowUTC()
	var matched *companyInvite
	remaining := make([]companyInvite, 0, len(w.state.Invites))
	for _, inv := range w.state.Invites {
		exp, err := time.Parse(time.RFC3339, inv.ExpiresAt)
		if err != nil || !exp.After(now) {
			continue
		}
		if matched == nil && strings.EqualFold(inv.Email, normalized) {
			copyInv := inv
			matched = &copyInv
			continue
		}
		remaining = append(remaining, inv)
	}
	if matched == nil {
		return false, nil
	}
	for _, existing := range w.state.Requests {
		if existing.Subject != subject && !strings.EqualFold(existing.Email, normalized) {
			continue
		}
		switch existing.Status {
		case "approved", "pending", "revoked":
			return false, nil
		}
	}
	var autoAccess *companyAccess
	if matched.AutoAccess != nil &&
		slices.Contains(w.state.Plan.Devices, matched.AutoAccess.DestinationID) &&
		w.state.Receipts[matched.AutoAccess.DestinationID].ID == matched.AutoAccess.DestinationID &&
		slices.ContainsFunc(serviceInventory(w.state), func(svc serviceDefinition) bool {
			return svc.Destination == matched.AutoAccess.DestinationID && svc.Port == matched.AutoAccess.Port
		}) &&
		!isPrivilegedService(w.state.Services, matched.AutoAccess.DestinationID, matched.AutoAccess.Port) {
		copyAccess := *matched.AutoAccess
		autoAccess = &copyAccess
	}
	if len(w.state.Requests) >= 512 {
		log.Printf("company_invite_redeem_failed reason=request_limit_reached")
		alreadyLogged := false
		for _, entry := range w.state.MemberAudit {
			if entry.Action == "company-invite-redemption-failed" && entry.Proposal == matched.ID {
				alreadyLogged = true
				break
			}
		}
		if !alreadyLogged {
			if b, err := json.Marshal(w.state); err == nil {
				var next workflowState
				if json.Unmarshal(b, &next) == nil {
					next.MemberAudit = append(next.MemberAudit, workflowAudit{
						At:       now.Format(time.RFC3339),
						Actor:    normalized + " [" + subject + "]",
						Action:   "company-invite-redemption-failed",
						Proposal: matched.ID,
						Revision: next.Revision,
						Detail:   "cannot redeem invite " + matched.ID + " for " + normalized + ": company request limit reached",
					})
					if len(next.MemberAudit) > 512 {
						next.MemberAudit = next.MemberAudit[len(next.MemberAudit)-512:]
					}
					if err := w.store.write(next); err == nil {
						w.state = next
					}
				}
			}
		}
		return false, errInviteRequestLimit
	}
	reason := "Invited by " + matched.InvitedBy
	if len(reason) > 1000 {
		reason = reason[:1000]
	}
	b, err := json.Marshal(w.state)
	var next workflowState
	if err != nil || json.Unmarshal(b, &next) != nil {
		return false, errors.New("invite redemption unavailable")
	}
	reqID := randomToken()
	req := companyRequest{
		ID:         reqID,
		Subject:    subject,
		Email:      normalized,
		Reason:     reason,
		Status:     "approved",
		CreatedAt:  matched.CreatedAt,
		ReviewedAt: now.Format(time.RFC3339),
		Reviewer:   matched.InvitedBy,
		Note:       matched.Note,
		AutoAccess: autoAccess,
	}
	next.Invites = remaining
	next.Requests = append(next.Requests, req)
	uid := permissionIdentity("accounts.google.com/" + subject)
	if autoAccess != nil && uid != "" {
		for i := range next.UserAccess {
			entry := &next.UserAccess[i]
			if entry.Destination == autoAccess.DestinationID && entry.Port == autoAccess.Port && !isPrivilegedService(next.Services, entry.Destination, entry.Port) && !slices.Contains(entry.Users, uid) {
				entry.Users = append(entry.Users, uid)
			}
		}
	}
	clearCompanyRevokedExclusions(&next, normalized, subject)
	if digest(next.UserAccess) != digest(w.state.UserAccess) {
		next.Revision++
	}
	detail := "redeemed invite " + matched.ID + " for " + normalized
	if autoAccess != nil {
		detail += fmt.Sprintf(" with automatic access %s on %s %s", autoAccess.Service, autoAccess.DestinationID, autoAccess.Port)
	}
	next.Audit = append(next.Audit, workflowAudit{
		At:       now.Format(time.RFC3339),
		Actor:    normalized + " [" + subject + "]",
		Action:   "company-invite-redeemed",
		Proposal: reqID,
		Revision: next.Revision,
		Detail:   detail,
	})
	if len(next.Audit) > 512 {
		next.Audit = next.Audit[len(next.Audit)-512:]
	}
	if err := w.store.write(next); err != nil {
		return false, err
	}
	w.state = next
	return true, nil
}
