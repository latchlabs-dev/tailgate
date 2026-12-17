package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"
)

const (
	builtinMyDevicesName = "my-devices"
	builtinAllNonSSHName = "all-non-ssh"
)

// allNonSSHPorts is empirically qualified against Headscale v0.29.8:
// accepts TCP 1-21, TCP 23-65535, UDP 1-65535, ICMP, and ICMPv6 while
// strictly denying TCP 22 (SSH) at the Headscale packet filter layer.
var allNonSSHPorts = []string{
	"tcp:1-21",
	"tcp:23-65535",
	"udp:1-65535",
	"icmp:*",
	"ipv6-icmp:*",
}

// sensitiveDynamicRoles automatically mark any dynamic rule targeting them
// as privileged (handled in Phase 3's separate privileged rule lane).
var sensitiveDynamicRoles = map[string]bool{
	"control-plane":     true,
	"database":          true,
	"migration-gateway": true,
}

// identityGroup maps a named team to verified Google permission identities
// (opaque SHA-256 digests of google-subject:<sub). At compile time it expands
// only to approved, unexpired, non-quarantined PERSONAL devices owned by those
// verified company members.
type identityGroup struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	UserIDs     []string `json:"user_ids"`
}

// dynamicGroupMatch defines conjunctive (AND across fields, IN within each
// field) attribute predicates over ledger-authoritative deviceTaxonomy.
// Missing or "unknown" fields never satisfy any predicate.
type dynamicGroupMatch struct {
	AssetTypes   []string `json:"asset_types,omitempty"`
	AssetRoles   []string `json:"asset_roles,omitempty"`
	Hostings     []string `json:"hostings,omitempty"`
	Countries    []string `json:"countries,omitempty"`
	Environments []string `json:"environments,omitempty"`
	Projects     []string `json:"projects,omitempty"`
}

type dynamicGroup struct {
	Name        string            `json:"name"`
	Description string            `json:"description,omitempty"`
	Match       dynamicGroupMatch `json:"match"`
}

// portProfile is a reusable named bundle of concrete ports and/or bounded
// TCP/UDP port ranges. No profile may include TCP port 22 or raw "*".
type portProfile struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	Ports       []string `json:"ports"`
}

type dynamicSelector struct {
	Kind string `json:"kind"` // "identity_group" | "dynamic_group" | "builtin_my_devices"
	Name string `json:"name"` // group name, or "my-devices" for builtin_my_devices
}

type dynamicAccessRule struct {
	ID           string          `json:"id"`
	Kind         string          `json:"kind"` // "app" (Phase 2) | "ssh" (Phase 3)
	Name         string          `json:"name"`
	Source       dynamicSelector `json:"source"`
	Destination  dynamicSelector `json:"destination"`
	PortProfiles []string        `json:"port_profiles,omitempty"`
	Ports        []string        `json:"ports,omitempty"`
	SSHUsers     []string        `json:"ssh_users,omitempty"`
	Privileged   bool            `json:"privileged,omitempty"`
	Enabled      bool            `json:"enabled"`
	Description  string          `json:"description,omitempty"`
}

// dynamicPolicy is the complete reviewed configuration for Tailgate-native
// dynamic groups, identity groups, reusable port profiles, and dynamic rules.
type dynamicPolicy struct {
	IdentityGroups []identityGroup     `json:"identity_groups"`
	DynamicGroups  []dynamicGroup      `json:"dynamic_groups"`
	PortProfiles   []portProfile       `json:"port_profiles"`
	Rules          []dynamicAccessRule `json:"rules"`
}

type dynamicGroupMembershipView struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	DeviceIDs   []string `json:"device_ids"`
	Excluded    int      `json:"excluded_count"`
}

type identityGroupMembershipView struct {
	Name        string   `json:"name"`
	Description string   `json:"description,omitempty"`
	UserIDs     []string `json:"user_ids"`
	DeviceIDs   []string `json:"device_ids"`
}

type dynamicRuleMatchView struct {
	RuleID           string `json:"rule_id"`
	CompiledGrants   int    `json:"compiled_grants"`
	SourceDevices    int    `json:"source_devices"`
	DestinationCount int    `json:"destination_devices"`
	OwnerCount       int    `json:"owner_count,omitempty"`
}

type dynamicPolicyDiff struct {
	AddedIdentityGroups   []string `json:"added_identity_groups,omitempty"`
	RemovedIdentityGroups []string `json:"removed_identity_groups,omitempty"`
	UpdatedIdentityGroups []string `json:"updated_identity_groups,omitempty"`
	AddedDynamicGroups    []string `json:"added_dynamic_groups,omitempty"`
	RemovedDynamicGroups  []string `json:"removed_dynamic_groups,omitempty"`
	UpdatedDynamicGroups  []string `json:"updated_dynamic_groups,omitempty"`
	AddedPortProfiles     []string `json:"added_port_profiles,omitempty"`
	RemovedPortProfiles   []string `json:"removed_port_profiles,omitempty"`
	UpdatedPortProfiles   []string `json:"updated_port_profiles,omitempty"`
	AddedRules            []string `json:"added_rules,omitempty"`
	RemovedRules          []string `json:"removed_rules,omitempty"`
	UpdatedRules          []string `json:"updated_rules,omitempty"`
}

func emptyDynamicPolicy() dynamicPolicy {
	return dynamicPolicy{
		IdentityGroups: []identityGroup{},
		DynamicGroups:  []dynamicGroup{},
		PortProfiles:   []portProfile{},
		Rules:          []dynamicAccessRule{},
	}
}

func (p dynamicPolicy) isEmpty() bool {
	return len(p.IdentityGroups) == 0 && len(p.DynamicGroups) == 0 && len(p.PortProfiles) == 0 && len(p.Rules) == 0
}

func cloneDynamicPolicy(p dynamicPolicy) dynamicPolicy {
	out := emptyDynamicPolicy()
	if len(p.IdentityGroups) > 0 {
		out.IdentityGroups = make([]identityGroup, len(p.IdentityGroups))
		for i, g := range p.IdentityGroups {
			out.IdentityGroups[i] = identityGroup{
				Name:        g.Name,
				Description: g.Description,
				UserIDs:     append([]string{}, g.UserIDs...),
			}
		}
	}
	if len(p.DynamicGroups) > 0 {
		out.DynamicGroups = make([]dynamicGroup, len(p.DynamicGroups))
		for i, g := range p.DynamicGroups {
			out.DynamicGroups[i] = dynamicGroup{
				Name:        g.Name,
				Description: g.Description,
				Match: dynamicGroupMatch{
					AssetTypes:   append([]string{}, g.Match.AssetTypes...),
					AssetRoles:   append([]string{}, g.Match.AssetRoles...),
					Hostings:     append([]string{}, g.Match.Hostings...),
					Countries:    append([]string{}, g.Match.Countries...),
					Environments: append([]string{}, g.Match.Environments...),
					Projects:     append([]string{}, g.Match.Projects...),
				},
			}
		}
	}
	if len(p.PortProfiles) > 0 {
		out.PortProfiles = make([]portProfile, len(p.PortProfiles))
		for i, pp := range p.PortProfiles {
			out.PortProfiles[i] = portProfile{
				Name:        pp.Name,
				Description: pp.Description,
				Ports:       append([]string{}, pp.Ports...),
			}
		}
	}
	if len(p.Rules) > 0 {
		out.Rules = make([]dynamicAccessRule, len(p.Rules))
		for i, r := range p.Rules {
			out.Rules[i] = dynamicAccessRule{
				ID:           r.ID,
				Kind:         r.Kind,
				Name:         r.Name,
				Source:       r.Source,
				Destination:  r.Destination,
				PortProfiles: append([]string{}, r.PortProfiles...),
				Ports:        append([]string{}, r.Ports...),
				SSHUsers:     append([]string{}, r.SSHUsers...),
				Privileged:   r.Privileged,
				Enabled:      r.Enabled,
				Description:  r.Description,
			}
		}
	}
	return out
}

func cleanSlugList(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := make([]string, 0, len(in))
	for _, s := range in {
		s = strings.TrimSpace(strings.ToLower(s))
		if s != "" {
			out = append(out, s)
		}
	}
	slices.Sort(out)
	out = slices.Compact(out)
	if len(out) == 0 {
		return nil
	}
	return out
}

func normalizeDynamicPolicy(p dynamicPolicy) dynamicPolicy {
	out := cloneDynamicPolicy(p)
	for i := range out.IdentityGroups {
		out.IdentityGroups[i].Name = strings.TrimSpace(strings.ToLower(out.IdentityGroups[i].Name))
		out.IdentityGroups[i].Description = strings.TrimSpace(out.IdentityGroups[i].Description)
		users := make([]string, 0, len(out.IdentityGroups[i].UserIDs))
		for _, u := range out.IdentityGroups[i].UserIDs {
			u = strings.TrimSpace(strings.ToLower(u))
			if u != "" {
				users = append(users, u)
			}
		}
		slices.Sort(users)
		out.IdentityGroups[i].UserIDs = slices.Compact(users)
	}
	slices.SortFunc(out.IdentityGroups, func(a, b identityGroup) int { return strings.Compare(a.Name, b.Name) })

	for i := range out.DynamicGroups {
		out.DynamicGroups[i].Name = strings.TrimSpace(strings.ToLower(out.DynamicGroups[i].Name))
		out.DynamicGroups[i].Description = strings.TrimSpace(out.DynamicGroups[i].Description)
		m := &out.DynamicGroups[i].Match
		m.AssetTypes = cleanSlugList(m.AssetTypes)
		m.AssetRoles = cleanSlugList(m.AssetRoles)
		m.Hostings = cleanSlugList(m.Hostings)
		m.Countries = cleanSlugList(m.Countries)
		m.Environments = cleanSlugList(m.Environments)
		m.Projects = cleanSlugList(m.Projects)
	}
	slices.SortFunc(out.DynamicGroups, func(a, b dynamicGroup) int { return strings.Compare(a.Name, b.Name) })

	for i := range out.PortProfiles {
		out.PortProfiles[i].Name = strings.TrimSpace(strings.ToLower(out.PortProfiles[i].Name))
		out.PortProfiles[i].Description = strings.TrimSpace(out.PortProfiles[i].Description)
		ports := make([]string, 0, len(out.PortProfiles[i].Ports))
		for _, spec := range out.PortProfiles[i].Ports {
			spec = strings.TrimSpace(strings.ToLower(spec))
			if spec != "" {
				ports = append(ports, spec)
			}
		}
		slices.Sort(ports)
		out.PortProfiles[i].Ports = slices.Compact(ports)
	}
	slices.SortFunc(out.PortProfiles, func(a, b portProfile) int { return strings.Compare(a.Name, b.Name) })

	for i := range out.Rules {
		r := &out.Rules[i]
		r.ID = strings.TrimSpace(strings.ToLower(r.ID))
		r.Kind = strings.TrimSpace(strings.ToLower(r.Kind))
		if r.Kind == "" {
			r.Kind = "app"
		}
		r.Name = strings.TrimSpace(r.Name)
		r.Description = strings.TrimSpace(r.Description)
		r.Source.Kind = strings.TrimSpace(strings.ToLower(r.Source.Kind))
		r.Source.Name = strings.TrimSpace(strings.ToLower(r.Source.Name))
		r.Destination.Kind = strings.TrimSpace(strings.ToLower(r.Destination.Kind))
		r.Destination.Name = strings.TrimSpace(strings.ToLower(r.Destination.Name))
		r.PortProfiles = cleanSlugList(r.PortProfiles)
		ports := make([]string, 0, len(r.Ports))
		for _, spec := range r.Ports {
			spec = strings.TrimSpace(strings.ToLower(spec))
			if spec != "" {
				ports = append(ports, spec)
			}
		}
		slices.Sort(ports)
		r.Ports = slices.Compact(ports)
		if len(r.Ports) == 0 {
			r.Ports = nil
		}
		sshUsers := make([]string, 0, len(r.SSHUsers))
		for _, u := range r.SSHUsers {
			u = strings.TrimSpace(u)
			if u != "" {
				sshUsers = append(sshUsers, u)
			}
		}
		slices.Sort(sshUsers)
		r.SSHUsers = slices.Compact(sshUsers)
		if len(r.SSHUsers) == 0 {
			r.SSHUsers = nil
		}
	}
	slices.SortFunc(out.Rules, func(a, b dynamicAccessRule) int { return strings.Compare(a.ID, b.ID) })
	return out
}

// validateNonSSHPortSpec validates a single exact port or bounded TCP/UDP
// range (e.g. "tcp:443", "udp:53", "tcp:19267-19269") and strictly rejects
// raw wildcards ("*") and any specification overlapping TCP port 22.
func validateNonSSHPortSpec(spec string) error {
	if spec == "*" || strings.Contains(spec, "*") {
		return errors.New("raw wildcard ports are forbidden; use the all-non-ssh profile or explicit ports/ranges")
	}
	proto, rest, ok := strings.Cut(spec, ":")
	if !ok || (proto != "tcp" && proto != "udp") {
		return fmt.Errorf("invalid port specification %q: must use tcp:<port|start-end> or udp:<port|start-end>", spec)
	}
	startStr, endStr, isRange := strings.Cut(rest, "-")
	start, err := strconv.Atoi(startStr)
	if err != nil || start < 1 || start > 65535 || strconv.Itoa(start) != startStr {
		return fmt.Errorf("invalid port number in %q", spec)
	}
	end := start
	if isRange {
		end, err = strconv.Atoi(endStr)
		if err != nil || end < 1 || end > 65535 || strconv.Itoa(end) != endStr || end <= start {
			return fmt.Errorf("invalid port range in %q", spec)
		}
	}
	if proto == "tcp" && start <= 22 && end >= 22 {
		return errors.New("TCP port 22 (SSH) cannot be included in an app rule or port profile; create an explicit privileged SSH rule instead")
	}
	return nil
}

func validateDynamicGroupMatch(m dynamicGroupMatch) error {
	total := len(m.AssetTypes) + len(m.AssetRoles) + len(m.Hostings) + len(m.Countries) + len(m.Environments) + len(m.Projects)
	if total == 0 {
		return errors.New("dynamic group match requires at least one classification criterion")
	}
	for _, at := range m.AssetTypes {
		switch at {
		case "personal-device", "shared-device", "server":
		default:
			return fmt.Errorf("invalid asset_type predicate %q (unknown is excluded by default)", at)
		}
	}
	checkList := func(field string, values []string) error {
		if len(values) > 16 {
			return fmt.Errorf("too many %s values in dynamic group match", field)
		}
		for _, v := range values {
			if v == "unknown" || len(v) > 48 || !assetSlug.MatchString(v) {
				return fmt.Errorf("invalid %s predicate %q (unknown is excluded by default)", field, v)
			}
		}
		return nil
	}
	if err := checkList("asset_roles", m.AssetRoles); err != nil {
		return err
	}
	if err := checkList("hostings", m.Hostings); err != nil {
		return err
	}
	if err := checkList("countries", m.Countries); err != nil {
		return err
	}
	if err := checkList("environments", m.Environments); err != nil {
		return err
	}
	if err := checkList("projects", m.Projects); err != nil {
		return err
	}
	return nil
}

func (p dynamicPolicy) validateStructure() error {
	if len(p.IdentityGroups) > 64 {
		return errors.New("at most 64 identity groups are supported")
	}
	if len(p.DynamicGroups) > 128 {
		return errors.New("at most 128 dynamic groups are supported")
	}
	if len(p.PortProfiles) > 64 {
		return errors.New("at most 64 port profiles are supported")
	}
	if len(p.Rules) > 64 {
		return errors.New("at most 64 dynamic access rules are supported")
	}

	idGroups := make(map[string]bool, len(p.IdentityGroups))
	for _, g := range p.IdentityGroups {
		if !teamName.MatchString(g.Name) || g.Name == builtinMyDevicesName || idGroups[g.Name] {
			return fmt.Errorf("invalid or duplicate identity group name %q", g.Name)
		}
		if len(g.Description) > 256 || strings.ContainsAny(g.Description, "\x00\r\n") {
			return errors.New("invalid identity group description")
		}
		if len(g.UserIDs) > 256 {
			return errors.New("identity group exceeds 256 members")
		}
		seenU := make(map[string]bool, len(g.UserIDs))
		for _, uid := range g.UserIDs {
			if !sha256Hex.MatchString(uid) || seenU[uid] {
				return fmt.Errorf("invalid or duplicate user identity in group %q", g.Name)
			}
			seenU[uid] = true
		}
		idGroups[g.Name] = true
	}

	dynGroups := make(map[string]dynamicGroup, len(p.DynamicGroups))
	for _, g := range p.DynamicGroups {
		if !teamName.MatchString(g.Name) || g.Name == builtinMyDevicesName {
			return fmt.Errorf("invalid dynamic group name %q", g.Name)
		}
		if _, dup := dynGroups[g.Name]; dup {
			return fmt.Errorf("duplicate dynamic group name %q", g.Name)
		}
		if len(g.Description) > 256 || strings.ContainsAny(g.Description, "\x00\r\n") {
			return errors.New("invalid dynamic group description")
		}
		if err := validateDynamicGroupMatch(g.Match); err != nil {
			return fmt.Errorf("dynamic group %q: %w", g.Name, err)
		}
		dynGroups[g.Name] = g
	}

	profiles := make(map[string]portProfile, len(p.PortProfiles))
	for _, pp := range p.PortProfiles {
		if !teamName.MatchString(pp.Name) || pp.Name == builtinAllNonSSHName {
			return fmt.Errorf("invalid or reserved port profile name %q", pp.Name)
		}
		if _, dup := profiles[pp.Name]; dup {
			return fmt.Errorf("duplicate port profile name %q", pp.Name)
		}
		if len(pp.Description) > 256 || strings.ContainsAny(pp.Description, "\x00\r\n") {
			return errors.New("invalid port profile description")
		}
		if len(pp.Ports) == 0 || len(pp.Ports) > 32 {
			return fmt.Errorf("port profile %q requires 1 to 32 port entries", pp.Name)
		}
		seenP := make(map[string]bool, len(pp.Ports))
		for _, spec := range pp.Ports {
			if seenP[spec] {
				return fmt.Errorf("duplicate port %q in profile %q", spec, pp.Name)
			}
			if err := validateNonSSHPortSpec(spec); err != nil {
				return fmt.Errorf("port profile %q: %w", pp.Name, err)
			}
			seenP[spec] = true
		}
		profiles[pp.Name] = pp
	}

	seenRules := make(map[string]bool, len(p.Rules))
	for _, r := range p.Rules {
		if !teamName.MatchString(r.ID) || seenRules[r.ID] {
			return fmt.Errorf("invalid or duplicate dynamic rule ID %q", r.ID)
		}
		seenRules[r.ID] = true
		if len(r.Name) == 0 || len(r.Name) > 80 || strings.ContainsAny(r.Name, "\x00\r\n") {
			return fmt.Errorf("dynamic rule %q requires a name up to 80 characters", r.ID)
		}
		if len(r.Description) > 256 || strings.ContainsAny(r.Description, "\x00\r\n") {
			return fmt.Errorf("dynamic rule %q has an invalid description", r.ID)
		}
		if r.Kind != "app" {
			return fmt.Errorf("dynamic rule %q: only kind \"app\" is supported in this phase (explicit SSH rules arrive in Phase 3)", r.ID)
		}
		if len(r.SSHUsers) > 0 {
			return fmt.Errorf("dynamic rule %q: ssh_users is not permitted on kind \"app\" rules", r.ID)
		}
		validateSelector := func(sel dynamicSelector) error {
			switch sel.Kind {
			case "identity_group":
				if !idGroups[sel.Name] {
					return fmt.Errorf("unknown identity group %q", sel.Name)
				}
			case "dynamic_group":
				if _, ok := dynGroups[sel.Name]; !ok {
					return fmt.Errorf("unknown dynamic group %q", sel.Name)
				}
			case "builtin_my_devices":
				if sel.Name != builtinMyDevicesName {
					return errors.New("builtin_my_devices selector must use name \"my-devices\"")
				}
			default:
				return fmt.Errorf("invalid selector kind %q", sel.Kind)
			}
			return nil
		}
		if err := validateSelector(r.Source); err != nil {
			return fmt.Errorf("dynamic rule %q source: %w", r.ID, err)
		}
		if err := validateSelector(r.Destination); err != nil {
			return fmt.Errorf("dynamic rule %q destination: %w", r.ID, err)
		}
		if (r.Source.Kind == "builtin_my_devices") != (r.Destination.Kind == "builtin_my_devices") {
			return fmt.Errorf("dynamic rule %q: my-devices can only target my-devices", r.ID)
		}
		if len(r.PortProfiles) == 0 && len(r.Ports) == 0 {
			return fmt.Errorf("dynamic rule %q requires at least one port profile or port", r.ID)
		}
		if len(r.PortProfiles) > 8 || len(r.Ports) > 32 {
			return fmt.Errorf("dynamic rule %q exceeds port or profile limits", r.ID)
		}
		for _, pn := range r.PortProfiles {
			if pn == builtinAllNonSSHName {
				continue
			}
			if _, ok := profiles[pn]; !ok {
				return fmt.Errorf("dynamic rule %q references unknown port profile %q", r.ID, pn)
			}
		}
		for _, spec := range r.Ports {
			if err := validateNonSSHPortSpec(spec); err != nil {
				return fmt.Errorf("dynamic rule %q: %w", r.ID, err)
			}
		}
	}
	return nil
}

// dynamicRulePrivilegedReason returns a non-empty reason if a rule triggers
// Tailgate's privileged dynamic access criteria (handled in Phase 3's separate
// privileged review lane).
func dynamicRulePrivilegedReason(r dynamicAccessRule, p dynamicPolicy, dstIDs []string, receipts map[string]deviceReceipt, services []serviceDefinition) string {
	if r.Kind == "ssh" || len(r.SSHUsers) > 0 {
		return "explicit SSH rules require privileged review"
	}
	if r.Privileged {
		return "rule is marked privileged"
	}
	if r.Source.Kind != "builtin_my_devices" && slices.Contains(r.PortProfiles, builtinAllNonSSHName) {
		return "all-non-ssh on group rules requires privileged review"
	}
	if r.Destination.Kind == "dynamic_group" {
		for _, dg := range p.DynamicGroups {
			if dg.Name == r.Destination.Name {
				for _, role := range dg.Match.AssetRoles {
					if sensitiveDynamicRoles[role] {
						return fmt.Sprintf("targeting sensitive role %q requires privileged review", role)
					}
				}
			}
		}
	}
	resolvedPorts := resolveDynamicRulePorts(r, p)
	for _, id := range dstIDs {
		rec := receipts[id]
		if rec.Taxonomy != nil && sensitiveDynamicRoles[rec.Taxonomy.AssetRole] {
			return fmt.Sprintf("matching device #%s with sensitive role %q requires privileged review", id, rec.Taxonomy.AssetRole)
		}
		for _, svc := range services {
			if svc.Privileged && svc.Destination == id && portListOverlapsExact(resolvedPorts, svc.Port) {
				return fmt.Sprintf("rule overlaps privileged service %q on device #%s", svc.Name, id)
			}
		}
	}
	return ""
}

func portListOverlapsExact(specs []string, exact string) bool {
	proto, portStr, ok := strings.Cut(exact, ":")
	if !ok {
		return false
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil {
		return false
	}
	for _, spec := range specs {
		if spec == exact {
			return true
		}
		sp, rest, ok := strings.Cut(spec, ":")
		if !ok || sp != proto {
			continue
		}
		if rest == "*" {
			return true
		}
		startStr, endStr, isRange := strings.Cut(rest, "-")
		if !isRange {
			continue
		}
		start, err1 := strconv.Atoi(startStr)
		end, err2 := strconv.Atoi(endStr)
		if err1 == nil && err2 == nil && portNum >= start && portNum <= end {
			return true
		}
	}
	return false
}

func resolveDynamicRulePorts(r dynamicAccessRule, p dynamicPolicy) []string {
	profiles := make(map[string]portProfile, len(p.PortProfiles))
	for _, pp := range p.PortProfiles {
		profiles[pp.Name] = pp
	}
	var out []string
	hasAllNonSSH := false
	for _, pn := range r.PortProfiles {
		if pn == builtinAllNonSSHName {
			hasAllNonSSH = true
			continue
		}
		if pp, ok := profiles[pn]; ok {
			out = append(out, pp.Ports...)
		}
	}
	if hasAllNonSSH {
		return append([]string(nil), allNonSSHPorts...)
	}
	out = append(out, r.Ports...)
	slices.Sort(out)
	return slices.Compact(out)
}

func matchesDynamicGroup(rec deviceReceipt, m dynamicGroupMatch) bool {
	if rec.Taxonomy == nil {
		return false
	}
	t := rec.Taxonomy
	if len(m.AssetTypes) > 0 {
		if t.AssetType == "" || t.AssetType == "unknown" || !slices.Contains(m.AssetTypes, t.AssetType) {
			return false
		}
		// Defense-in-depth: shared/workload devices never match personal-device.
		if t.AssetType == "personal-device" && (rec.Workload || rec.excludesUserGrants()) {
			return false
		}
	}
	if len(m.AssetRoles) > 0 {
		if t.AssetRole == "" || t.AssetRole == "unknown" || !slices.Contains(m.AssetRoles, t.AssetRole) {
			return false
		}
	}
	if len(m.Hostings) > 0 {
		if t.Hosting == "" || t.Hosting == "unknown" || !slices.Contains(m.Hostings, t.Hosting) {
			return false
		}
	}
	if len(m.Countries) > 0 {
		if t.Country == "" || t.Country == "unknown" || !slices.Contains(m.Countries, t.Country) {
			return false
		}
	}
	if len(m.Environments) > 0 {
		if t.Environment == "" || t.Environment == "unknown" || !slices.Contains(m.Environments, t.Environment) {
			return false
		}
	}
	if len(m.Projects) > 0 {
		if len(t.Projects) == 0 {
			return false
		}
		matched := false
		for _, proj := range t.Projects {
			if proj != "" && proj != "unknown" && slices.Contains(m.Projects, proj) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func (w *workflow) isEligiblePersonalReceipt(rec deviceReceipt) bool {
	if rec.Workload || rec.excludesUserGrants() || rec.Original.Provider != "oidc" || expiredAt(rec.effectiveExpiry()) {
		return false
	}
	if rec.Taxonomy == nil || rec.Taxonomy.AssetType != "personal-device" {
		return false
	}
	return w.approvedRequestForIdentity(rec.Original.Email, rec.ProviderID) != nil
}

func (w *workflow) resolveDynamicGroupDevices(g dynamicGroup, effective accessPlan, receipts map[string]deviceReceipt) (matched []string, excluded int) {
	approvedSet := make(map[string]bool, len(effective.Devices))
	for _, id := range effective.Devices {
		approvedSet[id] = true
		rec, ok := receipts[id]
		if !ok || expiredAt(rec.effectiveExpiry()) {
			excluded++
			continue
		}
		if matchesDynamicGroup(rec, g.Match) {
			matched = append(matched, id)
		}
	}
	// Count non-effective receipts (parked, quarantined, expired) that would not qualify.
	for id := range receipts {
		if !approvedSet[id] {
			excluded++
		}
	}
	slices.Sort(matched)
	return matched, excluded
}

func (w *workflow) resolveIdentityGroupDevices(g identityGroup, effective accessPlan, receipts map[string]deviceReceipt) []string {
	if len(g.UserIDs) == 0 {
		return nil
	}
	wantUsers := make(map[string]bool, len(g.UserIDs))
	for _, uid := range g.UserIDs {
		wantUsers[uid] = true
	}
	var matched []string
	for _, id := range effective.Devices {
		rec, ok := receipts[id]
		if !ok || !w.isEligiblePersonalReceipt(rec) {
			continue
		}
		uid := permissionIdentity(rec.ProviderID)
		if uid != "" && wantUsers[uid] {
			matched = append(matched, id)
		}
	}
	slices.Sort(matched)
	return matched
}

func (w *workflow) resolveMyDevicesByOwner(effective accessPlan, receipts map[string]deviceReceipt) map[string][]string {
	byOwner := map[string][]string{}
	for _, id := range effective.Devices {
		rec, ok := receipts[id]
		if !ok || !w.isEligiblePersonalReceipt(rec) {
			continue
		}
		uid := permissionIdentity(rec.ProviderID)
		if uid == "" {
			continue
		}
		byOwner[uid] = append(byOwner[uid], id)
	}
	for uid, ids := range byOwner {
		if len(ids) < 2 {
			delete(byOwner, uid)
			continue
		}
		slices.Sort(ids)
		byOwner[uid] = ids
	}
	return byOwner
}

func (w *workflow) activeDynamicPolicy() dynamicPolicy {
	return dynamicPolicy{
		IdentityGroups: w.state.IdentityGroups,
		DynamicGroups:  w.state.DynamicGroups,
		PortProfiles:   w.state.PortProfiles,
		Rules:          w.state.DynamicRules,
	}
}

type compiledDynamicResult struct {
	Grants  []compiledGrant
	Edges   map[planEdge]bool
	Matches []dynamicRuleMatchView
}

// compileDynamicPolicy evaluates all enabled dynamic access rules strictly
// against effective.Devices and the verified receipts map.
func (w *workflow) compileDynamicPolicy(effective accessPlan, receipts map[string]deviceReceipt, pol dynamicPolicy) compiledDynamicResult {
	res := compiledDynamicResult{
		Edges: map[planEdge]bool{},
	}
	if len(pol.Rules) == 0 {
		return res
	}
	idGroups := make(map[string]identityGroup, len(pol.IdentityGroups))
	for _, g := range pol.IdentityGroups {
		idGroups[g.Name] = g
	}
	dynGroups := make(map[string]dynamicGroup, len(pol.DynamicGroups))
	for _, g := range pol.DynamicGroups {
		dynGroups[g.Name] = g
	}

	resolveSel := func(sel dynamicSelector) []string {
		switch sel.Kind {
		case "identity_group":
			if g, ok := idGroups[sel.Name]; ok {
				return w.resolveIdentityGroupDevices(g, effective, receipts)
			}
		case "dynamic_group":
			if g, ok := dynGroups[sel.Name]; ok {
				matched, _ := w.resolveDynamicGroupDevices(g, effective, receipts)
				return matched
			}
		}
		return nil
	}

	for _, rule := range pol.Rules {
		if !rule.Enabled || rule.Kind != "app" {
			continue
		}
		ports := resolveDynamicRulePorts(rule, pol)
		if len(ports) == 0 {
			continue
		}
		matchView := dynamicRuleMatchView{RuleID: rule.ID}

		if rule.Source.Kind == "builtin_my_devices" && rule.Destination.Kind == "builtin_my_devices" {
			byOwner := w.resolveMyDevicesByOwner(effective, receipts)
			owners := make([]string, 0, len(byOwner))
			for uid := range byOwner {
				owners = append(owners, uid)
			}
			slices.Sort(owners)
			matchView.OwnerCount = len(owners)
			for _, uid := range owners {
				ids := byOwner[uid]
				tags := make([]string, 0, len(ids))
				for _, id := range ids {
					if r, ok := receipts[id]; ok && approvalTag.MatchString(r.Tag) {
						tags = append(tags, r.Tag)
					}
				}
				if len(tags) < 2 {
					continue
				}
				slices.Sort(tags)
				res.Grants = append(res.Grants, compiledGrant{
					Src: tags,
					Dst: tags,
					IP:  append([]string(nil), ports...),
				})
				matchView.CompiledGrants++
				matchView.SourceDevices += len(ids)
				matchView.DestinationCount += len(ids)
				for _, srcID := range ids {
					for _, dstID := range ids {
						if srcID == dstID {
							continue
						}
						for _, port := range ports {
							res.Edges[planEdge{Source: srcID, Destination: dstID, Port: port}] = true
						}
					}
				}
			}
			res.Matches = append(res.Matches, matchView)
			continue
		}

		srcIDs := resolveSel(rule.Source)
		dstIDs := resolveSel(rule.Destination)
		if len(srcIDs) == 0 || len(dstIDs) == 0 {
			res.Matches = append(res.Matches, matchView)
			continue
		}
		srcTags := make([]string, 0, len(srcIDs))
		for _, id := range srcIDs {
			if r, ok := receipts[id]; ok && approvalTag.MatchString(r.Tag) {
				srcTags = append(srcTags, r.Tag)
			}
		}
		dstTags := make([]string, 0, len(dstIDs))
		for _, id := range dstIDs {
			if r, ok := receipts[id]; ok && approvalTag.MatchString(r.Tag) {
				dstTags = append(dstTags, r.Tag)
			}
		}
		if len(srcTags) == 0 || len(dstTags) == 0 {
			res.Matches = append(res.Matches, matchView)
			continue
		}
		slices.Sort(srcTags)
		slices.Sort(dstTags)
		res.Grants = append(res.Grants, compiledGrant{
			Src: srcTags,
			Dst: dstTags,
			IP:  append([]string(nil), ports...),
		})
		matchView.CompiledGrants = 1
		matchView.SourceDevices = len(srcIDs)
		matchView.DestinationCount = len(dstIDs)
		for _, srcID := range srcIDs {
			for _, dstID := range dstIDs {
				if srcID == dstID {
					continue
				}
				for _, port := range ports {
					res.Edges[planEdge{Source: srcID, Destination: dstID, Port: port}] = true
				}
			}
		}
		res.Matches = append(res.Matches, matchView)
	}
	return res
}

func diffAllEdges(beforePlan accessPlan, beforeDyn map[planEdge]bool, afterPlan accessPlan, afterDyn map[planEdge]bool) ([]planEdge, []planEdge) {
	before := planEdges(beforePlan)
	for e := range beforeDyn {
		before[e] = true
	}
	after := planEdges(afterPlan)
	for e := range afterDyn {
		after[e] = true
	}
	added := []planEdge{}
	removed := []planEdge{}
	for e := range after {
		if !before[e] {
			added = append(added, e)
		}
	}
	for e := range before {
		if !after[e] {
			removed = append(removed, e)
		}
	}
	slices.SortFunc(added, comparePlanEdge)
	slices.SortFunc(removed, comparePlanEdge)
	return added, removed
}

func diffDynamicPolicies(before, after dynamicPolicy) dynamicPolicyDiff {
	var diff dynamicPolicyDiff
	diffByName := func(bMap, aMap map[string]string) (added, removed, updated []string) {
		for k, av := range aMap {
			if bv, ok := bMap[k]; !ok {
				added = append(added, k)
			} else if bv != av {
				updated = append(updated, k)
			}
		}
		for k := range bMap {
			if _, ok := aMap[k]; !ok {
				removed = append(removed, k)
			}
		}
		slices.Sort(added)
		slices.Sort(removed)
		slices.Sort(updated)
		return
	}
	bIG, aIG := map[string]string{}, map[string]string{}
	for _, g := range before.IdentityGroups {
		bIG[g.Name] = digest(g)
	}
	for _, g := range after.IdentityGroups {
		aIG[g.Name] = digest(g)
	}
	diff.AddedIdentityGroups, diff.RemovedIdentityGroups, diff.UpdatedIdentityGroups = diffByName(bIG, aIG)

	bDG, aDG := map[string]string{}, map[string]string{}
	for _, g := range before.DynamicGroups {
		bDG[g.Name] = digest(g)
	}
	for _, g := range after.DynamicGroups {
		aDG[g.Name] = digest(g)
	}
	diff.AddedDynamicGroups, diff.RemovedDynamicGroups, diff.UpdatedDynamicGroups = diffByName(bDG, aDG)

	bPP, aPP := map[string]string{}, map[string]string{}
	for _, pp := range before.PortProfiles {
		bPP[pp.Name] = digest(pp)
	}
	for _, pp := range after.PortProfiles {
		aPP[pp.Name] = digest(pp)
	}
	diff.AddedPortProfiles, diff.RemovedPortProfiles, diff.UpdatedPortProfiles = diffByName(bPP, aPP)

	bR, aR := map[string]string{}, map[string]string{}
	for _, r := range before.Rules {
		bR[r.ID] = digest(r)
	}
	for _, r := range after.Rules {
		aR[r.ID] = digest(r)
	}
	diff.AddedRules, diff.RemovedRules, diff.UpdatedRules = diffByName(bR, aR)
	return diff
}

func (w *workflow) validateDynamicPolicyContext(p dynamicPolicy, nodes []approvalNode, allowPrivileged bool) error {
	if err := p.validateStructure(); err != nil {
		return err
	}
	verified := map[string]bool{}
	for subject := range w.verifiedGoogleSubjects() {
		if id := permissionIdentity("accounts.google.com/" + subject); id != "" {
			verified[id] = true
		}
	}
	for _, g := range p.IdentityGroups {
		for _, uid := range g.UserIDs {
			if !verified[uid] {
				return fmt.Errorf("identity group %q contains an unverified or revoked user", g.Name)
			}
		}
	}
	if !allowPrivileged {
		effective := w.effectiveBaselinePlan()
		dynGroups := make(map[string]dynamicGroup, len(p.DynamicGroups))
		for _, g := range p.DynamicGroups {
			dynGroups[g.Name] = g
		}
		for _, rule := range p.Rules {
			var dstIDs []string
			if rule.Destination.Kind == "dynamic_group" {
				if dg, ok := dynGroups[rule.Destination.Name]; ok {
					dstIDs, _ = w.resolveDynamicGroupDevices(dg, effective, w.state.Receipts)
				}
			}
			if reason := dynamicRulePrivilegedReason(rule, p, dstIDs, w.state.Receipts, w.state.Services); reason != "" {
				return fmt.Errorf("dynamic rule %q: %s", rule.ID, reason)
			}
		}
	}
	return nil
}

type dynamicProposalResult struct {
	ProposalID   string            `json:"proposal_id"`
	DynamicDiff  dynamicPolicyDiff `json:"dynamic_diff"`
	AddedEdges   []planEdge        `json:"added_edges"`
	RemovedEdges []planEdge        `json:"removed_edges"`
}

func (a *app) proposeDynamicPolicy(ctx context.Context, rawPolicy *dynamicPolicy, revision uint64, inventory, comment, who string) (dynamicProposalResult, error) {
	if rawPolicy == nil {
		return dynamicProposalResult{}, errors.New("dynamic_policy is required")
	}
	if len(comment) > 512 {
		return dynamicProposalResult{}, errors.New("comment exceeds 512 characters")
	}
	w := a.workflow
	w.mu.RLock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		w.mu.RUnlock()
		return dynamicProposalResult{}, errors.New("workflow is blocked; reconcile first")
	}
	if w.state.WritesPaused {
		w.mu.RUnlock()
		return dynamicProposalResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	w.mu.RUnlock()

	nodes, err := a.approvalInventory(ctx)
	if err != nil {
		return dynamicProposalResult{}, err
	}
	if err = a.policyGuard(ctx); err != nil {
		return dynamicProposalResult{}, err
	}

	w.mu.Lock()
	defer w.mu.Unlock()
	if w.state.Blocked != "" || w.state.Pending != "" {
		return dynamicProposalResult{}, errors.New("workflow is blocked; reconcile first")
	}
	if w.state.WritesPaused {
		return dynamicProposalResult{}, errors.New("workflow writes are paused while reconciler is degraded; reconcile first")
	}
	if revision != w.state.Revision || inventory != inventoryDigest(nodes) {
		return dynamicProposalResult{}, errors.New("inventory or revision changed; refresh before proposing")
	}
	if err = checkTagIntegrity(nodes, w.state.Receipts); err != nil {
		return dynamicProposalResult{}, err
	}

	normalized := normalizeDynamicPolicy(*rawPolicy)
	if err = w.validateDynamicPolicyContext(normalized, nodes, false); err != nil {
		return dynamicProposalResult{}, err
	}
	current := normalizeDynamicPolicy(w.activeDynamicPolicy())
	if digest(current) == digest(normalized) {
		return dynamicProposalResult{}, errors.New("no dynamic policy changes detected")
	}

	effective := w.effectiveBaselinePlan()
	beforeCompiled := w.compileDynamicPolicy(effective, w.state.Receipts, current)
	afterCompiled := w.compileDynamicPolicy(effective, w.state.Receipts, normalized)
	addedEdges, removedEdges := diffAllEdges(w.state.Plan, beforeCompiled.Edges, w.state.Plan, afterCompiled.Edges)
	dynDiff := diffDynamicPolicies(current, normalized)

	candidate, err := cloneWorkflowState(w.state)
	if err != nil {
		return dynamicProposalResult{}, errors.New("dynamic policy proposal unavailable")
	}
	if len(candidate.Proposals) >= 128 {
		pruned := make([]accessProposal, 0, len(candidate.Proposals))
		for _, p := range candidate.Proposals {
			if p.Status == "pending" {
				pruned = append(pruned, p)
			}
		}
		candidate.Proposals = pruned
	}
	if len(candidate.Proposals) >= 128 {
		return dynamicProposalResult{}, errors.New("pending proposal limit reached")
	}
	comment = strings.TrimSpace(comment)
	if comment == "" {
		comment = "Update dynamic groups and access rules"
	}
	id := randomToken()
	polCopy := cloneDynamicPolicy(normalized)
	candidate.Proposals = append(candidate.Proposals, accessProposal{
		ID:            id,
		Revision:      candidate.Revision,
		Inventory:     inventory,
		Plan:          copyPlan(w.state.Plan),
		DynamicPolicy: &polCopy,
		Comment:       comment,
		Status:        "pending",
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
		Actor:         who,
	})
	recordWorkflowAudit(&candidate, who, "dynamic policy proposed", id)
	if encoded, marshalErr := json.MarshalIndent(candidate, "", "  "); marshalErr != nil || len(encoded) > maxResponse-4096 {
		return dynamicProposalResult{}, errors.New("dynamic policy proposal exceeds approval ledger capacity")
	}
	if err = w.store.write(candidate); err != nil {
		return dynamicProposalResult{}, err
	}
	w.state = candidate
	return dynamicProposalResult{
		ProposalID:   id,
		DynamicDiff:  dynDiff,
		AddedEdges:   addedEdges,
		RemovedEdges: removedEdges,
	}, nil
}

func (w *workflow) buildDynamicViews(effective accessPlan) ([]identityGroupMembershipView, []dynamicGroupMembershipView, []dynamicRuleMatchView, map[string][]string) {
	pol := w.activeDynamicPolicy()
	idViews := make([]identityGroupMembershipView, 0, len(pol.IdentityGroups))
	for _, g := range pol.IdentityGroups {
		devs := w.resolveIdentityGroupDevices(g, effective, w.state.Receipts)
		if devs == nil {
			devs = []string{}
		}
		idViews = append(idViews, identityGroupMembershipView{
			Name:        g.Name,
			Description: g.Description,
			UserIDs:     append([]string{}, g.UserIDs...),
			DeviceIDs:   devs,
		})
	}
	dynViews := make([]dynamicGroupMembershipView, 0, len(pol.DynamicGroups))
	deviceGroups := make(map[string][]string)
	for _, g := range pol.DynamicGroups {
		devs, excl := w.resolveDynamicGroupDevices(g, effective, w.state.Receipts)
		if devs == nil {
			devs = []string{}
		}
		dynViews = append(dynViews, dynamicGroupMembershipView{
			Name:        g.Name,
			Description: g.Description,
			DeviceIDs:   devs,
			Excluded:    excl,
		})
		for _, id := range devs {
			deviceGroups[id] = append(deviceGroups[id], g.Name)
		}
	}
	for id, groups := range deviceGroups {
		slices.Sort(groups)
		deviceGroups[id] = groups
	}
	compiled := w.compileDynamicPolicy(effective, w.state.Receipts, pol)
	return idViews, dynViews, compiled.Matches, deviceGroups
}
