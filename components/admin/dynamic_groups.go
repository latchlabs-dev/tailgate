package main

import (
	"context"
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
	RuleID                 string `json:"rule_id"`
	CompiledGrants         int    `json:"compiled_grants"`
	CompiledSSH            int    `json:"compiled_ssh,omitempty"`
	SourceDevices          int    `json:"source_devices"`
	BlockedUnprivilegedSrc int    `json:"blocked_unprivileged_sources,omitempty"`
	DestinationCount       int    `json:"destination_devices"`
	OwnerCount             int    `json:"owner_count,omitempty"`
	Privileged             bool   `json:"privileged,omitempty"`
	PrivilegedReason       string `json:"privileged_reason,omitempty"`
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
		if r.Kind == "ssh" {
			r.Privileged = true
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
// range (e.g. "tcp:443", "udp:53", "tcp:19100-19102") and strictly rejects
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
		if r.Kind != "app" && r.Kind != "ssh" {
			return fmt.Errorf("dynamic rule %q: kind must be \"app\" or \"ssh\"", r.ID)
		}
		if r.Kind == "app" && len(r.SSHUsers) > 0 {
			return fmt.Errorf("dynamic rule %q: ssh_users is only permitted on kind \"ssh\" rules", r.ID)
		}
		if r.Kind == "ssh" {
			if !r.Privileged {
				return fmt.Errorf("dynamic rule %q: kind \"ssh\" rules must be marked privileged", r.ID)
			}
			if len(r.PortProfiles) > 0 || len(r.Ports) > 0 {
				return fmt.Errorf("dynamic rule %q: kind \"ssh\" rules only grant TCP 22 (SSH) and cannot include port_profiles or extra ports", r.ID)
			}
			if len(r.SSHUsers) > 8 {
				return fmt.Errorf("dynamic rule %q: at most 8 SSH users are supported per rule", r.ID)
			}
			seenSSH := make(map[string]bool, len(r.SSHUsers))
			for _, u := range r.SSHUsers {
				if u == "root" {
					return fmt.Errorf("dynamic rule %q: root host account is forbidden", r.ID)
				}
				if !sshAccount.MatchString(u) || seenSSH[u] {
					return fmt.Errorf("dynamic rule %q: invalid or duplicate SSH account %q", r.ID, u)
				}
				seenSSH[u] = true
			}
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
		if r.Kind == "app" {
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
	}
	return nil
}

// hasWidePortSpec returns true when resolved non-SSH port specs contain a
// broad port range (>32 ports in a single range) or more than 64 total ports,
// preventing wide port sweeps from bypassing the all-non-ssh privileged gate.
func hasWidePortSpec(specs []string) bool {
	total := 0
	for _, spec := range specs {
		proto, rest, ok := strings.Cut(spec, ":")
		if !ok {
			continue
		}
		if proto != "tcp" && proto != "udp" {
			continue
		}
		if rest == "*" {
			return true
		}
		if startStr, endStr, isRange := strings.Cut(rest, "-"); isRange {
			start, err1 := strconv.Atoi(startStr)
			end, err2 := strconv.Atoi(endStr)
			if err1 != nil || err2 != nil || end < start {
				return true
			}
			span := end - start + 1
			if span > 32 {
				return true
			}
			total += span
		} else {
			total++
		}
		if total > 64 {
			return true
		}
	}
	return false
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
	resolvedPorts := resolveDynamicRulePorts(r, p)
	if r.Source.Kind != "builtin_my_devices" && hasWidePortSpec(resolvedPorts) {
		return "wide port range (>32 ports per range or >64 total ports) requires privileged review"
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
	if r.Kind == "ssh" {
		return []string{"tcp:22"}
	}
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
		if !rec.Workload && !rec.excludesUserGrants() && w.hasRevokedRequestLocked(googleSubject(rec.ProviderID)) {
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
	Grants          []compiledGrant
	SSH             []compiledSSH
	SSHStatuses     []sshAccessStatus
	Edges           map[planEdge]bool
	PrivilegedEdges map[planEdge]bool
	Matches         []dynamicRuleMatchView
}

// isPrivilegedDynamicSource checks whether a source device receipt is allowed
// to originate traffic under a privileged dynamic rule. Human/personal devices
// MUST hold explicit PrivilegedApproved=true and not belong to a revoked user;
// shared devices NEVER qualify; pinned server workloads qualify when approved
// with AssetType == "server".
func (w *workflow) isPrivilegedDynamicSource(rec deviceReceipt) bool {
	if rec.Workload {
		return rec.Taxonomy != nil && rec.Taxonomy.AssetType == "server"
	}
	if rec.excludesUserGrants() {
		return false
	}
	if w != nil && w.hasRevokedRequestLocked(googleSubject(rec.ProviderID)) {
		return false
	}
	return rec.PrivilegedApproved && rec.Taxonomy != nil && rec.Taxonomy.AssetType == "personal-device"
}

func (w *workflow) resolveRuleDestinationIDs(rule dynamicAccessRule, pol dynamicPolicy, plan accessPlan, receipts map[string]deviceReceipt) []string {
	switch rule.Destination.Kind {
	case "dynamic_group":
		for _, dg := range pol.DynamicGroups {
			if dg.Name == rule.Destination.Name {
				matched, _ := w.resolveDynamicGroupDevices(dg, plan, receipts)
				return matched
			}
		}
	case "identity_group":
		for _, ig := range pol.IdentityGroups {
			if ig.Name == rule.Destination.Name {
				return w.resolveIdentityGroupDevices(ig, plan, receipts)
			}
		}
	case "builtin_my_devices":
		byOwner := w.resolveMyDevicesByOwner(plan, receipts)
		var out []string
		for _, ids := range byOwner {
			out = append(out, ids...)
		}
		slices.Sort(out)
		return slices.Compact(out)
	}
	return nil
}

// compileDynamicPolicy evaluates all enabled dynamic access rules strictly
// against effective.Devices and the verified receipts map.
func (w *workflow) compileDynamicPolicy(effective accessPlan, receipts map[string]deviceReceipt, pol dynamicPolicy) compiledDynamicResult {
	return w.compileDynamicPolicyWithServices(effective, receipts, pol, w.state.Services)
}

func (w *workflow) compileDynamicPolicyWithServices(effective accessPlan, receipts map[string]deviceReceipt, pol dynamicPolicy, services []serviceDefinition) compiledDynamicResult {
	res := compiledDynamicResult{
		Edges:           map[planEdge]bool{},
		PrivilegedEdges: map[planEdge]bool{},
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

	type sshStatusKey struct {
		src, dst, user string
	}
	seenSSHStatus := map[sshStatusKey]bool{}
	recordSSHStatus := func(srcID, dstID, user string) {
		k := sshStatusKey{src: srcID, dst: dstID, user: user}
		if seenSSHStatus[k] {
			return
		}
		seenSSHStatus[k] = true
		res.SSHStatuses = append(res.SSHStatuses, sshAccessStatus{
			Source:      srcID,
			Destination: dstID,
			User:        user,
			Action:      "accept",
			Active:      true,
		})
	}

	for _, rule := range pol.Rules {
		if rule.Kind != "app" && rule.Kind != "ssh" {
			continue
		}
		ports := resolveDynamicRulePorts(rule, pol)
		if len(ports) == 0 {
			continue
		}
		dstPreview := w.resolveRuleDestinationIDs(rule, pol, effective, receipts)
		privReason := dynamicRulePrivilegedReason(rule, pol, dstPreview, receipts, services)
		isPriv := rule.Privileged || rule.Kind == "ssh" || privReason != ""
		matchView := dynamicRuleMatchView{
			RuleID:           rule.ID,
			Privileged:       isPriv,
			PrivilegedReason: privReason,
		}
		if !rule.Enabled {
			res.Matches = append(res.Matches, matchView)
			continue
		}

		if rule.Source.Kind == "builtin_my_devices" && rule.Destination.Kind == "builtin_my_devices" {
			byOwner := w.resolveMyDevicesByOwner(effective, receipts)
			owners := make([]string, 0, len(byOwner))
			for uid := range byOwner {
				owners = append(owners, uid)
			}
			slices.Sort(owners)
			for _, uid := range owners {
				allIDs := byOwner[uid]
				srcIDs := allIDs
				if isPriv {
					srcIDs = make([]string, 0, len(allIDs))
					for _, id := range allIDs {
						if w.isPrivilegedDynamicSource(receipts[id]) {
							srcIDs = append(srcIDs, id)
						} else {
							matchView.BlockedUnprivilegedSrc++
						}
					}
					if len(srcIDs) == 0 {
						continue
					}
				}
				srcTags := make([]string, 0, len(srcIDs))
				for _, id := range srcIDs {
					if r, ok := receipts[id]; ok && approvalTag.MatchString(r.Tag) {
						srcTags = append(srcTags, r.Tag)
					}
				}
				dstTags := make([]string, 0, len(allIDs))
				for _, id := range allIDs {
					if r, ok := receipts[id]; ok && approvalTag.MatchString(r.Tag) {
						dstTags = append(dstTags, r.Tag)
					}
				}
				if len(srcTags) == 0 || len(dstTags) < 2 {
					continue
				}
				slices.Sort(srcTags)
				slices.Sort(dstTags)
				res.Grants = append(res.Grants, compiledGrant{
					Src: srcTags,
					Dst: dstTags,
					IP:  append([]string(nil), ports...),
				})
				matchView.OwnerCount++
				matchView.CompiledGrants++
				matchView.SourceDevices += len(srcIDs)
				matchView.DestinationCount += len(allIDs)
				if rule.Kind == "ssh" && len(rule.SSHUsers) > 0 {
					res.SSH = append(res.SSH, compiledSSH{
						Action: "accept",
						Src:    append([]string(nil), srcTags...),
						Dst:    append([]string(nil), dstTags...),
						Users:  append([]string(nil), rule.SSHUsers...),
					})
					matchView.CompiledSSH++
				}
				for _, srcID := range srcIDs {
					for _, dstID := range allIDs {
						if srcID == dstID {
							continue
						}
						for _, port := range ports {
							e := planEdge{Source: srcID, Destination: dstID, Port: port}
							res.Edges[e] = true
							if isPriv {
								res.PrivilegedEdges[e] = true
							}
						}
						if rule.Kind == "ssh" {
							for _, u := range rule.SSHUsers {
								recordSSHStatus(srcID, dstID, u)
							}
						}
					}
				}
			}
			res.Matches = append(res.Matches, matchView)
			continue
		}

		rawSrcIDs := resolveSel(rule.Source)
		dstIDs := resolveSel(rule.Destination)
		srcIDs := rawSrcIDs
		if isPriv {
			srcIDs = make([]string, 0, len(rawSrcIDs))
			for _, id := range rawSrcIDs {
				if w.isPrivilegedDynamicSource(receipts[id]) {
					srcIDs = append(srcIDs, id)
				} else {
					matchView.BlockedUnprivilegedSrc++
				}
			}
		}
		if len(srcIDs) == 0 || len(dstIDs) == 0 || (len(srcIDs) == 1 && len(dstIDs) == 1 && srcIDs[0] == dstIDs[0]) {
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
		if rule.Kind == "ssh" && len(rule.SSHUsers) > 0 {
			res.SSH = append(res.SSH, compiledSSH{
				Action: "accept",
				Src:    append([]string(nil), srcTags...),
				Dst:    append([]string(nil), dstTags...),
				Users:  append([]string(nil), rule.SSHUsers...),
			})
			matchView.CompiledSSH = 1
		}
		for _, srcID := range srcIDs {
			for _, dstID := range dstIDs {
				if srcID == dstID {
					continue
				}
				for _, port := range ports {
					e := planEdge{Source: srcID, Destination: dstID, Port: port}
					res.Edges[e] = true
					if isPriv {
						res.PrivilegedEdges[e] = true
					}
				}
				if rule.Kind == "ssh" {
					for _, u := range rule.SSHUsers {
						recordSSHStatus(srcID, dstID, u)
					}
				}
			}
		}
		res.Matches = append(res.Matches, matchView)
	}
	slices.SortFunc(res.SSHStatuses, func(a, b sshAccessStatus) int {
		if c := strings.Compare(a.Source, b.Source); c != 0 {
			return c
		}
		if c := strings.Compare(a.Destination, b.Destination); c != 0 {
			return c
		}
		return strings.Compare(a.User, b.User)
	})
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

func mergeSSHStatuses(base, extra []sshAccessStatus) []sshAccessStatus {
	if len(extra) == 0 {
		return base
	}
	type key struct{ src, dst, user string }
	seen := make(map[key]bool, len(base)+len(extra))
	out := make([]sshAccessStatus, 0, len(base)+len(extra))
	for _, s := range base {
		k := key{s.Source, s.Destination, s.User}
		if s.Active {
			seen[k] = true
		}
		out = append(out, s)
	}
	for _, s := range extra {
		k := key{s.Source, s.Destination, s.User}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, s)
	}
	return out
}

func privilegedEdgesExpanded(before, after map[planEdge]bool) bool {
	for e := range after {
		if !before[e] {
			return true
		}
	}
	return false
}

func sshStatusesExpanded(before, after []sshAccessStatus) bool {
	type key struct{ src, dst, user string }
	b := make(map[key]bool, len(before))
	for _, s := range before {
		if s.Active {
			b[key{s.Source, s.Destination, s.User}] = true
		}
	}
	for _, s := range after {
		if s.Active && !b[key{s.Source, s.Destination, s.User}] {
			return true
		}
	}
	return false
}

// canonicalizeDynamicRulePrivilege enforces Privileged=true on any rule that
// triggers Tailgate's privileged criteria so the ledger flag is always explicit.
func (w *workflow) canonicalizeDynamicRulePrivilege(p *dynamicPolicy) {
	// Evaluate against full approved plan (including quarantined devices) so
	// temporary quarantine cannot strip a rule's Privileged flag.
	for i := range p.Rules {
		dstIDs := w.resolveRuleDestinationIDs(p.Rules[i], *p, w.state.Plan, w.state.Receipts)
		if dynamicRulePrivilegedReason(p.Rules[i], *p, dstIDs, w.state.Receipts, w.state.Services) != "" {
			p.Rules[i].Privileged = true
		}
	}
}

func (w *workflow) validateDynamicPolicyVerifiedUsers(p dynamicPolicy) error {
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
	return nil
}

func (w *workflow) validateDynamicPolicyContext(p dynamicPolicy, nodes []approvalNode, privilegedOnly bool) error {
	if err := w.validateDynamicPolicyVerifiedUsers(p); err != nil {
		return err
	}
	current := normalizeDynamicPolicy(w.activeDynamicPolicy())
	effective := w.effectiveBaselinePlan()
	fullPlan := w.state.Plan
	curRules := make(map[string]dynamicAccessRule, len(current.Rules))
	for _, r := range current.Rules {
		curRules[r.ID] = r
	}
	nextRules := make(map[string]dynamicAccessRule, len(p.Rules))
	for _, r := range p.Rules {
		nextRules[r.ID] = r
	}

	isRulePriv := func(r dynamicAccessRule, pol dynamicPolicy) (bool, string) {
		// Check against the full approved plan (including quarantined devices)
		// so quarantined privileged destinations still require privileged review.
		dstIDs := w.resolveRuleDestinationIDs(r, pol, fullPlan, w.state.Receipts)
		reason := dynamicRulePrivilegedReason(r, pol, dstIDs, w.state.Receipts, w.state.Services)
		return r.Privileged || r.Kind == "ssh" || reason != "", reason
	}

	// Collect identity groups, dynamic groups, and port profiles referenced by
	// any privileged or SSH rule (enabled or disabled) in current or candidate policy.
	privIG := map[string]bool{}
	privDG := map[string]bool{}
	privPP := map[string]bool{}
	recordPrivRefs := func(pol dynamicPolicy) {
		for _, r := range pol.Rules {
			if priv, _ := isRulePriv(r, pol); !priv {
				continue
			}
			for _, sel := range []dynamicSelector{r.Source, r.Destination} {
				switch sel.Kind {
				case "identity_group":
					privIG[sel.Name] = true
				case "dynamic_group":
					privDG[sel.Name] = true
				}
			}
			for _, pn := range r.PortProfiles {
				if pn != builtinAllNonSSHName {
					privPP[pn] = true
				}
			}
		}
	}
	recordPrivRefs(current)
	recordPrivRefs(p)

	curIG := make(map[string]identityGroup, len(current.IdentityGroups))
	for _, g := range current.IdentityGroups {
		curIG[g.Name] = g
	}
	nextIG := make(map[string]identityGroup, len(p.IdentityGroups))
	for _, g := range p.IdentityGroups {
		nextIG[g.Name] = g
	}
	curDG := make(map[string]dynamicGroup, len(current.DynamicGroups))
	for _, g := range current.DynamicGroups {
		curDG[g.Name] = g
	}
	nextDG := make(map[string]dynamicGroup, len(p.DynamicGroups))
	for _, g := range p.DynamicGroups {
		nextDG[g.Name] = g
	}
	curPP := make(map[string]portProfile, len(current.PortProfiles))
	for _, pp := range current.PortProfiles {
		curPP[pp.Name] = pp
	}
	nextPP := make(map[string]portProfile, len(p.PortProfiles))
	for _, pp := range p.PortProfiles {
		nextPP[pp.Name] = pp
	}

	beforeCompiled := w.compileDynamicPolicy(effective, w.state.Receipts, current)
	afterCompiled := w.compileDynamicPolicy(effective, w.state.Receipts, p)
	beforeFull := w.compileDynamicPolicy(fullPlan, w.state.Receipts, current)
	afterFull := w.compileDynamicPolicy(fullPlan, w.state.Receipts, p)
	privExpanded := privilegedEdgesExpanded(beforeCompiled.PrivilegedEdges, afterCompiled.PrivilegedEdges) ||
		sshStatusesExpanded(beforeCompiled.SSHStatuses, afterCompiled.SSHStatuses) ||
		privilegedEdgesExpanded(beforeFull.PrivilegedEdges, afterFull.PrivilegedEdges) ||
		sshStatusesExpanded(beforeFull.SSHStatuses, afterFull.SSHStatuses)

	if !privilegedOnly {
		for _, rule := range p.Rules {
			prev, existed := curRules[rule.ID]
			changed := !existed || digest(prev) != digest(rule)
			if !changed {
				continue
			}
			// Allow purely disabling an existing privileged rule on the standard lane.
			if existed && prev.Enabled && !rule.Enabled {
				prevDisabled := prev
				prevDisabled.Enabled = false
				if digest(prevDisabled) == digest(rule) {
					continue
				}
			}
			if priv, reason := isRulePriv(rule, p); priv {
				if reason == "" {
					reason = "requires separate privileged review"
				}
				return fmt.Errorf("dynamic rule %q: %s (use separate privileged review)", rule.ID, reason)
			}
		}
		// Reject indirect widening of identity groups, dynamic groups, or port
		// profiles referenced by any privileged/SSH rule (even if currently
		// disabled or matching 0 devices).
		for name := range privIG {
			prev, hadPrev := curIG[name]
			next, hasNext := nextIG[name]
			if !hasNext {
				continue
			}
			if !hadPrev {
				if len(next.UserIDs) > 0 {
					return fmt.Errorf("identity group %q is referenced by a privileged rule and requires separate privileged review", name)
				}
				continue
			}
			for _, uid := range next.UserIDs {
				if !slices.Contains(prev.UserIDs, uid) {
					return fmt.Errorf("identity group %q is referenced by a privileged rule; adding members requires separate privileged review", name)
				}
			}
		}
		for name := range privDG {
			prev, hadPrev := curDG[name]
			next, hasNext := nextDG[name]
			if !hasNext {
				continue
			}
			if !hadPrev || digest(prev.Match) != digest(next.Match) {
				return fmt.Errorf("dynamic group %q is referenced by a privileged rule; modifying its selector requires separate privileged review", name)
			}
		}
		for name := range privPP {
			prev, hadPrev := curPP[name]
			next, hasNext := nextPP[name]
			if !hasNext {
				continue
			}
			if !hadPrev {
				return fmt.Errorf("port profile %q is referenced by a privileged rule and requires separate privileged review", name)
			}
			for _, port := range next.Ports {
				if !slices.Contains(prev.Ports, port) {
					return fmt.Errorf("port profile %q is referenced by a privileged rule; adding ports requires separate privileged review", name)
				}
			}
		}
		if privExpanded {
			return errors.New("this change expands privileged dynamic access or SSH and must be reviewed in a separate privileged proposal")
		}
		return nil
	}

	// Privileged lane: reject bundling unrelated non-privileged rule, group, or profile changes.
	touchedPrivRule := privExpanded
	for _, rule := range p.Rules {
		prev, existed := curRules[rule.ID]
		if existed && digest(prev) == digest(rule) {
			continue
		}
		priv, _ := isRulePriv(rule, p)
		if !priv {
			return fmt.Errorf("non-privileged dynamic rule %q cannot be bundled in a privileged proposal", rule.ID)
		}
		touchedPrivRule = true
	}
	for id, prev := range curRules {
		if _, stillThere := nextRules[id]; !stillThere {
			priv, _ := isRulePriv(prev, current)
			if !priv {
				return fmt.Errorf("removing non-privileged dynamic rule %q cannot be bundled in a privileged proposal", id)
			}
			touchedPrivRule = true
		}
	}
	for name, next := range nextIG {
		if prev, ok := curIG[name]; !ok || digest(prev) != digest(next) {
			if !privIG[name] {
				return fmt.Errorf("identity group %q is not referenced by a privileged rule and cannot be bundled in a privileged proposal", name)
			}
			touchedPrivRule = true
		}
	}
	for name := range curIG {
		if _, ok := nextIG[name]; !ok {
			if !privIG[name] {
				return fmt.Errorf("removing non-privileged identity group %q cannot be bundled in a privileged proposal", name)
			}
			touchedPrivRule = true
		}
	}
	for name, next := range nextDG {
		if prev, ok := curDG[name]; !ok || digest(prev) != digest(next) {
			if !privDG[name] {
				return fmt.Errorf("dynamic group %q is not referenced by a privileged rule and cannot be bundled in a privileged proposal", name)
			}
			touchedPrivRule = true
		}
	}
	for name := range curDG {
		if _, ok := nextDG[name]; !ok {
			if !privDG[name] {
				return fmt.Errorf("removing non-privileged dynamic group %q cannot be bundled in a privileged proposal", name)
			}
			touchedPrivRule = true
		}
	}
	for name, next := range nextPP {
		if prev, ok := curPP[name]; !ok || digest(prev) != digest(next) {
			if !privPP[name] {
				return fmt.Errorf("port profile %q is not referenced by a privileged rule and cannot be bundled in a privileged proposal", name)
			}
			touchedPrivRule = true
		}
	}
	for name := range curPP {
		if _, ok := nextPP[name]; !ok {
			if !privPP[name] {
				return fmt.Errorf("removing non-privileged port profile %q cannot be bundled in a privileged proposal", name)
			}
			touchedPrivRule = true
		}
	}
	if !touchedPrivRule {
		return errors.New("privileged dynamic proposal must modify a privileged rule or privileged access scope")
	}
	return nil
}

type dynamicProposalResult struct {
	ProposalID     string            `json:"proposal_id"`
	DynamicDiff    dynamicPolicyDiff `json:"dynamic_diff"`
	AddedEdges     []planEdge        `json:"added_edges"`
	RemovedEdges   []planEdge        `json:"removed_edges"`
	ProjectedSSH   []sshAccessStatus `json:"projected_ssh,omitempty"`
	PrivilegedOnly bool              `json:"privileged_only,omitempty"`
}

func (w *workflow) hasDynamicRuleOverlappingService(dst, port string) bool {
	pol := w.activeDynamicPolicy()
	if len(pol.Rules) == 0 {
		return false
	}
	idGroups := make(map[string]identityGroup, len(pol.IdentityGroups))
	for _, g := range pol.IdentityGroups {
		idGroups[g.Name] = g
	}
	dynGroups := make(map[string]dynamicGroup, len(pol.DynamicGroups))
	for _, g := range pol.DynamicGroups {
		dynGroups[g.Name] = g
	}
	for _, rule := range pol.Rules {
		if !rule.Enabled {
			continue
		}
		if !portListOverlapsExact(resolveDynamicRulePorts(rule, pol), port) {
			continue
		}
		switch rule.Destination.Kind {
		case "dynamic_group":
			if dg, ok := dynGroups[rule.Destination.Name]; ok {
				matched, _ := w.resolveDynamicGroupDevices(dg, w.state.Plan, w.state.Receipts)
				if slices.Contains(matched, dst) {
					return true
				}
			}
		case "identity_group":
			if ig, ok := idGroups[rule.Destination.Name]; ok {
				if slices.Contains(w.resolveIdentityGroupDevices(ig, w.state.Plan, w.state.Receipts), dst) {
					return true
				}
			}
		case "builtin_my_devices":
			if r, ok := w.state.Receipts[dst]; ok && w.isEligiblePersonalReceipt(r) {
				return true
			}
		}
	}
	return false
}

func (a *app) proposeDynamicPolicy(ctx context.Context, rawPolicy *dynamicPolicy, privilegedOnly bool, revision uint64, inventory, comment, who string) (dynamicProposalResult, error) {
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
	if privilegedOnly {
		w.canonicalizeDynamicRulePrivilege(&normalized)
	}
	if err = w.validateDynamicPolicyContext(normalized, nodes, privilegedOnly); err != nil {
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
	projectedSSH := mergeSSHStatuses(w.sshAccessProjected(w.state.Plan, nodes), afterCompiled.SSHStatuses)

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
		if privilegedOnly {
			comment = "Update privileged dynamic rules / SSH access"
		} else {
			comment = "Update dynamic groups and access rules"
		}
	}
	id := randomToken()
	polCopy := cloneDynamicPolicy(normalized)
	candidate.Proposals = append(candidate.Proposals, accessProposal{
		ID:             id,
		Revision:       candidate.Revision,
		Inventory:      inventory,
		Plan:           copyPlan(w.state.Plan),
		DynamicPolicy:  &polCopy,
		PrivilegedOnly: privilegedOnly,
		Comment:        comment,
		Status:         "pending",
		CreatedAt:      time.Now().UTC().Format(time.RFC3339),
		Actor:          who,
	})
	action := "dynamic policy proposed"
	if privilegedOnly {
		action = "privileged dynamic policy proposed"
	}
	recordWorkflowAudit(&candidate, who, action, id)
	if err = pruneProposalsForLedgerBudget(&candidate, maxResponse-4096); err != nil {
		return dynamicProposalResult{}, errors.New("dynamic policy proposal exceeds approval ledger capacity")
	}
	if err = w.store.write(candidate); err != nil {
		return dynamicProposalResult{}, err
	}
	w.state = candidate
	return dynamicProposalResult{
		ProposalID:     id,
		DynamicDiff:    dynDiff,
		AddedEdges:     addedEdges,
		RemovedEdges:   removedEdges,
		ProjectedSSH:   projectedSSH,
		PrivilegedOnly: privilegedOnly,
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
