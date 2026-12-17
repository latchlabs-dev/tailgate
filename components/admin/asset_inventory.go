package main

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
)

// AssetLabels describe inventory in the admin snapshot only. Never derive
// permissions, ownership, or the approval device class from these fields.
type AssetLabels struct {
	AssetType string `json:"assetType,omitempty"`
	AssetRole string `json:"assetRole,omitempty"`
	Location  string `json:"location,omitempty"`
	Country   string `json:"country,omitempty"`
}
type assetRecord struct {
	Fingerprint string `json:"fingerprint"`
	AssetLabels
}

var assetSlug = regexp.MustCompile(`^[a-z][a-z0-9]*(-[a-z0-9]+)*$`)

func (a AssetLabels) valid() bool {
	switch a.AssetType {
	case "unknown", "server", "personal-device", "shared-device":
	default:
		return false
	}
	for _, v := range []string{a.AssetRole, a.Location, a.Country} {
		if len(v) > 48 || !assetSlug.MatchString(v) {
			return false
		}
	}
	return true
}

func applyAssetInventory(path string, source []approvalNode, out []node) {
	// Ignore any values supplied by upstream, including in non-workflow mode.
	for i := range out {
		out[i].AssetLabels = AssetLabels{}
	}
	if path == "" || len(source) != len(out) {
		return
	}
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0022 != 0 {
		return
	}
	b, err := readBounded(path)
	if err != nil || uniqueJSON(b) != nil {
		return
	}
	var inventory struct {
		Version int                    `json:"version"`
		Nodes   map[string]assetRecord `json:"nodes"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if dec.Decode(&inventory) != nil || inventory.Version != 1 {
		return
	}
	for i, n := range source {
		r, ok := inventory.Nodes[n.ID]
		if ok && out[i].ID == n.ID && n.MachineKey != "" && r.Fingerprint == nodeFingerprint(n) && r.AssetLabels.valid() {
			out[i].AssetLabels = r.AssetLabels
		}
	}
}
