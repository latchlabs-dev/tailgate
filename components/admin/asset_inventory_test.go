package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestAssetInventoryBoundToDevice(t *testing.T) {
	n := approvalNode{node: node{ID: "8", Tags: []string{"tag:original"}}, MachineKey: "test-key"}
	labels := AssetLabels{"shared-device", "test-kiosk", "on-prem", "japan"}
	path := filepath.Join(t.TempDir(), "assets.json")
	b, _ := json.Marshal(map[string]any{"version": 1, "nodes": map[string]assetRecord{"8": {nodeFingerprint(n), labels}}})
	for _, tt := range []struct {
		name, data, key string
		mode            os.FileMode
		want            AssetLabels
	}{
		{"matched", string(b), n.MachineKey, 0640, labels},
		{"replaced", string(b), "other", 0640, AssetLabels{}},
		{"writable", string(b), n.MachineKey, 0660, AssetLabels{}},
		{"invalid", strings.Replace(string(b), "japan", "tag:admin", 1), n.MachineKey, 0640, AssetLabels{}},
		{"duplicate", strings.Replace(string(b), "{", "{\"version\":1,", 1), n.MachineKey, 0640, AssetLabels{}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := os.WriteFile(path, []byte(tt.data), 0600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(path, tt.mode); err != nil {
				t.Fatal(err)
			}
			src := n
			src.MachineKey = tt.key
			out := projectApprovalNodes([]approvalNode{src})
			out[0].AssetLabels = AssetLabels{AssetType: "server"}
			applyAssetInventory(path, []approvalNode{src}, out)
			if out[0].AssetLabels != tt.want || len(out[0].Tags) != 1 || out[0].Tags[0] != "tag:original" {
				t.Fatal(out)
			}
			wire, _ := json.Marshal(out)
			if strings.Contains(string(wire), "fingerprint") || strings.Contains(string(wire), "test-key") {
				t.Fatal("identity leaked")
			}
		})
	}
}
