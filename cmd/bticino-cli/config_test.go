package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSyncKeepsEdits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.yaml")
	original := `# my own header
devices:
  - key: kitchen
    kind: light
    aid: 14
    iid: 10
    room: Kitchen # above the table
    name: Table lamp
    note: keep me
  - key: switch_9
    kind: light
    aid: 99
    iid: 10
    room: Attic
    name: Gone
`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	config, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	devices := []Device{
		{Kind: kindLight, AID: 14, IID: 10, Name: "Switch 8", Firmware: "71.0.0"},
		{Kind: kindLight, AID: 15, IID: 10, Name: "Switch 9"},
	}
	result, err := config.merge(devices)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(result.added, ",") != "switch_9_2" || strings.Join(result.missing, ",") != "switch_9" {
		t.Fatalf("unexpected result: %+v", result)
	}
	if err := config.save(path); err != nil {
		t.Fatal(err)
	}
	body, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"# my own header", "key: kitchen", "room: Kitchen # above the table", "name: Table lamp", "note: keep me", `source_name: "Switch 8"`, "key: switch_9\n", `key: "switch_9_2"`} {
		if !strings.Contains(string(body), want) {
			t.Errorf("missing %q in:\n%s", want, body)
		}
	}
	reloaded, err := loadConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	again, err := reloaded.merge(devices)
	if err != nil || len(again.added)+len(again.updated) != 0 {
		t.Fatalf("second sync changed the config: %+v %v", again, err)
	}
}

func TestSyncCreatesConfig(t *testing.T) {
	for name, initial := range map[string]string{"missing": "", "empty list": "devices: []\n", "null list": "devices:\n"} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "config", "devices.yaml")
			if initial != "" {
				path = filepath.Join(t.TempDir(), "devices.yaml")
				if err := os.WriteFile(path, []byte(initial), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			config, err := loadConfig(path)
			if err != nil && !os.IsNotExist(err) {
				t.Fatal(err)
			}
			if _, err := config.merge([]Device{{Kind: kindBlind, AID: 7, IID: 10, Name: "Left / Blind"}}); err != nil {
				t.Fatal(err)
			}
			if err := config.save(path); err != nil {
				t.Fatal(err)
			}
			saved, err := loadConfig(path)
			if err != nil {
				t.Fatal(err)
			}
			if d, ok := saved.find("left_blind"); !ok || d.AID != 7 || d.Room != "Unassigned" {
				t.Fatalf("unexpected devices: %+v", saved.Devices)
			}
		})
	}
}

func TestLoadConfigRejectsDuplicates(t *testing.T) {
	path := filepath.Join(t.TempDir(), "devices.yaml")
	body := "devices:\n  - {key: a, kind: light, aid: 1, iid: 10}\n  - {key: a, kind: light, aid: 2, iid: 10}\n"
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadConfig(path); err == nil || !strings.Contains(err.Error(), "duplicate key") {
		t.Fatalf("got %v", err)
	}
}

func TestResolveConfigPath(t *testing.T) {
	t.Setenv("HOME", "/home/someone")
	for _, tc := range []struct{ flag, env, want string }{
		{"", "", "/home/someone/.config/bticino-cli/devices.yaml"},
		{"", "env.yaml", "env.yaml"},
		{"flag.yaml", "env.yaml", "flag.yaml"},
		{"flag.yaml", "", "flag.yaml"},
	} {
		t.Setenv(configEnv, tc.env)
		got, err := resolveConfigPath(tc.flag)
		if err != nil || got != tc.want {
			t.Errorf("flag %q env %q: got %q %v, want %q", tc.flag, tc.env, got, err, tc.want)
		}
	}
}

func TestResolvePairingPath(t *testing.T) {
	t.Setenv("HOME", "/home/someone")
	for _, tc := range []struct{ flag, env, want string }{
		{"", "", "/home/someone/.config/bticino-cli/pairing.json"},
		{"", "env.json", "env.json"},
		{"flag.json", "env.json", "flag.json"},
	} {
		t.Setenv(pairingEnv, tc.env)
		got, err := resolvePairingPath(tc.flag)
		if err != nil || got != tc.want {
			t.Errorf("flag %q env %q: got %q %v, want %q", tc.flag, tc.env, got, err, tc.want)
		}
	}
}
