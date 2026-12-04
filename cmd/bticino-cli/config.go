package main

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"
)

const configHeader = `# Local device mapping for bticino-cli.
# Edit key, room and name freely. Leave aid, iid and kind as the gateway reports them.
`

type ConfigDevice struct {
	Key  string `yaml:"key"`
	Kind string `yaml:"kind"`
	AID  int    `yaml:"aid"`
	IID  int    `yaml:"iid"`
	Room string `yaml:"room"`
	Name string `yaml:"name"`
}

type deviceID struct{ aid, iid int }

// Config keeps the parsed YAML document next to the typed devices, so that
// rewriting the file preserves comments and fields this program does not know.
type Config struct {
	Devices []ConfigDevice
	doc     yaml.Node
}

// loadConfig returns an empty config, along with os.ErrNotExist, when there is
// no file yet.
func loadConfig(path string) (*Config, error) {
	config := &Config{}
	body, err := os.ReadFile(path)
	if err != nil {
		return config, err
	}
	var typed struct {
		Devices []ConfigDevice `yaml:"devices"`
	}
	if err := yaml.Unmarshal(body, &typed); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := yaml.Unmarshal(body, &config.doc); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	keys, ids := map[string]bool{}, map[deviceID]bool{}
	for i, d := range typed.Devices {
		id := deviceID{d.AID, d.IID}
		switch {
		case d.Key == "" || d.AID <= 0 || d.IID <= 0:
			return nil, fmt.Errorf("%s: device %d needs key, aid and iid", path, i+1)
		case d.Kind != kindLight && d.Kind != kindBlind:
			return nil, fmt.Errorf("%s: device %q has unknown kind %q", path, d.Key, d.Kind)
		case keys[d.Key]:
			return nil, fmt.Errorf("%s: duplicate key %q", path, d.Key)
		case ids[id]:
			return nil, fmt.Errorf("%s: duplicate aid/iid %d.%d", path, d.AID, d.IID)
		}
		keys[d.Key], ids[id] = true, true
	}
	config.Devices = typed.Devices
	return config, nil
}

func (c *Config) find(key string) (ConfigDevice, bool) {
	for _, d := range c.Devices {
		if d.Key == key {
			return d, true
		}
	}
	return ConfigDevice{}, false
}

type syncResult struct {
	added   []string
	updated []string
	missing []string
}

// merge adds new gateway devices and refreshes gateway-owned fields. It never
// changes key, room or name, and never deletes an entry.
func (c *Config) merge(devices []Device) (syncResult, error) {
	var result syncResult
	sequence, err := c.deviceSequence()
	if err != nil {
		return result, err
	}
	known := map[deviceID]int{}
	keys := map[string]bool{}
	for i, d := range c.Devices {
		known[deviceID{d.AID, d.IID}] = i
		keys[d.Key] = true
	}
	seen := map[int]bool{}
	for _, d := range devices {
		i, ok := known[deviceID{d.AID, d.IID}]
		if !ok {
			entry := ConfigDevice{Key: uniqueKey(keys, d), Kind: d.Kind, AID: d.AID, IID: d.IID, Room: "Unassigned", Name: d.Name}
			node := &yaml.Node{Kind: yaml.MappingNode}
			setString(node, "key", entry.Key)
			setString(node, "kind", entry.Kind)
			setInt(node, "aid", entry.AID)
			setInt(node, "iid", entry.IID)
			setString(node, "room", entry.Room)
			setString(node, "name", entry.Name)
			setGatewayFields(node, d)
			sequence.Content = append(sequence.Content, node)
			c.Devices = append(c.Devices, entry)
			result.added = append(result.added, entry.Key)
			continue
		}
		seen[i] = true
		node := sequence.Content[i]
		changed := setGatewayFields(node, d)
		if c.Devices[i].Kind != d.Kind {
			setString(node, "kind", d.Kind)
			c.Devices[i].Kind = d.Kind
			changed = true
		}
		if changed {
			result.updated = append(result.updated, c.Devices[i].Key)
		}
	}
	for _, i := range known {
		if !seen[i] {
			result.missing = append(result.missing, c.Devices[i].Key)
		}
	}
	return result, nil
}

func (c *Config) deviceSequence() (*yaml.Node, error) {
	if c.doc.Kind == 0 {
		c.doc = yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode}}}
	}
	root := c.doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return nil, errors.New("config must be a mapping with a devices list")
	}
	sequence := lookup(root, "devices")
	if sequence == nil {
		sequence = &yaml.Node{Kind: yaml.SequenceNode}
		root.Content = append(root.Content, scalar("!!str", "devices"), sequence)
	}
	if sequence.Kind != yaml.SequenceNode {
		// "devices:" with nothing under it parses as null.
		if sequence.Tag != "!!null" {
			return nil, errors.New("devices must be a list")
		}
		*sequence = yaml.Node{Kind: yaml.SequenceNode}
	}
	sequence.Style = 0
	return sequence, nil
}

func (c *Config) save(path string) error {
	var buf bytes.Buffer
	if c.doc.HeadComment == "" && c.doc.Content[0].HeadComment == "" && !hasComment(c.doc.Content[0]) {
		buf.WriteString(configHeader)
	}
	encoder := yaml.NewEncoder(&buf)
	encoder.SetIndent(2)
	if err := encoder.Encode(&c.doc); err != nil {
		return err
	}
	if err := encoder.Close(); err != nil {
		return err
	}
	return writeFileAtomic(path, buf.Bytes())
}

func hasComment(mapping *yaml.Node) bool {
	return len(mapping.Content) > 0 && mapping.Content[0].HeadComment != ""
}

func writeFileAtomic(path string, body []byte) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	mode := os.FileMode(0o600)
	if info, err := os.Stat(path); err == nil {
		mode = info.Mode().Perm()
	}
	tmp, err := os.CreateTemp(dir, ".config-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(body)
	if err := errors.Join(writeErr, tmp.Chmod(mode), tmp.Close()); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

func setGatewayFields(node *yaml.Node, d Device) bool {
	changed := false
	for _, field := range [][2]string{{"source_name", d.Name}, {"model", d.Model}, {"firmware", d.Firmware}} {
		if field[1] != "" && setString(node, field[0], field[1]) {
			changed = true
		}
	}
	return changed
}

func lookup(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func scalar(tag, value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
}

func setString(mapping *yaml.Node, key, value string) bool {
	node := scalar("!!str", value)
	node.Style = yaml.DoubleQuotedStyle
	return set(mapping, key, node)
}

func setInt(mapping *yaml.Node, key string, value int) bool {
	return set(mapping, key, scalar("!!int", strconv.Itoa(value)))
}

func set(mapping *yaml.Node, key string, value *yaml.Node) bool {
	if existing := lookup(mapping, key); existing != nil {
		if existing.Value == value.Value {
			return false
		}
		existing.Kind, existing.Tag, existing.Value, existing.Style = value.Kind, value.Tag, value.Value, value.Style
		return true
	}
	mapping.Content = append(mapping.Content, scalar("!!str", key), value)
	return true
}

func uniqueKey(taken map[string]bool, d Device) string {
	base := slug(d.Name)
	if base == "" {
		base = fmt.Sprintf("%s_%d", d.Kind, d.AID)
	}
	key := base
	for n := 2; taken[key]; n++ {
		key = fmt.Sprintf("%s_%d", base, n)
	}
	taken[key] = true
	return key
}

func slug(s string) string {
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < '0' || r > '9')
	})
	return strings.Join(words, "_")
}

// resolveConfigPath picks the device mapping: the flag, then the environment,
// then the per-user default.
func resolveConfigPath(flagValue string) (string, error) {
	return resolveUserPath(flagValue, configEnv, "devices.yaml")
}

// resolvePairingPath picks the pairing file in the same order.
func resolvePairingPath(flagValue string) (string, error) {
	return resolveUserPath(flagValue, pairingEnv, "pairing.json")
}

func resolveUserPath(flagValue, env, filename string) (string, error) {
	if flagValue != "" {
		return flagValue, nil
	}
	if path := os.Getenv(env); path != "" {
		return path, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("locate %s, set %s or the matching flag: %w", filename, env, err)
	}
	return filepath.Join(home, ".config", "bticino-cli", filename), nil
}
