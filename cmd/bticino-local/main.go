package main

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

const (
	serviceAccessoryInformation = "0000003E-0000-1000-8000-0026BB765291"
	serviceLightbulb            = "00000043-0000-1000-8000-0026BB765291"
	serviceWindowCovering       = "0000008C-0000-1000-8000-0026BB765291"

	charName             = "00000023-0000-1000-8000-0026BB765291"
	charManufacturer     = "00000020-0000-1000-8000-0026BB765291"
	charModel            = "00000021-0000-1000-8000-0026BB765291"
	charSerialNumber     = "00000030-0000-1000-8000-0026BB765291"
	charFirmwareRevision = "00000052-0000-1000-8000-0026BB765291"
	charOn               = "00000025-0000-1000-8000-0026BB765291"
	charTargetPosition   = "0000007C-0000-1000-8000-0026BB765291"
	charCurrentPosition  = "0000006D-0000-1000-8000-0026BB765291"
	charPositionState    = "00000072-0000-1000-8000-0026BB765291"
)

type HAPAccessory struct {
	AID      int          `json:"aid"`
	Services []HAPService `json:"services"`
}

type HAPService struct {
	Type            string              `json:"type"`
	IID             int                 `json:"iid"`
	Characteristics []HAPCharacteristic `json:"characteristics"`
	Primary         bool                `json:"primary"`
	Hidden          bool                `json:"hidden"`
}

type HAPCharacteristic struct {
	Type   string          `json:"type"`
	IID    int             `json:"iid"`
	Perms  []string        `json:"perms"`
	Format string          `json:"format"`
	Value  json.RawMessage `json:"value"`
}

type InventoryDevice struct {
	Key             string
	HAPID           string
	Kind            string
	AID             int
	ControlIID      int
	Name            string
	Room            string
	SourceName      string
	ServiceName     string
	Model           string
	Manufacturer    string
	Serial          string
	Firmware        string
	CurrentBool     *bool
	CurrentPosition *int
	TargetPosition  *int
	PositionState   *int
}

func main() {
	if len(os.Args) < 2 {
		usage(os.Stderr)
		os.Exit(2)
	}

	var err error
	switch os.Args[1] {
	case "list":
		err = runList(os.Args[2:], os.Stdout)
	case "import":
		err = runImport(os.Args[2:], os.Stdout)
	case "pairings":
		err = runPairings(os.Args[2:], os.Stdout)
	default:
		usage(os.Stderr)
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

func usage(w io.Writer) {
	fmt.Fprintln(w, "usage:")
	fmt.Fprintln(w, "  bticino-local list --input .local/accessories.json")
	fmt.Fprintln(w, "  bticino-local import --input .local/accessories.json --output config/devices.yaml")
	fmt.Fprintln(w, "  bticino-local pairings list --pairing-file .local/hap-pairing.json")
	fmt.Fprintln(w, "  bticino-local pairings add --out .local/hap-pairing-test.json --alias legrand-gateway-test")
	fmt.Fprintln(w, "  bticino-local pairings remove --controller-id UUID")
}

func runPairings(args []string, out io.Writer) error {
	if len(args) < 1 {
		return errors.New("pairings requires a subcommand: list, add, remove")
	}
	switch args[0] {
	case "list":
		return runPairingsList(args[1:], out)
	case "add":
		return runPairingsAdd(args[1:], out)
	case "remove":
		return runPairingsRemove(args[1:], out)
	default:
		return fmt.Errorf("unknown pairings subcommand %q", args[0])
	}
}

func runPairingsList(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pairings list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pairingFile := fs.String("pairing-file", ".local/hap-pairing.json", "pairing file")
	alias := fs.String("alias", "legrand-gateway", "pairing alias")
	if err := fs.Parse(args); err != nil {
		return err
	}
	pairing, err := loadPairingFile(*pairingFile, *alias)
	if err != nil {
		return err
	}
	client, err := dialHAP(pairing)
	if err != nil {
		return err
	}
	defer client.Close()
	records, err := client.listPairings()
	if err != nil {
		return err
	}
	for _, record := range records {
		role := "user"
		if record.Permissions == permAdmin {
			role = "admin"
		}
		marker := ""
		if record.Identifier == pairing.IOSPairingID {
			marker = " current"
		}
		fmt.Fprintf(out, "%s permission=%d(%s)%s public_key=%s\n", record.Identifier, record.Permissions, role, marker, record.PublicKey)
	}
	return nil
}

func runPairingsAdd(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pairings add", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pairingFile := fs.String("pairing-file", ".local/hap-pairing.json", "admin pairing file")
	alias := fs.String("alias", "legrand-gateway-test", "alias for the new pairing file")
	adminAlias := fs.String("admin-alias", "legrand-gateway", "alias in the admin pairing file")
	output := fs.String("out", ".local/hap-pairing-test.json", "new pairing file to create")
	permission := fs.String("permission", "admin", "new pairing permission: admin or user")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if _, err := os.Stat(*output); err == nil {
		return fmt.Errorf("refusing to overwrite existing %s", *output)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	adminPairing, err := loadPairingFile(*pairingFile, *adminAlias)
	if err != nil {
		return err
	}
	newPairing, err := newControllerPairing(adminPairing)
	if err != nil {
		return err
	}
	admin := true
	switch strings.ToLower(*permission) {
	case "admin":
		admin = true
	case "user":
		admin = false
	default:
		return fmt.Errorf("invalid --permission %q", *permission)
	}
	client, err := dialHAP(adminPairing)
	if err != nil {
		return err
	}
	defer client.Close()
	newPublicKey, err := hex.DecodeString(newPairing.IOSDeviceLTPK)
	if err != nil {
		return err
	}
	if err := client.addPairing(newPairing.IOSPairingID, newPublicKey, admin); err != nil {
		return err
	}
	if err := savePairingFile(*output, *alias, newPairing); err != nil {
		return err
	}
	fmt.Fprintf(out, "added pairing %s permission=%s\n", newPairing.IOSPairingID, strings.ToLower(*permission))
	fmt.Fprintf(out, "saved %s\n", *output)
	return nil
}

func runPairingsRemove(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("pairings remove", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	pairingFile := fs.String("pairing-file", ".local/hap-pairing.json", "admin pairing file")
	alias := fs.String("alias", "legrand-gateway", "alias in the admin pairing file")
	controllerID := fs.String("controller-id", "", "controller pairing id to remove")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if *controllerID == "" {
		return errors.New("--controller-id is required")
	}
	pairing, err := loadPairingFile(*pairingFile, *alias)
	if err != nil {
		return err
	}
	if *controllerID == pairing.IOSPairingID {
		return errors.New("refusing to remove the currently loaded pairing")
	}
	client, err := dialHAP(pairing)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.removePairing(*controllerID); err != nil {
		return err
	}
	fmt.Fprintf(out, "removed pairing %s\n", *controllerID)
	return nil
}

func runList(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("list", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	input := fs.String("input", ".local/accessories.json", "aiohomekit accessories JSON")
	if err := fs.Parse(args); err != nil {
		return err
	}
	devices, err := loadInventory(*input)
	if err != nil {
		return err
	}
	printInventory(out, devices)
	return nil
}

func runImport(args []string, out io.Writer) error {
	fs := flag.NewFlagSet("import", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	input := fs.String("input", ".local/accessories.json", "aiohomekit accessories JSON")
	output := fs.String("output", "config/devices.yaml", "editable local device mapping")
	if err := fs.Parse(args); err != nil {
		return err
	}
	devices, err := loadInventory(*input)
	if err != nil {
		return err
	}
	if len(devices) == 0 {
		return errors.New("no controllable light or blind devices found")
	}
	if err := writeYAML(*output, devices); err != nil {
		return err
	}
	fmt.Fprintf(out, "wrote %s with %d device(s)\n", *output, len(devices))
	return nil
}

func loadInventory(path string) ([]InventoryDevice, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(f)
	if err != nil {
		return nil, err
	}
	start := findJSONArrayStart(string(raw))
	if start == -1 {
		return nil, errors.New("input does not contain a HAP accessories JSON array")
	}
	var accessories []HAPAccessory
	if err := json.NewDecoder(strings.NewReader(string(raw[start:]))).Decode(&accessories); err != nil {
		return nil, err
	}
	return normalizeInventory(accessories), nil
}

func findJSONArrayStart(raw string) int {
	offset := 0
	for _, line := range strings.SplitAfter(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if trimmed == "[" {
			return offset + strings.Index(line, "[")
		}
		offset += len(line)
	}
	return strings.IndexByte(raw, '[')
}

func normalizeInventory(accessories []HAPAccessory) []InventoryDevice {
	var devices []InventoryDevice
	for _, accessory := range accessories {
		info := accessoryInfo(accessory)
		for _, service := range accessory.Services {
			chars := charsByType(service.Characteristics)
			switch service.Type {
			case serviceLightbulb:
				on, ok := chars[charOn]
				if !ok || !hasPerm(on.Perms, "pw") {
					continue
				}
				device := baseDevice("light", accessory.AID, on.IID, info, chars)
				device.CurrentBool = boolValue(on.Value)
				devices = append(devices, device)
			case serviceWindowCovering:
				target, ok := chars[charTargetPosition]
				if !ok || !hasPerm(target.Perms, "pw") {
					continue
				}
				device := baseDevice("blind", accessory.AID, target.IID, info, chars)
				device.TargetPosition = intValue(target.Value)
				if current, ok := chars[charCurrentPosition]; ok {
					device.CurrentPosition = intValue(current.Value)
				}
				if state, ok := chars[charPositionState]; ok {
					device.PositionState = intValue(state.Value)
				}
				devices = append(devices, device)
			}
		}
	}
	sort.Slice(devices, func(i, j int) bool {
		if devices[i].Kind != devices[j].Kind {
			return devices[i].Kind < devices[j].Kind
		}
		return devices[i].AID < devices[j].AID
	})
	assignKeys(devices)
	return devices
}

func accessoryInfo(accessory HAPAccessory) map[string]string {
	info := map[string]string{}
	for _, service := range accessory.Services {
		if service.Type != serviceAccessoryInformation {
			continue
		}
		for _, c := range service.Characteristics {
			if v := stringValue(c.Value); v != "" {
				info[c.Type] = v
			}
		}
	}
	return info
}

func baseDevice(kind string, aid, iid int, info map[string]string, chars map[string]HAPCharacteristic) InventoryDevice {
	sourceName := info[charName]
	serviceName := ""
	if name, ok := chars[charName]; ok {
		serviceName = stringValue(name.Value)
	}
	name := sourceName
	if name == "" {
		name = serviceName
	}
	return InventoryDevice{
		HAPID:        fmt.Sprintf("%d.%d", aid, iid),
		Kind:         kind,
		AID:          aid,
		ControlIID:   iid,
		Name:         name,
		Room:         "Unassigned",
		SourceName:   sourceName,
		ServiceName:  serviceName,
		Model:        info[charModel],
		Manufacturer: info[charManufacturer],
		Serial:       info[charSerialNumber],
		Firmware:     info[charFirmwareRevision],
	}
}

func assignKeys(devices []InventoryDevice) {
	seen := map[string]int{}
	for i := range devices {
		base := slug(devices[i].Name)
		if base == "" {
			base = fmt.Sprintf("%s_%d", devices[i].Kind, devices[i].AID)
		}
		key := base
		seen[base]++
		if seen[base] > 1 {
			key = fmt.Sprintf("%s_%d", base, seen[base])
		}
		devices[i].Key = key
	}
}

func slug(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	var b strings.Builder
	lastUnderscore := false
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
			lastUnderscore = false
			continue
		}
		if !lastUnderscore {
			b.WriteByte('_')
			lastUnderscore = true
		}
	}
	return strings.Trim(b.String(), "_")
}

func charsByType(chars []HAPCharacteristic) map[string]HAPCharacteristic {
	out := map[string]HAPCharacteristic{}
	for _, c := range chars {
		out[c.Type] = c
	}
	return out
}

func hasPerm(perms []string, perm string) bool {
	for _, p := range perms {
		if p == perm {
			return true
		}
	}
	return false
}

func stringValue(raw json.RawMessage) string {
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return s
	}
	return ""
}

func boolValue(raw json.RawMessage) *bool {
	var b bool
	if err := json.Unmarshal(raw, &b); err == nil {
		return &b
	}
	return nil
}

func intValue(raw json.RawMessage) *int {
	var i int
	if err := json.Unmarshal(raw, &i); err == nil {
		return &i
	}
	return nil
}

func printInventory(w io.Writer, devices []InventoryDevice) {
	if len(devices) == 0 {
		fmt.Fprintln(w, "no controllable devices found")
		return
	}
	for _, d := range devices {
		switch d.Kind {
		case "light":
			state := "unknown"
			if d.CurrentBool != nil {
				state = strconv.FormatBool(*d.CurrentBool)
			}
			fmt.Fprintf(w, "%-24s %-5s %-7s %-28s on=%s source=%q\n", d.Key, d.HAPID, d.Kind, d.Name, state, d.SourceName)
		case "blind":
			current := "unknown"
			if d.CurrentPosition != nil {
				current = strconv.Itoa(*d.CurrentPosition) + "%"
			}
			target := "unknown"
			if d.TargetPosition != nil {
				target = strconv.Itoa(*d.TargetPosition) + "%"
			}
			fmt.Fprintf(w, "%-24s %-5s %-7s %-28s current=%s target=%s source=%q\n", d.Key, d.HAPID, d.Kind, d.Name, current, target, d.SourceName)
		}
	}
}

func writeYAML(path string, devices []InventoryDevice) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	return renderYAML(f, devices)
}

func renderYAML(w io.Writer, devices []InventoryDevice) error {
	fmt.Fprintln(w, "# Local editable mapping for the BTicino/Legrand menu bar prototype.")
	fmt.Fprintln(w, "# key is yours to edit and use in commands. Keep hap_id stable; edit room/name freely.")
	fmt.Fprintln(w, "devices:")
	for _, d := range devices {
		fmt.Fprintf(w, "  - key: %s\n", yamlString(d.Key))
		fmt.Fprintf(w, "    hap_id: %s\n", yamlString(d.HAPID))
		fmt.Fprintf(w, "    kind: %s\n", yamlString(d.Kind))
		fmt.Fprintf(w, "    aid: %d\n", d.AID)
		fmt.Fprintf(w, "    iid: %d\n", d.ControlIID)
		fmt.Fprintf(w, "    room: %s\n", yamlString(d.Room))
		fmt.Fprintf(w, "    name: %s\n", yamlString(d.Name))
		fmt.Fprintf(w, "    source_name: %s\n", yamlString(d.SourceName))
		if d.ServiceName != "" {
			fmt.Fprintf(w, "    service_name: %s\n", yamlString(d.ServiceName))
		}
		if d.Model != "" {
			fmt.Fprintf(w, "    model: %s\n", yamlString(d.Model))
		}
		if d.Firmware != "" {
			fmt.Fprintf(w, "    firmware: %s\n", yamlString(d.Firmware))
		}
	}
	return nil
}

func yamlString(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}
