package main

import (
	"bufio"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
)

const (
	pairingEnv   = "BTICINO_CLI_PAIRING_FILE"
	defaultAlias = "legrand-gateway"
	configEnv    = "BTICINO_CLI_CONFIG"
)

const usageText = `usage: bticino-cli <command>

  list                        show devices and their current state
  light <key> on|off          switch a light
  blind <key> <0-100>         move a blind (0 closed, 100 open)
  sync                        add gateway devices to the config, keeping your edits

  pair --host IP --port PORT  first-time pairing with an unpaired gateway
  pairings list               show the clients paired with the gateway
  pairings add --out FILE     create a pairing file for another client
  pairings remove --controller-id ID
  unpair                      remove this client's pairing from the gateway
  version                     print the version

flags:
  --pairing-file FILE         gateway credential
                              default $` + pairingEnv + `, else ~/.config/bticino-cli/pairing.json
  --alias NAME                default ` + defaultAlias + `
  --config FILE               device mapping, for list, light, blind and sync
                              default $` + configEnv + `, else ~/.config/bticino-cli/devices.yaml
`

var errUsage = errors.New("invalid usage")

// version is set by the release build.
var version = "dev"

func main() {
	err := run(os.Args[1:], os.Stdin, os.Stdout)
	switch {
	case errors.Is(err, flag.ErrHelp):
		fmt.Print(usageText)
	case errors.Is(err, errUsage):
		fmt.Fprintf(os.Stderr, "error: %v\n\n%s", err, usageText)
		os.Exit(2)
	case err != nil:
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}
}

type command struct {
	flags       *flag.FlagSet
	pairingFile *string
	alias       *string
	in          io.Reader
	out         io.Writer
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) == 0 {
		return fmt.Errorf("%w: missing command", errUsage)
	}
	name, args := args[0], args[1:]
	if name == "pairings" {
		if len(args) == 0 {
			return fmt.Errorf("%w: pairings requires list, add or remove", errUsage)
		}
		name, args = name+" "+args[0], args[1:]
	}
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	cmd := &command{
		flags:       fs,
		pairingFile: fs.String("pairing-file", "", ""),
		alias:       fs.String("alias", defaultAlias, ""),
		in:          in,
		out:         out,
	}
	handlers := map[string]func(*command, []string) error{
		"list":            runList,
		"sync":            runSync,
		"light":           runLight,
		"blind":           runBlind,
		"pair":            runPair,
		"unpair":          runUnpair,
		"pairings list":   runPairingsList,
		"pairings add":    runPairingsAdd,
		"pairings remove": runPairingsRemove,
	}
	switch name {
	case "help", "-h", "--help":
		return flag.ErrHelp
	case "version", "--version":
		_, err := fmt.Fprintln(out, version)
		return err
	}
	handler, ok := handlers[name]
	if !ok {
		return fmt.Errorf("%w: unknown command %q", errUsage, name)
	}
	return handler(cmd, args)
}

// parse allows flags before or after positional arguments, and requires exactly
// want positional arguments.
func (c *command) parse(args []string, want int) ([]string, error) {
	var positional []string
	for {
		if err := c.flags.Parse(args); err != nil {
			if errors.Is(err, flag.ErrHelp) {
				return nil, err
			}
			return nil, fmt.Errorf("%w: %v", errUsage, err)
		}
		if c.flags.NArg() == 0 {
			break
		}
		positional = append(positional, c.flags.Arg(0))
		args = c.flags.Args()[1:]
	}
	if len(positional) != want {
		return nil, fmt.Errorf("%w: %s takes %d argument(s), got %d", errUsage, c.flags.Name(), want, len(positional))
	}
	path, err := resolvePairingPath(*c.pairingFile)
	if err != nil {
		return nil, err
	}
	*c.pairingFile = path
	return positional, nil
}

// parseWithConfig is parse for the commands that also take --config.
func (c *command) parseWithConfig(args []string, want int) ([]string, string, error) {
	flagValue := c.flags.String("config", "", "")
	positional, err := c.parse(args, want)
	if err != nil {
		return nil, "", err
	}
	path, err := resolveConfigPath(*flagValue)
	return positional, path, err
}

func (c *command) connect() (*hapClient, PairingData, error) {
	pairing, err := loadPairingFile(*c.pairingFile, *c.alias)
	if err != nil {
		return nil, PairingData{}, err
	}
	client, err := dialHAP(pairing)
	if err != nil {
		return nil, PairingData{}, err
	}
	return client, pairing, nil
}

func (c *command) gatewayDevices() ([]Device, error) {
	client, _, err := c.connect()
	if err != nil {
		return nil, err
	}
	defer client.Close()
	return client.devices()
}

func (c *command) prompt(message string) (string, error) {
	fmt.Fprint(c.out, message)
	line, err := bufio.NewReader(c.in).ReadString('\n')
	if err != nil && (!errors.Is(err, io.EOF) || line == "") {
		return "", fmt.Errorf("read input: %w", err)
	}
	return strings.TrimSpace(line), nil
}

func runList(c *command, args []string) error {
	_, configPath, err := c.parseWithConfig(args, 0)
	if err != nil {
		return err
	}
	config, err := loadConfig(configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	devices, err := c.gatewayDevices()
	if err != nil {
		return err
	}
	printDevices(c.out, config, devices)
	return nil
}

func printDevices(w io.Writer, config *Config, devices []Device) {
	live := map[deviceID]Device{}
	for _, d := range devices {
		live[deviceID{d.AID, d.IID}] = d
	}
	var rows [][]string
	for _, entry := range config.Devices {
		id := deviceID{entry.AID, entry.IID}
		state := "not on gateway"
		if d, ok := live[id]; ok && d.Kind == entry.Kind {
			state = describeState(d)
			delete(live, id)
		}
		rows = append(rows, []string{entry.Room, entry.Key, entry.Kind, entry.Name, state})
	}
	unmapped := false
	for _, d := range devices {
		if _, ok := live[deviceID{d.AID, d.IID}]; ok {
			rows = append(rows, []string{"-", "-", d.Kind, d.Name, describeState(d)})
			unmapped = true
		}
	}
	slices.SortStableFunc(rows, func(a, b []string) int { return strings.Compare(a[0], b[0]) })

	table := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(table, "ROOM\tKEY\tKIND\tNAME\tSTATE")
	for _, row := range rows {
		fmt.Fprintln(table, strings.Join(row, "\t"))
	}
	table.Flush()
	if unmapped {
		fmt.Fprintln(w, "\nDevices without a key are not in the config yet; run sync.")
	}
}

func describeState(d Device) string {
	if d.Kind == kindLight {
		switch {
		case d.On == nil:
			return "unknown"
		case *d.On:
			return "on"
		}
		return "off"
	}
	percent := func(v *int) string {
		if v == nil {
			return "unknown"
		}
		return strconv.Itoa(*v) + "%"
	}
	return fmt.Sprintf("current %s, target %s", percent(d.Current), percent(d.Target))
}

func runSync(c *command, args []string) error {
	_, configPath, err := c.parseWithConfig(args, 0)
	if err != nil {
		return err
	}
	config, err := loadConfig(configPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	devices, err := c.gatewayDevices()
	if err != nil {
		return err
	}
	if len(devices) == 0 {
		return errors.New("the gateway reported no lights or blinds")
	}
	result, err := config.merge(devices)
	if err != nil {
		return fmt.Errorf("%s: %w", configPath, err)
	}
	if len(result.added)+len(result.updated) > 0 {
		if err := config.save(configPath); err != nil {
			return err
		}
	}
	fmt.Fprintf(c.out, "%s: %d added, %d updated\n", configPath, len(result.added), len(result.updated))
	slices.Sort(result.missing)
	for _, key := range result.missing {
		fmt.Fprintf(c.out, "kept %s, which the gateway no longer reports\n", key)
	}
	return nil
}

func runLight(c *command, args []string) error {
	return runControl(c, args, kindLight, func(value string) (any, error) {
		switch value {
		case "on":
			return true, nil
		case "off":
			return false, nil
		}
		return nil, fmt.Errorf("%w: light value must be on or off", errUsage)
	})
}

func runBlind(c *command, args []string) error {
	return runControl(c, args, kindBlind, func(value string) (any, error) {
		position, err := strconv.Atoi(strings.TrimSuffix(value, "%"))
		if err != nil || position < 0 || position > 100 {
			return nil, fmt.Errorf("%w: blind position must be 0-100", errUsage)
		}
		return position, nil
	})
}

func runControl(c *command, args []string, kind string, parseValue func(string) (any, error)) error {
	positional, configPath, err := c.parseWithConfig(args, 2)
	if err != nil {
		return err
	}
	key, input := positional[0], positional[1]
	value, err := parseValue(input)
	if err != nil {
		return err
	}
	config, err := loadConfig(configPath)
	if errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("%s does not exist; run sync first", configPath)
	}
	if err != nil {
		return err
	}
	device, ok := config.find(key)
	if !ok {
		return fmt.Errorf("no device %q in %s", key, configPath)
	}
	if device.Kind != kind {
		return fmt.Errorf("%q is a %s, not a %s", key, device.Kind, kind)
	}
	client, _, err := c.connect()
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.writeCharacteristic(device.AID, device.IID, value); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "%s: %s\n", key, input)
	return nil
}

func runPair(c *command, args []string) error {
	host := c.flags.String("host", "", "")
	port := c.flags.Int("port", 0, "")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	if *host == "" || *port <= 0 || *port > 65535 {
		return fmt.Errorf("%w: pair requires --host and --port", errUsage)
	}
	// The code is prompted for rather than passed as a flag to keep it out of
	// shell history.
	input, err := c.prompt("Setup code (XXX-XX-XXX): ")
	if err != nil {
		return err
	}
	code, err := normalizeSetupCode(input)
	if err != nil {
		return err
	}
	save, discard, err := createPairingFile(*c.pairingFile, *c.alias)
	if err != nil {
		return err
	}
	defer discard()
	pairing, err := pairSetup(*host, *port, code)
	if err != nil {
		return err
	}
	if err := save(pairing); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "paired with %s\nsaved %s (back this file up)\n", pairing.AccessoryPairingID, *c.pairingFile)
	return nil
}

func runUnpair(c *command, args []string) error {
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	pairing, err := loadPairingFile(*c.pairingFile, *c.alias)
	if err != nil {
		return err
	}
	fmt.Fprintln(c.out, "This removes this client's pairing from the gateway; the pairing file stops working.")
	fmt.Fprintln(c.out, "If it is the last admin pairing, the gateway drops every pairing.")
	answer, err := c.prompt("Type unpair to continue: ")
	if err != nil {
		return err
	}
	if answer != "unpair" {
		return errors.New("cancelled")
	}
	client, err := dialHAP(pairing)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.removePairing(pairing.IOSPairingID); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "removed pairing %s\n", pairing.IOSPairingID)
	return nil
}

func runPairingsList(c *command, args []string) error {
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	client, pairing, err := c.connect()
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
		fmt.Fprintf(c.out, "%s %s%s public_key=%s\n", record.Identifier, role, marker, record.PublicKey)
	}
	return nil
}

func runPairingsAdd(c *command, args []string) error {
	output := c.flags.String("out", "", "")
	newAlias := c.flags.String("new-alias", defaultAlias, "")
	role := c.flags.String("permission", "admin", "")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	permission, ok := map[string]byte{"admin": permAdmin, "user": permUser}[*role]
	if *output == "" || !ok {
		return fmt.Errorf("%w: pairings add requires --out, and --permission must be admin or user", errUsage)
	}
	admin, err := loadPairingFile(*c.pairingFile, *c.alias)
	if err != nil {
		return err
	}
	pairing, err := newControllerPairing(admin)
	if err != nil {
		return err
	}
	publicKey, err := hex.DecodeString(pairing.IOSDeviceLTPK)
	if err != nil {
		return err
	}
	save, discard, err := createPairingFile(*output, *newAlias)
	if err != nil {
		return err
	}
	defer discard()
	client, err := dialHAP(admin)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.addPairing(pairing.IOSPairingID, publicKey, permission); err != nil {
		return err
	}
	if err := save(pairing); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "added %s pairing %s\nsaved %s\n", *role, pairing.IOSPairingID, *output)
	return nil
}

func runPairingsRemove(c *command, args []string) error {
	controllerID := c.flags.String("controller-id", "", "")
	if _, err := c.parse(args, 0); err != nil {
		return err
	}
	if *controllerID == "" {
		return fmt.Errorf("%w: --controller-id is required", errUsage)
	}
	pairing, err := loadPairingFile(*c.pairingFile, *c.alias)
	if err != nil {
		return err
	}
	if *controllerID == pairing.IOSPairingID {
		return errors.New("refusing to remove the currently loaded pairing; use unpair")
	}
	client, err := dialHAP(pairing)
	if err != nil {
		return err
	}
	defer client.Close()
	if err := client.removePairing(*controllerID); err != nil {
		return err
	}
	fmt.Fprintf(c.out, "removed pairing %s\n", *controllerID)
	return nil
}
