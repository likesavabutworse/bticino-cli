# bticino-cli

Command-line control of the lights and blinds behind a BTicino/Legrand smart home gateway, over the local network, using HomeKit Accessory Protocol (HAP).

## Build

```sh
go build ./cmd/bticino-cli
go test ./...
```

Run it from the project directory: the default file paths are relative.

## Setup

### Pair

If you already have a pairing file, put it at `.local/hap-pairing.json` and skip this step.

First-time pairing works only while the gateway has no pairing at all. You need its HomeKit setup code, IP address and HAP port. On macOS the address and port can be found with:

```sh
dns-sd -B _hap._tcp                      # list instance names, then Ctrl-C
dns-sd -L "INSTANCE NAME" _hap._tcp      # shows host name and port
dns-sd -G v4 HOSTNAME                    # shows the IP address
```

```sh
./bticino-cli pair --host IP --port PORT
```

The setup code is prompted for. **Back up the pairing file.** If every admin pairing file is lost, the gateway's HomeKit pairing has to be reset before it can be paired again.

The address and port are stored in the pairing file (`AccessoryIP`, `AccessoryPort`). Edit them if they change; a DHCP reservation keeps the address stable.

### Name your devices

```sh
./bticino-cli sync
```

This writes `config/devices.yaml`. The gateway only reports generic names such as `Switch 8`, so edit `key`, `room` and `name` to taste:

```yaml
devices:
  - key: "kitchen"
    kind: "light"
    aid: 14
    iid: 10
    room: "Kitchen"
    name: "Table lamp"
```

Leave `aid`, `iid` and `kind` as written. Running `sync` again adds new devices and keeps your edits and comments. It never deletes entries.

## Use

```sh
./bticino-cli list
./bticino-cli light kitchen on
./bticino-cli light kitchen off
./bticino-cli blind living_room 50     # 0 closed, 100 open
```

## Pairing management

```sh
./bticino-cli pairings list
./bticino-cli pairings add --out .local/laptop.pairing.json
./bticino-cli pairings remove --controller-id ID
./bticino-cli unpair
```

`pairings add` creates a credential for another client using your admin pairing; no setup code is needed. `--permission user` creates one that cannot manage pairings.

`unpair` removes the pairing in use and asks for confirmation. Removing the last admin pairing makes the gateway drop all pairings.

## Flags

| Flag | Default |
|---|---|
| `--pairing-file` | `.local/hap-pairing.json` |
| `--alias` | `legrand-gateway` |
| `--config` | `config/devices.yaml` (`list`, `light`, `blind`, `sync`) |

## Private files

`.local/` and `config/devices.yaml` are ignored by git. Never commit a pairing file.

## Layout

| File in `cmd/bticino-cli` | Contents |
|---|---|
| `main.go` | Commands |
| `session.go` | Connection, pair-verify, encrypted frames |
| `pairsetup.go`, `srp.go` | First-time pairing |
| `pairings.go` | Pairing files and pairing management |
| `accessories.go` | Device discovery and control |
| `config.go` | YAML device mapping |
| `tlv.go` | HAP TLV encoding |
