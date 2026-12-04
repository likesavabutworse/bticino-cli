# bticino-cli

Command-line control of the lights and blinds behind a BTicino/Legrand smart home gateway, over the local network, using HomeKit Accessory Protocol (HAP).

## Install

Download the archive for your system from the repository's releases page, then:

```sh
tar -xzf bticino-cli_VERSION_darwin_arm64.tar.gz    # amd64 for Intel Macs
xattr -d com.apple.quarantine bticino-cli            # macOS, if downloaded in a browser
mv bticino-cli /usr/local/bin/
```

The macOS binaries are not notarized, which is why the quarantine flag has to be removed. `checksums.txt` in each release covers every archive.

## Build

```sh
go build ./cmd/bticino-cli
go test ./...
```

The examples below run `./bticino-cli`. The default pairing file path, `.local/hap-pairing.json`, is relative to the current directory; use `--pairing-file` from elsewhere.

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

This writes `~/.config/bticino-cli/devices.yaml`. The gateway only reports generic names such as `Switch 8`, so edit `key`, `room` and `name` to taste:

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
| `--config` | `$BTICINO_CLI_CONFIG`, else `~/.config/bticino-cli/devices.yaml` (`list`, `light`, `blind`, `sync`) |

## Private files

`.local/` is ignored by git. Never commit a pairing file or your device mapping.

## Release

Pushing a `v*` tag runs the tests, builds macOS and Linux binaries for arm64 and amd64, and publishes a GitHub release:

```sh
git tag v0.1.0
git push origin v0.1.0
```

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
