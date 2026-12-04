# BTicino Local

Local-control prototype for a BTicino/Legrand smart home gateway exposed through HomeKit/HAP.

The end goal is a small macOS menu bar app for lights and blinds that talks directly to the gateway on the local LAN. The current Go code is a protocol lab and inventory/config tool, not the final app UI.

## Current Findings

Verified on the local gateway:

- HAP is reachable locally on the gateway.
- Legitimate HomeKit pairing works.
- The saved pairing is admin-level.
- Lights are exposed as writable HAP `On` characteristics.
- Blinds are exposed as writable HAP `TargetPosition` percentage characteristics.
- A local HAP write turned a light off, and the Android Home + Control app reflected the new state.
- Native Go HAP pair-verify and encrypted `/pairings` requests work.
- Native Go pairing management works: list pairings, add an admin test pairing, authenticate with it, and remove it.

The local HAP metadata exposes generic names such as `Switch 8` and `Rolling shutter switch 3`. It does not expose the Android app's room/friendly-name organization, so the project uses an editable local mapping file.

## Private Files

Do not commit:

- `.local/hap-pairing.json`
- `.local/`
- `config/devices.yaml`

`.local/hap-pairing.json` is load-bearing. Keep an external backup.

`config/devices.yaml` is private household metadata. It is ignored by git.

## Build

```sh
go build ./cmd/bticino-local
```

## Inventory

Dump accessories from your own terminal when needed:

```sh
.local/venv/bin/aiohomekitctl \
  -f .local/hap-pairing.json \
  accessories \
  -a legrand-gateway \
  -o json > .local/accessories.json
```

List controllable devices:

```sh
go run ./cmd/bticino-local list --input .local/accessories.json
```

Generate the editable local mapping:

```sh
go run ./cmd/bticino-local import \
  --input .local/accessories.json \
  --output config/devices.yaml
```

Mapping shape:

```yaml
devices:
  - key: "switch_8"
    hap_id: "14.10"
    kind: "light"
    aid: 14
    iid: 10
    room: "Unassigned"
    name: "Switch 8"
```

`key`, `room`, and `name` are editable. Keep `hap_id`, `aid`, and `iid` stable unless the gateway accessory database changes.

## Pairing Management

These commands are native Go HAP operations; they do not shell out to `aiohomekitctl`.

Read-only list:

```sh
go run ./cmd/bticino-local pairings list \
  --pairing-file .local/hap-pairing.json \
  --alias legrand-gateway
```

Add an admin test pairing:

```sh
go run ./cmd/bticino-local pairings add \
  --pairing-file .local/hap-pairing.json \
  --admin-alias legrand-gateway \
  --out .local/hap-pairing-test.json \
  --alias legrand-gateway-test \
  --permission admin
```

Remove only a non-primary/test pairing:

```sh
go run ./cmd/bticino-local pairings remove \
  --pairing-file .local/hap-pairing.json \
  --alias legrand-gateway \
  --controller-id TEST_PAIRING_ID
```

The remove command refuses to remove the currently loaded pairing.

## Fixture Example

```sh
go run ./cmd/bticino-local list --input examples/fixtures/accessories-sample.json
```

Expected output:

```text
rolling_shutter_switch_3 24.10 blind   Rolling shutter switch 3     current=44% target=44% source="Rolling shutter switch 3"
switch_8                 14.10 light   Switch 8                     on=true source="Switch 8"
```

## Status

The protocol risk is mostly retired. We know local control is viable, and the Go prototype has enough native HAP machinery to guide the Swift implementation.

Current source files:

- `cmd/bticino-local/main.go`: CLI, inventory import/list, pairing command wiring.
- `cmd/bticino-local/hap.go`: native HAP pair-verify, encrypted frames, and pair-management operations.
- `examples/fixtures/accessories-sample.json`: sanitized accessory dump fixture.

Last verified:

```sh
env GOCACHE=/private/tmp/bticino-local-control-gocache go test ./...
env GOCACHE=/private/tmp/bticino-local-control-gocache go build -o /private/tmp/bticino-local ./cmd/bticino-local
```

## Next Steps

1. Start the Swift/macOS menu bar app.
2. Port the proven HAP pieces from Go to Swift using CryptoKit:
   - X25519 pair-verify
   - Ed25519 signature verification/signing
   - HKDF-SHA512
   - ChaCha20-Poly1305 encrypted HAP frames
3. Load the existing `.local/hap-pairing.json` format for development.
4. Load `config/devices.yaml` or migrate it to a simpler app-owned JSON config.
5. Implement read/write characteristics for:
   - light `On`
   - blind `TargetPosition`
6. Build the first menu bar UI around rooms, display names, on/off lights, and blind position controls.
