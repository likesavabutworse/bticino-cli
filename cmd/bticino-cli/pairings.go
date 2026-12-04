package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

const (
	methodAddPairing    = 3
	methodRemovePairing = 4
	methodListPairings  = 5

	permUser  = 0
	permAdmin = 1
)

// PairingFile and its field names follow the aiohomekit format, so existing
// pairing files keep working.
type PairingFile map[string]PairingData

type PairingData struct {
	AccessoryPairingID string   `json:"AccessoryPairingID"`
	AccessoryLTPK      string   `json:"AccessoryLTPK"`
	IOSPairingID       string   `json:"iOSPairingId"`
	IOSDeviceLTSK      string   `json:"iOSDeviceLTSK"`
	IOSDeviceLTPK      string   `json:"iOSDeviceLTPK"`
	AccessoryIP        string   `json:"AccessoryIP"`
	AccessoryIPs       []string `json:"AccessoryIPs"`
	AccessoryPort      int      `json:"AccessoryPort"`
	Connection         string   `json:"Connection"`
}

type PairingRecord struct {
	Identifier  string
	PublicKey   string
	Permissions int
}

func loadPairingFile(path, alias string) (PairingData, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return PairingData{}, err
	}
	var file PairingFile
	if err := json.Unmarshal(body, &file); err != nil {
		return PairingData{}, fmt.Errorf("%s: %w", path, err)
	}
	data, ok := file[alias]
	if !ok {
		return PairingData{}, fmt.Errorf("alias %q not found in %s", alias, path)
	}
	return data, nil
}

// createPairingFile claims the output before the gateway is changed, so a
// pairing is never registered and then lost because it could not be saved.
// The returned function writes the pairing; discard removes an unused file.
func createPairingFile(path, alias string) (save func(PairingData) error, discard func(), err error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, nil, err
	}
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, os.ErrExist) {
		return nil, nil, fmt.Errorf("refusing to overwrite existing %s", path)
	}
	if err != nil {
		return nil, nil, err
	}
	saved := false
	save = func(data PairingData) error {
		body, err := json.MarshalIndent(PairingFile{alias: data}, "", "  ")
		if err != nil {
			return err
		}
		if _, err := f.Write(append(body, '\n')); err != nil {
			return err
		}
		if err := f.Sync(); err != nil {
			return err
		}
		saved = true
		return nil
	}
	discard = func() {
		_ = f.Close()
		if !saved {
			_ = os.Remove(path)
		}
	}
	return save, discard, nil
}

func (c *hapClient) listPairings() ([]PairingRecord, error) {
	body, err := c.postPairing("/pairings", []tlvEntry{
		{tlvState, []byte{1}},
		{tlvMethod, []byte{methodListPairings}},
	})
	if err != nil {
		return nil, err
	}
	return parsePairingRecords(body)
}

func (c *hapClient) addPairing(identifier string, publicKey []byte, permission byte) error {
	_, err := c.postTLV("/pairings", 2, []tlvEntry{
		{tlvState, []byte{1}},
		{tlvMethod, []byte{methodAddPairing}},
		{tlvIdentifier, []byte(identifier)},
		{tlvPublicKey, publicKey},
		{tlvPermissions, []byte{permission}},
	})
	return err
}

func (c *hapClient) removePairing(identifier string) error {
	_, err := c.postTLV("/pairings", 2, []tlvEntry{
		{tlvState, []byte{1}},
		{tlvMethod, []byte{methodRemovePairing}},
		{tlvIdentifier, []byte(identifier)},
	})
	return err
}

// Records are separated by a separator entry, so they cannot be decoded into a
// single map.
func parsePairingRecords(body []byte) ([]PairingRecord, error) {
	if resp := decodeTLV(body); len(resp[tlvError]) > 0 {
		return nil, tlvErrorFor(resp[tlvError][0])
	}
	var records []PairingRecord
	var current PairingRecord
	flush := func() {
		if current != (PairingRecord{}) {
			records = append(records, current)
		}
		current = PairingRecord{}
	}
	for len(body) >= 2 {
		typ, n := body[0], int(body[1])
		body = body[2:]
		if n > len(body) {
			break
		}
		value := body[:n]
		body = body[n:]
		switch typ {
		case tlvSeparator:
			flush()
		case tlvIdentifier:
			current.Identifier += string(value)
		case tlvPublicKey:
			current.PublicKey += hex.EncodeToString(value)
		case tlvPermissions:
			if len(value) > 0 {
				current.Permissions = int(value[0])
			}
		}
	}
	flush()
	return records, nil
}

func newControllerPairing(base PairingData) (PairingData, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return PairingData{}, err
	}
	id, err := randomUUID()
	if err != nil {
		return PairingData{}, err
	}
	base.IOSPairingID = id
	base.IOSDeviceLTSK = hex.EncodeToString(priv.Seed())
	base.IOSDeviceLTPK = hex.EncodeToString(pub)
	return base, nil
}

func randomUUID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16]), nil
}
