package main

import (
	"bufio"
	"bytes"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	tlvMethod        = 0
	tlvIdentifier    = 1
	tlvPublicKey     = 3
	tlvEncryptedData = 5
	tlvState         = 6
	tlvError         = 7
	tlvSignature     = 10
	tlvPermissions   = 11

	methodAddPairing    = 3
	methodRemovePairing = 4
	methodListPairings  = 5

	permUser  = 0
	permAdmin = 1
)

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

type hapClient struct {
	conn       net.Conn
	pairing    PairingData
	readKey    []byte
	writeKey   []byte
	readCount  uint64
	writeCount uint64
}

func loadPairingFile(path, alias string) (PairingData, error) {
	f, err := os.Open(path)
	if err != nil {
		return PairingData{}, err
	}
	defer f.Close()
	var file PairingFile
	if err := json.NewDecoder(f).Decode(&file); err != nil {
		return PairingData{}, err
	}
	if alias != "" {
		data, ok := file[alias]
		if !ok {
			return PairingData{}, fmt.Errorf("alias %q not found in %s", alias, path)
		}
		return data, nil
	}
	if len(file) != 1 {
		return PairingData{}, fmt.Errorf("%s contains %d aliases; pass --alias", path, len(file))
	}
	for _, data := range file {
		return data, nil
	}
	return PairingData{}, errors.New("empty pairing file")
}

func savePairingFile(path, alias string, data PairingData) error {
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
	}
	body, err := json.MarshalIndent(PairingFile{alias: data}, "", "  ")
	if err != nil {
		return err
	}
	body = append(body, '\n')
	return os.WriteFile(path, body, 0o600)
}

func dialHAP(pairing PairingData) (*hapClient, error) {
	host := pairing.AccessoryIP
	if host == "" && len(pairing.AccessoryIPs) > 0 {
		host = pairing.AccessoryIPs[0]
	}
	if host == "" || pairing.AccessoryPort == 0 {
		return nil, errors.New("pairing file is missing accessory IP/port")
	}
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(pairing.AccessoryPort)), 10*time.Second)
	if err != nil {
		return nil, err
	}
	client := &hapClient{conn: conn, pairing: pairing}
	if err := client.pairVerify(host); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return client, nil
}

func (c *hapClient) Close() error {
	return c.conn.Close()
}

func (c *hapClient) pairVerify(host string) error {
	curve := ecdh.X25519()
	iosPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	iosPub := iosPriv.PublicKey().Bytes()

	m1 := encodeTLV([]tlvEntry{
		{typ: tlvState, value: []byte{1}},
		{typ: tlvPublicKey, value: iosPub},
	})
	body, err := c.insecureRequest(host, "POST", "/pair-verify", "application/pairing+tlv8", m1)
	if err != nil {
		return err
	}
	m2 := decodeTLV(body)
	if err := tlvStateOK(m2, 2); err != nil {
		return fmt.Errorf("pair-verify M2: %w", err)
	}
	accessoryPubBytes := m2[tlvPublicKey]
	encrypted := m2[tlvEncryptedData]
	if len(accessoryPubBytes) != 32 || len(encrypted) == 0 {
		return errors.New("pair-verify M2 missing public key or encrypted data")
	}
	accessoryPub, err := curve.NewPublicKey(accessoryPubBytes)
	if err != nil {
		return err
	}
	sharedSecret, err := iosPriv.ECDH(accessoryPub)
	if err != nil {
		return err
	}
	sessionKey, err := hkdf.Key(sha512.New, sharedSecret, []byte("Pair-Verify-Encrypt-Salt"), "Pair-Verify-Encrypt-Info", 32)
	if err != nil {
		return err
	}
	aead, err := chacha20poly1305.New(sessionKey)
	if err != nil {
		return err
	}
	decrypted, err := aead.Open(nil, paddedNonce("PV-Msg02"), encrypted, nil)
	if err != nil {
		return fmt.Errorf("decrypt pair-verify M2: %w", err)
	}
	sub := decodeTLV(decrypted)
	accessoryID := string(sub[tlvIdentifier])
	if accessoryID != c.pairing.AccessoryPairingID {
		return fmt.Errorf("unexpected accessory pairing id %q", accessoryID)
	}
	accessoryLTPK, err := hex.DecodeString(c.pairing.AccessoryLTPK)
	if err != nil {
		return err
	}
	if !ed25519.Verify(ed25519.PublicKey(accessoryLTPK), append(append(accessoryPubBytes, []byte(accessoryID)...), iosPub...), sub[tlvSignature]) {
		return errors.New("invalid accessory pair-verify signature")
	}
	iosLTSKSeed, err := hex.DecodeString(c.pairing.IOSDeviceLTSK)
	if err != nil {
		return err
	}
	iosLTSK := ed25519.NewKeyFromSeed(iosLTSKSeed)
	iosInfo := append(append(iosPub, []byte(c.pairing.IOSPairingID)...), accessoryPubBytes...)
	iosSignature := ed25519.Sign(iosLTSK, iosInfo)
	subTLV := encodeTLV([]tlvEntry{
		{typ: tlvIdentifier, value: []byte(c.pairing.IOSPairingID)},
		{typ: tlvSignature, value: iosSignature},
	})
	encryptedM3 := aead.Seal(nil, paddedNonce("PV-Msg03"), subTLV, nil)
	m3 := encodeTLV([]tlvEntry{
		{typ: tlvState, value: []byte{3}},
		{typ: tlvEncryptedData, value: encryptedM3},
	})
	body, err = c.insecureRequest(host, "POST", "/pair-verify", "application/pairing+tlv8", m3)
	if err != nil {
		return err
	}
	m4 := decodeTLV(body)
	if err := tlvStateOK(m4, 4); err != nil {
		return fmt.Errorf("pair-verify M4: %w", err)
	}
	c.writeKey, err = hkdf.Key(sha512.New, sharedSecret, []byte("Control-Salt"), "Control-Write-Encryption-Key", 32)
	if err != nil {
		return err
	}
	c.readKey, err = hkdf.Key(sha512.New, sharedSecret, []byte("Control-Salt"), "Control-Read-Encryption-Key", 32)
	return err
}

func (c *hapClient) listPairings() ([]PairingRecord, error) {
	request := encodeTLV([]tlvEntry{
		{typ: tlvState, value: []byte{1}},
		{typ: tlvMethod, value: []byte{methodListPairings}},
	})
	body, err := c.secureRequest("POST", "/pairings", "application/pairing+tlv8", request)
	if err != nil {
		return nil, err
	}
	return parsePairingRecords(body)
}

func (c *hapClient) addPairing(identifier string, publicKey []byte, admin bool) error {
	perm := byte(permUser)
	if admin {
		perm = permAdmin
	}
	request := encodeTLV([]tlvEntry{
		{typ: tlvState, value: []byte{1}},
		{typ: tlvMethod, value: []byte{methodAddPairing}},
		{typ: tlvIdentifier, value: []byte(identifier)},
		{typ: tlvPublicKey, value: publicKey},
		{typ: tlvPermissions, value: []byte{perm}},
	})
	body, err := c.secureRequest("POST", "/pairings", "application/pairing+tlv8", request)
	if err != nil {
		return err
	}
	resp := decodeTLV(body)
	return tlvStateOK(resp, 2)
}

func (c *hapClient) removePairing(identifier string) error {
	request := encodeTLV([]tlvEntry{
		{typ: tlvState, value: []byte{1}},
		{typ: tlvMethod, value: []byte{methodRemovePairing}},
		{typ: tlvIdentifier, value: []byte(identifier)},
	})
	body, err := c.secureRequest("POST", "/pairings", "application/pairing+tlv8", request)
	if err != nil {
		return err
	}
	resp := decodeTLV(body)
	return tlvStateOK(resp, 2)
}

func (c *hapClient) insecureRequest(host, method, target, contentType string, body []byte) ([]byte, error) {
	var req bytes.Buffer
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\n", method, target)
	fmt.Fprintf(&req, "Host: %s\r\n", host)
	fmt.Fprintf(&req, "Content-Length: %d\r\n", len(body))
	fmt.Fprintf(&req, "Content-Type: %s\r\n", contentType)
	fmt.Fprint(&req, "\r\n")
	req.Write(body)
	if _, err := c.conn.Write(req.Bytes()); err != nil {
		return nil, err
	}
	status, respBody, err := readHTTP(c.conn)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("HTTP status %d", status)
	}
	return respBody, nil
}

func (c *hapClient) secureRequest(method, target, contentType string, body []byte) ([]byte, error) {
	host := c.pairing.AccessoryIP
	var req bytes.Buffer
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\n", method, target)
	fmt.Fprintf(&req, "Host: %s\r\n", host)
	fmt.Fprintf(&req, "Content-Length: %d\r\n", len(body))
	fmt.Fprintf(&req, "Content-Type: %s\r\n", contentType)
	fmt.Fprint(&req, "\r\n")
	req.Write(body)
	if _, err := c.conn.Write(c.encryptFrame(req.Bytes())); err != nil {
		return nil, err
	}
	plain, err := c.readEncryptedHTTP()
	if err != nil {
		return nil, err
	}
	status, respBody, err := parseHTTP(plain)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("HTTP status %d", status)
	}
	return respBody, nil
}

func (c *hapClient) encryptFrame(plain []byte) []byte {
	aead, err := chacha20poly1305.New(c.writeKey)
	if err != nil {
		panic(err)
	}
	var out bytes.Buffer
	for len(plain) > 0 {
		n := len(plain)
		if n > 1024 {
			n = 1024
		}
		chunk := plain[:n]
		plain = plain[n:]
		var length [2]byte
		binary.LittleEndian.PutUint16(length[:], uint16(len(chunk)))
		out.Write(length[:])
		out.Write(aead.Seal(nil, counterNonce(c.writeCount), chunk, length[:]))
		c.writeCount++
	}
	return out.Bytes()
}

func (c *hapClient) readEncryptedHTTP() ([]byte, error) {
	aead, err := chacha20poly1305.New(c.readKey)
	if err != nil {
		return nil, err
	}
	var plain bytes.Buffer
	for {
		var length [2]byte
		if _, err := io.ReadFull(c.conn, length[:]); err != nil {
			return nil, err
		}
		n := binary.LittleEndian.Uint16(length[:])
		block := make([]byte, int(n)+16)
		if _, err := io.ReadFull(c.conn, block); err != nil {
			return nil, err
		}
		chunk, err := aead.Open(nil, counterNonce(c.readCount), block, length[:])
		if err != nil {
			return nil, err
		}
		c.readCount++
		plain.Write(chunk)
		if httpComplete(plain.Bytes()) {
			return plain.Bytes(), nil
		}
	}
}

type tlvEntry struct {
	typ   byte
	value []byte
}

func encodeTLV(entries []tlvEntry) []byte {
	var out []byte
	for _, e := range entries {
		value := e.value
		if len(value) == 0 {
			out = append(out, e.typ, 0)
			continue
		}
		for len(value) > 0 {
			n := len(value)
			if n > 255 {
				n = 255
			}
			out = append(out, e.typ, byte(n))
			out = append(out, value[:n]...)
			value = value[n:]
		}
	}
	return out
}

func decodeTLV(body []byte) map[byte][]byte {
	out := map[byte][]byte{}
	for len(body) >= 2 {
		typ := body[0]
		n := int(body[1])
		body = body[2:]
		if n > len(body) {
			break
		}
		out[typ] = append(out[typ], body[:n]...)
		body = body[n:]
	}
	return out
}

func tlvStateOK(resp map[byte][]byte, want byte) error {
	if errValue := resp[tlvError]; len(errValue) > 0 {
		return fmt.Errorf("HAP TLV error %d", errValue[0])
	}
	if state := resp[tlvState]; len(state) != 1 || state[0] != want {
		return fmt.Errorf("unexpected HAP state %x, want %x", state, want)
	}
	return nil
}

func parsePairingRecords(body []byte) ([]PairingRecord, error) {
	if resp := decodeTLV(body); len(resp[tlvError]) > 0 {
		return nil, fmt.Errorf("HAP TLV error %d", resp[tlvError][0])
	}
	var records []PairingRecord
	var current PairingRecord
	hasCurrent := false
	for len(body) >= 2 {
		typ := body[0]
		n := int(body[1])
		body = body[2:]
		if n > len(body) {
			break
		}
		value := append([]byte(nil), body[:n]...)
		body = body[n:]
		switch typ {
		case 255:
			if hasCurrent {
				records = append(records, current)
			}
			current = PairingRecord{}
			hasCurrent = false
		case tlvIdentifier:
			current.Identifier += string(value)
			hasCurrent = true
		case tlvPublicKey:
			current.PublicKey += hex.EncodeToString(value)
			hasCurrent = true
		case tlvPermissions:
			if len(value) > 0 {
				current.Permissions = int(value[0])
			}
			hasCurrent = true
		}
	}
	if hasCurrent {
		records = append(records, current)
	}
	return records, nil
}

func readHTTP(r io.Reader) (int, []byte, error) {
	br := bufio.NewReader(r)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		return 0, nil, err
	}
	parts := strings.Fields(statusLine)
	if len(parts) < 2 {
		return 0, nil, fmt.Errorf("bad HTTP status line %q", strings.TrimSpace(statusLine))
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, err
	}
	contentLength := 0
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			return 0, nil, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			contentLength, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	body := make([]byte, contentLength)
	if _, err := io.ReadFull(br, body); err != nil {
		return 0, nil, err
	}
	return status, body, nil
}

func parseHTTP(raw []byte) (int, []byte, error) {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx == -1 {
		return 0, nil, errors.New("incomplete HTTP response")
	}
	header := string(raw[:idx])
	lines := strings.Split(header, "\r\n")
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return 0, nil, fmt.Errorf("bad HTTP status line %q", lines[0])
	}
	status, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, nil, err
	}
	contentLength := 0
	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if ok && strings.EqualFold(strings.TrimSpace(k), "Content-Length") {
			contentLength, _ = strconv.Atoi(strings.TrimSpace(v))
		}
	}
	bodyStart := idx + 4
	if bodyStart+contentLength > len(raw) {
		return 0, nil, errors.New("incomplete HTTP body")
	}
	return status, raw[bodyStart : bodyStart+contentLength], nil
}

func httpComplete(raw []byte) bool {
	idx := bytes.Index(raw, []byte("\r\n\r\n"))
	if idx == -1 {
		return false
	}
	_, _, err := parseHTTP(raw)
	return err == nil
}

func paddedNonce(label string) []byte {
	return append([]byte{0, 0, 0, 0}, []byte(label)...)
}

func counterNonce(counter uint64) []byte {
	var nonce [12]byte
	binary.LittleEndian.PutUint64(nonce[4:], counter)
	return nonce[:]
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
