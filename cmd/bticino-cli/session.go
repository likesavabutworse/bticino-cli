package main

import (
	"bufio"
	"bytes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"time"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// The gateway does SRP on embedded hardware, so allow generously.
	requestTimeout = 30 * time.Second
	maxFrameSize   = 1024
)

type hapClient struct {
	conn net.Conn
	host string
	r    *bufio.Reader
	w    io.Writer
}

func connectHAP(host string, port int) (*hapClient, error) {
	address := net.JoinHostPort(host, strconv.Itoa(port))
	conn, err := net.DialTimeout("tcp", address, 10*time.Second)
	if err != nil {
		return nil, err
	}
	return &hapClient{conn: conn, host: address, r: bufio.NewReader(conn), w: conn}, nil
}

// dialHAP opens an authenticated, encrypted session using a saved pairing.
func dialHAP(pairing PairingData) (*hapClient, error) {
	host := pairing.AccessoryIP
	if host == "" && len(pairing.AccessoryIPs) > 0 {
		host = pairing.AccessoryIPs[0]
	}
	if host == "" || pairing.AccessoryPort == 0 {
		return nil, errors.New("pairing file is missing accessory IP/port")
	}
	client, err := connectHAP(host, pairing.AccessoryPort)
	if err != nil {
		return nil, err
	}
	if err := client.pairVerify(pairing); err != nil {
		_ = client.Close()
		return nil, err
	}
	return client, nil
}

func (c *hapClient) Close() error {
	return c.conn.Close()
}

func (c *hapClient) request(method, target, contentType string, body []byte) (int, []byte, error) {
	if err := c.conn.SetDeadline(time.Now().Add(requestTimeout)); err != nil {
		return 0, nil, err
	}
	var req bytes.Buffer
	fmt.Fprintf(&req, "%s %s HTTP/1.1\r\nHost: %s\r\n", method, target, c.host)
	if body != nil {
		fmt.Fprintf(&req, "Content-Type: %s\r\nContent-Length: %d\r\n", contentType, len(body))
	}
	req.WriteString("\r\n")
	req.Write(body)
	if _, err := c.w.Write(req.Bytes()); err != nil {
		return 0, nil, err
	}
	resp, err := http.ReadResponse(c.r, &http.Request{Method: method})
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(resp.Body)
	if err != nil {
		return 0, nil, err
	}
	return resp.StatusCode, respBody, nil
}

func (c *hapClient) postTLV(target string, wantState byte, entries []tlvEntry) (map[byte][]byte, error) {
	body, err := c.postPairing(target, entries)
	if err != nil {
		return nil, err
	}
	resp := decodeTLV(body)
	if err := tlvStateOK(resp, wantState); err != nil {
		return nil, err
	}
	return resp, nil
}

func (c *hapClient) postPairing(target string, entries []tlvEntry) ([]byte, error) {
	status, body, err := c.request("POST", target, contentTypeTLV, encodeTLV(entries))
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, fmt.Errorf("%s: HTTP status %d", target, status)
	}
	return body, nil
}

func (c *hapClient) pairVerify(pairing PairingData) error {
	curve := ecdh.X25519()
	ownPriv, err := curve.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	ownPub := ownPriv.PublicKey().Bytes()

	m2, err := c.postTLV("/pair-verify", 2, []tlvEntry{
		{tlvState, []byte{1}},
		{tlvPublicKey, ownPub},
	})
	if err != nil {
		return fmt.Errorf("pair-verify M2: %w", err)
	}
	accessoryPubBytes := m2[tlvPublicKey]
	accessoryPub, err := curve.NewPublicKey(accessoryPubBytes)
	if err != nil {
		return fmt.Errorf("pair-verify M2: %w", err)
	}
	shared, err := ownPriv.ECDH(accessoryPub)
	if err != nil {
		return err
	}
	aead, err := newAEAD(shared, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info")
	if err != nil {
		return err
	}
	decrypted, err := aead.Open(nil, labelNonce("PV-Msg02"), m2[tlvEncryptedData], nil)
	if err != nil {
		return fmt.Errorf("decrypt pair-verify M2: %w", err)
	}
	sub := decodeTLV(decrypted)
	accessoryID := string(sub[tlvIdentifier])
	if accessoryID != pairing.AccessoryPairingID {
		return fmt.Errorf("unexpected accessory pairing id %q", accessoryID)
	}
	accessoryLTPK, err := decodeKey("AccessoryLTPK", pairing.AccessoryLTPK, ed25519.PublicKeySize)
	if err != nil {
		return err
	}
	if !ed25519.Verify(accessoryLTPK, concat(accessoryPubBytes, []byte(accessoryID), ownPub), sub[tlvSignature]) {
		return errors.New("invalid accessory pair-verify signature")
	}

	seed, err := decodeKey("iOSDeviceLTSK", pairing.IOSDeviceLTSK, ed25519.SeedSize)
	if err != nil {
		return err
	}
	signature := ed25519.Sign(ed25519.NewKeyFromSeed(seed), concat(ownPub, []byte(pairing.IOSPairingID), accessoryPubBytes))
	proof := encodeTLV([]tlvEntry{
		{tlvIdentifier, []byte(pairing.IOSPairingID)},
		{tlvSignature, signature},
	})
	if _, err := c.postTLV("/pair-verify", 4, []tlvEntry{
		{tlvState, []byte{3}},
		{tlvEncryptedData, aead.Seal(nil, labelNonce("PV-Msg03"), proof, nil)},
	}); err != nil {
		return fmt.Errorf("pair-verify M4: %w", err)
	}

	writeAEAD, err := newAEAD(shared, "Control-Salt", "Control-Write-Encryption-Key")
	if err != nil {
		return err
	}
	readAEAD, err := newAEAD(shared, "Control-Salt", "Control-Read-Encryption-Key")
	if err != nil {
		return err
	}
	c.w = &frameWriter{dst: c.conn, aead: writeAEAD}
	c.r = bufio.NewReader(&frameReader{src: c.r, aead: readAEAD})
	return nil
}

type frameWriter struct {
	dst   io.Writer
	aead  cipher.AEAD
	count uint64
}

func (f *frameWriter) Write(plain []byte) (int, error) {
	var out bytes.Buffer
	for rest := plain; len(rest) > 0; {
		chunk := rest[:min(len(rest), maxFrameSize)]
		rest = rest[len(chunk):]
		length := binary.LittleEndian.AppendUint16(nil, uint16(len(chunk)))
		out.Write(length)
		out.Write(f.aead.Seal(nil, counterNonce(f.count), chunk, length))
		f.count++
	}
	if _, err := f.dst.Write(out.Bytes()); err != nil {
		return 0, err
	}
	return len(plain), nil
}

type frameReader struct {
	src     io.Reader
	aead    cipher.AEAD
	count   uint64
	pending []byte
}

func (f *frameReader) Read(p []byte) (int, error) {
	for len(f.pending) == 0 {
		var length [2]byte
		if _, err := io.ReadFull(f.src, length[:]); err != nil {
			return 0, err
		}
		block := make([]byte, int(binary.LittleEndian.Uint16(length[:]))+f.aead.Overhead())
		if _, err := io.ReadFull(f.src, block); err != nil {
			return 0, err
		}
		chunk, err := f.aead.Open(nil, counterNonce(f.count), block, length[:])
		if err != nil {
			return 0, fmt.Errorf("decrypt frame: %w", err)
		}
		f.count++
		f.pending = chunk
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	return n, nil
}

func deriveKey(secret []byte, salt, info string) ([]byte, error) {
	return hkdf.Key(sha512.New, secret, []byte(salt), info, chacha20poly1305.KeySize)
}

func newAEAD(secret []byte, salt, info string) (cipher.AEAD, error) {
	key, err := deriveKey(secret, salt, info)
	if err != nil {
		return nil, err
	}
	return chacha20poly1305.New(key)
}

func labelNonce(label string) []byte {
	return append([]byte{0, 0, 0, 0}, label...)
}

func counterNonce(counter uint64) []byte {
	return binary.LittleEndian.AppendUint64([]byte{0, 0, 0, 0}, counter)
}

func decodeKey(field, value string, size int) ([]byte, error) {
	key, err := hex.DecodeString(value)
	if err != nil || len(key) != size {
		return nil, fmt.Errorf("pairing file field %s is not a %d-byte hex key", field, size)
	}
	return key, nil
}

func concat(parts ...[]byte) []byte {
	return bytes.Join(parts, nil)
}
