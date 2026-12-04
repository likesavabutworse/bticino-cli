package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

// "Pair-Setup with auth" is the method the gateway was first paired with. Its
// extra Apple certificate in M4 is not needed by a controller.
const methodPairSetupWithAuth = 1

// pairSetup performs first-time pairing with an unpaired accessory.
func pairSetup(host string, port int, setupCode string) (PairingData, error) {
	client, err := connectHAP(host, port)
	if err != nil {
		return PairingData{}, err
	}
	defer client.Close()

	m2, err := client.postTLV("/pair-setup", 2, []tlvEntry{
		{tlvState, []byte{1}},
		{tlvMethod, []byte{methodPairSetupWithAuth}},
	})
	if err != nil {
		return PairingData{}, fmt.Errorf("pair-setup M2: %w", err)
	}
	if len(m2[tlvSalt]) == 0 || len(m2[tlvPublicKey]) == 0 {
		return PairingData{}, errors.New("pair-setup M2 missing salt or public key")
	}
	a := make([]byte, 32)
	if _, err := rand.Read(a); err != nil {
		return PairingData{}, err
	}
	srp, err := newSRPClient(setupCode, m2[tlvSalt], m2[tlvPublicKey], a)
	if err != nil {
		return PairingData{}, err
	}

	m4, err := client.postTLV("/pair-setup", 4, []tlvEntry{
		{tlvState, []byte{3}},
		{tlvPublicKey, srp.publicKey},
		{tlvProof, srp.clientProof},
	})
	if err != nil {
		return PairingData{}, fmt.Errorf("pair-setup M4: %w", err)
	}
	if !srp.verifyServerProof(m4[tlvProof]) {
		return PairingData{}, errors.New("pair-setup M4: accessory failed to prove it knows the setup code")
	}

	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return PairingData{}, err
	}
	controllerID, err := randomUUID()
	if err != nil {
		return PairingData{}, err
	}
	aead, err := newAEAD(srp.sessionKey, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info")
	if err != nil {
		return PairingData{}, err
	}
	controllerX, err := deriveKey(srp.sessionKey, "Pair-Setup-Controller-Sign-Salt", "Pair-Setup-Controller-Sign-Info")
	if err != nil {
		return PairingData{}, err
	}
	exchange := encodeTLV([]tlvEntry{
		{tlvIdentifier, []byte(controllerID)},
		{tlvPublicKey, publicKey},
		{tlvSignature, ed25519.Sign(privateKey, concat(controllerX, []byte(controllerID), publicKey))},
	})
	m6, err := client.postTLV("/pair-setup", 6, []tlvEntry{
		{tlvState, []byte{5}},
		{tlvEncryptedData, aead.Seal(nil, labelNonce("PS-Msg05"), exchange, nil)},
	})
	if err != nil {
		return PairingData{}, fmt.Errorf("pair-setup M6: %w", err)
	}
	decrypted, err := aead.Open(nil, labelNonce("PS-Msg06"), m6[tlvEncryptedData], nil)
	if err != nil {
		return PairingData{}, fmt.Errorf("decrypt pair-setup M6: %w", err)
	}
	accessory := decodeTLV(decrypted)
	accessoryID, accessoryLTPK := accessory[tlvIdentifier], accessory[tlvPublicKey]
	accessoryX, err := deriveKey(srp.sessionKey, "Pair-Setup-Accessory-Sign-Salt", "Pair-Setup-Accessory-Sign-Info")
	if err != nil {
		return PairingData{}, err
	}
	if len(accessoryID) == 0 || len(accessoryLTPK) != ed25519.PublicKeySize ||
		!ed25519.Verify(accessoryLTPK, concat(accessoryX, accessoryID, accessoryLTPK), accessory[tlvSignature]) {
		return PairingData{}, errors.New("pair-setup M6: invalid accessory identity or signature")
	}

	return PairingData{
		AccessoryPairingID: string(accessoryID),
		AccessoryLTPK:      hex.EncodeToString(accessoryLTPK),
		IOSPairingID:       controllerID,
		IOSDeviceLTSK:      hex.EncodeToString(privateKey.Seed()),
		IOSDeviceLTPK:      hex.EncodeToString(publicKey),
		AccessoryIP:        host,
		AccessoryIPs:       []string{host},
		AccessoryPort:      port,
		Connection:         "IP",
	}, nil
}

// normalizeSetupCode accepts the code with or without separators and returns
// the XXX-XX-XXX form that SRP hashes.
func normalizeSetupCode(input string) (string, error) {
	digits := strings.NewReplacer("-", "", " ", "").Replace(strings.TrimSpace(input))
	if len(digits) != 8 || strings.Trim(digits, "0123456789") != "" {
		return "", errors.New("setup code must be 8 digits (XXX-XX-XXX)")
	}
	return digits[:3] + "-" + digits[3:5] + "-" + digits[5:], nil
}
