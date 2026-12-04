package main

import "fmt"

const (
	tlvMethod        = 0
	tlvIdentifier    = 1
	tlvSalt          = 2
	tlvPublicKey     = 3
	tlvProof         = 4
	tlvEncryptedData = 5
	tlvState         = 6
	tlvError         = 7
	tlvSignature     = 10
	tlvPermissions   = 11
	tlvSeparator     = 255

	contentTypeTLV = "application/pairing+tlv8"
)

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
			n := min(len(value), 255)
			out = append(out, e.typ, byte(n))
			out = append(out, value[:n]...)
			value = value[n:]
		}
	}
	return out
}

// Values longer than 255 bytes arrive as repeated fragments of one type, so
// they are concatenated.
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
		return tlvErrorFor(errValue[0])
	}
	if state := resp[tlvState]; len(state) != 1 || state[0] != want {
		return fmt.Errorf("unexpected HAP state %x, want %x", state, want)
	}
	return nil
}

func tlvErrorFor(code byte) error {
	reason := map[byte]string{
		1: "unknown error",
		2: "authentication failed (wrong setup code or unknown pairing)",
		3: "too many attempts, wait before retrying",
		4: "the gateway cannot accept more pairings",
		5: "maximum authentication attempts reached",
		6: "pairing unavailable (the gateway is already paired)",
		7: "the gateway is busy with another pairing",
	}[code]
	if reason == "" {
		reason = "unrecognized error"
	}
	return fmt.Errorf("HAP TLV error %d: %s", code, reason)
}
