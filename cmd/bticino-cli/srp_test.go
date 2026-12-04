package main

import (
	"crypto/sha256"
	"encoding/hex"
	"testing"
)

func sequence(start, n int) []byte {
	out := make([]byte, n)
	for i := range out {
		out[i] = byte(start + i)
	}
	return out
}

// Expected values come from aiohomekit 4.0.1, the library that first paired
// with the gateway, run with the same fixed inputs.
func TestSRPMatchesReference(t *testing.T) {
	for _, tc := range []struct {
		salt              []byte
		a, b, m1, key, m2 string
	}{
		{
			salt: sequence(1, 16),
			a:    "ddd195afd2111ee5078705876f187f0d075ce3b9eb9095b6db28a0645413b2bf",
			b:    "8666d6a21347b12920dc6d1fb3107d2272334a5f6c92442c607450c5ed61a144",
			m1:   "77a4429eb51dd690bbbdac46695c6165566eee2a5102d69346b9ac275d5b6750c1e48a611e8460b2d5cece85386a66ef9614b8e386ffd3fe40e7a0ad197e9191",
			key:  "570e45d75aa1a7a5aa0a888244c4c670c71bc305669720fce8628b56fb5c80298f750d17842499f0e95bea1afabd2abb634aa65052a50ade0e1d59af318d74bb",
			m2:   "b51db5a6b4d24c4d0d0e8bb9eebe7ab8b3497d49871f2f52b2eac305bcb0e17be29c4a9e6a73ca4d30912b2cf4047d7c4f64b4e48995e311c7146bf09502ff0b",
		},
		{
			// A leading zero byte in the salt must survive.
			salt: sequence(0, 16),
			a:    "ddd195afd2111ee5078705876f187f0d075ce3b9eb9095b6db28a0645413b2bf",
			b:    "f44a1668677e25290eabbc433669d4f62114b0e085681d4df01ced24596df9df",
			m1:   "69e98bacd9e85b69145912cec18e1af2d08b1f4feb322cbc4d0195227c417d47cc9d8b11ffdc4fb56c054351980bb7def879af321133ed444b93aaf67056d785",
			key:  "80c19d7b6f33e46b0a0343700f3cf2b34c871afe44b8651aca5ff2356887db231f34cfba54e026825e4de694499b18ea6e8d9c5a5fe9635e0a58e6ef3426f028",
			m2:   "ca4d82ed6ee9734b67306a0eb38bd7eaa4faa61a80a701b3bcc97f626dbe48e2847d2e01344725e8842c33f4bd5731bc706d097763bb46b27ac4e597be586609",
		},
	} {
		server := newFakeSRP(fakeSetupCode, tc.salt, sequence(0x80, 16))
		client, err := newSRPClient(fakeSetupCode, tc.salt, server.public, sequence(0x40, 16))
		if err != nil {
			t.Fatal(err)
		}
		digest := func(b []byte) string {
			sum := sha256.Sum256(b)
			return hex.EncodeToString(sum[:])
		}
		for name, pair := range map[string][2]string{
			"A":  {digest(client.publicKey), tc.a},
			"B":  {digest(server.public), tc.b},
			"M1": {hex.EncodeToString(client.clientProof), tc.m1},
			"K":  {hex.EncodeToString(client.sessionKey), tc.key},
		} {
			if pair[0] != pair[1] {
				t.Errorf("%s = %s, want %s", name, pair[0], pair[1])
			}
		}
		m2, err := hex.DecodeString(tc.m2)
		if err != nil || !client.verifyServerProof(m2) {
			t.Errorf("reference M2 rejected: %v", err)
		}
	}
}

func TestSRPRejectsZeroPublicKey(t *testing.T) {
	for _, B := range [][]byte{make([]byte, srpKeyLength), srpN.Bytes()} {
		if _, err := newSRPClient(fakeSetupCode, sequence(1, 16), B, sequence(1, 32)); err == nil {
			t.Fatal("accepted a public key that is zero mod N")
		}
	}
}

func TestNormalizeSetupCode(t *testing.T) {
	for _, input := range []string{"111-22-333", "11122333", " 111 22 333 "} {
		if got, err := normalizeSetupCode(input); err != nil || got != "111-22-333" {
			t.Errorf("%q: %q %v", input, got, err)
		}
	}
	for _, input := range []string{"", "1234567", "abc-de-fgh", "123456789"} {
		if _, err := normalizeSetupCode(input); err == nil {
			t.Errorf("%q accepted", input)
		}
	}
}
