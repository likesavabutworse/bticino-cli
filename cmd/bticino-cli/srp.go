package main

import (
	"crypto/sha512"
	"crypto/subtle"
	"errors"
	"math/big"
	"strings"
)

// SRP-6a as HAP uses it: the RFC 5054 3072-bit group with SHA-512.

const (
	srpUsername  = "Pair-Setup"
	srpKeyLength = 384
	srpSaltSize  = 16
)

var (
	srpN, _ = new(big.Int).SetString(strings.Join([]string{
		"FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74",
		"020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437",
		"4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED",
		"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF05",
		"98DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB",
		"9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B",
		"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF695581718",
		"3995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33",
		"A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7",
		"ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864",
		"D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E2",
		"08E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF",
	}, ""), 16)
	srpG = big.NewInt(5)
)

type srpSession struct {
	sessionKey  []byte
	publicKey   []byte
	clientProof []byte
}

// newSRPClient computes the client side from the accessory's salt and public
// key B, using the private exponent a.
func newSRPClient(password string, salt, serverPublic, a []byte) (*srpSession, error) {
	B := new(big.Int).SetBytes(serverPublic)
	if len(serverPublic) > srpKeyLength || new(big.Int).Mod(B, srpN).Sign() == 0 {
		return nil, errors.New("invalid SRP public key from accessory")
	}
	salt = padLeft(salt, srpSaltSize)
	serverPublic = padLeft(serverPublic, srpKeyLength)

	secret := new(big.Int).SetBytes(a)
	publicKey := padLeft(new(big.Int).Exp(srpG, secret, srpN).Bytes(), srpKeyLength)

	k := hashInt(srpN.Bytes(), padLeft(srpG.Bytes(), srpKeyLength))
	u := hashInt(publicKey, serverPublic)
	x := hashInt(salt, hashBytes([]byte(srpUsername+":"+password)))

	base := new(big.Int).Exp(srpG, x, srpN)
	base.Mul(base, k).Sub(B, base).Mod(base, srpN)
	exponent := new(big.Int).Mul(u, x)
	exponent.Add(exponent, secret)
	shared := new(big.Int).Exp(base, exponent, srpN)
	sessionKey := hashBytes(padLeft(shared.Bytes(), srpKeyLength))

	group := hashBytes(srpN.Bytes())
	subtle.XORBytes(group, group, hashBytes(srpG.Bytes()))
	proof := hashBytes(group, hashBytes([]byte(srpUsername)), salt, publicKey, serverPublic, sessionKey)

	return &srpSession{sessionKey: sessionKey, publicKey: publicKey, clientProof: proof}, nil
}

func (s *srpSession) verifyServerProof(proof []byte) bool {
	want := hashBytes(s.publicKey, s.clientProof, s.sessionKey)
	return subtle.ConstantTimeCompare(want, proof) == 1
}

func hashBytes(parts ...[]byte) []byte {
	sum := sha512.Sum512(concat(parts...))
	return sum[:]
}

func hashInt(parts ...[]byte) *big.Int {
	return new(big.Int).SetBytes(hashBytes(parts...))
}

func padLeft(b []byte, size int) []byte {
	if len(b) >= size {
		return b
	}
	out := make([]byte, size)
	copy(out[size-len(b):], b)
	return out
}
