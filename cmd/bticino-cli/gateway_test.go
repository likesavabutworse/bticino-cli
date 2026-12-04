package main

import (
	"bufio"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"testing"
)

const (
	fakeAccessoryID = "AA:BB:CC:DD:EE:FF"
	fakeSetupCode   = "111-22-333"
)

// fakeGateway implements the accessory side of HAP far enough to exercise
// pairing, sessions and characteristic writes without real hardware.
type fakeGateway struct {
	t           *testing.T
	listener    net.Listener
	publicKey   ed25519.PublicKey
	privateKey  ed25519.PrivateKey
	accessories []byte

	mu          sync.Mutex
	controllers map[string]ed25519.PublicKey
	writes      []string
	writeStatus int
}

func newFakeGateway(t *testing.T) *fakeGateway {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	accessories, err := os.ReadFile("testdata/accessories.json")
	if err != nil {
		t.Fatal(err)
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	g := &fakeGateway{
		t: t, listener: listener, publicKey: pub, privateKey: priv,
		accessories: accessories, controllers: map[string]ed25519.PublicKey{},
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go g.serve(conn)
		}
	}()
	return g
}

func (g *fakeGateway) address() (string, string) {
	host, port, err := net.SplitHostPort(g.listener.Addr().String())
	if err != nil {
		g.t.Fatal(err)
	}
	return host, port
}

type fakeSession struct {
	setup    *fakeSRP
	verify   func(map[byte][]byte) bool
	shared   []byte
	verified bool
	secure   bool
}

func (g *fakeGateway) serve(conn net.Conn) {
	defer conn.Close()
	var r = bufio.NewReader(conn)
	var w io.Writer = conn
	session := &fakeSession{}
	for {
		req, err := http.ReadRequest(r)
		if err != nil {
			return
		}
		body, err := io.ReadAll(req.Body)
		if err != nil {
			return
		}
		status, response := g.handle(session, req.Method+" "+req.URL.Path, body)
		reason := http.StatusText(status)
		if _, err := fmt.Fprintf(w, "HTTP/1.1 %d %s\r\nContent-Length: %d\r\n\r\n%s", status, reason, len(response), response); err != nil {
			return
		}
		if session.verified && !session.secure {
			readAEAD, _ := newAEAD(session.shared, "Control-Salt", "Control-Write-Encryption-Key")
			writeAEAD, _ := newAEAD(session.shared, "Control-Salt", "Control-Read-Encryption-Key")
			r = bufio.NewReader(&frameReader{src: r, aead: readAEAD})
			w = &frameWriter{dst: conn, aead: writeAEAD}
			session.secure = true
		}
	}
}

func (g *fakeGateway) handle(s *fakeSession, route string, body []byte) (int, []byte) {
	g.mu.Lock()
	defer g.mu.Unlock()
	switch route {
	case "POST /pair-setup":
		return 200, g.pairSetup(s, decodeTLV(body))
	case "POST /pair-verify":
		return 200, g.pairVerify(s, decodeTLV(body))
	}
	if !s.secure {
		return 470, nil
	}
	switch route {
	case "GET /accessories":
		return 200, g.accessories
	case "PUT /characteristics":
		g.writes = append(g.writes, string(body))
		if g.writeStatus != 0 {
			return 207, []byte(fmt.Sprintf(`{"characteristics":[{"aid":1,"iid":1,"status":%d}]}`, g.writeStatus))
		}
		return 204, nil
	case "POST /pairings":
		return 200, g.pairings(decodeTLV(body))
	}
	return 404, nil
}

func failure(state, code byte) []byte {
	return encodeTLV([]tlvEntry{{tlvState, []byte{state}}, {tlvError, []byte{code}}})
}

type fakeSRP struct {
	salt, b, public, verifier []byte
	sessionKey                []byte
}

func newFakeSRP(password string, salt, b []byte) *fakeSRP {
	x := hashInt(salt, hashBytes([]byte(srpUsername+":"+password)))
	v := new(big.Int).Exp(srpG, x, srpN)
	k := hashInt(srpN.Bytes(), padLeft(srpG.Bytes(), srpKeyLength))
	B := new(big.Int).Mul(k, v)
	B.Add(B, new(big.Int).Exp(srpG, new(big.Int).SetBytes(b), srpN)).Mod(B, srpN)
	return &fakeSRP{salt: salt, b: b, public: padLeft(B.Bytes(), srpKeyLength), verifier: v.Bytes()}
}

func (s *fakeSRP) check(clientPublic, clientProof []byte) ([]byte, bool) {
	u := hashInt(clientPublic, s.public)
	base := new(big.Int).Exp(new(big.Int).SetBytes(s.verifier), u, srpN)
	base.Mul(base, new(big.Int).SetBytes(clientPublic)).Mod(base, srpN)
	shared := new(big.Int).Exp(base, new(big.Int).SetBytes(s.b), srpN)
	s.sessionKey = hashBytes(padLeft(shared.Bytes(), srpKeyLength))
	group := hashBytes(srpN.Bytes())
	for i, v := range hashBytes(srpG.Bytes()) {
		group[i] ^= v
	}
	want := hashBytes(group, hashBytes([]byte(srpUsername)), s.salt, clientPublic, s.public, s.sessionKey)
	if string(want) != string(clientProof) {
		return nil, false
	}
	return hashBytes(clientPublic, clientProof, s.sessionKey), true
}

func (g *fakeGateway) pairSetup(s *fakeSession, req map[byte][]byte) []byte {
	state := req[tlvState][0]
	switch state {
	case 1:
		if len(g.controllers) > 0 {
			return failure(2, 6)
		}
		random := make([]byte, 48)
		_, _ = rand.Read(random)
		s.setup = newFakeSRP(fakeSetupCode, random[:16], random[16:])
		return encodeTLV([]tlvEntry{{tlvState, []byte{2}}, {tlvSalt, s.setup.salt}, {tlvPublicKey, s.setup.public}})
	case 3:
		proof, ok := s.setup.check(req[tlvPublicKey], req[tlvProof])
		if !ok {
			return failure(4, 2)
		}
		return encodeTLV([]tlvEntry{{tlvState, []byte{4}}, {tlvProof, proof}})
	}
	aead, _ := newAEAD(s.setup.sessionKey, "Pair-Setup-Encrypt-Salt", "Pair-Setup-Encrypt-Info")
	plain, err := aead.Open(nil, labelNonce("PS-Msg05"), req[tlvEncryptedData], nil)
	if err != nil {
		return failure(6, 2)
	}
	controller := decodeTLV(plain)
	id, key := controller[tlvIdentifier], controller[tlvPublicKey]
	controllerX, _ := deriveKey(s.setup.sessionKey, "Pair-Setup-Controller-Sign-Salt", "Pair-Setup-Controller-Sign-Info")
	if !ed25519.Verify(key, concat(controllerX, id, key), controller[tlvSignature]) {
		return failure(6, 2)
	}
	g.controllers[string(id)] = key
	accessoryX, _ := deriveKey(s.setup.sessionKey, "Pair-Setup-Accessory-Sign-Salt", "Pair-Setup-Accessory-Sign-Info")
	reply := encodeTLV([]tlvEntry{
		{tlvIdentifier, []byte(fakeAccessoryID)},
		{tlvPublicKey, g.publicKey},
		{tlvSignature, ed25519.Sign(g.privateKey, concat(accessoryX, []byte(fakeAccessoryID), g.publicKey))},
	})
	return encodeTLV([]tlvEntry{{tlvState, []byte{6}}, {tlvEncryptedData, aead.Seal(nil, labelNonce("PS-Msg06"), reply, nil)}})
}

func (g *fakeGateway) pairVerify(s *fakeSession, req map[byte][]byte) []byte {
	if req[tlvState][0] == 3 {
		if !s.verify(req) {
			return failure(4, 2)
		}
		s.verified = true
		return encodeTLV([]tlvEntry{{tlvState, []byte{4}}})
	}
	priv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	own := priv.PublicKey().Bytes()
	peerBytes := req[tlvPublicKey]
	peer, err := ecdh.X25519().NewPublicKey(peerBytes)
	if err != nil {
		return failure(2, 1)
	}
	s.shared, _ = priv.ECDH(peer)
	aead, _ := newAEAD(s.shared, "Pair-Verify-Encrypt-Salt", "Pair-Verify-Encrypt-Info")
	proof := encodeTLV([]tlvEntry{
		{tlvIdentifier, []byte(fakeAccessoryID)},
		{tlvSignature, ed25519.Sign(g.privateKey, concat(own, []byte(fakeAccessoryID), peerBytes))},
	})
	s.verify = func(m3 map[byte][]byte) bool {
		plain, err := aead.Open(nil, labelNonce("PV-Msg03"), m3[tlvEncryptedData], nil)
		if err != nil {
			return false
		}
		sub := decodeTLV(plain)
		key, ok := g.controllers[string(sub[tlvIdentifier])]
		return ok && ed25519.Verify(key, concat(peerBytes, sub[tlvIdentifier], own), sub[tlvSignature])
	}
	return encodeTLV([]tlvEntry{
		{tlvState, []byte{2}},
		{tlvPublicKey, own},
		{tlvEncryptedData, aead.Seal(nil, labelNonce("PV-Msg02"), proof, nil)},
	})
}

func (g *fakeGateway) pairings(req map[byte][]byte) []byte {
	switch req[tlvMethod][0] {
	case methodAddPairing:
		g.controllers[string(req[tlvIdentifier])] = req[tlvPublicKey]
	case methodRemovePairing:
		delete(g.controllers, string(req[tlvIdentifier]))
	case methodListPairings:
		entries := []tlvEntry{{tlvState, []byte{2}}}
		for id, key := range g.controllers {
			if len(entries) > 1 {
				entries = append(entries, tlvEntry{typ: tlvSeparator})
			}
			entries = append(entries,
				tlvEntry{tlvIdentifier, []byte(id)},
				tlvEntry{tlvPublicKey, key},
				tlvEntry{tlvPermissions, []byte{permAdmin}})
		}
		return encodeTLV(entries)
	}
	return encodeTLV([]tlvEntry{{tlvState, []byte{2}}})
}

func (g *fakeGateway) snapshot() ([]string, int) {
	g.mu.Lock()
	defer g.mu.Unlock()
	return append([]string(nil), g.writes...), len(g.controllers)
}

func runCLI(t *testing.T, stdin string, args ...string) (string, error) {
	t.Helper()
	var out strings.Builder
	err := run(args, strings.NewReader(stdin), &out)
	return out.String(), err
}

func mustRun(t *testing.T, stdin string, args ...string) string {
	t.Helper()
	out, err := runCLI(t, stdin, args...)
	if err != nil {
		t.Fatalf("%v: %v\n%s", args, err, out)
	}
	return out
}

func TestEndToEnd(t *testing.T) {
	g := newFakeGateway(t)
	host, port := g.address()
	t.Chdir(t.TempDir())
	// Keep the test away from the real user config.
	t.Setenv("HOME", t.TempDir())
	t.Setenv(configEnv, "")
	t.Setenv(pairingEnv, "")
	pairingPath, err := resolvePairingPath("")
	if err != nil {
		t.Fatal(err)
	}

	if _, err := runCLI(t, "999-99-999\n", "pair", "--host", host, "--port", port); err == nil {
		t.Fatal("pairing with a wrong setup code succeeded")
	}
	if _, err := os.Stat(pairingPath); !os.IsNotExist(err) {
		t.Fatalf("failed pairing left a file behind: %v", err)
	}

	mustRun(t, "11122333\n", "pair", "--host", host, "--port", port)
	info, err := os.Stat(pairingPath)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("pairing file mode: %v %v", info, err)
	}
	pairing, err := loadPairingFile(pairingPath, defaultAlias)
	if err != nil {
		t.Fatal(err)
	}
	if got := strconv.Itoa(pairing.AccessoryPort); got != port || pairing.AccessoryLTPK != hex.EncodeToString(g.publicKey) {
		t.Fatalf("unexpected pairing: port %s", got)
	}
	if _, err := runCLI(t, "111-22-333\n", "pair", "--host", host, "--port", port); err == nil || !strings.Contains(err.Error(), "refusing to overwrite") {
		t.Fatalf("expected overwrite refusal, got %v", err)
	}
	if _, err := runCLI(t, "111-22-333\n", "pair", "--host", host, "--port", port, "--pairing-file", "other.json"); err == nil || !strings.Contains(err.Error(), "already paired") {
		t.Fatalf("expected already-paired error, got %v", err)
	}

	mustRun(t, "", "sync")
	list := mustRun(t, "", "list")
	for _, want := range []string{"switch_8", "on", "rolling_shutter_switch_3", "current 44%, target 44%"} {
		if !strings.Contains(list, want) {
			t.Fatalf("list is missing %q:\n%s", want, list)
		}
	}

	mustRun(t, "", "light", "switch_8", "off")
	mustRun(t, "", "blind", "rolling_shutter_switch_3", "30", "--alias", defaultAlias)
	writes, _ := g.snapshot()
	want := []string{
		`{"characteristics":[{"aid":14,"iid":10,"value":false}]}`,
		`{"characteristics":[{"aid":24,"iid":10,"value":30}]}`,
	}
	if fmt.Sprint(writes) != fmt.Sprint(want) {
		t.Fatalf("writes = %v, want %v", writes, want)
	}
	for _, args := range [][]string{
		{"light", "rolling_shutter_switch_3", "on"},
		{"light", "nope", "on"},
		{"light", "switch_8", "dim"},
		{"blind", "rolling_shutter_switch_3", "101"},
	} {
		if _, err := runCLI(t, "", args...); err == nil {
			t.Fatalf("%v succeeded", args)
		}
	}

	mustRun(t, "", "pairings", "add", "--out", "second.json")
	records := mustRun(t, "", "pairings", "list", "--pairing-file", "second.json")
	if strings.Count(records, "\n") != 2 || strings.Count(records, " current ") != 1 {
		t.Fatalf("unexpected pairings:\n%s", records)
	}
	second, err := loadPairingFile("second.json", defaultAlias)
	if err != nil {
		t.Fatal(err)
	}
	mustRun(t, "", "pairings", "remove", "--controller-id", second.IOSPairingID)

	if _, err := runCLI(t, "no\n", "unpair"); err == nil {
		t.Fatal("unpair ran without confirmation")
	}
	mustRun(t, "unpair\n", "unpair")
	if _, count := g.snapshot(); count != 0 {
		t.Fatalf("%d pairings left", count)
	}
}

func TestRejectedWrite(t *testing.T) {
	for _, tc := range []struct {
		status int
		body   string
		ok     bool
	}{
		{204, "", true},
		{207, `{"characteristics":[{"status":-70402}]}`, false},
		{400, `{"status":-70410}`, false},
		{500, "oops", false},
	} {
		if err := writeResult(tc.status, []byte(tc.body)); (err == nil) != tc.ok {
			t.Errorf("writeResult(%d, %q) = %v", tc.status, tc.body, err)
		}
	}
}

func TestParseShortTypesAndNumericBool(t *testing.T) {
	body, err := json.Marshal(map[string]any{"accessories": []any{map[string]any{
		"aid": 2,
		"services": []any{map[string]any{"type": "43", "characteristics": []any{
			map[string]any{"type": "25", "iid": 10, "perms": []string{"pr", "pw"}, "value": 1},
		}}},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	devices, err := parseDevices(body)
	if err != nil {
		t.Fatal(err)
	}
	if len(devices) != 1 || devices[0].Kind != kindLight || devices[0].On == nil || !*devices[0].On {
		t.Fatalf("unexpected devices: %+v", devices)
	}
}
