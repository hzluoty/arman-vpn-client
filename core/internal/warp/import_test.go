package warp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/pelletier/go-toml/v2"
)

// A MASQUE gateway public key, checked below against the first pin by
// marshaling it to DER SPKI and hashing that. It is a public key, not a
// private credential.
const testPeerPublicKeyPEM = `-----BEGIN PUBLIC KEY-----
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEIaU7MToJm9NKp8YfGxR6r+/h4mcG
7SxI8tsW8OR1A5tv/zCzVbCRRh2t87/kxnP6lAy0lkr7qYwu+ox+k3dr6w==
-----END PUBLIC KEY-----`

func testClientKey(t *testing.T) (*ecdsa.PrivateKey, string, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	p8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return key, base64.RawStdEncoding.EncodeToString(der), string(p8)
}

func TestMasquePinsMatchAetherSource(t *testing.T) {
	// Copied byte for byte from Aether arman-v2.4.0-1 src/consts.rs MASQUE_PINS.
	want := [3][32]byte{
		mustPin("eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555"),
		mustPin("2a38b69b256696c09a11fbf1474fe3902363633ab00dd9c297b2de649b72d72e"),
		mustPin("3fbb1d7452d32b3881eb4b5d48421445b6b9d8f5225959f033532d502637b040"),
	}
	if masquePins != want {
		t.Fatalf("MASQUE_PINS mismatch: got %x want %x", masquePins, want)
	}
}

func TestMasquePinsAreSHA256OfMarshaledSPKI(t *testing.T) {
	block, _ := pem.Decode([]byte(testPeerPublicKeyPEM))
	if block == nil {
		t.Fatal("public key fixture is not PEM")
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if got := sha256.Sum256(spki); got != masquePins[0] {
		t.Fatalf("pin format mismatch: sha256(SPKI)=%x, pin[0]=%x", got, masquePins[0])
	}

	generated, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKIXPublicKey(&generated.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	if len(der) != 91 {
		t.Fatalf("P-256 SPKI should be 91 bytes, got %d", len(der))
	}
	if sha256.Sum256(der) == masquePins[0] {
		t.Fatal("generated key unexpectedly matched a pin")
	}
}

func TestParseXrayMasqueOutbound(t *testing.T) {
	_, key64, keyPEM := testClientKey(t)
	xray := map[string]any{
		"outbounds": []any{map[string]any{
			"protocol": "masque",
			"settings": map[string]any{
				"address": "162.159.198.2",
				"port":    443,
			},
			"streamSettings": map[string]any{
				"network":  "masque",
				"security": "tls",
				"tlsSettings": map[string]any{
					"serverName": "chatgpt.com",
					"alpn":       []string{"h3"},
				},
				"masqueSettings": map[string]any{
					"warp": map[string]any{
						"privateKey": key64,
						"publicKey":  testPeerPublicKeyPEM,
						"address":    []string{"172.16.0.2/32", "2606:4700:110:8a36::2/128"},
					},
				},
			},
		}},
	}
	data, _ := json.Marshal(xray)
	id, err := ParseImported(data)
	if err != nil {
		t.Fatalf("parse Xray: %v", err)
	}
	if id.Endpoint != "162.159.198.2:443" || id.SNI != "chatgpt.com" ||
		id.Transport != "h3" || !id.TransportSet() ||
		id.IPv4.String() != "172.16.0.2" || id.IPv6.String() != "2606:4700:110:8a36::2" {
		t.Fatalf("unexpected Xray import: %+v", id)
	}
	if id.PrivateKey.Curve != elliptic.P256() {
		t.Fatal("imported key is not P-256")
	}

	// ALPN h2 is the explicit HTTP/2 choice; absence defaults to h3.
	tlsSettings := xray["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["tlsSettings"].(map[string]any)
	tlsSettings["alpn"] = []string{"h2"}
	data, _ = json.Marshal(xray)
	id, err = ParseImported(data)
	if err != nil || id.Transport != "" || !id.TransportSet() {
		t.Fatalf("h2 ALPN: id=%+v err=%v", id, err)
	}
	delete(tlsSettings, "alpn")
	data, _ = json.Marshal(xray)
	id, err = ParseImported(data)
	if err != nil || id.Transport != "h3" || !id.TransportSet() {
		t.Fatalf("default ALPN: id=%+v err=%v", id, err)
	}

	// Credentials may arrive as a PEM private key too.
	settings := xray["outbounds"].([]any)[0].(map[string]any)["streamSettings"].(map[string]any)["masqueSettings"].(map[string]any)["warp"].(map[string]any)
	settings["privateKey"] = keyPEM
	data, _ = json.Marshal(xray)
	if _, err := ParseImported(data); err != nil {
		t.Fatalf("PEM key: %v", err)
	}
}

func TestParseV2rayNLinkAndProfile(t *testing.T) {
	_, key64, keyPEM := testClientKey(t)
	profile := map[string]any{
		"ConfigType": 14,
		"Address":    "162.159.198.2",
		"Port":       443,
		"Sni":        "cloudflare.com",
		"Alpn":       "h2",
		"ProtoExtraObj": map[string]any{
			"WarpPrivateKey": key64,
			"WarpPublicKey":  testPeerPublicKeyPEM,
			"WarpAddress":    "172.16.0.2/32,2606:4700:110:8a36::2/128",
		},
	}
	raw, _ := json.Marshal(profile)
	link := "v2rayn://masque/" + base64.RawURLEncoding.EncodeToString(raw)
	id, err := ParseImported([]byte(link))
	if err != nil {
		t.Fatalf("parse v2rayN link: %v", err)
	}
	if id.Endpoint != "162.159.198.2:443" || id.SNI != "cloudflare.com" ||
		id.Transport != "" || !id.TransportSet() || id.IPv4.String() != "172.16.0.2" ||
		id.IPv6.String() != "2606:4700:110:8a36::2" {
		t.Fatalf("unexpected v2rayN import: %+v", id)
	}

	// The bare profile and the ProtoExtra JSON string are accepted too.
	delete(profile, "ProtoExtraObj")
	profile["ProtoExtra"] = string(mustJSON(t, map[string]any{
		"WarpPrivateKey": keyPEM,
		"WarpPublicKey":  testPeerPublicKeyPEM,
		"WarpAddress":    "172.16.0.2/32",
	}))
	if _, err := ParseImported(mustJSON(t, profile)); err != nil {
		t.Fatalf("bare v2rayN profile: %v", err)
	}
	profile["ConfigType"] = 3
	if _, err := ParseImported(mustJSON(t, profile)); err == nil {
		t.Fatal("non-MASQUE v2rayN profile was accepted")
	}
}

func TestParseUsqueConfig(t *testing.T) {
	_, _, keyPEM := testClientKey(t)
	block, _ := pem.Decode([]byte(testPeerPublicKeyPEM))
	cfg := map[string]any{
		"id":               "ignored",
		"private_key":      keyPEM,
		"endpoint_pub_key": base64.RawStdEncoding.EncodeToString(block.Bytes),
		"endpoint_v4":      "162.159.198.2",
		"ipv4":             "172.16.0.2",
		"ipv6":             "2606:4700:110:8a36::2",
	}
	id, err := ParseImported(mustJSON(t, cfg))
	if err != nil {
		t.Fatalf("parse usque config: %v", err)
	}
	if id.Endpoint != "162.159.198.2:443" || id.TransportSet() || id.SNI != "" ||
		id.IPv4.String() != "172.16.0.2" || id.IPv6.String() != "2606:4700:110:8a36::2" {
		t.Fatalf("unexpected usque import: %+v", id)
	}
	cfg["endpoint_v6"] = "[2606:4700:110:8a36::1]:443"
	delete(cfg, "endpoint_v4")
	id, err = ParseImported(mustJSON(t, cfg))
	if err != nil || id.Endpoint != "[2606:4700:110:8a36::1]:443" {
		t.Fatalf("IPv6 gateway: id=%+v err=%v", id, err)
	}
}

func TestImportRejectsUnsupportedOrUnsafeParts(t *testing.T) {
	_, key64, _ := testClientKey(t)
	base := func() map[string]any {
		return map[string]any{
			"protocol": "masque",
			"settings": map[string]any{"address": "162.159.198.2", "port": 443},
			"streamSettings": map[string]any{
				"network": "masque",
				"masqueSettings": map[string]any{
					"warp": map[string]any{
						"privateKey": key64,
						"publicKey":  testPeerPublicKeyPEM,
						"address":    []string{"172.16.0.2/32"},
					},
				},
			},
		}
	}
	bad := []func(map[string]any){
		func(o map[string]any) { o["settings"].(map[string]any)["address"] = "gateway.example.com" },
		func(o map[string]any) { o["streamSettings"].(map[string]any)["network"] = "ws" },
		func(o map[string]any) { o["streamSettings"].(map[string]any)["security"] = "none" },
		func(o map[string]any) {
			o["streamSettings"].(map[string]any)["tlsSettings"] = map[string]any{"allowInsecure": true}
		},
		func(o map[string]any) {
			o["streamSettings"].(map[string]any)["tlsSettings"] = map[string]any{"alpn": []string{"h2", "spdy/3"}}
		},
		func(o map[string]any) {
			o["streamSettings"].(map[string]any)["masqueSettings"].(map[string]any)["headers"] = map[string]any{"X-Test": "secret"}
		},
		func(o map[string]any) {
			w := o["streamSettings"].(map[string]any)["masqueSettings"].(map[string]any)["warp"].(map[string]any)
			w["publicKey"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=="
		},
		func(o map[string]any) {
			o["streamSettings"].(map[string]any)["masqueSettings"].(map[string]any)["warp"].(map[string]any)["address"] = []string{"2606:4700::2/128"}
		},
	}
	for n, mutate := range bad {
		obj := base()
		mutate(obj)
		if _, err := ParseImported(mustJSON(t, obj)); err == nil {
			t.Fatalf("bad case %d was accepted", n)
		}
	}
	tooBig := bytes.Repeat([]byte(" "), maxImportBytes+1)
	if _, err := ParseImported(tooBig); err != ErrImportTooLarge {
		t.Fatalf("oversized input: %v", err)
	}
	if _, err := ParseImported([]byte("http://example.com")); err == nil {
		t.Fatal("http link was accepted")
	}
}

func TestImportedIdentityFilePersistenceAndRenewal(t *testing.T) {
	key, _, _ := testClientKey(t)
	id := &ImportedIdentity{
		PrivateKey: key,
		IPv4:       netip.MustParseAddr("172.16.0.2"),
		IPv6:       netip.MustParseAddr("2606:4700:110:8a36::2"),
	}
	dir := t.TempDir()
	if err := WriteImportedIdentity(dir, id); err != nil {
		t.Fatal(err)
	}
	if !HasImportedIdentity(dir) || !HasIdentity(dir) {
		t.Fatal("imported identity is not recognized")
	}
	path := ImportedIdentityPath(dir)
	first, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var stored persistedIdentity
	if err := toml.Unmarshal(first, &stored); err != nil {
		t.Fatal(err)
	}
	if stored.IPv4 != "172.16.0.2" || stored.IPv6 != "2606:4700:110:8a36::2" ||
		stored.CertPEM == "" || stored.KeyPEM == "" {
		t.Fatalf("unexpected stored identity: %+v", stored)
	}
	oldKeyPEM := stored.KeyPEM
	oldCertPEM := stored.CertPEM
	if err := EnsureImportedIdentity(dir); err != nil {
		t.Fatal(err)
	}
	after, _ := os.ReadFile(path)
	var unchanged persistedIdentity
	if err := toml.Unmarshal(after, &unchanged); err != nil {
		t.Fatal(err)
	}
	if unchanged.CertPEM != oldCertPEM || unchanged.KeyPEM != oldKeyPEM {
		t.Fatal("a fresh imported certificate was changed")
	}

	// Near expiry, the certificate is renewed with the same private key.
	stored.CertIssuedAt = time.Now().Add(-masqueCertLifetime + time.Hour).Unix()
	edited, _ := toml.Marshal(stored)
	if err := os.WriteFile(path, edited, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureImportedIdentity(dir); err != nil {
		t.Fatalf("renew: %v", err)
	}
	renewed, _ := os.ReadFile(path)
	var got persistedIdentity
	if err := toml.Unmarshal(renewed, &got); err != nil {
		t.Fatal(err)
	}
	if got.KeyPEM != oldKeyPEM {
		t.Fatal("renewal replaced the imported private key")
	}
	if got.CertPEM == oldCertPEM || got.CertIssuedAt <= stored.CertIssuedAt {
		t.Fatal("renewal did not replace the certificate")
	}
	if err := EnsureImportedIdentity(t.TempDir()); err != nil {
		t.Fatalf("missing file: %v", err)
	}

	// A damaged file is an error, not a silent fresh registration.
	if err := os.WriteFile(path, []byte("not toml"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := EnsureImportedIdentity(dir); err == nil || strings.Contains(err.Error(), "not toml") {
		t.Fatalf("damaged identity: %v", err)
	}
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	data, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return data
}

func TestImportedIdentityPath(t *testing.T) {
	if got := ImportedIdentityPath("warp"); got != filepath.Join("warp", "aether-imported.toml") {
		t.Fatalf("unexpected identity path: %s", got)
	}
}

func TestParseV2rayNRealExportShape(t *testing.T) {
	_, key64, _ := testClientKey(t)
	peer, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	peerDER, err := x509.MarshalPKIXPublicKey(&peer.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	profile := map[string]any{
		"IndexId":        "EJxGNA",
		"ConfigType":     14,
		"CoreType":       2,
		"ConfigVersion":  4,
		"DisplayLog":     true,
		"Remarks":        "MASQUE",
		"Address":        "162.159.197.2",
		"Port":           443,
		"Network":        "raw",
		"StreamSecurity": "tls",
		"AllowInsecure":  "false",
		"Sni":            "cloudflareaccess.com",
		"Alpn":           "h3",
		"Fingerprint":    "chrome",
		"MuxEnabled":     false,
		"AlterId":        0,
		"ProtoExtraObj": map[string]any{
			"VmessSecurity":   "auto",
			"VlessEncryption": "none",
			"WgMtu":           1280,
			"MasqueHeaders":   "Cf-Connect-Proto: cf-connect-ip\nPq-Enabled: false",
			"WarpPublicKey":   base64.StdEncoding.EncodeToString(peerDER),
			"WarpPrivateKey":  key64,
			"WarpAddress":     "100.96.0.59/32,2606:4700:cf1:1000::21/128",
		},
		"TransportExtraObj": map[string]any{
			"RawHeaderType": "none",
		},
	}
	link := "v2rayn://masque/" + base64.RawURLEncoding.EncodeToString(mustJSON(t, profile))
	id, err := ParseImported([]byte(link))
	if err != nil {
		t.Fatalf("parse v2rayN export: %v", err)
	}
	if id.Endpoint != "162.159.197.2:443" || id.SNI != "cloudflareaccess.com" ||
		id.Transport != "h3" || !id.TransportSet() ||
		id.IPv4.String() != "100.96.0.59" || id.IPv6.String() != "2606:4700:cf1:1000::21" {
		t.Fatalf("unexpected v2rayN import: %+v", id)
	}

	// Unknown custom headers are still rejected.
	profile["ProtoExtraObj"].(map[string]any)["MasqueHeaders"] = "Authorization: Bearer secret"
	badLink := "v2rayn://masque/" + base64.RawURLEncoding.EncodeToString(mustJSON(t, profile))
	if _, err := ParseImported([]byte(badLink)); err == nil {
		t.Fatal("expected custom Authorization header to be rejected")
	}
}
