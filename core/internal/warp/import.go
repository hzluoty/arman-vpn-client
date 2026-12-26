package warp

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"

	"github.com/armanlife/arman-vpn-client/core/internal/config"
	"github.com/armanlife/arman-vpn-client/core/internal/securefile"
)

const (
	importedIdentityFile  = "aether-imported.toml"
	maxImportBytes        = 64 << 10
	masqueCertLifetime    = 365 * 24 * time.Hour
	masqueCertRenewBefore = 7 * 24 * time.Hour
)

// ErrImportTooLarge is returned when the pasted configuration is over 64
// KiB. The HTTP API answers it with 413.
var ErrImportTooLarge = errors.New("the configuration is larger than 64 KiB")

// ImportedIdentity is a short-lived WARP identity parsed from an Xray
// MASQUE outbound, a v2rayN masque profile, or a usque config.json. The
// private key is never logged or saved outside the engine's private
// identity file.
type ImportedIdentity struct {
	PrivateKey *ecdsa.PrivateKey
	PeerSPKI   []byte
	IPv4       netip.Addr
	IPv6       netip.Addr
	Endpoint   string
	SNI        string
	Transport  string
	// transportSet distinguishes an explicit HTTP/2 choice ("") from a
	// source that says nothing about the transport.
	transportSet bool
}

// TransportSet reports whether the source named a transport.
func (i *ImportedIdentity) TransportSet() bool { return i.transportSet }

var masquePins = [3][32]byte{
	mustPin("eb591b36ab26ba617e98371918c10bcdeae3742db6e76543f94be524dce1d555"),
	mustPin("2a38b69b256696c09a11fbf1474fe3902363633ab00dd9c297b2de649b72d72e"),
	mustPin("3fbb1d7452d32b3881eb4b5d48421445b6b9d8f5225959f033532d502637b040"),
}

func mustPin(s string) [32]byte {
	var b [32]byte
	if _, err := hex.Decode(b[:], []byte(s)); err != nil {
		panic(err)
	}
	return b
}

// ParseImported parses and validates an imported WARP configuration.
func ParseImported(data []byte) (*ImportedIdentity, error) {
	if len(data) > maxImportBytes {
		return nil, ErrImportTooLarge
	}
	data = bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, errors.New("no configuration was given")
	}
	if !utf8.Valid(data) {
		return nil, errors.New("the configuration is not valid UTF-8")
	}
	s := string(data)
	lower := strings.ToLower(s)
	if strings.HasPrefix(lower, "v2rayn://") {
		return parseV2rayNLink(s)
	}
	if i := strings.Index(lower, "://"); i > 0 && !strings.HasPrefix(lower, "{") && !strings.HasPrefix(lower, "[") {
		scheme := lower[:i]
		if scheme == "masque" || scheme == "warp" {
			return nil, errors.New("unsupported masque:// or warp:// link: use a v2rayN masque profile, an Xray MASQUE outbound, or an usque config.json")
		}
		return nil, fmt.Errorf("unsupported link scheme %s: use a v2rayN masque profile, an Xray MASQUE outbound, or an usque config.json", scheme)
	}
	if strings.HasPrefix(s, "{") {
		obj, err := decodeJSONObject(data)
		if err != nil {
			return nil, err
		}
		return parseJSONImport(obj)
	}
	if strings.HasPrefix(s, "[") {
		return nil, errors.New("only one node can be imported at a time")
	}
	return nil, errors.New("the configuration is not JSON or a supported v2rayN link")
}

func parseV2rayNLink(s string) (*ImportedIdentity, error) {
	rest := s[len("v2rayn://"):]
	slash := strings.IndexByte(rest, '/')
	if slash < 0 {
		return nil, errors.New("invalid v2rayN link: expected v2rayn://masque/<base64>")
	}
	host := strings.ToLower(strings.TrimSpace(rest[:slash]))
	if host != "masque" {
		return nil, errors.New("unsupported v2rayN protocol: only masque profiles can be imported")
	}
	encoded := strings.TrimSpace(rest[slash+1:])
	if encoded == "" || strings.ContainsAny(encoded, "/?#") {
		return nil, errors.New("invalid v2rayN link: expected v2rayn://masque/<base64>")
	}
	decoded, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		decoded, err = base64.URLEncoding.DecodeString(encoded)
	}
	if err != nil {
		return nil, errors.New("invalid v2rayN link: the payload is not URL-safe base64")
	}
	obj, err := decodeJSONObject(decoded)
	if err != nil {
		return nil, errors.New("invalid v2rayN link: the payload is not a JSON object")
	}
	return parseV2rayNObject(obj)
}

func parseJSONImport(obj map[string]json.RawMessage) (*ImportedIdentity, error) {
	k := lowerKeys(obj)
	if hasAny(k, "outbounds", "protocol", "streamsettings", "masquesettings") {
		return parseXrayObject(obj, k)
	}
	if hasAny(k, "private_key", "endpoint_pub_key", "endpoint_v4", "endpoint_v6") {
		return parseUsqueObject(obj)
	}
	if hasAny(k, "protoextraobj", "protoextra") ||
		(k["address"] != nil && hasAny(k, "port", "sni", "configtype")) {
		return parseV2rayNObject(obj)
	}
	return nil, errors.New("unsupported configuration: expected an Xray MASQUE outbound, a v2rayN masque profile, or a usque config.json")
}

func parseXrayObject(raw map[string]json.RawMessage, k map[string]json.RawMessage) (*ImportedIdentity, error) {
	if outRaw, ok := k["outbounds"]; ok {
		var outs []json.RawMessage
		if err := json.Unmarshal(outRaw, &outs); err != nil {
			return nil, errors.New("invalid Xray configuration: outbounds must be a list")
		}
		var anyMasque, withWarp []json.RawMessage
		for _, o := range outs {
			var head struct {
				Protocol string `json:"protocol"`
			}
			if err := json.Unmarshal(o, &head); err != nil {
				return nil, errors.New("invalid Xray configuration: an outbound is not an object")
			}
			if strings.EqualFold(strings.TrimSpace(head.Protocol), "masque") {
				anyMasque = append(anyMasque, o)
				if xrayOutboundHasWarp(o) {
					withWarp = append(withWarp, o)
				}
			}
		}
		if len(withWarp) > 1 {
			return nil, errors.New("only one MASQUE outbound with WARP credentials can be imported at a time")
		}
		if len(withWarp) == 1 {
			return parseXrayOutbound(withWarp[0])
		}
		if len(anyMasque) == 0 {
			return nil, errors.New("the Xray configuration has no MASQUE outbound")
		}
		if len(anyMasque) == 1 {
			return parseXrayOutbound(anyMasque[0])
		}
		return nil, errors.New("the Xray configuration has no MASQUE outbound with WARP credentials")
	}
	var head struct {
		Protocol string `json:"protocol"`
	}
	if err := json.Unmarshal(mustMarshalMap(raw), &head); err != nil {
		return nil, errors.New("invalid Xray outbound")
	}
	proto := strings.ToLower(strings.TrimSpace(head.Protocol))
	if proto != "masque" {
		if proto == "" {
			return nil, errors.New("the Xray outbound has no protocol; only a MASQUE outbound can be imported")
		}
		return nil, errors.New("unsupported Xray protocol: only MASQUE can be imported")
	}
	return parseXrayOutbound(mustMarshalMap(raw))
}

func xrayOutboundHasWarp(raw []byte) bool {
	var out struct {
		StreamSettings json.RawMessage `json:"streamSettings"`
	}
	if json.Unmarshal(raw, &out) != nil {
		return false
	}
	stream, err := decodeRawObject(out.StreamSettings)
	if err != nil {
		return false
	}
	masque, err := decodeRawObject(lowerKeys(stream)["masquesettings"])
	if err != nil {
		return false
	}
	warpRaw, ok := lowerKeys(masque)["warp"]
	return ok && !rawEmpty(warpRaw)
}

func parseXrayOutbound(raw []byte) (*ImportedIdentity, error) {
	var out struct {
		Settings       json.RawMessage `json:"settings"`
		StreamSettings json.RawMessage `json:"streamSettings"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, errors.New("invalid Xray MASQUE outbound")
	}
	settings, _ := decodeRawObject(out.Settings)
	sk := lowerKeys(settings)
	addrRaw, ok := sk["address"]
	if !ok || rawEmpty(addrRaw) {
		return nil, errors.New("the Xray MASQUE outbound has no gateway address")
	}
	address, err := rawString(addrRaw)
	if err != nil {
		return nil, errors.New("invalid Xray MASQUE outbound: settings.address must be a string")
	}
	port, err := parsePort(sk["port"])
	if err != nil {
		return nil, fmt.Errorf("invalid Xray MASQUE outbound gateway port: %w", err)
	}
	endpoint, err := gatewayEndpoint(address, port)
	if err != nil {
		return nil, err
	}

	stream, _ := decodeRawObject(out.StreamSettings)
	if stream == nil {
		return nil, errors.New("the Xray MASQUE outbound has no streamSettings")
	}
	st := lowerKeys(stream)
	network := ""
	if raw, ok := st["network"]; ok && !rawEmpty(raw) {
		if network, err = rawString(raw); err != nil {
			return nil, errors.New("invalid Xray streamSettings.network")
		}
	}
	if raw, ok := st["method"]; ok && !rawEmpty(raw) {
		if method, err := rawString(raw); err != nil {
			return nil, errors.New("invalid Xray streamSettings.method")
		} else if strings.TrimSpace(method) != "" {
			network = method
		}
	}
	if network = strings.TrimSpace(network); network != "" && !strings.EqualFold(network, "masque") {
		return nil, errors.New("unsupported Xray transport: only masque can be imported")
	}
	if raw, ok := st["security"]; ok && !rawEmpty(raw) {
		sec, err := rawString(raw)
		if err != nil {
			return nil, errors.New("invalid Xray streamSettings.security")
		}
		if sec = strings.TrimSpace(sec); sec != "" && !strings.EqualFold(sec, "tls") {
			return nil, errors.New("unsupported Xray security: MASQUE over TLS is required")
		}
	}

	var sni, transport string
	transportSet := true
	if tlsRaw, ok := st["tlssettings"]; ok && !rawEmpty(tlsRaw) {
		tlsObj, err := decodeRawObject(tlsRaw)
		if err != nil {
			return nil, errors.New("invalid Xray tlsSettings")
		}
		tk := lowerKeys(tlsObj)
		if raw, ok := tk["servername"]; ok && !rawEmpty(raw) {
			sni, err = rawString(raw)
			if err != nil {
				return nil, errors.New("invalid Xray tlsSettings.serverName")
			}
		}
		for _, name := range []string{"pinnedpeercertsha256", "verifypeercertbyname", "echconfiglist"} {
			if raw, ok := tk[name]; ok && !rawEmpty(raw) {
				return nil, errors.New("unsupported Xray TLS verification override in a MASQUE outbound")
			}
		}
		if raw, ok := tk["allowinsecure"]; ok && rawTruthy(raw) {
			return nil, errors.New("unsupported Xray TLS option: allowInsecure is not supported")
		}
		alpnRaw, hasALPN := tk["alpn"]
		if hasALPN && !rawEmpty(alpnRaw) {
			transport, transportSet, err = parseALPN(alpnRaw)
			if err != nil {
				return nil, err
			}
		} else {
			transport, transportSet = "h3", true
		}
	} else {
		// Xray omits ALPN: MASQUE's HTTP/3 is the default here.
		transport, transportSet = "h3", true
	}
	sni, err = validateSNI(sni)
	if err != nil {
		return nil, err
	}

	if raw, ok := st["masquesettings"]; ok {
		mk, err := parseXrayMasqueSettings(raw)
		if err != nil {
			return nil, err
		}
		return finishImportedIdentity(mk.privateKey, mk.publicKey, mk.addresses, endpoint, sni, transport, transportSet)
	}
	return nil, errors.New("the Xray MASQUE outbound has no masqueSettings.warp identity")
}

type xrayWarpSettings struct {
	privateKey string
	publicKey  string
	addresses  []string
}

func parseXrayMasqueSettings(raw json.RawMessage) (xrayWarpSettings, error) {
	var out xrayWarpSettings
	obj, err := decodeRawObject(raw)
	if err != nil {
		return out, errors.New("invalid Xray masqueSettings")
	}
	k := lowerKeys(obj)
	for _, name := range []string{"host", "path", "user", "pass"} {
		if r, ok := k[name]; ok && !rawEmpty(r) {
			if s, err := rawString(r); err != nil || strings.TrimSpace(s) != "" {
				return out, errors.New("custom host, path, or authentication in an Xray MASQUE outbound is not supported")
			}
		}
	}
	if r, ok := k["headers"]; ok && !rawIsEmptyContainer(r) {
		return out, errors.New("custom authentication headers in an Xray MASQUE outbound are not supported")
	}
	warpRaw, ok := k["warp"]
	if !ok || rawEmpty(warpRaw) {
		return out, errors.New("the Xray MASQUE outbound has no masqueSettings.warp identity")
	}
	warpObj, err := decodeRawObject(warpRaw)
	if err != nil {
		return out, errors.New("invalid Xray masqueSettings.warp")
	}
	wk := lowerKeys(warpObj)
	if out.privateKey, err = requiredString(wk, "privatekey", "the Xray MASQUE outbound has no warp.privateKey"); err != nil {
		return out, err
	}
	if out.publicKey, err = requiredString(wk, "publickey", "the Xray MASQUE outbound has no warp.publicKey"); err != nil {
		return out, err
	}
	if r, ok := wk["address"]; ok {
		out.addresses, err = rawStringList(r)
		if err != nil {
			return out, errors.New("invalid Xray warp.address: expected a list of tunnel addresses")
		}
	}
	if len(out.addresses) == 0 {
		return out, errors.New("the Xray MASQUE outbound has no warp.address")
	}
	return out, nil
}

func parseUsqueObject(obj map[string]json.RawMessage) (*ImportedIdentity, error) {
	var cfg struct {
		PrivateKey     string `json:"private_key"`
		EndpointPubKey string `json:"endpoint_pub_key"`
		EndpointV4     string `json:"endpoint_v4"`
		EndpointV6     string `json:"endpoint_v6"`
		IPv4           string `json:"ipv4"`
		IPv6           string `json:"ipv6"`
	}
	data := mustMarshalMap(obj)
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, errors.New("invalid usque config.json")
	}
	priv, err := parsePrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	spki, err := parsePeerSPKI(cfg.EndpointPubKey)
	if err != nil {
		return nil, err
	}
	var endpoint string
	if strings.TrimSpace(cfg.EndpointV4) != "" {
		if endpoint, err = parseUsqueEndpoint(cfg.EndpointV4); err != nil {
			return nil, err
		}
	}
	if strings.TrimSpace(cfg.EndpointV6) != "" {
		if _, err := parseUsqueEndpoint(cfg.EndpointV6); err != nil {
			return nil, err
		}
		if endpoint == "" {
			endpoint, err = parseUsqueEndpoint(cfg.EndpointV6)
			if err != nil {
				return nil, err
			}
		}
	}
	if endpoint == "" {
		return nil, errors.New("the usque config.json has no endpoint_v4 or endpoint_v6")
	}
	ipv4, ipv6, err := parseTunnelAddresses([]string{cfg.IPv4, cfg.IPv6})
	if err != nil {
		return nil, err
	}
	return &ImportedIdentity{
		PrivateKey: priv,
		PeerSPKI:   spki,
		IPv4:       ipv4,
		IPv6:       ipv6,
		Endpoint:   endpoint,
	}, nil
}

func parseV2rayNObject(obj map[string]json.RawMessage) (*ImportedIdentity, error) {
	k := lowerKeys(obj)
	if r, ok := k["configtype"]; ok && !rawEmpty(r) {
		ok, err := isMasqueConfigType(r)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("unsupported v2rayN profile type: only MASQUE profiles can be imported")
		}
	}
	if s, err := optionalString(k, "network"); err != nil {
		return nil, errors.New("invalid v2rayN profile network")
	} else if s = strings.TrimSpace(s); s != "" && !strings.EqualFold(s, "masque") && !strings.EqualFold(s, "raw") {
		return nil, errors.New("unsupported v2rayN transport: only masque can be imported")
	}
	if s, err := optionalString(k, "streamsecurity"); err != nil {
		return nil, errors.New("invalid v2rayN profile security")
	} else if s = strings.TrimSpace(s); s != "" && !strings.EqualFold(s, "tls") {
		return nil, errors.New("unsupported v2rayN security: MASQUE over TLS is required")
	}
	for _, name := range []string{"username", "password"} {
		if s, err := optionalString(k, name); err != nil {
			return nil, errors.New("invalid v2rayN profile authentication")
		} else if strings.TrimSpace(s) != "" {
			return nil, errors.New("custom authentication in a v2rayN profile is not supported")
		}
	}
	address, err := optionalString(k, "address")
	if err != nil {
		return nil, errors.New("invalid v2rayN profile address")
	}
	if strings.TrimSpace(address) == "" {
		return nil, errors.New("the v2rayN profile has no Address")
	}
	port, err := parsePort(k["port"])
	if err != nil {
		return nil, fmt.Errorf("invalid v2rayN profile Port: %w", err)
	}
	endpoint, err := gatewayEndpoint(address, port)
	if err != nil {
		return nil, err
	}
	sni, err := optionalString(k, "sni")
	if err != nil {
		return nil, errors.New("invalid v2rayN profile Sni")
	}
	sni, err = validateSNI(sni)
	if err != nil {
		return nil, err
	}
	var transport string
	transportSet := false
	if r, ok := k["alpn"]; ok && !rawEmpty(r) {
		transport, transportSet, err = parseALPN(r)
		if err != nil {
			return nil, err
		}
	}

	extraRaw, ok := k["protoextraobj"]
	if !ok || rawEmpty(extraRaw) {
		extraRaw, ok = k["protoextra"]
	}
	if !ok || rawEmpty(extraRaw) {
		return nil, errors.New("the v2rayN profile has no ProtoExtraObj or ProtoExtra with WARP credentials")
	}
	extra, err := decodeV2rayNExtra(extraRaw)
	if err != nil {
		return nil, err
	}
	ek := lowerKeys(extra)
	if r, exists := ek["masquepath"]; exists && !rawEmpty(r) {
		if s, err := optionalRawString(r); err != nil {
			return nil, errors.New("unsupported custom path in a v2rayN MASQUE profile")
		} else if s = strings.TrimSpace(s); s != "" && s != "/" {
			return nil, errors.New("unsupported custom path in a v2rayN MASQUE profile")
		}
	}
	if r, exists := ek["masqueheaders"]; exists && !rawEmpty(r) {
		if err := validateV2rayNMasqueHeaders(r); err != nil {
			return nil, err
		}
	}
	privateKey, err := requiredString(ek, "warpprivatekey", "the v2rayN profile has no WARP private key")
	if err != nil {
		return nil, err
	}
	publicKey, err := requiredString(ek, "warppublickey", "the v2rayN profile has no WARP public key")
	if err != nil {
		return nil, err
	}
	addrRaw, ok := ek["warpaddress"]
	if !ok || rawEmpty(addrRaw) {
		return nil, errors.New("the v2rayN profile has no WARP tunnel address")
	}
	addrs, err := rawStringList(addrRaw)
	if err != nil {
		return nil, errors.New("invalid v2rayN WarpAddress: expected tunnel addresses")
	}
	return finishImportedIdentity(privateKey, publicKey, addrs, endpoint, sni, transport, transportSet)
}

func decodeV2rayNExtra(raw json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return nil, errors.New("invalid v2rayN ProtoExtra")
		}
		if strings.TrimSpace(s) == "" {
			return nil, errors.New("the v2rayN profile has no ProtoExtraObj or ProtoExtra with WARP credentials")
		}
		obj, err := decodeJSONObject([]byte(s))
		if err != nil {
			return nil, errors.New("invalid v2rayN ProtoExtra JSON")
		}
		return obj, nil
	}
	obj, err := decodeRawObject(trimmed)
	if err != nil {
		return nil, errors.New("invalid v2rayN ProtoExtraObj")
	}
	return obj, nil
}

func isMasqueConfigType(raw json.RawMessage) (bool, error) {
	v, err := decodeAny(raw)
	if err != nil {
		return false, errors.New("invalid v2rayN profile type")
	}
	switch x := v.(type) {
	case json.Number:
		n, err := strconv.Atoi(x.String())
		return err == nil && n == 14, nil
	case string:
		s := strings.TrimSpace(x)
		if strings.EqualFold(s, "MASQUE") {
			return true, nil
		}
		n, err := strconv.Atoi(s)
		return err == nil && n == 14, nil
	default:
		return false, errors.New("invalid v2rayN profile type")
	}
}

func finishImportedIdentity(privateKey, publicKey string, addrs []string, endpoint, sni, transport string, transportSet bool) (*ImportedIdentity, error) {
	priv, err := parsePrivateKey(privateKey)
	if err != nil {
		return nil, err
	}
	spki, err := parsePeerSPKI(publicKey)
	if err != nil {
		return nil, err
	}
	ipv4, ipv6, err := parseTunnelAddresses(addrs)
	if err != nil {
		return nil, err
	}
	if sni, err = validateSNI(sni); err != nil {
		return nil, err
	}
	return &ImportedIdentity{
		PrivateKey:   priv,
		PeerSPKI:     spki,
		IPv4:         ipv4,
		IPv6:         ipv6,
		Endpoint:     endpoint,
		SNI:          sni,
		Transport:    transport,
		transportSet: transportSet,
	}, nil
}

func parsePrivateKey(s string) (*ecdsa.PrivateKey, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("missing private key")
	}
	var der []byte
	if block, _ := pem.Decode([]byte(s)); block != nil {
		if block.Type != "PRIVATE KEY" && block.Type != "EC PRIVATE KEY" {
			return nil, errors.New("invalid private key: expected a PKCS#8 or SEC1 ECDSA P-256 key")
		}
		der = block.Bytes
	} else {
		var err error
		cleaned := removeSpace(s)
		der, err = base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			der, err = base64.RawStdEncoding.DecodeString(cleaned)
		}
		if err != nil {
			return nil, errors.New("invalid private key: expected PEM or base64 DER")
		}
	}
	if len(der) == 32 {
		return nil, errors.New("invalid private key: WireGuard Curve25519 keys are not supported; a MASQUE ECDSA P-256 key is required")
	}
	if key, err := x509.ParsePKCS8PrivateKey(der); err == nil {
		ec, ok := key.(*ecdsa.PrivateKey)
		if !ok || ec.Curve != elliptic.P256() {
			return nil, errors.New("invalid private key: an ECDSA P-256 key is required")
		}
		return ec, nil
	}
	if ec, err := x509.ParseECPrivateKey(der); err == nil {
		if ec.Curve != elliptic.P256() {
			return nil, errors.New("invalid private key: an ECDSA P-256 key is required")
		}
		return ec, nil
	}
	return nil, errors.New("invalid private key: expected an ECDSA P-256 key in PKCS#8 or SEC1 form")
}

func parsePeerSPKI(s string) ([]byte, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return nil, errors.New("missing WARP server public key")
	}
	var der []byte
	if block, _ := pem.Decode([]byte(s)); block != nil {
		if block.Type != "PUBLIC KEY" {
			return nil, errors.New("invalid WARP server public key: expected a PUBLIC KEY PEM block")
		}
		der = block.Bytes
	} else {
		var err error
		cleaned := removeSpace(s)
		der, err = base64.StdEncoding.DecodeString(cleaned)
		if err != nil {
			der, err = base64.RawStdEncoding.DecodeString(cleaned)
		}
		if err != nil {
			return nil, errors.New("invalid WARP server public key: expected PEM or base64 DER")
		}
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, errors.New("invalid WARP server public key: expected a PKIX ECDSA P-256 key")
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok || ec.Curve != elliptic.P256() {
		return nil, errors.New("invalid WARP server public key: an ECDSA P-256 key is required")
	}
	spki, err := x509.MarshalPKIXPublicKey(ec)
	if err != nil {
		return nil, errors.New("invalid WARP server public key")
	}
	return spki, nil
}

func validateV2rayNMasqueHeaders(r json.RawMessage) error {
	s, err := optionalRawString(r)
	if err != nil {
		return errors.New("unsupported custom headers in a v2rayN MASQUE profile")
	}
	s = strings.TrimSpace(s)
	if s == "" || s == "{}" {
		return nil
	}
	for _, line := range strings.Split(s, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return errors.New("unsupported custom headers in a v2rayN MASQUE profile")
		}
		name := strings.ToLower(strings.TrimSpace(k))
		val := strings.ToLower(strings.TrimSpace(v))
		switch name {
		case "cf-connect-proto":
			if val != "cf-connect-ip" {
				return errors.New("unsupported Cf-Connect-Proto header in a v2rayN MASQUE profile")
			}
		case "pq-enabled":
			if val != "true" && val != "false" {
				return errors.New("unsupported Pq-Enabled header in a v2rayN MASQUE profile")
			}
		default:
			return errors.New("unsupported custom headers in a v2rayN MASQUE profile")
		}
	}
	return nil
}

func parseTunnelAddresses(raw []string) (netip.Addr, netip.Addr, error) {
	var v4, v6 netip.Addr
	for _, item := range raw {
		for _, token := range splitList(item) {
			addr, err := parseTunnelAddr(token)
			if err != nil {
				return netip.Addr{}, netip.Addr{}, err
			}
			if addr.Is4() {
				if v4.IsValid() {
					return netip.Addr{}, netip.Addr{}, errors.New("only one IPv4 tunnel address can be imported")
				}
				v4 = addr
			} else {
				if v6.IsValid() {
					return netip.Addr{}, netip.Addr{}, errors.New("only one IPv6 tunnel address can be imported")
				}
				v6 = addr
			}
		}
	}
	if !v4.IsValid() {
		return netip.Addr{}, netip.Addr{}, errors.New("an IPv4 tunnel address is required")
	}
	return v4, v6, nil
}

func parseTunnelAddr(s string) (netip.Addr, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return netip.Addr{}, errors.New("empty tunnel address")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Addr{}, errors.New("invalid tunnel address: expected an IP, /32, or /128")
		}
		addr := p.Addr()
		if addr.Zone() != "" {
			return netip.Addr{}, errors.New("invalid tunnel address: zones are not supported")
		}
		addr = addr.Unmap()
		want := 128
		if addr.Is4() {
			want = 32
		}
		if p.Bits() != want {
			return netip.Addr{}, errors.New("invalid tunnel address: a prefix must be /32 or /128")
		}
		return addr, nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return netip.Addr{}, errors.New("invalid tunnel address: expected an IP, /32, or /128")
	}
	return addr.Unmap(), nil
}

func parseUsqueEndpoint(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", errors.New("missing WARP gateway")
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		if ap.Port() == 0 || ap.Addr().Zone() != "" {
			return "", errors.New("invalid WARP gateway: expected an IP and a port from 1 to 65535")
		}
		return netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port()).String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil || addr.Zone() != "" {
		return "", errors.New("invalid WARP gateway: expected an IP address or IP:port, not a host name")
	}
	return netip.AddrPortFrom(addr.Unmap(), 443).String(), nil
}

func gatewayEndpoint(host string, port uint16) (string, error) {
	host = strings.TrimSpace(host)
	if host == "" {
		return "", errors.New("missing WARP gateway")
	}
	addr, err := netip.ParseAddr(host)
	if err != nil || addr.Zone() != "" {
		return "", errors.New("invalid WARP gateway: expected an IP address, not a host name")
	}
	if port == 0 {
		return "", errors.New("invalid WARP gateway port: expected 1 to 65535")
	}
	return netip.AddrPortFrom(addr.Unmap(), port).String(), nil
}

func parsePort(raw json.RawMessage) (uint16, error) {
	if len(bytes.TrimSpace(raw)) == 0 || rawEmpty(raw) {
		return 0, errors.New("missing port")
	}
	v, err := decodeAny(raw)
	if err != nil {
		return 0, errors.New("invalid port")
	}
	var n int64
	switch x := v.(type) {
	case json.Number:
		n, err = strconv.ParseInt(x.String(), 10, 32)
	case string:
		n, err = strconv.ParseInt(strings.TrimSpace(x), 10, 32)
	default:
		err = errors.New("invalid port")
	}
	if err != nil || n < 1 || n > 65535 {
		return 0, errors.New("port must be from 1 to 65535")
	}
	return uint16(n), nil
}

func validateSNI(s string) (string, error) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", nil
	}
	if !config.HostName(s) {
		return "", errors.New("invalid server name: expected a host name such as chatgpt.com")
	}
	return s, nil
}

func parseALPN(raw json.RawMessage) (string, bool, error) {
	items, err := rawStringList(raw)
	if err != nil {
		return "", false, errors.New("invalid ALPN: expected a string or a list of strings")
	}
	var tokens []string
	for _, item := range items {
		for _, t := range splitList(item) {
			tokens = append(tokens, strings.ToLower(t))
		}
	}
	if len(tokens) == 0 {
		return "", false, nil
	}
	hasH3 := false
	for _, t := range tokens {
		switch t {
		case "h3":
			hasH3 = true
		case "h2":
		default:
			return "", false, errors.New("unsupported ALPN: the WARP engine supports h3 or h2")
		}
	}
	if hasH3 {
		return "h3", true, nil
	}
	return "", true, nil
}

// ImportedIdentityPath is where an imported WARP identity is kept in dir.
func ImportedIdentityPath(dir string) string {
	return filepath.Join(dir, importedIdentityFile)
}

// HasImportedIdentity reports whether an imported identity file exists in
// dir, even if it is damaged (EnsureImportedIdentity reports the damage).
func HasImportedIdentity(dir string) bool {
	info, err := os.Stat(ImportedIdentityPath(dir))
	return err == nil && !info.IsDir()
}

// EnsureImportedIdentity validates the imported identity and renews its
// self-signed certificate when it is near expiry. A missing file is fine;
// a damaged one is an error, never a quiet fallback to registering a new
// identity.
func EnsureImportedIdentity(dir string) error {
	path := ImportedIdentityPath(dir)
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("reading the imported WARP identity: %w", err)
	}
	var p persistedIdentity
	if err := toml.Unmarshal(data, &p); err != nil {
		return errors.New("the imported WARP identity is damaged (invalid TOML)")
	}
	if err := validatePersistedIdentity(p); err != nil {
		return fmt.Errorf("the imported WARP identity is damaged: %w", err)
	}
	now := time.Now()
	if !certNeedsRenewal(p.CertIssuedAt, now.Unix()) {
		return nil
	}
	key, err := parsePrivateKey(p.KeyPEM)
	if err != nil {
		return errors.New("the imported WARP identity is damaged: invalid key_pem")
	}
	certPEM, err := selfSignedCertPEM(key, now)
	if err != nil {
		return fmt.Errorf("renewing the imported WARP certificate: %w", err)
	}
	p.CertPEM = string(certPEM)
	p.CertIssuedAt = now.Unix()
	if err := validatePersistedIdentity(p); err != nil {
		return fmt.Errorf("the imported WARP identity is damaged after renewal: %w", err)
	}
	if err := savePersistedIdentity(path, p); err != nil {
		return fmt.Errorf("saving the renewed imported WARP identity: %w", err)
	}
	return nil
}

type persistedIdentity struct {
	DeviceID        string `toml:"device_id"`
	AccessToken     string `toml:"access_token"`
	CertPEM         string `toml:"cert_pem"`
	KeyPEM          string `toml:"key_pem"`
	CertIssuedAt    int64  `toml:"cert_issued_at"`
	IPv4            string `toml:"ipv4"`
	IPv6            string `toml:"ipv6"`
	WGPrivateKey    string `toml:"wg_private_key"`
	WGPeerPublicKey string `toml:"wg_peer_public_key"`
}

const zeroWGKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="

// WriteImportedIdentity writes a new imported identity to dir's private
// aether-imported.toml, with a fresh self-signed certificate.
func WriteImportedIdentity(dir string, id *ImportedIdentity) error {
	if id == nil || id.PrivateKey == nil || id.PrivateKey.Curve != elliptic.P256() {
		return errors.New("invalid imported identity: missing P-256 private key")
	}
	if !id.IPv4.IsValid() || !id.IPv4.Is4() {
		return errors.New("invalid imported identity: missing IPv4 tunnel address")
	}
	if id.IPv6.IsValid() && !id.IPv6.Is6() {
		return errors.New("invalid imported identity: bad IPv6 tunnel address")
	}
	now := time.Now()
	keyPEM, err := encodePrivateKeyPEM(id.PrivateKey)
	if err != nil {
		return fmt.Errorf("encoding the imported WARP key: %w", err)
	}
	certPEM, err := selfSignedCertPEM(id.PrivateKey, now)
	if err != nil {
		return fmt.Errorf("creating the imported WARP certificate: %w", err)
	}
	ipv6 := ""
	if id.IPv6.IsValid() {
		ipv6 = id.IPv6.String()
	}
	p := persistedIdentity{
		CertPEM:         string(certPEM),
		KeyPEM:          string(keyPEM),
		CertIssuedAt:    now.Unix(),
		IPv4:            id.IPv4.String(),
		IPv6:            ipv6,
		WGPrivateKey:    zeroWGKey,
		WGPeerPublicKey: zeroWGKey,
	}
	if err := validatePersistedIdentity(p); err != nil {
		return fmt.Errorf("invalid generated imported identity: %w", err)
	}
	data, err := toml.Marshal(p)
	if err != nil {
		return errors.New("encoding the imported WARP identity failed")
	}
	var back persistedIdentity
	if err := toml.Unmarshal(data, &back); err != nil {
		return errors.New("encoding the imported WARP identity failed validation")
	}
	if back != p {
		return errors.New("the imported WARP identity did not round-trip through TOML")
	}
	if err := validatePersistedIdentity(back); err != nil {
		return fmt.Errorf("the imported WARP identity did not round-trip: %w", err)
	}
	if err := securefile.EnsurePrivateDir(dir); err != nil {
		return fmt.Errorf("creating the imported WARP directory: %w", err)
	}
	if err := securefile.WritePrivate(ImportedIdentityPath(dir), data); err != nil {
		return fmt.Errorf("saving the imported WARP identity: %w", err)
	}
	return nil
}

func savePersistedIdentity(path string, p persistedIdentity) error {
	data, err := toml.Marshal(p)
	if err != nil {
		return errors.New("encoding the imported WARP identity failed")
	}
	var back persistedIdentity
	if err := toml.Unmarshal(data, &back); err != nil || back != p {
		return errors.New("the imported WARP identity did not round-trip through TOML")
	}
	return securefile.WritePrivate(path, data)
}

func validatePersistedIdentity(p persistedIdentity) error {
	if p.CertPEM == "" || p.KeyPEM == "" {
		return errors.New("cert_pem and key_pem are required")
	}
	if p.CertIssuedAt < 0 {
		return errors.New("cert_issued_at is invalid")
	}
	priv, err := parsePrivateKey(p.KeyPEM)
	if err != nil {
		return errors.New("key_pem is not an ECDSA P-256 private key")
	}
	block, _ := pem.Decode([]byte(p.CertPEM))
	if block == nil || block.Type != "CERTIFICATE" {
		return errors.New("cert_pem is not a certificate")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return errors.New("cert_pem is not a valid certificate")
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	if !ok || pub.Curve != elliptic.P256() || !pub.Equal(&priv.PublicKey) {
		return errors.New("cert_pem does not match key_pem")
	}
	if _, err := tls.X509KeyPair([]byte(p.CertPEM), []byte(p.KeyPEM)); err != nil {
		return errors.New("cert_pem and key_pem are not a valid TLS key pair")
	}
	ipv4, err := netip.ParseAddr(p.IPv4)
	if err != nil || !ipv4.Unmap().Is4() {
		return errors.New("ipv4 is not a valid IPv4 address")
	}
	if p.IPv6 != "" {
		ipv6, err := netip.ParseAddr(p.IPv6)
		if err != nil || !ipv6.Unmap().Is6() {
			return errors.New("ipv6 is not a valid IPv6 address")
		}
	}
	for _, field := range []struct{ name, value string }{
		{"wg_private_key", p.WGPrivateKey},
		{"wg_peer_public_key", p.WGPeerPublicKey},
	} {
		raw, err := base64.StdEncoding.DecodeString(field.value)
		if err != nil || len(raw) != 32 {
			return fmt.Errorf("%s must be a base64-encoded 32-byte key", field.name)
		}
	}
	return nil
}

func certNeedsRenewal(issuedAt, now int64) bool {
	if issuedAt <= 0 || now < issuedAt {
		return true
	}
	age := time.Duration(now-issuedAt) * time.Second
	return age+masqueCertRenewBefore >= masqueCertLifetime
}

func encodePrivateKeyPEM(priv *ecdsa.PrivateKey) ([]byte, error) {
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

func selfSignedCertPEM(priv *ecdsa.PrivateKey, now time.Time) ([]byte, error) {
	if priv == nil || priv.Curve != elliptic.P256() {
		return nil, errors.New("a P-256 private key is required")
	}
	now = now.UTC().Truncate(time.Second)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{},
		NotBefore:    now,
		NotAfter:     now.Add(masqueCertLifetime),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), nil
}

func decodeJSONObject(data []byte) (map[string]json.RawMessage, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(data, &obj); err != nil || obj == nil {
		return nil, errors.New("the configuration is not a valid JSON object")
	}
	return obj, nil
}

func decodeRawObject(raw json.RawMessage) (map[string]json.RawMessage, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, errors.New("missing object")
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(trimmed, &obj); err != nil || obj == nil {
		return nil, errors.New("invalid object")
	}
	return obj, nil
}

func lowerKeys(obj map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(obj))
	for k, v := range obj {
		out[strings.ToLower(k)] = v
	}
	return out
}

func hasAny(k map[string]json.RawMessage, names ...string) bool {
	for _, name := range names {
		if _, ok := k[name]; ok {
			return true
		}
	}
	return false
}

func rawEmpty(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	return len(t) == 0 || bytes.Equal(t, []byte("null")) || bytes.Equal(t, []byte(`""`)) ||
		bytes.Equal(t, []byte("{}")) || bytes.Equal(t, []byte("[]"))
}

func rawIsEmptyContainer(raw json.RawMessage) bool {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || bytes.Equal(t, []byte("null")) {
		return true
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(t, &obj); err == nil {
		return len(obj) == 0
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(t, &arr); err == nil {
		return len(arr) == 0
	}
	return false
}

func rawString(raw json.RawMessage) (string, error) {
	var s string
	if err := json.Unmarshal(raw, &s); err != nil {
		return "", errors.New("expected a string")
	}
	return s, nil
}

func optionalRawString(raw json.RawMessage) (string, error) {
	if rawEmpty(raw) {
		return "", nil
	}
	return rawString(raw)
}

func optionalString(k map[string]json.RawMessage, key string) (string, error) {
	raw, ok := k[key]
	if !ok {
		return "", nil
	}
	return optionalRawString(raw)
}

func requiredString(k map[string]json.RawMessage, key, missing string) (string, error) {
	raw, ok := k[key]
	if !ok || rawEmpty(raw) {
		return "", errors.New(missing)
	}
	s, err := rawString(raw)
	if err != nil || strings.TrimSpace(s) == "" {
		return "", errors.New(missing)
	}
	return s, nil
}

func rawStringList(raw json.RawMessage) ([]string, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 || bytes.Equal(trimmed, []byte("null")) {
		return nil, nil
	}
	if trimmed[0] == '"' {
		s, err := rawString(trimmed)
		if err != nil {
			return nil, err
		}
		return splitList(s), nil
	}
	var arr []string
	if err := json.Unmarshal(trimmed, &arr); err != nil {
		return nil, errors.New("expected a string or a list of strings")
	}
	return arr, nil
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return r == ',' || r == ';' || unicode.IsSpace(r)
	})
}

func rawTruthy(raw json.RawMessage) bool {
	v, err := decodeAny(raw)
	if err != nil {
		return true
	}
	switch x := v.(type) {
	case bool:
		return x
	case string:
		switch strings.ToLower(strings.TrimSpace(x)) {
		case "1", "true", "yes", "on":
			return true
		}
		return false
	case json.Number:
		f, _ := strconv.ParseFloat(x.String(), 64)
		return f != 0
	default:
		return false
	}
}

func decodeAny(raw json.RawMessage) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, errors.New("trailing data")
	}
	return v, nil
}

func mustMarshalMap(obj map[string]json.RawMessage) []byte {
	data, _ := json.Marshal(obj)
	return data
}

func removeSpace(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsSpace(r) {
			return -1
		}
		return r
	}, s)
}
