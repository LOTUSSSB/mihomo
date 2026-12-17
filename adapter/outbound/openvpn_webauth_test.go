package outbound

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"testing"
	"time"

	ovpn "github.com/metacubex/mihomo/transport/openvpn"
)

func newOpenVPNTestCA(t *testing.T) string {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "mihomo-openvpn-test"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestOpenVPNPeerInfoWebAuth(t *testing.T) {
	original := map[string]string{"UV_DEVICE_ID": "laptop-001"}
	got := openVPNPeerInfo(OpenVPNOption{
		WebAuth:  true,
		PeerInfo: original,
	})
	if got["IV_SSO"] != "webauth" {
		t.Fatalf("IV_SSO = %q, want webauth", got["IV_SSO"])
	}
	if got["UV_DEVICE_ID"] != "laptop-001" {
		t.Fatalf("custom peer info lost: %v", got)
	}
	if _, changed := original["IV_SSO"]; changed {
		t.Fatal("openVPNPeerInfo mutated the input map")
	}

	override := openVPNPeerInfo(OpenVPNOption{
		WebAuth:  true,
		PeerInfo: map[string]string{"IV_SSO": "webauth,crtext"},
	})
	if override["IV_SSO"] != "webauth,crtext" {
		t.Fatalf("explicit IV_SSO override = %q", override["IV_SSO"])
	}

	if disabled := openVPNPeerInfo(OpenVPNOption{}); disabled != nil {
		t.Fatalf("disabled web auth returned peer info: %v", disabled)
	}
	plain := openVPNPeerInfo(OpenVPNOption{PeerInfo: map[string]string{"UV_DEVICE_ID": "laptop-001"}})
	if plain["UV_DEVICE_ID"] != "laptop-001" {
		t.Fatalf("disabled web auth lost peer info: %v", plain)
	}
	if _, exists := plain["IV_SSO"]; exists {
		t.Fatalf("disabled web auth unexpectedly added IV_SSO: %v", plain)
	}
}

func TestNewOpenVPNWebAuthDefaults(t *testing.T) {
	option := OpenVPNOption{
		Name:     "openvpn-webauth",
		Server:   "vpn.example.com",
		Port:     1194,
		Proto:    "udp",
		Username: "test",
		Password: "test",
		CA:       newOpenVPNTestCA(t),
		WebAuth:  true,
	}
	outbound, err := NewOpenVPN(option)
	if err != nil {
		t.Fatal(err)
	}
	if outbound.option.HandshakeTimeout != openVPNWebAuthHandshakeTimeout {
		t.Fatalf("handshake timeout = %d, want %d", outbound.option.HandshakeTimeout, openVPNWebAuthHandshakeTimeout)
	}
	if outbound.config.PeerInfo["IV_SSO"] != "webauth" {
		t.Fatalf("peer info IV_SSO = %q", outbound.config.PeerInfo["IV_SSO"])
	}
	if outbound.config.OnWebAuth == nil {
		t.Fatal("web auth callback was not configured")
	}

	option.HandshakeTimeout = 42
	explicit, err := NewOpenVPN(option)
	if err != nil {
		t.Fatal(err)
	}
	if explicit.option.HandshakeTimeout != 42 {
		t.Fatalf("explicit handshake timeout = %d, want 42", explicit.option.HandshakeTimeout)
	}
}

func TestOpenVPNHandleWebAuth(t *testing.T) {
	outbound, err := NewOpenVPN(OpenVPNOption{
		Name:     "openvpn-webauth",
		Server:   "vpn.example.com",
		Port:     1194,
		Proto:    "udp",
		Username: "test",
		Password: "test",
		CA:       newOpenVPNTestCA(t),
		WebAuth:  true,
	})
	if err != nil {
		t.Fatal(err)
	}
	var opened []string
	outbound.webAuthOpen = func(rawURL string) error {
		opened = append(opened, rawURL)
		return nil
	}

	const authURL = "https://vpn.example.com/oauth2/start?state=test"
	outbound.handleWebAuth(ovpn.WebAuthRequest{URL: authURL})
	if len(opened) != 1 || opened[0] != authURL {
		t.Fatalf("opened URLs = %v, want [%s]", opened, authURL)
	}

	outbound.option.WebAuth = false
	outbound.handleWebAuth(ovpn.WebAuthRequest{URL: authURL})
	if len(opened) != 1 {
		t.Fatalf("disabled web auth opened browser: %v", opened)
	}
}
