package openvpn

import (
	"bytes"
	"context"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/tls"
)

func TestParseWebAuthControlMessage(t *testing.T) {
	longURL := "https://vpn.example.com/auth?state=" + strings.Repeat("a", maxWebAuthURLLength)
	tests := []struct {
		name       string
		msg        string
		wantURL    string
		wantFlags  []string
		wantLegacy bool
		wantOK     bool
	}{
		{
			name:    "web auth without flags",
			msg:     "INFO_PRE,WEB_AUTH::https://vpn.example.com/oauth2/start?state=abc",
			wantURL: "https://vpn.example.com/oauth2/start?state=abc",
			wantOK:  true,
		},
		{
			name:      "web auth with external flag",
			msg:       "INFO_PRE,WEB_AUTH:external:https://vpn.example.com/login",
			wantURL:   "https://vpn.example.com/login",
			wantFlags: []string{"external"},
			wantOK:    true,
		},
		{
			name:      "web auth with multiple flags",
			msg:       "INFO_PRE,WEB_AUTH:hidden,external:https://vpn.example.com/login",
			wantURL:   "https://vpn.example.com/login",
			wantFlags: []string{"hidden", "external"},
			wantOK:    true,
		},
		{
			name:    "INFO variant",
			msg:     "INFO,WEB_AUTH::http://127.0.0.1:8080/login?state=abc",
			wantURL: "http://127.0.0.1:8080/login?state=abc",
			wantOK:  true,
		},
		{
			name:    "uppercase scheme",
			msg:     "INFO_PRE,WEB_AUTH::HTTPS://vpn.example.com/login",
			wantURL: "HTTPS://vpn.example.com/login",
			wantOK:  true,
		},
		{
			name:       "legacy open url",
			msg:        "INFO_PRE,OPEN_URL:https://vpn.example.com/legacy",
			wantURL:    "https://vpn.example.com/legacy",
			wantLegacy: true,
			wantOK:     true,
		},
		{name: "unrelated info pre", msg: "INFO_PRE,ACC:test", wantOK: false},
		{name: "unrelated info", msg: "INFO,ping", wantOK: false},
		{name: "auth pending", msg: "AUTH_PENDING,timeout 30", wantOK: false},
		{name: "missing flags separator", msg: "INFO_PRE,WEB_AUTH:https://vpn.example.com/login", wantOK: false},
		{name: "file scheme", msg: "INFO_PRE,WEB_AUTH::file:///etc/passwd", wantOK: false},
		{name: "javascript scheme", msg: "INFO_PRE,WEB_AUTH::javascript:alert(1)", wantOK: false},
		{name: "missing url", msg: "INFO_PRE,OPEN_URL:", wantOK: false},
		{name: "missing host", msg: "INFO_PRE,WEB_AUTH::https://", wantOK: false},
		{name: "too long", msg: "INFO_PRE,WEB_AUTH::" + longURL, wantOK: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := parseWebAuthControlMessage(tt.msg)
			if ok != tt.wantOK {
				t.Fatalf("ok = %v, want %v (request %+v)", ok, tt.wantOK, got)
			}
			if !ok {
				return
			}
			if got.URL != tt.wantURL {
				t.Fatalf("URL = %q, want %q", got.URL, tt.wantURL)
			}
			if got.Legacy != tt.wantLegacy {
				t.Fatalf("Legacy = %v, want %v", got.Legacy, tt.wantLegacy)
			}
			if len(got.Flags) != len(tt.wantFlags) {
				t.Fatalf("Flags = %v, want %v", got.Flags, tt.wantFlags)
			}
			for i := range tt.wantFlags {
				if got.Flags[i] != tt.wantFlags[i] {
					t.Fatalf("Flags = %v, want %v", got.Flags, tt.wantFlags)
				}
			}
		})
	}
}

func TestTakePushReplyWebAuth(t *testing.T) {
	reply, rest, ok := takePushReply([]byte("AUTH_PENDING,timeout 30\x00INFO_PRE,WEB_AUTH::https://vpn.example.com/auth?state=1\x00"))
	if ok {
		t.Fatal("web auth request unexpectedly completed the push reply")
	}
	if len(rest) != 0 {
		t.Fatalf("unexpected trailing bytes: %q", rest)
	}
	if reply == nil || reply.WebAuth == nil {
		t.Fatalf("web auth request was not parsed: %#v", reply)
	}
	if reply.WebAuth.URL != "https://vpn.example.com/auth?state=1" {
		t.Fatalf("web auth URL = %q", reply.WebAuth.URL)
	}
	if reply.AuthPendingTimeout != 30*time.Second || !pushHasAuthPending(reply) {
		t.Fatalf("AUTH_PENDING metadata lost: %#v", reply)
	}

	reply, _, ok = takePushReply([]byte("INFO_PRE,WEB_AUTH::https://vpn.example.com/auth?state=2\x00"))
	if ok || reply == nil || reply.WebAuth == nil {
		t.Fatalf("standalone web auth request not surfaced: ok=%v reply=%#v", ok, reply)
	}

	reply, _, ok = takePushReply([]byte("INFO_PRE,OPEN_URL:https://vpn.example.com/legacy\x00"))
	if ok || reply == nil || reply.WebAuth == nil || !reply.WebAuth.Legacy {
		t.Fatalf("legacy OPEN_URL request not surfaced: ok=%v reply=%#v", ok, reply)
	}

	reply, _, ok = takePushReply([]byte(
		"AUTH_PENDING,timeout 30\x00" +
			"INFO_PRE,WEB_AUTH:external:https://vpn.example.com/auth?state=3\x00" +
			"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,peer-id 1,cipher AES-128-GCM\x00",
	))
	if !ok {
		t.Fatal("final PUSH_REPLY did not complete")
	}
	if reply == nil || reply.WebAuth == nil || reply.WebAuth.URL != "https://vpn.example.com/auth?state=3" {
		t.Fatalf("web auth metadata lost from completed reply: %#v", reply)
	}
	if len(reply.WebAuth.Flags) != 1 || reply.WebAuth.Flags[0] != "external" {
		t.Fatalf("web auth flags = %v", reply.WebAuth.Flags)
	}
	if len(reply.Prefixes) != 1 || reply.Prefixes[0].String() != "10.8.0.2/24" {
		t.Fatalf("push reply prefixes = %v", reply.Prefixes)
	}
}

func TestWebAuthInitialHandshake(t *testing.T) {
	clientIO, serverIO := newMemoryPacketPair()
	certificate, caPEM := newTestTLSServerCertificate(t)
	const authURL = "https://vpn.example.com/oauth2/start?state=test-state"

	webAuthCh := make(chan WebAuthRequest, 2)
	client, err := newTestClient(&ClientConfig{
		Proto:      ProtoUDP,
		CA:         caPEM,
		Cipher:     CipherAES128GCM,
		Auth:       AuthSHA256,
		Username:   "test",
		RemoteHost: "server",
		RemotePort: 1194,
		PeerInfo:   map[string]string{"IV_SSO": "webauth"},
		OnWebAuth: func(req WebAuthRequest) {
			webAuthCh <- req
		},
	}, clientIO)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	type handshakeResult struct {
		push *PushReply
		err  error
	}
	handshakeCh := make(chan handshakeResult, 1)
	go func() {
		push, err := client.Handshake(ctx)
		handshakeCh <- handshakeResult{push: push, err: err}
	}()

	resetRaw, err := serverIO.ReadPacket(ctx)
	if err != nil {
		t.Fatal(err)
	}
	reset, _, _, err := DecodeControlPacket(nil, resetRaw)
	if err != nil {
		t.Fatal(err)
	}
	var serverID SessionID
	copy(serverID[:], []byte("server01"))
	serverControl := NewControlChannel(serverIO, nil, serverID)
	serverControl.SetRemoteSessionID(reset.LocalSession)
	serverControl.MarkReceived(reset.MessageID)
	serverControl.QueueAck(reset.MessageID)
	if _, err := serverControl.Send(ctx, PControlHardResetServerV2, nil); err != nil {
		t.Fatal(err)
	}

	serverConn := NewControlConn(serverControl)
	defer serverConn.Close()
	serverTLS := tls.Server(serverConn, &tls.Config{Certificates: []tls.Certificate{certificate}})
	if err := serverTLS.HandshakeContext(ctx); err != nil {
		t.Fatal(err)
	}
	clientKM2 := readClientKeyMethodBytes(t, serverTLS)
	if !bytes.Contains(clientKM2, []byte("IV_SSO=webauth")) {
		t.Fatalf("client KM2 peer info missing IV_SSO=webauth: %q", clientKM2)
	}
	if _, err := serverTLS.Write(marshalTestServerKeyMethod(t)); err != nil {
		t.Fatal(err)
	}
	pushRequest := readControlMessage(t, serverTLS)
	if pushRequest != PushRequest {
		t.Fatalf("push request = %q, want %q", pushRequest, PushRequest)
	}

	if _, err := serverTLS.Write([]byte(
		"AUTH_PENDING,timeout 30\x00" +
			"INFO_PRE,WEB_AUTH::" + authURL + "\x00",
	)); err != nil {
		t.Fatal(err)
	}
	select {
	case req := <-webAuthCh:
		if req.URL != authURL || req.Legacy || len(req.Flags) != 0 {
			t.Fatalf("web auth request = %#v", req)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case result := <-handshakeCh:
		t.Fatalf("handshake returned before web authentication completed: %+v", result)
	case <-time.After(50 * time.Millisecond):
	}

	if _, err := serverTLS.Write([]byte(
		"INFO_PRE,WEB_AUTH::" + authURL + "\x00" +
			"INFO_PRE,ACC:test\x00",
	)); err != nil {
		t.Fatal(err)
	}
	select {
	case req := <-webAuthCh:
		t.Fatalf("duplicate web auth request notified again: %#v", req)
	case <-time.After(100 * time.Millisecond):
	}

	if _, err := serverTLS.Write([]byte(
		"PUSH_REPLY,ifconfig 10.8.0.2 255.255.255.0,peer-id 1,cipher AES-128-GCM\x00",
	)); err != nil {
		t.Fatal(err)
	}
	select {
	case result := <-handshakeCh:
		if result.err != nil {
			t.Fatal(result.err)
		}
		if result.push == nil || result.push.WebAuth == nil || result.push.WebAuth.URL != authURL {
			t.Fatalf("web auth metadata missing from handshake reply: %#v", result.push)
		}
		if len(result.push.Prefixes) != 1 || result.push.Prefixes[0].String() != "10.8.0.2/24" {
			t.Fatalf("handshake prefixes = %v", result.push.Prefixes)
		}
	case <-ctx.Done():
		t.Fatal(ctx.Err())
	}
	select {
	case req := <-webAuthCh:
		t.Fatalf("unexpected extra web auth request: %#v", req)
	default:
	}
}

func TestConsumeRekeyPushNotifiesWebAuth(t *testing.T) {
	clientIO, _ := newMemoryPacketPair()
	var got []WebAuthRequest
	client, err := newTestClient(&ClientConfig{
		Username: "u",
		Password: "p",
		OnWebAuth: func(req WebAuthRequest) {
			got = append(got, req)
		},
	}, clientIO)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	client.push = &PushReply{PeerID: 7, AuthTokenPass: "SESS_ID_old"}
	client.leftoverTLS = []byte(
		"AUTH_PENDING,timeout 30\x00" +
			"INFO_PRE,WEB_AUTH::https://vpn.example.com/reauth?state=rekey\x00" +
			"INFO_PRE,WEB_AUTH::https://vpn.example.com/reauth?state=rekey\x00" +
			"PUSH_REPLY,auth-token SESS_ID_new\x00",
	)
	if err := client.consumeRekeyPushFrom(nil, nil); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].URL != "https://vpn.example.com/reauth?state=rekey" {
		t.Fatalf("web auth callbacks = %#v", got)
	}
	if client.authPass != "SESS_ID_new" {
		t.Fatalf("rotated auth token = %q", client.authPass)
	}
	if client.push == nil || client.push.WebAuth == nil || client.push.WebAuth.URL != got[0].URL {
		t.Fatalf("cached push lost web auth metadata: %#v", client.push)
	}
}

func readClientKeyMethodBytes(t *testing.T, conn net.Conn) []byte {
	t.Helper()
	buf := make([]byte, 0, 1024)
	tmp := make([]byte, 1024)
	for !clientKeyMethodComplete(buf) {
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	return buf
}

func readControlMessage(t *testing.T, conn net.Conn) string {
	t.Helper()
	buf := make([]byte, 0, 128)
	tmp := make([]byte, 128)
	for {
		if idx := bytes.IndexByte(buf, 0); idx >= 0 {
			return string(buf[:idx])
		}
		n, err := conn.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
		}
		if err != nil {
			t.Fatal(fmt.Errorf("read control message: %w", err))
		}
	}
}
