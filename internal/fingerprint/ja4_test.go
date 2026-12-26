package fingerprint

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func selfSignedCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost", "labyrinth.example"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestJA4ListenerCapturesRealClientHello(t *testing.T) {
	rawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer rawLn.Close()

	ja4Ln := &JA4Listener{Listener: rawLn}
	cert := selfSignedCert(t)
	tlsCfg := &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
		NextProtos:   []string{"h2", "http/1.1"},
	}

	gotCh := make(chan ClientHelloInfo, 1)
	go func() {
		conn, err := ja4Ln.Accept()
		if err != nil {
			return
		}
		tlsConn := tls.Server(conn, tlsCfg)
		defer tlsConn.Close()
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		gotCh <- ExtractClientHello(tlsConn)
	}()

	clientConn, err := tls.Dial("tcp", rawLn.Addr().String(), &tls.Config{
		ServerName:         "labyrinth.example",
		InsecureSkipVerify: true, // test-only self-signed loopback cert
		NextProtos:         []string{"h2", "http/1.1"},
		MinVersion:         tls.VersionTLS13,
	})
	if err != nil {
		t.Fatalf("tls dial: %v", err)
	}
	clientConn.Close()

	select {
	case info := <-gotCh:
		if info.JA4 == "" {
			t.Fatalf("expected non-empty JA4 fingerprint")
		}
		parts := strings.Split(info.JA4, "_")
		if len(parts) != 3 || len(parts[0]) != 10 || len(parts[1]) != 12 || len(parts[2]) != 12 {
			t.Fatalf("unexpected JA4 format: %q", info.JA4)
		}
		if info.TLSVersion != "13" {
			t.Fatalf("expected TLS 1.3 (13), got %q", info.TLSVersion)
		}
		if info.SNI != "labyrinth.example" {
			t.Fatalf("expected SNI labyrinth.example, got %q", info.SNI)
		}
		if info.ALPN != "h2" {
			t.Fatalf("expected ALPN h2, got %q", info.ALPN)
		}
		if !strings.HasPrefix(info.JA4, "t13d") || !strings.HasSuffix(parts[0], "h2") {
			t.Fatalf("unexpected JA4 prefix/alpn: %q", info.JA4)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for ClientHello capture")
	}
}

func TestComputeJA4HDetectsHybridBotSpoofing(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "https://example.test/archive/node?d=4", nil)
	req.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/159.0.0.0 Safari/537.36 (compatible; meta-externalagent/1.1)")
	req.Header.Set("Accept", "text/html")

	fp := ComputeJA4H(req, ClientHelloInfo{TLSVersion: "13"})
	if fp.ClaimedBot != "meta-externalagent" {
		t.Fatalf("expected claimed_bot meta-externalagent, got %q", fp.ClaimedBot)
	}
	found := false
	for _, s := range fp.SpoofSignals {
		if s == "hybrid_browser_bot_ua" {
			found = true
		}
	}
	if !found {
		t.Fatalf("expected hybrid_browser_bot_ua signal, got %v", fp.SpoofSignals)
	}
	if !strings.HasPrefix(fp.JA4H, "ge11nn") {
		t.Fatalf("unexpected JA4H prefix: %q", fp.JA4H)
	}
}
