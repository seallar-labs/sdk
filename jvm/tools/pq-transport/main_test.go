package main

import (
	"bufio"
	"bytes"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTrialSourceBinding(t *testing.T) {
	if network, addr, err := sourceBinding(""); network != "tcp" || addr != nil || err != nil {
		t.Fatal("default routing changed")
	}
	network, addr, err := sourceBinding("10.0.0.7")
	if err != nil || network != "tcp4" || addr.IP.String() != "10.0.0.7" {
		t.Fatal("fixed egress source did not bind")
	}
	for _, value := range []string{"0.0.0.0", "127.0.0.1", "192.0.2.1", "::ffff:10.0.0.7"} {
		if _, _, err := sourceBinding(value); err == nil {
			t.Fatalf("invalid source was accepted: %s", value)
		}
	}
}

func TestSigningRoutes(t *testing.T) {
	for _, example := range []struct{ method, path string }{
		{"POST", "/oauth/token"},
		{"GET", "/v1/signing-keys/client-key"},
		{"POST", "/v1/signing-keys/client-key/activate"},
		{"POST", "/v1/approval-challenges"},
		{"POST", "/v1/signing-requests"},
		{"GET", "/v1/signing-requests/client-request"},
	} {
		for _, environment := range []string{"production", "sandbox"} {
			req, err := request(wireRequest{Method: example.method, Path: example.path, Headers: map[string]string{environmentHeader: environment}})
			if err != nil || req.URL.String() != origin+example.path || !req.Close || req.Header.Get(environmentHeader) != environment {
				t.Errorf("did not build direct %s request %s %s: %v", environment, example.method, example.path, err)
			}
		}
	}
	for _, example := range []wireRequest{
		{Method: "POST", Path: "//elsewhere.example/oauth/token"},
		{Method: "GET", Path: "/v1/signing-requests/id?other=tenant"},
		{Method: "GET", Path: "/v1/signing-requests/%2Fid"},
		{Method: "GET", Path: "/v1/signing-requests/."},
		{Method: "GET", Path: "/v1/signing-requests/id", Body: []byte("body")},
		{Method: "POST", Path: "/v1/signing-requests/id"},
	} {
		example.Headers = map[string]string{environmentHeader: "production"}
		if _, err := request(example); err == nil {
			t.Errorf("accepted out-of-contract request %s %s", example.Method, example.Path)
		}
	}
	for _, headers := range []map[string]string{
		{},
		{environmentHeader: "Sandbox"},
		{environmentHeader: "sandbox, production"},
		{environmentHeader: "sandbox", "x-seallar-environment": "production"},
		{environmentHeader: "production", "Host": "elsewhere.example"},
		{environmentHeader: "production", "Authorization": "first", "authorization": "second"},
		{environmentHeader: "production", "Authorization": "token\r\nInjected: value"},
	} {
		if _, err := request(wireRequest{Method: "GET", Path: "/v1/signing-requests/id", Headers: headers}); err == nil {
			t.Errorf("accepted out-of-contract headers %v", headers)
		}
	}
}

func TestTransportRejectsDestinationOverride(t *testing.T) {
	if err := run([]string{"keys", strings.Repeat("a", 64), strings.Repeat("b", 64), "127.0.0.1:9000"},
		strings.NewReader("{}"), io.Discard); err == nil {
		t.Fatal("unexpected public destination override")
	}
}

func TestCanonicalWalletStatusIsSandboxOnly(t *testing.T) {
	path := "/v1/signing-requests/request-1?target=wallet"
	headers := map[string]string{environmentHeader: "sandbox"}
	status, err := request(wireRequest{Method: "GET", Path: path, Headers: headers})
	if err != nil || status.URL.RequestURI() != path {
		t.Fatalf("sandbox wallet status did not preserve its target: %v", err)
	}
	for _, input := range []wireRequest{
		{Method: "GET", Path: path, Headers: map[string]string{environmentHeader: "production"}},
		{Method: "POST", Path: path, Headers: headers},
		{Method: "GET", Path: path + "&target=key", Headers: headers},
		{Method: "GET", Path: "/v1/signing-requests/request-1?target=%77allet", Headers: headers},
		{Method: "GET", Path: "/v1/signing-keys/key-1?target=wallet", Headers: headers},
	} {
		if _, err := request(input); err == nil {
			t.Errorf("accepted a noncanonical wallet lookup: %s %s", input.Method, input.Path)
		}
	}
}

func TestTransportAcceptsFullSizeSDKSubmission(t *testing.T) {
	signatures := make([]map[string]string, 8)
	for i := range signatures {
		signatures[i] = map[string]string{
			"approver_id": fmt.Sprintf("reviewer-%d", i),
			"signature":   strings.Repeat("A", 66476),
		}
	}
	original := base64.StdEncoding.EncodeToString(make([]byte, 8192))
	body, err := json.Marshal(map[string]any{
		"target": map[string]string{"id": "enrolled-key", "kind": "key"},
		"action": "sign",
		"intent": map[string]any{
			"request_id": "reviewed-request",
			"original":   original,
			"approval":   map[string]any{"expires_at": 1, "signatures": signatures},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(wireRequest{
		Method:  "POST",
		Path:    "/v1/signing-requests",
		Headers: map[string]string{environmentHeader: "production"},
		Body:    body,
	})
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := readRequest(bytes.NewReader(encoded))
	if err != nil {
		t.Fatalf("the complete SDK request must fit the IPC bound: %v", err)
	}
	if _, err := request(decoded); err != nil || !bytes.Equal(decoded.Body, body) {
		t.Fatalf("the supported signing payload must fit without changes: %v", err)
	}
}

func issueCertificate(t *testing.T, spec, issuer *x509.Certificate, issuerKey *mldsa.PrivateKey) ([]byte, *mldsa.PrivateKey) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	if issuer == nil {
		issuer, issuerKey = spec, key
	}
	cert, err := x509.CreateCertificate(rand.Reader, spec, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	termed, err := x509.ParseCertificate(cert)
	if err != nil || !isMLDSA65(termed) {
		t.Fatalf("fixture is not ML-DSA-65: %v", err)
	}
	return cert, key
}

func certificateSpec(serial int64) *x509.Certificate {
	now := time.Now()
	return &x509.Certificate{
		SerialNumber:       big.NewInt(serial),
		NotBefore:          now.Add(-time.Hour),
		NotAfter:           now.Add(time.Hour),
		SignatureAlgorithm: x509.MLDSA65,
	}
}

func enrollment(t *testing.T) (string, tls.Certificate, *x509.CertPool, [sha256.Size]byte, [sha256.Size]byte) {
	t.Helper()
	ca := certificateSpec(1)
	ca.IsCA = true
	ca.BasicConstraintsValid = true
	ca.KeyUsage = x509.KeyUsageCertSign
	rootDER, rootKey := issueCertificate(t, ca, nil, nil)
	rootCert, err := x509.ParseCertificate(rootDER)
	if err != nil {
		t.Fatal(err)
	}
	server := certificateSpec(2)
	server.DNSNames = []string{hostname}
	server.KeyUsage = x509.KeyUsageDigitalSignature
	server.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	serverDER, serverKey := issueCertificate(t, server, rootCert, rootKey)
	client := certificateSpec(3)
	client.KeyUsage = x509.KeyUsageDigitalSignature
	client.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	clientDER, clientKey := issueCertificate(t, client, rootCert, rootKey)
	clientKeyDER, err := x509.MarshalPKCS8PrivateKey(clientKey)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for filename, block := range map[string]pem.Block{
		"pq-roots.pem":      {Type: "CERTIFICATE", Bytes: rootDER},
		"pq-client.pem":     {Type: "CERTIFICATE", Bytes: clientDER},
		"pq-client-key.pem": {Type: "PRIVATE KEY", Bytes: clientKeyDER},
	} {
		if err := os.WriteFile(filepath.Join(dir, filename), pem.EncodeToMemory(&block), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	roots := x509.NewCertPool()
	roots.AddCert(rootCert)
	return dir, tls.Certificate{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}, roots,
		sha256.Sum256(serverDER), sha256.Sum256(clientDER)
}

func listen(t *testing.T) *net.TCPListener {
	t.Helper()
	addr := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)}
	listener, err := net.ListenTCP("tcp4", addr)
	if err != nil {
		t.Fatal(err)
	}
	if err := listener.SetDeadline(time.Now().Add(3 * time.Second)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	return listener
}

func TestPQMTLSRoundTrip(t *testing.T) {
	dir, server, trust, serverPin, clientPin := enrollment(t)
	config := &tls.Config{
		Certificates: []tls.Certificate{server}, ClientCAs: trust, ClientAuth: tls.RequireAndVerifyClientCert,
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, NextProtos: []string{"http/1.1"},
	}
	for _, test := range []struct {
		name      string
		mutate    func(*tls.Config, *[sha256.Size]byte)
		env       string
		response  string
		transport bool
		http      bool
	}{
		{"exact PQ mTLS", func(*tls.Config, *[sha256.Size]byte) {}, "production", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Seallar-Environment: production\r\nConnection: close\r\n\r\n{}", true, true},
		{"sandbox PQ mTLS", func(*tls.Config, *[sha256.Size]byte) {}, "sandbox", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Seallar-Environment: sandbox\r\nConnection: close\r\n\r\n{}", true, true},
		{"sandbox response mismatch", func(*tls.Config, *[sha256.Size]byte) {}, "sandbox", "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nX-Seallar-Environment: production\r\nConnection: close\r\n\r\n{}", true, false},
		{"sandbox response missing environment", func(*tls.Config, *[sha256.Size]byte) {}, "sandbox", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n", true, false},
		{"sandbox response duplicate environment", func(*tls.Config, *[sha256.Size]byte) {}, "sandbox", "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-Seallar-Environment: sandbox\r\nX-Seallar-Environment: sandbox\r\n\r\n", true, false},
		{"classical group", func(c *tls.Config, _ *[sha256.Size]byte) { c.CurvePreferences = []tls.CurveID{tls.X25519} }, "production", "", false, false},
		{"TLS 1.2", func(c *tls.Config, _ *[sha256.Size]byte) {
			c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
		}, "production", "", false, false},
		{"no client certificate", func(c *tls.Config, _ *[sha256.Size]byte) { c.ClientAuth = tls.NoClientCert }, "production", "", false, false},
		{"misbound leaf pin", func(_ *tls.Config, pin *[sha256.Size]byte) { pin[0] ^= 1 }, "production", "", false, false},
		{"redirect", func(*tls.Config, *[sha256.Size]byte) {}, "production", "HTTP/1.1 302 Found\r\nLocation: https://localhost/\r\nContent-Length: 0\r\n\r\n", true, false},
		{"oversized header", func(*tls.Config, *[sha256.Size]byte) {}, "production", "HTTP/1.1 200 OK\r\nX-Overlong: " + strings.Repeat("z", responseHeaderLimit) + "\r\nContent-Length: 0\r\n\r\n", true, false},
		{"oversized body", func(*tls.Config, *[sha256.Size]byte) {}, "production", fmt.Sprintf("HTTP/1.1 200 OK\r\nX-Seallar-Environment: production\r\nContent-Length: %d\r\n\r\n%s", responseBodyLimit+1, strings.Repeat("z", responseBodyLimit+1)), true, false},
	} {
		t.Run(test.name, func(t *testing.T) {
			cfg := config.Clone()
			pin := serverPin
			test.mutate(cfg, &pin)
			listener := listen(t)
			seenHTTP := make(chan bool, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					seenHTTP <- false
					return
				}
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(3 * time.Second))
				peer := tls.Server(conn, cfg)
				reader := bufio.NewReader(peer)
				if _, err := reader.Peek(1); err != nil {
					seenHTTP <- false
					return
				}
				seenHTTP <- true
				req, err := http.ReadRequest(reader)
				if err != nil || req.Host != hostname || req.URL.Path != "/v1/signing-requests/reviewed-id" || req.Header.Get(environmentHeader) != test.env {
					t.Error("missing canonical HTTP request on the accepted connection")
					return
				}
				io.WriteString(peer, test.response)
			}()
			result, err := exchange(dir, listener.Addr().String(), pin, clientPin, wireRequest{
				Method: "GET", Path: "/v1/signing-requests/reviewed-id", Headers: map[string]string{environmentHeader: test.env},
			})
			if observed := <-seenHTTP; observed != test.transport {
				t.Errorf("expected HTTP forwarded=%t, got %t", test.transport, observed)
			}
			if (err == nil) != test.http {
				t.Fatalf("unexpected exchange outcome: %v", err)
			}
			if err == nil && (result.Status != 200 || !bytes.Equal(result.Body, []byte("{}")) ||
				result.TLS.Curve != "X25519MLKEM768" || result.TLS.ClientKey != "ML-DSA-65") {
				t.Errorf("unexpected response evidence: %+v", result)
			}
		})
	}
	badClient := clientPin
	badClient[0] ^= 1
	if _, err := connectionConfig(dir, serverPin, badClient); err == nil {
		t.Fatal("accepted a client pin that differs from the enrolled leaf")
	}
}
