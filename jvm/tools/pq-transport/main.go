// Command seallar-pq-transport performs one enrolled PQ mTLS exchange for the Seallar SDKs.
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"time"
)

const (
	hostname            = "api.seallar.com"
	origin              = "https://" + hostname
	authority           = hostname + ":443"
	environmentHeader   = "X-Seallar-Environment"
	certificateLimit    = 64 << 10
	requestLimit        = 1 << 20
	requestBodyLimit    = 640 << 10
	responseHeaderLimit = 64 << 10
	responseBodyLimit   = 192 << 10
	responseWireLimit   = responseBodyLimit + responseHeaderLimit
)

var (
	readPath     = regexp.MustCompile(`^/v1/(signing-keys|signing-requests)/[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)
	walletStatus = regexp.MustCompile(`^/v1/signing-requests/[A-Za-z0-9][A-Za-z0-9_-]{0,127}\?target=wallet$`)
	activatePath = regexp.MustCompile(`^/v1/signing-keys/[A-Za-z0-9][A-Za-z0-9_-]{0,127}/activate$`)
)

// Optionally bind a private source interface for a fixed NAT egress.
var sourceIPv4 string

func sourceBinding(value string) (string, *net.TCPAddr, error) {
	if value == "" {
		return "tcp", nil, nil
	}
	addr, err := netip.ParseAddr(value)
	if err != nil || !addr.Is4() || !addr.IsPrivate() || addr.String() != value {
		return "", nil, errors.New("invalid reviewed private IPv4 source")
	}
	return "tcp4", &net.TCPAddr{IP: net.IP(addr.AsSlice())}, nil
}

type wireRequest struct {
	Method  string            `json:"method"`
	Path    string            `json:"path"`
	Headers map[string]string `json:"headers"`
	Body    []byte            `json:"body"`
}

type wireResponse struct {
	Status  int         `json:"status"`
	Headers http.Header `json:"headers"`
	Body    []byte      `json:"body"`
	TLS     evidence    `json:"tls"`
}

type evidence struct {
	Version      string `json:"version"`
	Curve        string `json:"curve"`
	ALPN         string `json:"alpn"`
	ServerKey    string `json:"server_key"`
	ClientKey    string `json:"client_key"`
	VerifiedName string `json:"verified_name"`
}

func privateFile(dir *os.Root, name string) ([]byte, error) {
	info, err := dir.Lstat(name)
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		info.Size() < 1 || info.Size() > certificateLimit {
		return nil, errors.New("expected a private enrollment file")
	}
	file, err := dir.Open(name)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("enrollment file changed while opening")
	}
	contents, err := io.ReadAll(io.LimitReader(file, certificateLimit+1))
	if err != nil || len(contents) < 1 || len(contents) > certificateLimit {
		return nil, errors.New("invalid enrollment file size")
	}
	return contents, nil
}

func isMLDSA65(certificate *x509.Certificate) bool {
	key, ok := certificate.PublicKey.(*mldsa.PublicKey)
	return ok && key.Parameters() == mldsa.MLDSA65() && certificate.SignatureAlgorithm == x509.MLDSA65
}

func connectionConfig(dir string, serverPin, clientPin [sha256.Size]byte) (*tls.Config, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("expected a private enrollment directory")
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	defer root.Close()
	opened, err := root.Stat(".")
	if err != nil || !os.SameFile(info, opened) || opened.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("enrollment directory changed while opening")
	}
	rootPEM, err := privateFile(root, "pq-roots.pem")
	if err != nil {
		return nil, err
	}
	trusted := x509.NewCertPool()
	if !trusted.AppendCertsFromPEM(rootPEM) {
		return nil, errors.New("missing enrolled server trust anchors")
	}
	certPEM, err := privateFile(root, "pq-client.pem")
	if err != nil {
		return nil, err
	}
	keyPEM, err := privateFile(root, "pq-client-key.pem")
	if err != nil {
		return nil, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	clear(keyPEM)
	if err != nil || len(pair.Certificate) == 0 {
		return nil, errors.New("invalid enrolled client key pair")
	}
	for index, encoded := range pair.Certificate {
		cert, err := x509.ParseCertificate(encoded)
		if err != nil || !isMLDSA65(cert) {
			return nil, errors.New("client certificate chain must use ML-DSA-65")
		}
		if index == 0 && (sha256.Sum256(cert.Raw) != clientPin || cert.IsCA ||
			cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageClientAuth)) {
			return nil, errors.New("client certificate differs from the enrolled identity")
		}
	}
	return &tls.Config{
		ServerName:             hostname,
		RootCAs:                trusted,
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       []tls.CurveID{tls.X25519MLKEM768},
		NextProtos:             []string{"seallar-pq-mtls/1", "http/1.1"},
		Certificates:           []tls.Certificate{pair},
		SessionTicketsDisabled: true,
		VerifyConnection: func(state tls.ConnectionState) error {
			if state.DidResume || state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 ||
				state.ServerName != hostname || state.NegotiatedProtocol != "http/1.1" ||
				len(state.PeerCertificates) == 0 || len(state.VerifiedChains) == 0 ||
				sha256.Sum256(state.PeerCertificates[0].Raw) != serverPin {
				return errors.New("server handshake does not match the enrolled PQ route")
			}
			for _, chain := range state.VerifiedChains {
				if len(chain) < 2 || sha256.Sum256(chain[0].Raw) != serverPin {
					return errors.New("missing verified server CA chain")
				}
				for _, certificate := range chain {
					if !isMLDSA65(certificate) {
						return errors.New("server trust chain must use ML-DSA-65")
					}
				}
			}
			return nil
		},
	}, nil
}

func request(input wireRequest) (*http.Request, error) {
	walletLookup := input.Method == http.MethodGet && walletStatus.MatchString(input.Path)
	allowed := input.Method == http.MethodGet && readPath.MatchString(input.Path) || walletLookup ||
		input.Method == http.MethodPost && (activatePath.MatchString(input.Path) ||
			input.Path == "/oauth/token" || input.Path == "/v1/approval-challenges" || input.Path == "/v1/signing-requests")
	if !allowed || len(input.Body) > requestBodyLimit || input.Method == http.MethodGet && len(input.Body) != 0 {
		return nil, errors.New("request outside the Seallar signing contract")
	}
	req, err := http.NewRequest(input.Method, origin+input.Path, bytes.NewReader(input.Body))
	if err != nil {
		return nil, err
	}
	req.Close = true
	for name, value := range input.Headers {
		header := http.CanonicalHeaderKey(name)
		if header != "Accept" && header != "Content-Type" && header != "Authorization" && header != environmentHeader {
			return nil, errors.New("header outside the Seallar signing contract")
		}
		if _, exists := req.Header[header]; exists {
			return nil, errors.New("duplicate request header")
		}
		for _, character := range value {
			if character < ' ' || character > '~' {
				return nil, errors.New("invalid request header character")
			}
		}
		req.Header.Set(header, value)
	}
	if env := req.Header.Get(environmentHeader); env != "sandbox" && (env != "production" || walletLookup) {
		return nil, errors.New("expected a registered signing environment")
	}
	return req, nil
}

func exchange(dir, address string, serverPin, clientPin [sha256.Size]byte, input wireRequest) (wireResponse, error) {
	var result wireResponse
	req, err := request(input)
	if err != nil {
		return result, err
	}
	config, err := connectionConfig(dir, serverPin, clientPin)
	if err != nil {
		return result, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 14*time.Second)
	defer cancel()
	network, local, err := sourceBinding(sourceIPv4)
	if err != nil {
		return result, err
	}
	dialer := tls.Dialer{NetDialer: &net.Dialer{Timeout: 8 * time.Second, LocalAddr: local}, Config: config}
	conn, err := dialer.DialContext(ctx, network, address)
	if err != nil {
		return result, err
	}
	defer conn.Close()
	state := conn.(*tls.Conn).ConnectionState()
	if len(state.LocalCertificate) == 0 || sha256.Sum256(state.LocalCertificate[0]) != clientPin {
		return result, errors.New("the enrolled client certificate was not used")
	}
	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		return result, err
	}
	// A direct request on a fresh, verified connection rules out forwarding and replay by an HTTP client.
	if err := req.Write(conn); err != nil {
		return result, err
	}
	limited := &io.LimitedReader{R: conn, N: responseHeaderLimit}
	res, err := http.ReadResponse(bufio.NewReader(limited), req)
	if err != nil || limited.N == 0 {
		return result, errors.New("invalid or oversized gateway response headers")
	}
	if res.Proto != "HTTP/1.1" || res.StatusCode < 200 || (res.StatusCode >= 300 && res.StatusCode < 400) || res.StatusCode > 599 {
		return result, errors.New("unexpected gateway response status or protocol")
	}
	if values := res.Header.Values(environmentHeader); len(values) != 1 || values[0] != req.Header.Get(environmentHeader) {
		return result, errors.New("gateway response environment does not match")
	}
	limited.N += responseWireLimit - responseHeaderLimit + 1
	body, err := io.ReadAll(io.LimitReader(res.Body, responseBodyLimit+1))
	if err != nil || limited.N == 0 || len(body) > responseBodyLimit {
		return result, errors.New("gateway response is incomplete or exceeds its bound")
	}
	return wireResponse{
		Status: res.StatusCode, Headers: res.Header, Body: body,
		TLS: evidence{"TLS 1.3", "X25519MLKEM768", "http/1.1", "ML-DSA-65", "ML-DSA-65", hostname},
	}, nil
}

func pin(value string) ([sha256.Size]byte, error) {
	var zero [sha256.Size]byte
	raw, err := hex.DecodeString(value)
	if err != nil || len(raw) != sha256.Size || [sha256.Size]byte(raw) == zero {
		return zero, errors.New("expected a nonzero leaf DER SHA-256 pin")
	}
	return [sha256.Size]byte(raw), nil
}

func readRequest(r io.Reader) (wireRequest, error) {
	var input wireRequest
	data, err := io.ReadAll(io.LimitReader(r, requestLimit+1))
	if err != nil || len(data) > requestLimit {
		return input, errors.New("invalid transport request size")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&input) != nil || decoder.Decode(new(any)) != io.EOF {
		return input, errors.New("expected one transport request object")
	}
	return input, nil
}

func run(args []string, in io.Reader, out io.Writer) error {
	if len(args) != 3 {
		return errors.New("usage: seallar-pq-transport <enrollment-dir> <server-leaf-sha256> <client-leaf-sha256>")
	}
	server, err := pin(args[1])
	if err != nil {
		return err
	}
	client, err := pin(args[2])
	if err != nil || server == client {
		return errors.New("expected distinct leaf pins")
	}
	input, err := readRequest(in)
	if err != nil {
		return err
	}
	response, err := exchange(args[0], authority, server, client, input)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(response)
}

func main() {
	if err := run(os.Args[1:], os.Stdin, os.Stdout); err != nil {
		// Credentials, request bytes and upstream error details must remain out of logs.
		fmt.Fprintln(os.Stderr, "Seallar PQ mTLS transport failed")
		os.Exit(1)
	}
}
