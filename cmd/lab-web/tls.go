package main

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"slices"
	"time"
)

const tlsTrials = 25

type handshakeSample struct {
	LatencyNS   int64 `json:"latencyNs"`
	ClientBytes int   `json:"clientBytes"`
	ServerBytes int   `json:"serverBytes"`
}

type tlsComparison struct {
	X25519      []handshakeSample `json:"x25519"`
	Hybrid      []handshakeSample `json:"hybrid"`
	Fingerprint string            `json:"fingerprint"`
	Trials      int               `json:"trials"`
}

func serveTLSComparison(w http.ResponseWriter, r *http.Request) {
	result, err := compareTLS(r.Context(), tlsTrials)
	if err != nil {
		http.Error(w, "TLS comparison failed. "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(result)
}

func compareTLS(ctx context.Context, trials int) (tlsComparison, error) {
	certificate, roots, err := labCertificate()
	if err != nil {
		return tlsComparison{}, err
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return tlsComparison{}, err
	}
	defer listener.Close()

	result := tlsComparison{
		Fingerprint: fmt.Sprintf("%x", sha256.Sum256(certificate.Certificate[0])),
		Trials:      trials,
	}
	groups := []tls.CurveID{tls.X25519, tls.X25519MLKEM768}
	serverBase := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{certificate}, SessionTicketsDisabled: true,
	}
	clientBase := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: roots, ServerName: "pqc-lab.local", SessionTicketsDisabled: true,
	}

	for i := range trials {
		// Alternate the order so one group does not consistently run first.
		order := slices.Clone(groups)
		if i%2 == 1 {
			slices.Reverse(order)
		}
		for _, group := range order {
			serverConfig, clientConfig := serverBase.Clone(), clientBase.Clone()
			serverConfig.CurvePreferences = []tls.CurveID{group}
			clientConfig.CurvePreferences = []tls.CurveID{group}
			sample, err := measureHandshake(ctx, listener, clientConfig, serverConfig, group)
			if err != nil {
				return tlsComparison{}, fmt.Errorf("%s: %w", group, err)
			}
			if group == tls.X25519 {
				result.X25519 = append(result.X25519, sample)
			} else {
				result.Hybrid = append(result.Hybrid, sample)
			}
		}
	}
	return result, nil
}

func labCertificate() (tls.Certificate, *x509.CertPool, error) {
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "PQC Lab TLS"},
		DNSNames: []string{"pqc-lab.local"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		return tls.Certificate{}, nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, roots, nil
}

type countedConn struct {
	net.Conn
	written int
}

func (conn *countedConn) Write(data []byte) (int, error) {
	n, err := conn.Conn.Write(data)
	conn.written += n
	return n, err
}

func measureHandshake(ctx context.Context, listener net.Listener, clientConfig, serverConfig *tls.Config, group tls.CurveID) (handshakeSample, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	clientConn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		return handshakeSample{}, err
	}
	defer clientConn.Close()
	serverConn, err := listener.Accept()
	if err != nil {
		return handshakeSample{}, err
	}
	defer serverConn.Close()

	clientWire := &countedConn{Conn: clientConn}
	serverWire := &countedConn{Conn: serverConn}
	client := tls.Client(clientWire, clientConfig)
	server := tls.Server(serverWire, serverConfig)

	complete := make(chan error, 1)
	start := time.Now()
	go func() { complete <- server.HandshakeContext(ctx) }()
	clientErr := client.HandshakeContext(ctx)
	serverErr := <-complete
	elapsed := time.Since(start).Nanoseconds()
	if clientErr != nil {
		return handshakeSample{}, clientErr
	}
	if serverErr != nil {
		return handshakeSample{}, serverErr
	}
	state := client.ConnectionState()
	if state.Version != tls.VersionTLS13 || state.CurveID != group || server.ConnectionState().CurveID != group ||
		state.DidResume || server.ConnectionState().DidResume || len(state.VerifiedChains) == 0 {
		return handshakeSample{}, fmt.Errorf("unexpected TLS version, group, resumption, or certificate verification state")
	}
	return handshakeSample{LatencyNS: elapsed, ClientBytes: clientWire.written, ServerBytes: serverWire.written}, nil
}
