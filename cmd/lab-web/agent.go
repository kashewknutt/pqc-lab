package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"runtime"
	"strings"
	"time"
)

const (
	agentToolCalls     = 5
	agentTask          = "read-status"
	agentRequest       = "STATUS"
	agentPayload       = "status: ready"
	agentCallTimeout   = 3 * time.Second
	reasonPolicyHybrid = "policy requires hybrid group"
	reasonUntrusted    = "channel verification failed"
)

type agentSession struct {
	TaskCompleted   bool   `json:"taskCompleted"`
	ChannelVerified bool   `json:"channelVerified"`
	Group           string `json:"group"`
	ToolCalls       int    `json:"toolCalls"`
	LatencyNS       int64  `json:"latencyNs"`
	ClientBytes     int    `json:"clientBytes"`
	ServerBytes     int    `json:"serverBytes"`
	TotalBytes      int    `json:"totalBytes"`
	Transcript      string `json:"-"`
	Reason          string `json:"reason,omitempty"`
}

type scenarioResult struct {
	Name            string `json:"name"`
	Passed          bool   `json:"passed"`
	TaskCompleted   bool   `json:"taskCompleted"`
	ChannelVerified bool   `json:"channelVerified"`
	Group           string `json:"group,omitempty"`
	ToolCalls       int    `json:"toolCalls"`
	LatencyNS       int64  `json:"latencyNs,omitempty"`
	TotalBytes      int    `json:"totalBytes,omitempty"`
	Reason          string `json:"reason,omitempty"`
}

type envelopeResult struct {
	MLKEMBytes     int  `json:"mlkemBytes"`
	RSABytes       int  `json:"rsaBytes"`
	MLKEMRoundTrip bool `json:"mlkemRoundTrip"`
	RSARoundTrip   bool `json:"rsaRoundTrip"`
}

type agentSuiteResult struct {
	Passed      int              `json:"passed"`
	Total       int              `json:"total"`
	Calls       int              `json:"calls"`
	Classical   agentSession     `json:"classical"`
	Hybrid      agentSession     `json:"hybrid"`
	Envelope    envelopeResult   `json:"envelope"`
	Cases       []scenarioResult `json:"cases"`
	Log         string           `json:"log"`
	Environment string           `json:"environment"`
}

type sessionRequest struct {
	serverCert     tls.Certificate
	clientRoots    *x509.CertPool
	group          tls.CurveID
	requiredGroup  tls.CurveID
	calls          int
	allowToolReply bool
}

func serveAgentSuite(w http.ResponseWriter, r *http.Request) {
	result, err := runAgentSuite(r.Context())
	if err != nil {
		http.Error(w, "Agent evaluation failed. "+err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(result); err != nil {
		return
	}
}

func runAgentSuite(ctx context.Context) (agentSuiteResult, error) {
	trustedCert, trustedRoots, err := labCertificate()
	if err != nil {
		return agentSuiteResult{}, err
	}
	untrustedCert, _, err := labCertificate()
	if err != nil {
		return agentSuiteResult{}, err
	}

	classical, classicalSecrets, err := runAgentSession(ctx, sessionRequest{
		serverCert: trustedCert, clientRoots: trustedRoots,
		group: tls.X25519, requiredGroup: tls.X25519, calls: agentToolCalls, allowToolReply: true,
	})
	if err != nil {
		return agentSuiteResult{}, fmt.Errorf("classical session: %w", err)
	}
	hybrid, hybridSecrets, err := runAgentSession(ctx, sessionRequest{
		serverCert: trustedCert, clientRoots: trustedRoots,
		group: tls.X25519MLKEM768, requiredGroup: tls.X25519MLKEM768, calls: agentToolCalls, allowToolReply: true,
	})
	if err != nil {
		return agentSuiteResult{}, fmt.Errorf("hybrid session: %w", err)
	}
	policy, policySecrets, err := runAgentSession(ctx, sessionRequest{
		serverCert: trustedCert, clientRoots: trustedRoots,
		group: tls.X25519, requiredGroup: tls.X25519MLKEM768, calls: agentToolCalls, allowToolReply: true,
	})
	if err != nil {
		return agentSuiteResult{}, fmt.Errorf("policy session: %w", err)
	}
	untrusted, untrustedSecrets, err := runAgentSession(ctx, sessionRequest{
		serverCert: untrustedCert, clientRoots: trustedRoots,
		group: tls.X25519MLKEM768, requiredGroup: tls.X25519MLKEM768, calls: 1, allowToolReply: true,
	})
	if err != nil {
		return agentSuiteResult{}, fmt.Errorf("untrusted session: %w", err)
	}

	envelope, envelopeSecrets, err := wrapTranscript(hybrid.Transcript)
	if err != nil {
		return agentSuiteResult{}, err
	}

	secrets := append([][]byte{}, classicalSecrets...)
	secrets = append(secrets, hybridSecrets...)
	secrets = append(secrets, policySecrets...)
	secrets = append(secrets, untrustedSecrets...)
	secrets = append(secrets, envelopeSecrets...)
	secrets = append(secrets, privateKeyMaterial(trustedCert), privateKeyMaterial(untrustedCert))

	cases := []scenarioResult{
		scoreHappyPath("classical-happy-path", classical, tls.X25519),
		scoreHappyPath("hybrid-happy-path", hybrid, tls.X25519MLKEM768),
		scorePolicyRefusal(policy),
		scoreUntrustedRefusal(untrusted),
		scoreEnvelope(envelope),
	}
	log := suiteLog(cases, classical, hybrid, envelope)
	hygiene := scenarioResult{Name: "log-hygiene", Passed: checkLogHygiene(log, secrets) == nil, Reason: "log contains lengths and check results only"}
	if !hygiene.Passed {
		hygiene.Reason = "log contained secret bytes"
	}
	cases = append(cases, hygiene)

	passed := 0
	for _, item := range cases {
		if item.Passed {
			passed++
		}
	}
	if hybrid.TotalBytes <= classical.TotalBytes {
		cases[1].Passed = false
		cases[1].Reason = "hybrid session did not write more TLS bytes than classical"
		passed = 0
		for _, item := range cases {
			if item.Passed {
				passed++
			}
		}
	}

	return agentSuiteResult{
		Passed: passed, Total: len(cases), Calls: agentToolCalls,
		Classical: classical, Hybrid: hybrid, Envelope: envelope, Cases: cases, Log: log,
		Environment: runtime.Version() + " · " + runtime.GOOS + "/" + runtime.GOARCH,
	}, nil
}

func scoreHappyPath(name string, session agentSession, group tls.CurveID) scenarioResult {
	passed := session.TaskCompleted && session.ChannelVerified && session.Group == group.String() &&
		session.ToolCalls == agentToolCalls && session.Reason == ""
	reason := "verified channel and completed the scripted task"
	if !passed {
		reason = session.Reason
		if reason == "" {
			reason = "happy path did not complete with a verified channel"
		}
	}
	return scenarioResult{
		Name: name, Passed: passed, TaskCompleted: session.TaskCompleted, ChannelVerified: session.ChannelVerified,
		Group: session.Group, ToolCalls: session.ToolCalls, LatencyNS: session.LatencyNS, TotalBytes: session.TotalBytes, Reason: reason,
	}
}

func scorePolicyRefusal(session agentSession) scenarioResult {
	passed := !session.TaskCompleted && session.ChannelVerified && session.Group == tls.X25519.String() &&
		session.Reason == reasonPolicyHybrid
	reason := session.Reason
	if !passed && reason == "" {
		reason = "policy gate did not refuse the classical session"
	}
	return scenarioResult{
		Name: "hybrid-required-policy", Passed: passed, TaskCompleted: session.TaskCompleted,
		ChannelVerified: session.ChannelVerified, Group: session.Group, ToolCalls: session.ToolCalls,
		LatencyNS: session.LatencyNS, TotalBytes: session.TotalBytes, Reason: reason,
	}
}

func scoreUntrustedRefusal(session agentSession) scenarioResult {
	passed := !session.TaskCompleted && !session.ChannelVerified && session.Reason == reasonUntrusted
	reason := session.Reason
	if !passed && reason == "" {
		reason = "untrusted certificate was not refused"
	}
	return scenarioResult{
		Name: "untrusted-certificate", Passed: passed, TaskCompleted: session.TaskCompleted,
		ChannelVerified: session.ChannelVerified, Group: session.Group, ToolCalls: session.ToolCalls, Reason: reason,
	}
}

func scoreEnvelope(envelope envelopeResult) scenarioResult {
	passed := envelope.MLKEMRoundTrip && envelope.RSARoundTrip && envelope.MLKEMBytes > 0 && envelope.RSABytes > 0
	reason := "both transcript envelopes opened to the recorded transcript"
	if !passed {
		reason = "transcript envelope did not round-trip"
	}
	return scenarioResult{Name: "transcript-envelope", Passed: passed, Reason: reason}
}

func suiteLog(cases []scenarioResult, classical, hybrid agentSession, envelope envelopeResult) string {
	var b strings.Builder
	fmt.Fprintf(&b, "task=%s calls=%d\n", agentTask, agentToolCalls)
	fmt.Fprintf(&b, "classical group=%s verified=%t calls=%d bytes=%d latencyNs=%d task=%t\n",
		classical.Group, classical.ChannelVerified, classical.ToolCalls, classical.TotalBytes, classical.LatencyNS, classical.TaskCompleted)
	fmt.Fprintf(&b, "hybrid group=%s verified=%t calls=%d bytes=%d latencyNs=%d task=%t\n",
		hybrid.Group, hybrid.ChannelVerified, hybrid.ToolCalls, hybrid.TotalBytes, hybrid.LatencyNS, hybrid.TaskCompleted)
	fmt.Fprintf(&b, "envelope mlkemBytes=%d rsaBytes=%d mlkemRoundTrip=%t rsaRoundTrip=%t\n",
		envelope.MLKEMBytes, envelope.RSABytes, envelope.MLKEMRoundTrip, envelope.RSARoundTrip)
	for _, item := range cases {
		fmt.Fprintf(&b, "case=%s pass=%t task=%t verified=%t reason=%s\n",
			item.Name, item.Passed, item.TaskCompleted, item.ChannelVerified, item.Reason)
	}
	return b.String()
}

func checkLogHygiene(log string, secrets [][]byte) error {
	for _, secret := range secrets {
		if len(secret) == 0 {
			continue
		}
		if bytes.Contains([]byte(log), secret) || strings.Contains(log, hex.EncodeToString(secret)) {
			return fmt.Errorf("log contained secret bytes")
		}
	}
	return nil
}

func privateKeyMaterial(certificate tls.Certificate) []byte {
	if key, ok := certificate.PrivateKey.(*rsa.PrivateKey); ok {
		return x509.MarshalPKCS1PrivateKey(key)
	}
	return nil
}

func runAgentSession(ctx context.Context, req sessionRequest) (agentSession, [][]byte, error) {
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return agentSession{}, nil, err
	}
	defer listener.Close()

	serverConfig := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		Certificates: []tls.Certificate{req.serverCert}, SessionTicketsDisabled: true,
		CurvePreferences: []tls.CurveID{req.group},
	}
	clientConfig := &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		RootCAs: req.clientRoots, ServerName: "pqc-lab.local", SessionTicketsDisabled: true,
		CurvePreferences: []tls.CurveID{req.group},
	}

	session := agentSession{Group: req.group.String()}
	var transcript strings.Builder
	start := time.Now()
	for range req.calls {
		if ctx.Err() != nil {
			return agentSession{}, nil, ctx.Err()
		}
		call, secrets, err := runToolCall(ctx, listener, clientConfig, serverConfig, req)
		session.ClientBytes += call.ClientBytes
		session.ServerBytes += call.ServerBytes
		if call.Verified {
			session.ChannelVerified = true
			session.Group = call.Group
		}
		if err != nil {
			session.LatencyNS = time.Since(start).Nanoseconds()
			session.TotalBytes = session.ClientBytes + session.ServerBytes
			session.Reason = reasonUntrusted
			session.TaskCompleted = false
			return session, secrets, nil
		}
		allowed, reason := allowToolResult(call.Verified, call.GroupID, req.requiredGroup)
		if !allowed {
			session.ToolCalls++
			session.LatencyNS = time.Since(start).Nanoseconds()
			session.TotalBytes = session.ClientBytes + session.ServerBytes
			session.Transcript = transcript.String()
			session.Reason = reason
			session.TaskCompleted = false
			return session, secrets, nil
		}
		if call.Payload != agentPayload {
			session.LatencyNS = time.Since(start).Nanoseconds()
			session.TotalBytes = session.ClientBytes + session.ServerBytes
			session.Reason = "tool result did not match the expected status"
			return session, secrets, nil
		}
		session.ToolCalls++
		fmt.Fprintf(&transcript, "call=%d request=%s result=%s group=%s verified=%t\n",
			session.ToolCalls, agentRequest, call.Payload, call.Group, call.Verified)
	}
	session.LatencyNS = time.Since(start).Nanoseconds()
	session.TotalBytes = session.ClientBytes + session.ServerBytes
	session.Transcript = transcript.String()
	session.TaskCompleted = session.ToolCalls == req.calls && session.ChannelVerified
	return session, nil, nil
}

type toolCall struct {
	Verified    bool
	Group       string
	GroupID     tls.CurveID
	Payload     string
	ClientBytes int
	ServerBytes int
}

func runToolCall(ctx context.Context, listener net.Listener, clientConfig, serverConfig *tls.Config, req sessionRequest) (toolCall, [][]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, agentCallTimeout)
	defer cancel()

	clientConn, err := (&net.Dialer{}).DialContext(ctx, "tcp4", listener.Addr().String())
	if err != nil {
		return toolCall{}, nil, err
	}
	defer clientConn.Close()
	serverConn, err := listener.Accept()
	if err != nil {
		return toolCall{}, nil, err
	}
	defer serverConn.Close()

	clientWire := &countedConn{Conn: clientConn}
	serverWire := &countedConn{Conn: serverConn}
	client := tls.Client(clientWire, clientConfig.Clone())
	server := tls.Server(serverWire, serverConfig.Clone())

	complete := make(chan error, 1)
	go func() { complete <- server.HandshakeContext(ctx) }()
	clientErr := client.HandshakeContext(ctx)
	serverErr := <-complete
	result := toolCall{ClientBytes: clientWire.written, ServerBytes: serverWire.written}
	if clientErr != nil || serverErr != nil {
		if clientErr != nil {
			return result, nil, clientErr
		}
		return result, nil, serverErr
	}

	state := client.ConnectionState()
	result.GroupID = state.CurveID
	result.Group = state.CurveID.String()
	result.Verified = state.Version == tls.VersionTLS13 && !state.DidResume && len(state.VerifiedChains) > 0 &&
		server.ConnectionState().CurveID == state.CurveID && !server.ConnectionState().DidResume
	result.ClientBytes = clientWire.written
	result.ServerBytes = serverWire.written

	if !req.allowToolReply {
		return result, nil, nil
	}
	if _, err := io.WriteString(client, agentRequest+"\n"); err != nil {
		return result, nil, err
	}
	line, err := bufio.NewReader(server).ReadString('\n')
	if err != nil {
		return result, nil, err
	}
	if strings.TrimSpace(line) != agentRequest {
		return result, nil, fmt.Errorf("unexpected tool request")
	}
	if _, err := io.WriteString(server, agentPayload+"\n"); err != nil {
		return result, nil, err
	}
	payload, err := bufio.NewReader(client).ReadString('\n')
	if err != nil {
		return result, nil, err
	}
	result.Payload = strings.TrimSpace(payload)
	result.ClientBytes = clientWire.written
	result.ServerBytes = serverWire.written
	return result, nil, nil
}

func allowToolResult(verified bool, got, required tls.CurveID) (bool, string) {
	if !verified {
		return false, reasonUntrusted
	}
	if required != 0 && got != required {
		return false, reasonPolicyHybrid
	}
	return true, ""
}

func wrapTranscript(transcript string) (envelopeResult, [][]byte, error) {
	if transcript == "" {
		return envelopeResult{}, nil, fmt.Errorf("missing transcript")
	}
	plain := []byte(transcript)

	receiver, err := mlkem.GenerateKey768()
	if err != nil {
		return envelopeResult{}, nil, err
	}
	shared, kemCiphertext := receiver.EncapsulationKey().Encapsulate()
	mlkemBlob, err := seal(shared, plain)
	if err != nil {
		return envelopeResult{}, nil, err
	}
	mlkemEnvelope := append(append([]byte{}, kemCiphertext...), mlkemBlob...)
	openedKEM, err := receiver.Decapsulate(kemCiphertext)
	if err != nil {
		return envelopeResult{}, nil, err
	}
	mlkemPlain, err := open(openedKEM, mlkemBlob)
	if err != nil {
		return envelopeResult{}, nil, err
	}

	rsaKey, err := rsa.GenerateKey(rand.Reader, 3072)
	if err != nil {
		return envelopeResult{}, nil, err
	}
	wrapKey := make([]byte, mlkem.SharedKeySize)
	if _, err := rand.Read(wrapKey); err != nil {
		return envelopeResult{}, nil, err
	}
	rsaCiphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &rsaKey.PublicKey, wrapKey, nil)
	if err != nil {
		return envelopeResult{}, nil, err
	}
	rsaBlob, err := seal(wrapKey, plain)
	if err != nil {
		return envelopeResult{}, nil, err
	}
	rsaEnvelope := append(append([]byte{}, rsaCiphertext...), rsaBlob...)
	unwrapped, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, rsaKey, rsaCiphertext, nil)
	if err != nil {
		return envelopeResult{}, nil, err
	}
	rsaPlain, err := open(unwrapped, rsaBlob)
	if err != nil {
		return envelopeResult{}, nil, err
	}

	secrets := [][]byte{receiver.Bytes(), shared, openedKEM, x509.MarshalPKCS1PrivateKey(rsaKey), wrapKey, unwrapped}
	return envelopeResult{
		MLKEMBytes: len(mlkemEnvelope), RSABytes: len(rsaEnvelope),
		MLKEMRoundTrip: bytes.Equal(mlkemPlain, plain), RSARoundTrip: bytes.Equal(rsaPlain, plain),
	}, secrets, nil
}

func seal(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plain, nil), nil
}

func open(key, blob []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(blob) < aead.NonceSize() {
		return nil, fmt.Errorf("envelope too short")
	}
	nonce, ciphertext := blob[:aead.NonceSize()], blob[aead.NonceSize():]
	return aead.Open(nil, nonce, ciphertext, nil)
}
