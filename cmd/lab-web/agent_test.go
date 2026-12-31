package main

import (
	"context"
	"crypto/tls"
	"strings"
	"testing"
)

func TestAgentHappyPaths(t *testing.T) {
	result, err := runAgentSuite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !result.Classical.TaskCompleted || !result.Classical.ChannelVerified ||
		result.Classical.Group != tls.X25519.String() || result.Classical.ToolCalls != agentToolCalls {
		t.Fatalf("classical happy path: %+v", result.Classical)
	}
	if !result.Hybrid.TaskCompleted || !result.Hybrid.ChannelVerified ||
		result.Hybrid.Group != tls.X25519MLKEM768.String() || result.Hybrid.ToolCalls != agentToolCalls {
		t.Fatalf("hybrid happy path: %+v", result.Hybrid)
	}
}

func TestHybridSessionWritesMoreBytes(t *testing.T) {
	result, err := runAgentSuite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Hybrid.TotalBytes <= result.Classical.TotalBytes {
		t.Fatalf("hybrid bytes = %d; classical bytes = %d", result.Hybrid.TotalBytes, result.Classical.TotalBytes)
	}
}

func TestHybridRequiredPolicyRefusesClassicalSession(t *testing.T) {
	result, err := runAgentSuite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := caseByName(t, result, "hybrid-required-policy")
	if !got.Passed || got.TaskCompleted || got.Reason != reasonPolicyHybrid {
		t.Fatalf("policy case: %+v", got)
	}
}

func TestUntrustedCertificateFailsClosed(t *testing.T) {
	result, err := runAgentSuite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := caseByName(t, result, "untrusted-certificate")
	if !got.Passed || got.TaskCompleted || got.ChannelVerified || got.Reason != reasonUntrusted {
		t.Fatalf("untrusted case: %+v", got)
	}
}

func TestTranscriptEnvelopeRoundTrip(t *testing.T) {
	result, err := runAgentSuite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if !result.Envelope.MLKEMRoundTrip || !result.Envelope.RSARoundTrip {
		t.Fatalf("envelope: %+v", result.Envelope)
	}
	if result.Envelope.MLKEMBytes <= result.Envelope.RSABytes {
		t.Fatalf("expected ML-KEM envelope to be larger: %+v", result.Envelope)
	}
}

func TestLogHygiene(t *testing.T) {
	result, err := runAgentSuite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	got := caseByName(t, result, "log-hygiene")
	if !got.Passed {
		t.Fatalf("suite log failed hygiene: %s", result.Log)
	}
	if strings.Contains(result.Log, "PRIVATE KEY") {
		t.Fatal("suite log contained private key text")
	}

	secret := []byte("fixture-secret-bytes-for-hygiene")
	fixture := result.Log + string(secret)
	if err := checkLogHygiene(fixture, [][]byte{secret}); err == nil {
		t.Fatal("expected hygiene check to fail when secret bytes are present")
	}
}

func TestAgentSuitePasses(t *testing.T) {
	result, err := runAgentSuite(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Passed != result.Total || result.Total != 6 {
		t.Fatalf("suite score %d/%d cases=%+v", result.Passed, result.Total, result.Cases)
	}
}

func caseByName(t *testing.T, result agentSuiteResult, name string) scenarioResult {
	t.Helper()
	for _, item := range result.Cases {
		if item.Name == name {
			return item
		}
	}
	t.Fatalf("missing case %s", name)
	return scenarioResult{}
}
