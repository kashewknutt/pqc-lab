package main

import (
	"context"
	"testing"
)

func TestCompareTLS(t *testing.T) {
	result, err := compareTLS(context.Background(), 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Fingerprint) != 64 || len(result.X25519) != 2 || len(result.Hybrid) != 2 {
		t.Fatalf("unexpected result: %+v", result)
	}
	for i, classical := range result.X25519 {
		hybrid := result.Hybrid[i]
		if classical.LatencyNS <= 0 || hybrid.LatencyNS <= 0 ||
			hybrid.ClientBytes <= classical.ClientBytes || hybrid.ServerBytes <= classical.ServerBytes {
			t.Fatalf("unexpected measurements: classical=%+v hybrid=%+v", classical, hybrid)
		}
	}
}
