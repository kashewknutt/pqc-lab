package main

import (
	"bytes"
	"crypto/mlkem"
	"testing"
)

func TestRun(t *testing.T) {
	var output bytes.Buffer
	if err := run(&output); err != nil {
		t.Fatal(err)
	}
	want := "ML-KEM-768\nPublic key: 1184 bytes\nCiphertext: 1088 bytes\nShared secret: 32 bytes\nSecrets match: true\n"
	if output.String() != want {
		t.Fatalf("output = %q; want %q", output.String(), want)
	}
}

func TestDecapsulationInvalidInputs(t *testing.T) {
	receiver, _, senderSecret, ciphertext := exchangeInputs(t)

	t.Run("truncated ciphertext", func(t *testing.T) {
		if _, err := receiver.Decapsulate(ciphertext[:len(ciphertext)-1]); err == nil {
			t.Fatal("expected a ciphertext length error")
		}
	})

	t.Run("same length mutation", func(t *testing.T) {
		changed := bytes.Clone(ciphertext)
		changed[0] ^= 1
		secret, err := receiver.Decapsulate(changed)
		if err != nil {
			t.Fatalf("expected implicit rejection without an error: %v", err)
		}
		if len(secret) != 32 {
			t.Fatalf("fallback secret length = %d; want 32", len(secret))
		}
		if bytes.Equal(secret, senderSecret) {
			t.Fatal("fallback secret matched the sender secret")
		}
	})
}

func exchangeInputs(t testing.TB) (*mlkem.DecapsulationKey768, *mlkem.EncapsulationKey768, []byte, []byte) {
	t.Helper()
	receiver, err := mlkem.GenerateKey768()
	if err != nil {
		t.Fatal(err)
	}
	sender, err := mlkem.NewEncapsulationKey768(receiver.EncapsulationKey().Bytes())
	if err != nil {
		t.Fatal(err)
	}
	secret, ciphertext := sender.Encapsulate()
	return receiver, sender, secret, ciphertext
}

func BenchmarkKeyGeneration(b *testing.B) {
	for b.Loop() {
		if _, err := mlkem.GenerateKey768(); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkEncapsulation(b *testing.B) {
	_, sender, _, _ := exchangeInputs(b)
	for b.Loop() {
		sender.Encapsulate()
	}
}

func BenchmarkDecapsulation(b *testing.B) {
	receiver, _, _, ciphertext := exchangeInputs(b)
	for b.Loop() {
		if _, err := receiver.Decapsulate(ciphertext); err != nil {
			b.Fatal(err)
		}
	}
}
