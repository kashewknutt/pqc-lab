package main

import (
	"crypto/mlkem"
	"crypto/subtle"
	"fmt"
	"io"
	"os"
)

func main() {
	if err := run(os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(out io.Writer) error {
	receiver, err := mlkem.GenerateKey768()
	if err != nil {
		return fmt.Errorf("generate receiver key: %w", err)
	}

	// The sender only receives the serialized public key.
	publicKey := receiver.EncapsulationKey().Bytes()
	sender, err := mlkem.NewEncapsulationKey768(publicKey)
	if err != nil {
		return fmt.Errorf("parse public key: %w", err)
	}
	senderSecret, ciphertext := sender.Encapsulate()

	// The receiver gets the ciphertext and keeps its private key local.
	receiverSecret, err := receiver.Decapsulate(ciphertext)
	if err != nil {
		return fmt.Errorf("decapsulate: %w", err)
	}

	if subtle.ConstantTimeCompare(senderSecret, receiverSecret) != 1 {
		return fmt.Errorf("shared secrets did not match")
	}

	_, err = fmt.Fprintf(out, "ML-KEM-768\nPublic key: %d bytes\nCiphertext: %d bytes\nShared secret: %d bytes\nSecrets match: true\n",
		len(publicKey), len(ciphertext), len(receiverSecret))
	return err
}
