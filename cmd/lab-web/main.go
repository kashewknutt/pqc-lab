package main

import (
	"crypto/mlkem"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"log"
	"net/http"
	"runtime"
	"slices"
	"time"
)

const trials = 7

//go:embed web/*
var web embed.FS

type sample struct {
	PublicKey  int   `json:"publicKey"`
	Ciphertext int   `json:"ciphertext"`
	Keygen     int64 `json:"keygen"`
	Sender     int64 `json:"sender"`
	Receiver   int64 `json:"receiver"`
}

func main() {
	files, err := fs.Sub(web, "web")
	if err != nil {
		log.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("GET /", http.FileServerFS(files))
	slot := make(chan struct{}, 1)
	mux.HandleFunc("POST /api/tls", oneRunAtATime(slot, serveTLSComparison))
	mux.HandleFunc("POST /api/compare", oneRunAtATime(slot, servePrimitiveComparison))
	mux.HandleFunc("POST /api/agent", oneRunAtATime(slot, serveAgentSuite))
	server := &http.Server{Addr: "127.0.0.1:8765", Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	log.Printf("PQC Lab at http://%s", server.Addr)
	log.Fatal(server.ListenAndServe())
}

func oneRunAtATime(slot chan struct{}, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		select {
		case slot <- struct{}{}:
			defer func() { <-slot }()
		default:
			http.Error(w, "A comparison is already running.", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func servePrimitiveComparison(w http.ResponseWriter, r *http.Request) {
	var kem, classical []sample
	for range trials {
		if r.Context().Err() != nil {
			return
		}
		a, err := measureMLKEM()
		if err != nil {
			log.Print(err)
			http.Error(w, "ML-KEM run failed.", http.StatusInternalServerError)
			return
		}
		b, err := measureRSA()
		if err != nil {
			log.Print(err)
			http.Error(w, "RSA run failed.", http.StatusInternalServerError)
			return
		}
		kem = append(kem, a)
		classical = append(classical, b)
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	if err := json.NewEncoder(w).Encode(map[string]any{
		"mlkem": summary(kem), "rsa": summary(classical), "trials": trials,
		"environment": runtime.Version() + " · " + runtime.GOOS + "/" + runtime.GOARCH,
	}); err != nil {
		log.Print(err)
	}
}

func measureMLKEM() (sample, error) {
	start := time.Now()
	key, err := mlkem.GenerateKey768()
	keygen := time.Since(start).Nanoseconds()
	if err != nil {
		return sample{}, err
	}
	public := key.EncapsulationKey().Bytes()
	sender, err := mlkem.NewEncapsulationKey768(public)
	if err != nil {
		return sample{}, err
	}

	start = time.Now()
	secret, ciphertext := sender.Encapsulate()
	send := time.Since(start).Nanoseconds()
	start = time.Now()
	recovered, err := key.Decapsulate(ciphertext)
	receive := time.Since(start).Nanoseconds()
	return checkedSample(public, ciphertext, secret, recovered, keygen, send, receive, err)
}

func measureRSA() (sample, error) {
	start := time.Now()
	key, err := rsa.GenerateKey(rand.Reader, 3072)
	keygen := time.Since(start).Nanoseconds()
	if err != nil {
		return sample{}, err
	}
	public := x509.MarshalPKCS1PublicKey(&key.PublicKey)
	sender, err := x509.ParsePKCS1PublicKey(public)
	if err != nil {
		return sample{}, err
	}

	start = time.Now()
	secret := make([]byte, mlkem.SharedKeySize)
	if _, err := rand.Read(secret); err != nil {
		return sample{}, err
	}
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, sender, secret, nil)
	send := time.Since(start).Nanoseconds()
	if err != nil {
		return sample{}, err
	}
	start = time.Now()
	recovered, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, key, ciphertext, nil)
	receive := time.Since(start).Nanoseconds()
	return checkedSample(public, ciphertext, secret, recovered, keygen, send, receive, err)
}

func checkedSample(public, ciphertext, sent, recovered []byte, keygen, send, receive int64, err error) (sample, error) {
	if err != nil {
		return sample{}, err
	}
	if subtle.ConstantTimeCompare(sent, recovered) != 1 {
		return sample{}, fmt.Errorf("recovered secret does not match")
	}
	return sample{len(public), len(ciphertext), keygen, send, receive}, nil
}

func summary(values []sample) sample {
	median := func(metric func(sample) int64) int64 {
		times := make([]int64, len(values))
		for i, value := range values {
			times[i] = metric(value)
		}
		slices.Sort(times)
		return times[len(times)/2]
	}
	return sample{
		PublicKey: values[0].PublicKey, Ciphertext: values[0].Ciphertext,
		Keygen:   median(func(s sample) int64 { return s.Keygen }),
		Sender:   median(func(s sample) int64 { return s.Sender }),
		Receiver: median(func(s sample) int64 { return s.Receiver }),
	}
}
