package schemes

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
)

type mldsa65Scheme struct{}

// MLDSA65 returns NIST FIPS 204 ML-DSA-65 (formerly Dilithium3).
// Packed public key is 1952 bytes; signature is 3309 bytes.
func MLDSA65() Scheme { return mldsa65Scheme{} }

func (mldsa65Scheme) Name() string   { return NameMLDSA65 }
func (mldsa65Scheme) Family() string { return "pqc" }

func (mldsa65Scheme) PublicKeySize() int  { return mldsa65.PublicKeySize }
func (mldsa65Scheme) PrivateKeySize() int { return mldsa65.PrivateKeySize }
func (mldsa65Scheme) SignatureSize() int  { return mldsa65.SignatureSize }

func (mldsa65Scheme) Generate() (KeyPair, error) {
	pub, priv, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{PublicKey: clone(pub.Bytes()), PrivateKey: clone(priv.Bytes())}, nil
}

func (s mldsa65Scheme) Sign(privateKey, message []byte) ([]byte, time.Duration, error) {
	if len(privateKey) != mldsa65.PrivateKeySize {
		return nil, 0, fmt.Errorf("%s: private key length %d, want %d", s.Name(), len(privateKey), mldsa65.PrivateKeySize)
	}
	start := time.Now()
	var sk mldsa65.PrivateKey
	if err := sk.UnmarshalBinary(privateKey); err != nil {
		return nil, time.Since(start), fmt.Errorf("%s: unmarshal private key: %w", s.Name(), err)
	}
	sig := make([]byte, mldsa65.SignatureSize)
	// Deterministic signing keeps tests and benches reproducible.
	err := mldsa65.SignTo(&sk, message, nil, false, sig)
	elapsed := time.Since(start)
	if err != nil {
		return nil, elapsed, err
	}
	return sig, elapsed, nil
}

func (s mldsa65Scheme) Verify(publicKey, message, signature []byte) (bool, time.Duration, error) {
	if len(publicKey) != mldsa65.PublicKeySize {
		return false, 0, fmt.Errorf("%s: public key length %d, want %d", s.Name(), len(publicKey), mldsa65.PublicKeySize)
	}
	if len(signature) != mldsa65.SignatureSize {
		start := time.Now()
		return false, time.Since(start), nil
	}
	start := time.Now()
	var pk mldsa65.PublicKey
	if err := pk.UnmarshalBinary(publicKey); err != nil {
		return false, time.Since(start), fmt.Errorf("%s: unmarshal public key: %w", s.Name(), err)
	}
	ok := mldsa65.Verify(&pk, message, nil, signature)
	return ok, time.Since(start), nil
}
