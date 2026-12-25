package schemes

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"time"
)

type ed25519Scheme struct{}

// Ed25519 returns the classical Ed25519 baseline (32-byte public key,
// 64-byte signature).
func Ed25519() Scheme { return ed25519Scheme{} }

func (ed25519Scheme) Name() string   { return NameEd25519 }
func (ed25519Scheme) Family() string { return "classical" }

func (ed25519Scheme) PublicKeySize() int  { return ed25519.PublicKeySize }
func (ed25519Scheme) PrivateKeySize() int { return ed25519.PrivateKeySize }
func (ed25519Scheme) SignatureSize() int  { return ed25519.SignatureSize }

func (ed25519Scheme) Generate() (KeyPair, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{PublicKey: clone(pub), PrivateKey: clone(priv)}, nil
}

func (s ed25519Scheme) Sign(privateKey, message []byte) ([]byte, time.Duration, error) {
	if len(privateKey) != ed25519.PrivateKeySize {
		return nil, 0, fmt.Errorf("%s: private key length %d, want %d", s.Name(), len(privateKey), ed25519.PrivateKeySize)
	}
	start := time.Now()
	sig := ed25519.Sign(ed25519.PrivateKey(privateKey), message)
	return sig, time.Since(start), nil
}

func (s ed25519Scheme) Verify(publicKey, message, signature []byte) (bool, time.Duration, error) {
	if len(publicKey) != ed25519.PublicKeySize {
		return false, 0, fmt.Errorf("%s: public key length %d, want %d", s.Name(), len(publicKey), ed25519.PublicKeySize)
	}
	if len(signature) != ed25519.SignatureSize {
		// Truncated or padded signatures fail closed without calling Verify.
		start := time.Now()
		return false, time.Since(start), nil
	}
	start := time.Now()
	ok := ed25519.Verify(ed25519.PublicKey(publicKey), message, signature)
	return ok, time.Since(start), nil
}
