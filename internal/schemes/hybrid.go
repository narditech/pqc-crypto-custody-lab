package schemes

import (
	"fmt"
	"time"
)

// Hybrid dual-signs with Ed25519 and ML-DSA-65. Both signatures must
// verify. A missing, truncated, or invalid half fails closed.
//
// Layout:
//
//	public key  = Ed25519 pk (32) || ML-DSA-65 pk (1952)
//	private key = Ed25519 sk (64) || ML-DSA-65 sk (4032)
//	signature   = Ed25519 sig (64) || ML-DSA-65 sig (3309)
type hybridScheme struct {
	classical Scheme
	pqc       Scheme
}

// Hybrid returns the dual-signed Ed25519 + ML-DSA-65 scheme used
// during HYBRID_MIGRATING custody.
func Hybrid() Scheme {
	return hybridScheme{classical: Ed25519(), pqc: MLDSA65()}
}

func (h hybridScheme) Name() string   { return NameHybrid }
func (h hybridScheme) Family() string { return "hybrid" }

func (h hybridScheme) PublicKeySize() int {
	return h.classical.PublicKeySize() + h.pqc.PublicKeySize()
}

func (h hybridScheme) PrivateKeySize() int {
	return h.classical.PrivateKeySize() + h.pqc.PrivateKeySize()
}

func (h hybridScheme) SignatureSize() int {
	return h.classical.SignatureSize() + h.pqc.SignatureSize()
}

func (h hybridScheme) Generate() (KeyPair, error) {
	c, err := h.classical.Generate()
	if err != nil {
		return KeyPair{}, err
	}
	p, err := h.pqc.Generate()
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{
		PublicKey:  append(clone(c.PublicKey), p.PublicKey...),
		PrivateKey: append(clone(c.PrivateKey), p.PrivateKey...),
	}, nil
}

func (h hybridScheme) splitPriv(privateKey []byte) (csk, psk []byte, err error) {
	want := h.PrivateKeySize()
	if len(privateKey) != want {
		return nil, nil, fmt.Errorf("%s: private key length %d, want %d", h.Name(), len(privateKey), want)
	}
	cut := h.classical.PrivateKeySize()
	return privateKey[:cut], privateKey[cut:], nil
}

func (h hybridScheme) splitPub(publicKey []byte) (cpk, ppk []byte, err error) {
	want := h.PublicKeySize()
	if len(publicKey) != want {
		return nil, nil, fmt.Errorf("%s: public key length %d, want %d", h.Name(), len(publicKey), want)
	}
	cut := h.classical.PublicKeySize()
	return publicKey[:cut], publicKey[cut:], nil
}

func (h hybridScheme) Sign(privateKey, message []byte) ([]byte, time.Duration, error) {
	csk, psk, err := h.splitPriv(privateKey)
	if err != nil {
		return nil, 0, err
	}
	start := time.Now()
	csig, _, err := h.classical.Sign(csk, message)
	if err != nil {
		return nil, time.Since(start), err
	}
	psig, _, err := h.pqc.Sign(psk, message)
	elapsed := time.Since(start)
	if err != nil {
		return nil, elapsed, err
	}
	return append(csig, psig...), elapsed, nil
}

func (h hybridScheme) Verify(publicKey, message, signature []byte) (bool, time.Duration, error) {
	cpk, ppk, err := h.splitPub(publicKey)
	if err != nil {
		return false, 0, err
	}
	start := time.Now()
	if len(signature) != h.SignatureSize() {
		return false, time.Since(start), nil
	}
	csig := signature[:h.classical.SignatureSize()]
	psig := signature[h.classical.SignatureSize():]
	// Verify both halves even if the first fails, so a bad PQC
	// signature cannot hide behind a valid classical one in logs
	// that only record the first error. The boolean is AND.
	cok, _, cerr := h.classical.Verify(cpk, message, csig)
	pok, _, perr := h.pqc.Verify(ppk, message, psig)
	elapsed := time.Since(start)
	if cerr != nil {
		return false, elapsed, cerr
	}
	if perr != nil {
		return false, elapsed, perr
	}
	return cok && pok, elapsed, nil
}

// SplitHybridPublic splits a hybrid public key into classical and PQC halves.
func SplitHybridPublic(publicKey []byte) (classical, pqc []byte, err error) {
	return Hybrid().(hybridScheme).splitPub(publicKey)
}

// SplitHybridSignature splits a hybrid signature into classical and PQC halves.
func SplitHybridSignature(signature []byte) (classical, pqc []byte, err error) {
	h := Hybrid().(hybridScheme)
	if len(signature) != h.SignatureSize() {
		return nil, nil, fmt.Errorf("%s: signature length %d, want %d", h.Name(), len(signature), h.SignatureSize())
	}
	cut := h.classical.SignatureSize()
	return signature[:cut], signature[cut:], nil
}
