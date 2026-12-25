package schemes

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"fmt"
	"math/big"
	"time"
)

const (
	p256PubSize  = 65 // uncompressed 0x04 || X || Y
	p256PrivSize = 32
	p256SigSize  = 64 // raw r || s, not ASN.1 DER (DER length varies)
)

type p256Scheme struct{}

// ECDSAP256 returns the classical ECDSA P-256 baseline.
// Public keys are uncompressed SEC1 (65 bytes). Signatures are raw
// r||s (64 bytes) so size comparisons are stable.
func ECDSAP256() Scheme { return p256Scheme{} }

func (p256Scheme) Name() string   { return NameECDSAP256 }
func (p256Scheme) Family() string { return "classical" }

func (p256Scheme) PublicKeySize() int  { return p256PubSize }
func (p256Scheme) PrivateKeySize() int { return p256PrivSize }
func (p256Scheme) SignatureSize() int  { return p256SigSize }

func (p256Scheme) Generate() (KeyPair, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return KeyPair{}, err
	}
	pub := elliptic.Marshal(elliptic.P256(), priv.X, priv.Y)
	d := priv.D.FillBytes(make([]byte, p256PrivSize))
	return KeyPair{PublicKey: pub, PrivateKey: d}, nil
}

func p256Private(d []byte) (*ecdsa.PrivateKey, error) {
	if len(d) != p256PrivSize {
		return nil, fmt.Errorf("%s: private key length %d, want %d", NameECDSAP256, len(d), p256PrivSize)
	}
	curve := elliptic.P256()
	k := new(big.Int).SetBytes(d)
	if k.Sign() <= 0 || k.Cmp(curve.Params().N) >= 0 {
		return nil, fmt.Errorf("%s: private scalar out of range", NameECDSAP256)
	}
	priv := &ecdsa.PrivateKey{D: k}
	priv.PublicKey.Curve = curve
	priv.PublicKey.X, priv.PublicKey.Y = curve.ScalarBaseMult(d)
	return priv, nil
}

func (s p256Scheme) Sign(privateKey, message []byte) ([]byte, time.Duration, error) {
	start := time.Now()
	priv, err := p256Private(privateKey)
	if err != nil {
		return nil, time.Since(start), err
	}
	sum := sha256.Sum256(message)
	r, sv, err := ecdsa.Sign(rand.Reader, priv, sum[:])
	elapsed := time.Since(start)
	if err != nil {
		return nil, elapsed, err
	}
	sig := make([]byte, p256SigSize)
	r.FillBytes(sig[:32])
	sv.FillBytes(sig[32:])
	return sig, elapsed, nil
}

func (s p256Scheme) Verify(publicKey, message, signature []byte) (bool, time.Duration, error) {
	if len(publicKey) != p256PubSize {
		return false, 0, fmt.Errorf("%s: public key length %d, want %d", s.Name(), len(publicKey), p256PubSize)
	}
	if len(signature) != p256SigSize {
		start := time.Now()
		return false, time.Since(start), nil
	}
	start := time.Now()
	x, y := elliptic.Unmarshal(elliptic.P256(), publicKey)
	if x == nil {
		return false, time.Since(start), fmt.Errorf("%s: invalid public key encoding", s.Name())
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}
	r := new(big.Int).SetBytes(signature[:32])
	sv := new(big.Int).SetBytes(signature[32:])
	sum := sha256.Sum256(message)
	ok := ecdsa.Verify(pub, sum[:], r, sv)
	return ok, time.Since(start), nil
}
