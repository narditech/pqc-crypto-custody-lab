package schemes

import (
	"crypto/rand"
	"fmt"
	"time"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// slhdsaID is the FIPS 205 parameter set used throughout this lab.
//
// SHA2-128f ("fast") is chosen over SHA2-128s ("small"):
//   - both are NIST category-1, SHA-2 based, 32-byte public keys
//   - SHA2-128f signatures are 17088 bytes and sign in tens of milliseconds
//   - SHA2-128s signatures are 7856 bytes but signing is an order of
//     magnitude slower, which makes a local demo and CI impractical
//
// The trade-off is documented in the README. The custody engine can
// still require this scheme once a wallet is PQC_ONLY.
const slhdsaID = slhdsa.SHA2_128f

type slhdsaScheme struct {
	id      slhdsa.ID
	pkSize  int
	skSize  int
	sigSize int
}

// SLHDSA128f returns NIST FIPS 205 SLH-DSA-SHA2-128f.
func SLHDSA128f() Scheme {
	sch := slhdsaID.Scheme()
	return slhdsaScheme{
		id:      slhdsaID,
		pkSize:  sch.PublicKeySize(),
		sigSize: sch.SignatureSize(),
		skSize:  sch.PrivateKeySize(),
	}
}

func (s slhdsaScheme) Name() string   { return NameSLHDSA128f }
func (s slhdsaScheme) Family() string { return "pqc" }

func (s slhdsaScheme) PublicKeySize() int  { return s.pkSize }
func (s slhdsaScheme) PrivateKeySize() int { return s.skSize }
func (s slhdsaScheme) SignatureSize() int  { return s.sigSize }

func (s slhdsaScheme) Generate() (KeyPair, error) {
	pub, priv, err := slhdsa.GenerateKey(rand.Reader, s.id)
	if err != nil {
		return KeyPair{}, err
	}
	pk, err := pub.MarshalBinary()
	if err != nil {
		return KeyPair{}, err
	}
	sk, err := priv.MarshalBinary()
	if err != nil {
		return KeyPair{}, err
	}
	return KeyPair{PublicKey: pk, PrivateKey: sk}, nil
}

func (s slhdsaScheme) Sign(privateKey, message []byte) ([]byte, time.Duration, error) {
	if len(privateKey) != s.skSize {
		return nil, 0, fmt.Errorf("%s: private key length %d, want %d", s.Name(), len(privateKey), s.skSize)
	}
	start := time.Now()
	sk := slhdsa.PrivateKey{ID: s.id}
	if err := sk.UnmarshalBinary(privateKey); err != nil {
		return nil, time.Since(start), fmt.Errorf("%s: unmarshal private key: %w", s.Name(), err)
	}
	sig, err := slhdsa.SignDeterministic(&sk, slhdsa.NewMessage(message), nil)
	elapsed := time.Since(start)
	if err != nil {
		return nil, elapsed, err
	}
	return sig, elapsed, nil
}

func (s slhdsaScheme) Verify(publicKey, message, signature []byte) (bool, time.Duration, error) {
	if len(publicKey) != s.pkSize {
		return false, 0, fmt.Errorf("%s: public key length %d, want %d", s.Name(), len(publicKey), s.pkSize)
	}
	if len(signature) != s.sigSize {
		start := time.Now()
		return false, time.Since(start), nil
	}
	start := time.Now()
	pk := slhdsa.PublicKey{ID: s.id}
	if err := pk.UnmarshalBinary(publicKey); err != nil {
		return false, time.Since(start), fmt.Errorf("%s: unmarshal public key: %w", s.Name(), err)
	}
	ok := slhdsa.Verify(&pk, slhdsa.NewMessage(message), signature, nil)
	return ok, time.Since(start), nil
}
