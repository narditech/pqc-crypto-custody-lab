// Package schemes wraps classical and NIST post-quantum signature
// algorithms behind one interface so size and latency can be compared
// on the same message.
//
// Classical: Ed25519 and ECDSA P-256 from the Go standard library.
// PQC: ML-DSA-65 (FIPS 204) and SLH-DSA-SHA2-128f (FIPS 205) from
// github.com/cloudflare/circl. No CGo and no liboqs.
package schemes

import (
	"fmt"
	"time"
)

// Well-known scheme names used in reports and the custody engine.
const (
	NameEd25519    = "Ed25519"
	NameECDSAP256  = "ECDSA-P256"
	NameMLDSA65    = "ML-DSA-65"
	NameSLHDSA128f = "SLH-DSA-SHA2-128f"
	NameHybrid     = "Hybrid-Ed25519-ML-DSA-65"
)

// KeyPair holds marshalled key material. PrivateKey never leaves the
// process in this lab; it is kept so tests and the demo can sign.
type KeyPair struct {
	PublicKey  []byte
	PrivateKey []byte
}

// Scheme is a signature algorithm with exact marshalled sizes and
// timed sign/verify operations.
type Scheme interface {
	Name() string
	// Family is "classical", "pqc", or "hybrid".
	Family() string
	Generate() (KeyPair, error)
	PublicKeySize() int
	PrivateKeySize() int
	SignatureSize() int
	Sign(privateKey, message []byte) (signature []byte, elapsed time.Duration, err error)
	Verify(publicKey, message, signature []byte) (ok bool, elapsed time.Duration, err error)
}

// All returns the schemes measured by the benchmark suite, in report order.
func All() []Scheme {
	return []Scheme{
		Ed25519(),
		ECDSAP256(),
		MLDSA65(),
		SLHDSA128f(),
		Hybrid(),
	}
}

// ByName looks up a scheme from All.
func ByName(name string) (Scheme, error) {
	for _, s := range All() {
		if s.Name() == name {
			return s, nil
		}
	}
	return nil, fmt.Errorf("unknown scheme %q", name)
}

func clone(b []byte) []byte {
	if b == nil {
		return nil
	}
	out := make([]byte, len(b))
	copy(out, b)
	return out
}
