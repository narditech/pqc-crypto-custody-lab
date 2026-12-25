package custody

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/narditech/pqc-crypto-custody-lab/internal/schemes"
)

// Kind is the transaction type. Migration kinds move the state machine;
// spend moves value.
type Kind string

const (
	KindSpend           Kind = "spend"
	KindCommitPQC       Kind = "commit_pqc"
	KindActivateHybrid  Kind = "activate_hybrid"
	KindRetireClassical Kind = "retire_classical"
	KindDowngrade       Kind = "downgrade"
)

const signingDomain = "pqc-crypto-custody-lab/v1"

// Tx is a custody instruction. Amount is in integer minor units.
// Signatures cover SigningBytes, which excludes the signature fields.
type Tx struct {
	Kind         Kind
	From         string
	To           string
	Amount       int64
	Nonce        uint64
	Payload      []byte
	ClassicalSig []byte
	PQCSig       []byte
}

// SigningBytes is the canonical preimage: domain, kind, from, to,
// amount, nonce, payload. Length prefixes prevent concatenation ambiguity.
func (tx Tx) SigningBytes() []byte {
	kind := []byte(tx.Kind)
	from := []byte(tx.From)
	to := []byte(tx.To)
	n := 4 + len(signingDomain) +
		2 + len(kind) +
		2 + len(from) +
		2 + len(to) +
		8 + 8 +
		4 + len(tx.Payload)
	buf := make([]byte, 0, n)
	buf = appendU16Bytes(buf, []byte(signingDomain))
	buf = appendU16Bytes(buf, kind)
	buf = appendU16Bytes(buf, from)
	buf = appendU16Bytes(buf, to)
	var tmp [8]byte
	binary.BigEndian.PutUint64(tmp[:], uint64(tx.Amount))
	buf = append(buf, tmp[:]...)
	binary.BigEndian.PutUint64(tmp[:], tx.Nonce)
	buf = append(buf, tmp[:]...)
	buf = appendU32Bytes(buf, tx.Payload)
	return buf
}

// WireBytes is a simple length-prefixed serialization used only to
// measure transaction size and simulated block capacity. It is not a
// Bitcoin or Ethereum encoding.
func (tx Tx) WireBytes(classicalPub, pqcPub []byte) []byte {
	body := tx.SigningBytes()
	n := 4 + len(body) +
		2 + len(classicalPub) +
		2 + len(pqcPub) +
		2 + len(tx.ClassicalSig) +
		2 + len(tx.PQCSig)
	buf := make([]byte, 0, n)
	buf = appendU32Bytes(buf, body)
	buf = appendU16Bytes(buf, classicalPub)
	buf = appendU16Bytes(buf, pqcPub)
	buf = appendU16Bytes(buf, tx.ClassicalSig)
	buf = appendU16Bytes(buf, tx.PQCSig)
	return buf
}

// CommitPayload builds the 32-byte commitment SHA-256(pqcPublicKey).
func CommitPayload(pqcPublicKey []byte) []byte {
	sum := sha256.Sum256(pqcPublicKey)
	return sum[:]
}

// SignClassical attaches an Ed25519 signature.
func SignClassical(tx *Tx, classicalPriv []byte) error {
	sig, _, err := schemes.Ed25519().Sign(classicalPriv, tx.SigningBytes())
	if err != nil {
		return err
	}
	tx.ClassicalSig = sig
	return nil
}

// SignPQC attaches a signature from the named PQC scheme.
func SignPQC(tx *Tx, schemeName string, pqcPriv []byte) error {
	s, err := pqcScheme(schemeName)
	if err != nil {
		return err
	}
	sig, _, err := s.Sign(pqcPriv, tx.SigningBytes())
	if err != nil {
		return err
	}
	tx.PQCSig = sig
	return nil
}

// SignHybrid attaches both Ed25519 and ML-DSA-65 signatures.
func SignHybrid(tx *Tx, classicalPriv, mldsaPriv []byte) error {
	if err := SignClassical(tx, classicalPriv); err != nil {
		return err
	}
	return SignPQC(tx, schemes.NameMLDSA65, mldsaPriv)
}

func pqcScheme(name string) (schemes.Scheme, error) {
	switch name {
	case schemes.NameMLDSA65:
		return schemes.MLDSA65(), nil
	case schemes.NameSLHDSA128f:
		return schemes.SLHDSA128f(), nil
	default:
		return nil, fmt.Errorf("%w: %s", ErrUnknownPQCScheme, name)
	}
}

func appendU16Bytes(dst, b []byte) []byte {
	var l [2]byte
	binary.BigEndian.PutUint16(l[:], uint16(len(b)))
	dst = append(dst, l[:]...)
	return append(dst, b...)
}

func appendU32Bytes(dst, b []byte) []byte {
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	dst = append(dst, l[:]...)
	return append(dst, b...)
}
