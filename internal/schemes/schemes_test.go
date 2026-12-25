package schemes

import (
	"bytes"
	"testing"
)

func TestRoundTripAllSchemes(t *testing.T) {
	msg := []byte("pqc-crypto-custody-lab round trip")
	for _, s := range All() {
		s := s
		t.Run(s.Name(), func(t *testing.T) {
			kp, err := s.Generate()
			if err != nil {
				t.Fatal(err)
			}
			if len(kp.PublicKey) != s.PublicKeySize() {
				t.Fatalf("public key size %d, want %d", len(kp.PublicKey), s.PublicKeySize())
			}
			if len(kp.PrivateKey) != s.PrivateKeySize() {
				t.Fatalf("private key size %d, want %d", len(kp.PrivateKey), s.PrivateKeySize())
			}
			sig, signFor, err := s.Sign(kp.PrivateKey, msg)
			if err != nil {
				t.Fatal(err)
			}
			if signFor <= 0 {
				t.Fatal("sign elapsed time was not recorded")
			}
			if len(sig) != s.SignatureSize() {
				t.Fatalf("signature size %d, want %d", len(sig), s.SignatureSize())
			}
			ok, verifyFor, err := s.Verify(kp.PublicKey, msg, sig)
			if err != nil {
				t.Fatal(err)
			}
			if verifyFor <= 0 {
				t.Fatal("verify elapsed time was not recorded")
			}
			if !ok {
				t.Fatal("valid signature rejected")
			}
			ok, _, err = s.Verify(kp.PublicKey, []byte("other message"), sig)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				t.Fatal("signature verified for the wrong message")
			}
		})
	}
}

func TestTruncatedSignatureFailsClosed(t *testing.T) {
	msg := []byte("truncate me")
	for _, s := range All() {
		s := s
		t.Run(s.Name(), func(t *testing.T) {
			kp, err := s.Generate()
			if err != nil {
				t.Fatal(err)
			}
			sig, _, err := s.Sign(kp.PrivateKey, msg)
			if err != nil {
				t.Fatal(err)
			}
			ok, _, err := s.Verify(kp.PublicKey, msg, sig[:len(sig)/2])
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				t.Fatal("truncated signature accepted")
			}
			ok, _, err = s.Verify(kp.PublicKey, msg, nil)
			if err != nil {
				t.Fatal(err)
			}
			if ok {
				t.Fatal("empty signature accepted")
			}
		})
	}
}

func TestHybridRequiresBothHalves(t *testing.T) {
	h := Hybrid()
	kp, err := h.Generate()
	if err != nil {
		t.Fatal(err)
	}
	msg := []byte("hybrid")
	sig, _, err := h.Sign(kp.PrivateKey, msg)
	if err != nil {
		t.Fatal(err)
	}
	csig, psig, err := SplitHybridSignature(sig)
	if err != nil {
		t.Fatal(err)
	}

	badPQC := append([]byte(nil), sig...)
	badPQC[len(csig)] ^= 0xff
	ok, _, err := h.Verify(kp.PublicKey, msg, badPQC)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("hybrid accepted a valid classical half with a corrupted PQC half")
	}

	badClassical := append([]byte(nil), sig...)
	badClassical[0] ^= 0xff
	ok, _, err = h.Verify(kp.PublicKey, msg, badClassical)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("hybrid accepted a corrupted classical half")
	}

	stripped := append([]byte(nil), csig...)
	ok, _, err = h.Verify(kp.PublicKey, msg, stripped)
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("hybrid accepted a classical-only signature")
	}

	if bytes.Equal(psig, make([]byte, len(psig))) {
		t.Fatal("PQC signature was all zeros")
	}
}

func TestByName(t *testing.T) {
	s, err := ByName(NameMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	if s.PublicKeySize() != 1952 || s.SignatureSize() != 3309 {
		t.Fatalf("ML-DSA-65 sizes pk=%d sig=%d", s.PublicKeySize(), s.SignatureSize())
	}
	if _, err := ByName("nope"); err == nil {
		t.Fatal("expected error for unknown scheme")
	}
}
