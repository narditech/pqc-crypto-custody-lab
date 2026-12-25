package bench

import (
	"testing"

	"github.com/narditech/pqc-crypto-custody-lab/internal/schemes"
)

func TestMeasureEd25519Sizes(t *testing.T) {
	r, err := Measure(schemes.Ed25519(), 8)
	if err != nil {
		t.Fatal(err)
	}
	if r.PublicKeyBytes != 32 || r.SignatureBytes != 64 {
		t.Fatalf("ed25519 sizes pk=%d sig=%d", r.PublicKeyBytes, r.SignatureBytes)
	}
	if r.TxBytes <= r.SignatureBytes {
		t.Fatalf("tx size %d should exceed signature size", r.TxBytes)
	}
	if r.TxPerMB != 1_000_000/r.TxBytes {
		t.Fatalf("tx/MB %d", r.TxPerMB)
	}
	if r.Sign.P50 <= 0 || r.Verify.P50 <= 0 {
		t.Fatal("latency percentiles were not recorded")
	}
}

func TestMeasureHybridLargerThanClassical(t *testing.T) {
	c, err := Measure(schemes.Ed25519(), 5)
	if err != nil {
		t.Fatal(err)
	}
	h, err := Measure(schemes.Hybrid(), 5)
	if err != nil {
		t.Fatal(err)
	}
	if h.TxBytes <= c.TxBytes {
		t.Fatalf("hybrid tx %d should exceed classical tx %d", h.TxBytes, c.TxBytes)
	}
	if h.SignatureBytes != 64+3309 {
		t.Fatalf("hybrid signature %d", h.SignatureBytes)
	}
}
