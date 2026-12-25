package custody

import (
	"testing"

	"github.com/narditech/pqc-crypto-custody-lab/internal/schemes"
)

func BenchmarkApplyClassicalSpend(b *testing.B) {
	alice, err := schemes.Ed25519().Generate()
	if err != nil {
		b.Fatal(err)
	}
	bob, err := schemes.Ed25519().Generate()
	if err != nil {
		b.Fatal(err)
	}
	l := NewLedger()
	if err := l.OpenWallet("alice", alice.PublicKey, int64(b.N)+10); err != nil {
		b.Fatal(err)
	}
	if err := l.OpenWallet("bob", bob.PublicKey, 0); err != nil {
		b.Fatal(err)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		tx := Tx{Kind: KindSpend, From: "alice", To: "bob", Amount: 1, Nonce: uint64(i + 1)}
		if err := SignClassical(&tx, alice.PrivateKey); err != nil {
			b.Fatal(err)
		}
		if err := l.Apply(tx); err != nil {
			b.Fatal(err)
		}
	}
}
