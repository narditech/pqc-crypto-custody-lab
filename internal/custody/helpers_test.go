package custody

import (
	"errors"
	"reflect"
	"testing"

	"github.com/narditech/pqc-crypto-custody-lab/internal/schemes"
)

type fixture struct {
	ledger         *Ledger
	aliceClassical schemes.KeyPair
	alicePQC       schemes.KeyPair
	bobClassical   schemes.KeyPair
	pqcScheme      string
}

func newFixture(t *testing.T, pqcScheme string) *fixture {
	t.Helper()
	if pqcScheme == "" {
		pqcScheme = schemes.NameMLDSA65
	}
	aliceC, err := schemes.Ed25519().Generate()
	if err != nil {
		t.Fatal(err)
	}
	bobC, err := schemes.Ed25519().Generate()
	if err != nil {
		t.Fatal(err)
	}
	pqc, err := schemes.ByName(pqcScheme)
	if err != nil {
		t.Fatal(err)
	}
	aliceP, err := pqc.Generate()
	if err != nil {
		t.Fatal(err)
	}
	l := NewLedger()
	if err := l.OpenWallet("alice", aliceC.PublicKey, 1_000_000); err != nil {
		t.Fatal(err)
	}
	if err := l.OpenWallet("bob", bobC.PublicKey, 0); err != nil {
		t.Fatal(err)
	}
	return &fixture{
		ledger:         l,
		aliceClassical: aliceC,
		alicePQC:       aliceP,
		bobClassical:   bobC,
		pqcScheme:      pqcScheme,
	}
}

func (f *fixture) nextNonce(t *testing.T, id string) uint64 {
	t.Helper()
	w, err := f.ledger.Wallet(id)
	if err != nil {
		t.Fatal(err)
	}
	return w.Nonce + 1
}

func (f *fixture) spendClassical(t *testing.T, amount int64) Tx {
	t.Helper()
	tx := Tx{Kind: KindSpend, From: "alice", To: "bob", Amount: amount, Nonce: f.nextNonce(t, "alice")}
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	return tx
}

func (f *fixture) commit(t *testing.T) {
	t.Helper()
	tx := Tx{
		Kind:    KindCommitPQC,
		From:    "alice",
		Nonce:   f.nextNonce(t, "alice"),
		Payload: CommitPayload(f.alicePQC.PublicKey),
	}
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.Apply(tx); err != nil {
		t.Fatalf("commit: %v", err)
	}
}

func (f *fixture) activate(t *testing.T) {
	t.Helper()
	tx := Tx{
		Kind:    KindActivateHybrid,
		From:    "alice",
		Nonce:   f.nextNonce(t, "alice"),
		Payload: ActivatePayload(f.pqcScheme, f.alicePQC.PublicKey),
	}
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := SignPQC(&tx, f.pqcScheme, f.alicePQC.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.Apply(tx); err != nil {
		t.Fatalf("activate: %v", err)
	}
}

func (f *fixture) migrateToHybrid(t *testing.T) {
	t.Helper()
	f.commit(t)
	f.activate(t)
}

func (f *fixture) retire(t *testing.T) {
	t.Helper()
	tx := Tx{Kind: KindRetireClassical, From: "alice", Nonce: f.nextNonce(t, "alice")}
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := SignPQC(&tx, f.pqcScheme, f.alicePQC.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.Apply(tx); err != nil {
		t.Fatalf("retire: %v", err)
	}
}

func (f *fixture) spendHybrid(t *testing.T, amount int64) Tx {
	t.Helper()
	tx := Tx{Kind: KindSpend, From: "alice", To: "bob", Amount: amount, Nonce: f.nextNonce(t, "alice")}
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := SignPQC(&tx, f.pqcScheme, f.alicePQC.PrivateKey); err != nil {
		t.Fatal(err)
	}
	return tx
}

func (f *fixture) spendPQC(t *testing.T, amount int64) Tx {
	t.Helper()
	tx := Tx{Kind: KindSpend, From: "alice", To: "bob", Amount: amount, Nonce: f.nextNonce(t, "alice")}
	if err := SignPQC(&tx, f.pqcScheme, f.alicePQC.PrivateKey); err != nil {
		t.Fatal(err)
	}
	return tx
}

func mustWallet(t *testing.T, l *Ledger, id string) Wallet {
	t.Helper()
	w, err := l.Wallet(id)
	if err != nil {
		t.Fatal(err)
	}
	return w
}

// reject applies a transaction the ledger must refuse and checks that
// neither wallet changed: balance, nonce, state, and keys.
func (f *fixture) reject(t *testing.T, tx Tx, want error) {
	t.Helper()
	alice, bob := mustWallet(t, f.ledger, "alice"), mustWallet(t, f.ledger, "bob")
	if err := f.ledger.Apply(tx); !errors.Is(err, want) {
		t.Fatalf("got %v, want %v", err, want)
	}
	if got := mustWallet(t, f.ledger, "alice"); !reflect.DeepEqual(got, alice) {
		t.Fatalf("rejected transaction changed alice: %+v, was %+v", got, alice)
	}
	if got := mustWallet(t, f.ledger, "bob"); !reflect.DeepEqual(got, bob) {
		t.Fatalf("rejected transaction changed bob: %+v, was %+v", got, bob)
	}
}
