package custody

import (
	"errors"
	"testing"

	"github.com/narditech/pqc-crypto-custody-lab/internal/schemes"
)

func TestHappyPathMigrationAndSpend(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)

	if err := f.ledger.Apply(f.spendClassical(t, 100)); err != nil {
		t.Fatal(err)
	}
	if got := mustWallet(t, f.ledger, "alice").Balance; got != 1_000_000-100 {
		t.Fatalf("alice balance %d", got)
	}

	f.migrateToHybrid(t)
	w := mustWallet(t, f.ledger, "alice")
	if w.State != StateHybridMigrating {
		t.Fatalf("state %s", w.State)
	}

	if err := f.ledger.Apply(f.spendHybrid(t, 50)); err != nil {
		t.Fatal(err)
	}

	f.retire(t)
	w = mustWallet(t, f.ledger, "alice")
	if w.State != StatePQCOnly || !w.ClassicalRevoked {
		t.Fatalf("after retire: state=%s revoked=%v", w.State, w.ClassicalRevoked)
	}
	if err := f.ledger.Apply(f.spendPQC(t, 25)); err != nil {
		t.Fatal(err)
	}
	if got := mustWallet(t, f.ledger, "bob").Balance; got != 175 {
		t.Fatalf("bob balance %d", got)
	}
}

func TestSLHDSAAsPQCOnlyScheme(t *testing.T) {
	f := newFixture(t, schemes.NameSLHDSA128f)
	f.migrateToHybrid(t)
	if err := f.ledger.Apply(f.spendHybrid(t, 10)); err != nil {
		t.Fatal(err)
	}
	f.retire(t)
	if err := f.ledger.Apply(f.spendPQC(t, 10)); err != nil {
		t.Fatal(err)
	}
}

func TestFailedTxDoesNotConsumeNonce(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	tx := f.spendClassical(t, 100)
	tx.ClassicalSig[0] ^= 0xff
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
	w := mustWallet(t, f.ledger, "alice")
	if w.Nonce != 0 || w.Balance != 1_000_000 {
		t.Fatalf("state mutated on failure: nonce=%d balance=%d", w.Nonce, w.Balance)
	}
	if err := f.ledger.Apply(f.spendClassical(t, 100)); err != nil {
		t.Fatal(err)
	}
}

func TestActivateRequiresMatchingCommitment(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	f.commit(t)
	other, err := schemes.MLDSA65().Generate()
	if err != nil {
		t.Fatal(err)
	}
	tx := Tx{
		Kind:    KindActivateHybrid,
		From:    "alice",
		Nonce:   f.nextNonce(t, "alice"),
		Payload: ActivatePayload(schemes.NameMLDSA65, other.PublicKey),
	}
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := SignPQC(&tx, schemes.NameMLDSA65, other.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrCommitmentMismatch) {
		t.Fatalf("got %v", err)
	}
	if mustWallet(t, f.ledger, "alice").State != StateClassicalOnly {
		t.Fatal("state moved after mismatched commitment")
	}
}
