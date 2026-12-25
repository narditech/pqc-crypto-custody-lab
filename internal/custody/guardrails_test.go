package custody

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/narditech/pqc-crypto-custody-lab/internal/schemes"
)

func TestDowngradeClassicalOnlySpendRejectedInHybrid(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	f.migrateToHybrid(t)
	tx := f.spendClassical(t, 10)
	err := f.ledger.Apply(tx)
	if !errors.Is(err, ErrMissingPQC) {
		t.Fatalf("got %v, want missing PQC", err)
	}
	if mustWallet(t, f.ledger, "alice").Balance != 1_000_000 {
		t.Fatal("downgrade spend moved funds")
	}
}

func TestDowngradeClassicalOnlySpendRejectedInPQCOnly(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	f.migrateToHybrid(t)
	f.retire(t)
	tx := f.spendClassical(t, 10)
	err := f.ledger.Apply(tx)
	if !errors.Is(err, ErrDowngrade) {
		t.Fatalf("got %v, want downgrade", err)
	}
}

func TestExplicitDowngradeTransitionRejected(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	f.migrateToHybrid(t)
	tx := Tx{Kind: KindDowngrade, From: "alice", Nonce: f.nextNonce(t, "alice")}
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := SignPQC(&tx, f.pqcScheme, f.alicePQC.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("got %v", err)
	}
	if mustWallet(t, f.ledger, "alice").State != StateHybridMigrating {
		t.Fatal("downgrade changed state")
	}

	f.retire(t)
	tx = Tx{Kind: KindDowngrade, From: "alice", Nonce: f.nextNonce(t, "alice")}
	if err := SignPQC(&tx, f.pqcScheme, f.alicePQC.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("pqc-only downgrade: %v", err)
	}
	if mustWallet(t, f.ledger, "alice").State != StatePQCOnly {
		t.Fatal("downgrade left PQC_ONLY")
	}
}

func TestStrippedPQCSignatureRejected(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	f.migrateToHybrid(t)
	tx := f.spendHybrid(t, 10)
	tx.PQCSig = nil
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrMissingPQC) {
		t.Fatalf("stripped: %v", err)
	}
}

func TestTruncatedPQCSignatureRejected(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	f.migrateToHybrid(t)
	tx := f.spendHybrid(t, 10)
	tx.PQCSig = tx.PQCSig[:len(tx.PQCSig)/2]
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("truncated: %v", err)
	}
	if mustWallet(t, f.ledger, "alice").Nonce != 2 {
		// commit + activate consumed nonces 1 and 2; failed spend must not advance
		t.Fatalf("nonce advanced to %d", mustWallet(t, f.ledger, "alice").Nonce)
	}
}

func TestValidClassicalInvalidPQCFailsClosed(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	f.migrateToHybrid(t)
	tx := f.spendHybrid(t, 10)
	tx.PQCSig[0] ^= 0xff
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("got %v", err)
	}
	if mustWallet(t, f.ledger, "bob").Balance != 0 {
		t.Fatal("fail-open: funds moved with invalid PQC signature")
	}
}

func TestNonceReplayRejected(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	tx := f.spendClassical(t, 10)
	if err := f.ledger.Apply(tx); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrNonceReplay) {
		t.Fatalf("got %v", err)
	}
	if mustWallet(t, f.ledger, "alice").Balance != 1_000_000-10 {
		t.Fatal("replay moved funds twice")
	}
}

func TestOutOfOrderNonceRejected(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	tx := f.spendClassical(t, 10)
	tx.Nonce = 3
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrNonceOutOfOrder) {
		t.Fatalf("got %v", err)
	}
}

func TestRevokedClassicalKeyRejectedAfterPQCOnly(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	f.migrateToHybrid(t)
	f.retire(t)

	tx := f.spendPQC(t, 10)
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	// Even with a still-valid classical signature attached, PQC_ONLY
	// accepts the PQC signature. The classical key is retired, not a
	// second factor. Strip the PQC half to prove classical cannot spend.
	tx.PQCSig = nil
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrDowngrade) {
		t.Fatalf("got %v", err)
	}

	// A hybrid spend after retirement is also rejected: classical is revoked
	// as an authority, and PQC_ONLY does not require it. Extra classical
	// bytes with a valid PQC sig should still succeed, because the PQC
	// signature is what authorizes. Confirm classical-only cannot.
	tx = f.spendClassical(t, 10)
	if err := f.ledger.Apply(tx); err == nil {
		t.Fatal("classical-only spend accepted after retirement")
	}
}

func TestInsufficientBalance(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	tx := f.spendClassical(t, 1_000_001)
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrInsufficientFunds) {
		t.Fatalf("got %v", err)
	}
	if mustWallet(t, f.ledger, "alice").Balance != 1_000_000 {
		t.Fatal("insufficient-balance path mutated funds")
	}
}

func TestConcurrentSpendRace(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	const workers = 32
	tx := f.spendClassical(t, 100)

	var wg sync.WaitGroup
	var success atomic.Int32
	var replay atomic.Int32
	wg.Add(workers)
	for i := 0; i < workers; i++ {
		go func() {
			defer wg.Done()
			err := f.ledger.Apply(tx)
			switch {
			case err == nil:
				success.Add(1)
			case errors.Is(err, ErrNonceReplay):
				replay.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}
	wg.Wait()
	if success.Load() != 1 {
		t.Fatalf("successes=%d, want 1", success.Load())
	}
	if replay.Load() != workers-1 {
		t.Fatalf("replays=%d, want %d", replay.Load(), workers-1)
	}
	alice := mustWallet(t, f.ledger, "alice")
	bob := mustWallet(t, f.ledger, "bob")
	if alice.Balance != 1_000_000-100 || bob.Balance != 100 {
		t.Fatalf("balances alice=%d bob=%d", alice.Balance, bob.Balance)
	}
	if alice.Nonce != 1 {
		t.Fatalf("nonce=%d", alice.Nonce)
	}
}

func TestActivateWithoutBothSignaturesRejected(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	f.commit(t)
	tx := Tx{
		Kind:    KindActivateHybrid,
		From:    "alice",
		Nonce:   f.nextNonce(t, "alice"),
		Payload: ActivatePayload(f.pqcScheme, f.alicePQC.PublicKey),
	}
	if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
		t.Fatal(err)
	}
	if err := f.ledger.Apply(tx); !errors.Is(err, ErrMissingPQC) {
		t.Fatalf("got %v", err)
	}
}

func TestZeroAndNegativeAmountsRejected(t *testing.T) {
	f := newFixture(t, schemes.NameMLDSA65)
	for _, amount := range []int64{0, -1} {
		tx := Tx{Kind: KindSpend, From: "alice", To: "bob", Amount: amount, Nonce: 1}
		if err := SignClassical(&tx, f.aliceClassical.PrivateKey); err != nil {
			t.Fatal(err)
		}
		if err := f.ledger.Apply(tx); !errors.Is(err, ErrInvalidAmount) {
			t.Fatalf("amount %d: %v", amount, err)
		}
	}
}
