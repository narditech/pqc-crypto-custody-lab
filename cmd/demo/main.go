// Command demo walks a wallet through commit-and-migrate custody and
// prints the fail-closed rejections an operator should expect.
package main

import (
	"fmt"
	"os"

	"github.com/narditech/pqc-crypto-custody-lab/internal/custody"
	"github.com/narditech/pqc-crypto-custody-lab/internal/schemes"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintf(os.Stderr, "demo: %v\n", err)
		os.Exit(1)
	}
}

func run() error {
	fmt.Println("pqc-crypto-custody-lab demo")
	fmt.Println("in-memory ledger; synthetic balances; not a chain client")
	fmt.Println()

	aliceC, err := schemes.Ed25519().Generate()
	if err != nil {
		return err
	}
	bobC, err := schemes.Ed25519().Generate()
	if err != nil {
		return err
	}
	aliceP, err := schemes.MLDSA65().Generate()
	if err != nil {
		return err
	}

	l := custody.NewLedger()
	if err := l.OpenWallet("alice", aliceC.PublicKey, 1_000_000); err != nil {
		return err
	}
	if err := l.OpenWallet("bob", bobC.PublicKey, 0); err != nil {
		return err
	}
	printWallet(l, "alice")

	fmt.Println("1. classical spend")
	tx := custody.Tx{Kind: custody.KindSpend, From: "alice", To: "bob", Amount: 1_500, Nonce: 1}
	if err := custody.SignClassical(&tx, aliceC.PrivateKey); err != nil {
		return err
	}
	if err := l.Apply(tx); err != nil {
		return err
	}
	printWallet(l, "alice")

	fmt.Println("2. commit PQC public key (SHA-256 commitment, still CLASSICAL_ONLY)")
	commit := custody.Tx{Kind: custody.KindCommitPQC, From: "alice", Nonce: 2, Payload: custody.CommitPayload(aliceP.PublicKey)}
	if err := custody.SignClassical(&commit, aliceC.PrivateKey); err != nil {
		return err
	}
	if err := l.Apply(commit); err != nil {
		return err
	}
	printWallet(l, "alice")

	fmt.Println("3. activate hybrid (requires Ed25519 AND ML-DSA-65)")
	act := custody.Tx{Kind: custody.KindActivateHybrid, From: "alice", Nonce: 3, Payload: custody.ActivatePayload(schemes.NameMLDSA65, aliceP.PublicKey)}
	if err := custody.SignHybrid(&act, aliceC.PrivateKey, aliceP.PrivateKey); err != nil {
		return err
	}
	if err := l.Apply(act); err != nil {
		return err
	}
	printWallet(l, "alice")

	fmt.Println("4. dual-signed hybrid spend")
	hyb := custody.Tx{Kind: custody.KindSpend, From: "alice", To: "bob", Amount: 2_500, Nonce: 4}
	if err := custody.SignHybrid(&hyb, aliceC.PrivateKey, aliceP.PrivateKey); err != nil {
		return err
	}
	if err := l.Apply(hyb); err != nil {
		return err
	}
	printWallet(l, "alice")

	fmt.Println("5. downgrade attempt: classical-only spend against HYBRID_MIGRATING")
	down := custody.Tx{Kind: custody.KindSpend, From: "alice", To: "bob", Amount: 10, Nonce: 5}
	if err := custody.SignClassical(&down, aliceC.PrivateKey); err != nil {
		return err
	}
	fmt.Printf("   rejected: %v\n", l.Apply(down))

	fmt.Println("6. stripped PQC signature on a dual-signed spend")
	stripped := custody.Tx{Kind: custody.KindSpend, From: "alice", To: "bob", Amount: 10, Nonce: 5}
	if err := custody.SignHybrid(&stripped, aliceC.PrivateKey, aliceP.PrivateKey); err != nil {
		return err
	}
	stripped.PQCSig = nil
	fmt.Printf("   rejected: %v\n", l.Apply(stripped))

	fmt.Println("7. valid classical + invalid ML-DSA-65 (must fail closed)")
	mixed := custody.Tx{Kind: custody.KindSpend, From: "alice", To: "bob", Amount: 10, Nonce: 5}
	if err := custody.SignHybrid(&mixed, aliceC.PrivateKey, aliceP.PrivateKey); err != nil {
		return err
	}
	mixed.PQCSig[0] ^= 0xff
	fmt.Printf("   rejected: %v\n", l.Apply(mixed))

	fmt.Println("8. retire classical key")
	ret := custody.Tx{Kind: custody.KindRetireClassical, From: "alice", Nonce: 5}
	if err := custody.SignHybrid(&ret, aliceC.PrivateKey, aliceP.PrivateKey); err != nil {
		return err
	}
	if err := l.Apply(ret); err != nil {
		return err
	}
	printWallet(l, "alice")

	fmt.Println("9. PQC-only spend")
	pqc := custody.Tx{Kind: custody.KindSpend, From: "alice", To: "bob", Amount: 3_000, Nonce: 6}
	if err := custody.SignPQC(&pqc, schemes.NameMLDSA65, aliceP.PrivateKey); err != nil {
		return err
	}
	if err := l.Apply(pqc); err != nil {
		return err
	}
	printWallet(l, "alice")

	fmt.Println("10. classical spend after retirement")
	old := custody.Tx{Kind: custody.KindSpend, From: "alice", To: "bob", Amount: 10, Nonce: 7}
	if err := custody.SignClassical(&old, aliceC.PrivateKey); err != nil {
		return err
	}
	fmt.Printf("   rejected: %v\n", l.Apply(old))

	fmt.Println("11. explicit downgrade to CLASSICAL_ONLY")
	dg := custody.Tx{Kind: custody.KindDowngrade, From: "alice", Nonce: 7}
	if err := custody.SignPQC(&dg, schemes.NameMLDSA65, aliceP.PrivateKey); err != nil {
		return err
	}
	fmt.Printf("   rejected: %v\n", l.Apply(dg))

	fmt.Println()
	printWallet(l, "alice")
	printWallet(l, "bob")
	fmt.Println("done")
	return nil
}

func printWallet(l *custody.Ledger, id string) {
	w, err := l.Wallet(id)
	if err != nil {
		fmt.Printf("  %s: %v\n", id, err)
		return
	}
	fmt.Printf("  %s  state=%s  balance=%d  nonce=%d  classical_revoked=%v\n",
		w.ID, w.State, w.Balance, w.Nonce, w.ClassicalRevoked)
}
