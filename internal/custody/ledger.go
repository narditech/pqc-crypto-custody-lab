package custody

import (
	"bytes"
	"crypto/sha256"
	"sync"

	"github.com/narditech/pqc-crypto-custody-lab/internal/schemes"
)

// Ledger is an in-memory, mutex-serialized custody book. Every Apply
// either commits a full state change or leaves the ledger untouched.
type Ledger struct {
	mu      sync.Mutex
	wallets map[string]*Wallet
}

// NewLedger returns an empty ledger.
func NewLedger() *Ledger {
	return &Ledger{wallets: make(map[string]*Wallet)}
}

// OpenWallet registers a CLASSICAL_ONLY wallet. classicalPub must be a
// 32-byte Ed25519 public key. initialBalance is integer minor units.
func (l *Ledger) OpenWallet(id string, classicalPub []byte, initialBalance int64) error {
	if id == "" {
		return ErrUnknownWallet
	}
	if initialBalance < 0 {
		return ErrInvalidAmount
	}
	if len(classicalPub) != schemes.Ed25519().PublicKeySize() {
		return ErrBadSignature
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, ok := l.wallets[id]; ok {
		return ErrWalletExists
	}
	l.wallets[id] = &Wallet{
		ID:           id,
		Balance:      initialBalance,
		State:        StateClassicalOnly,
		ClassicalPub: append([]byte(nil), classicalPub...),
	}
	return nil
}

// Wallet returns a copy of the named wallet.
func (l *Ledger) Wallet(id string) (Wallet, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	w, ok := l.wallets[id]
	if !ok {
		return Wallet{}, ErrUnknownWallet
	}
	return w.clone(), nil
}

// Apply verifies tx against the current wallet state and, if every
// check passes, commits the update. Failed transactions do not consume
// a nonce and do not move balances.
func (l *Ledger) Apply(tx Tx) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	from, ok := l.wallets[tx.From]
	if !ok {
		return ErrUnknownWallet
	}

	if err := checkNonce(from, tx.Nonce); err != nil {
		return err
	}

	switch tx.Kind {
	case KindSpend:
		return l.applySpend(from, tx)
	case KindCommitPQC:
		return l.applyCommit(from, tx)
	case KindActivateHybrid:
		return l.applyActivate(from, tx)
	case KindRetireClassical:
		return l.applyRetire(from, tx)
	case KindDowngrade:
		return l.applyDowngrade(from, tx)
	default:
		return ErrUnknownKind
	}
}

func checkNonce(w *Wallet, nonce uint64) error {
	want := w.Nonce + 1
	if nonce == want {
		return nil
	}
	if nonce <= w.Nonce {
		return ErrNonceReplay
	}
	return ErrNonceOutOfOrder
}

func (l *Ledger) applySpend(from *Wallet, tx Tx) error {
	if tx.Amount <= 0 {
		return ErrInvalidAmount
	}
	if tx.From == tx.To {
		return ErrSelfTransfer
	}
	to, ok := l.wallets[tx.To]
	if !ok {
		return ErrUnknownWallet
	}
	if from.Balance < tx.Amount {
		return ErrInsufficientFunds
	}
	if to.Balance > (1<<63-1)-tx.Amount {
		return ErrOverflow
	}
	if err := verifyAuth(from, tx); err != nil {
		return err
	}
	from.Balance -= tx.Amount
	to.Balance += tx.Amount
	from.Nonce = tx.Nonce
	return nil
}

func (l *Ledger) applyCommit(from *Wallet, tx Tx) error {
	if from.State != StateClassicalOnly {
		return ErrInvalidTransition
	}
	if len(from.PQCCommitment) != 0 {
		return ErrAlreadyCommitted
	}
	if len(tx.Payload) != sha256.Size {
		return ErrCommitmentMismatch
	}
	// Commit is still authorized by the classical key: the PQC key
	// is not yet on the spend path.
	if err := verifyClassicalOnly(from, tx); err != nil {
		return err
	}
	from.PQCCommitment = append([]byte(nil), tx.Payload...)
	from.Nonce = tx.Nonce
	return nil
}

func (l *Ledger) applyActivate(from *Wallet, tx Tx) error {
	if from.State != StateClassicalOnly {
		return ErrInvalidTransition
	}
	if len(from.PQCCommitment) == 0 {
		return ErrCommitmentMissing
	}
	schemeName, pub, err := parseActivatePayload(tx.Payload)
	if err != nil {
		return err
	}
	sum := sha256.Sum256(pub)
	if !bytes.Equal(sum[:], from.PQCCommitment) {
		return ErrCommitmentMismatch
	}
	// Hybrid activation requires BOTH signatures. A classical-only
	// activation is a downgrade of the migration ceremony.
	if err := verifyHybrid(from.ClassicalPub, pub, schemeName, tx); err != nil {
		return err
	}
	from.PQCPub = append([]byte(nil), pub...)
	from.PQCScheme = schemeName
	from.State = StateHybridMigrating
	from.Nonce = tx.Nonce
	return nil
}

func (l *Ledger) applyRetire(from *Wallet, tx Tx) error {
	if from.State != StateHybridMigrating {
		return ErrInvalidTransition
	}
	if err := verifyHybrid(from.ClassicalPub, from.PQCPub, from.PQCScheme, tx); err != nil {
		return err
	}
	from.ClassicalRevoked = true
	from.State = StatePQCOnly
	from.Nonce = tx.Nonce
	return nil
}

func (l *Ledger) applyDowngrade(from *Wallet, tx Tx) error {
	// Any attempt to return to CLASSICAL_ONLY is rejected. The
	// signatures are still checked so a downgrade cannot be used as
	// an oracle, but the state never moves backward.
	_ = verifyAuth(from, tx)
	if from.State == StateClassicalOnly && len(from.PQCCommitment) == 0 {
		return ErrDowngrade
	}
	return ErrDowngrade
}

// verifyAuth enforces the spend policy of the current state.
func verifyAuth(w *Wallet, tx Tx) error {
	switch w.State {
	case StateClassicalOnly:
		return verifyClassicalOnly(w, tx)
	case StateHybridMigrating:
		return verifyHybrid(w.ClassicalPub, w.PQCPub, w.PQCScheme, tx)
	case StatePQCOnly:
		return verifyPQCOnly(w, tx)
	default:
		return ErrInvalidTransition
	}
}

func verifyClassicalOnly(w *Wallet, tx Tx) error {
	if w.ClassicalRevoked {
		return ErrClassicalRevoked
	}
	if len(tx.ClassicalSig) == 0 {
		return ErrMissingClassical
	}
	ok, _, err := schemes.Ed25519().Verify(w.ClassicalPub, tx.SigningBytes(), tx.ClassicalSig)
	if err != nil || !ok {
		return ErrBadSignature
	}
	return nil
}

func verifyHybrid(classicalPub, pqcPub []byte, schemeName string, tx Tx) error {
	if len(tx.ClassicalSig) == 0 {
		return ErrMissingClassical
	}
	if len(tx.PQCSig) == 0 {
		// Stripped PQC signature: fail closed. Do not fall back to
		// classical-only verification.
		return ErrMissingPQC
	}
	cok, _, cerr := schemes.Ed25519().Verify(classicalPub, tx.SigningBytes(), tx.ClassicalSig)
	pqc, err := pqcScheme(schemeName)
	if err != nil {
		return err
	}
	pok, _, perr := pqc.Verify(pqcPub, tx.SigningBytes(), tx.PQCSig)
	if cerr != nil || perr != nil || !cok || !pok {
		return ErrBadSignature
	}
	return nil
}

func verifyPQCOnly(w *Wallet, tx Tx) error {
	if !w.ClassicalRevoked {
		return ErrInvalidTransition
	}
	if len(tx.PQCSig) == 0 {
		if len(tx.ClassicalSig) > 0 {
			// Classical material after retirement is a downgrade,
			// not a substitute for the PQC signature.
			return ErrDowngrade
		}
		return ErrMissingPQC
	}
	pqc, err := pqcScheme(w.PQCScheme)
	if err != nil {
		return err
	}
	ok, _, verr := pqc.Verify(w.PQCPub, tx.SigningBytes(), tx.PQCSig)
	if verr != nil || !ok {
		return ErrBadSignature
	}
	return nil
}

// ActivatePayload encodes scheme name and PQC public key for the
// activate_hybrid transaction.
func ActivatePayload(schemeName string, pqcPub []byte) []byte {
	name := []byte(schemeName)
	buf := make([]byte, 0, 2+len(name)+len(pqcPub))
	buf = appendU16Bytes(buf, name)
	return append(buf, pqcPub...)
}

func parseActivatePayload(payload []byte) (string, []byte, error) {
	if len(payload) < 2 {
		return "", nil, ErrCommitmentMismatch
	}
	n := int(payload[0])<<8 | int(payload[1])
	if n <= 0 || 2+n > len(payload) {
		return "", nil, ErrCommitmentMismatch
	}
	name, err := defaultPQCScheme(string(payload[2 : 2+n]))
	if err != nil {
		return "", nil, err
	}
	pub := payload[2+n:]
	s, err := pqcScheme(name)
	if err != nil {
		return "", nil, err
	}
	if len(pub) != s.PublicKeySize() {
		return "", nil, ErrCommitmentMismatch
	}
	return name, append([]byte(nil), pub...), nil
}
