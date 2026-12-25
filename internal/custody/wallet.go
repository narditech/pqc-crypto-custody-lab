package custody

import "github.com/narditech/pqc-crypto-custody-lab/internal/schemes"

// State is the wallet migration state. Transitions are monotonic:
// CLASSICAL_ONLY -> HYBRID_MIGRATING -> PQC_ONLY. There is no path back.
type State string

const (
	StateClassicalOnly   State = "CLASSICAL_ONLY"
	StateHybridMigrating State = "HYBRID_MIGRATING"
	StatePQCOnly         State = "PQC_ONLY"
)

// Wallet is a custody account. Balances are integer minor units.
// Nonce is the last accepted nonce; the next transaction must use Nonce+1.
type Wallet struct {
	ID               string
	Balance          int64
	Nonce            uint64
	State            State
	ClassicalPub     []byte
	ClassicalRevoked bool
	PQCCommitment    []byte // SHA-256 of the PQC public key, or nil
	PQCPub           []byte
	PQCScheme        string
}

func (w Wallet) clone() Wallet {
	out := w
	out.ClassicalPub = append([]byte(nil), w.ClassicalPub...)
	out.PQCCommitment = append([]byte(nil), w.PQCCommitment...)
	out.PQCPub = append([]byte(nil), w.PQCPub...)
	return out
}

func defaultPQCScheme(name string) (string, error) {
	if name == "" {
		return schemes.NameMLDSA65, nil
	}
	switch name {
	case schemes.NameMLDSA65, schemes.NameSLHDSA128f:
		return name, nil
	default:
		return "", ErrUnknownPQCScheme
	}
}
