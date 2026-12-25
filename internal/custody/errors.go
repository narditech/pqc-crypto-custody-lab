package custody

import "errors"

// Fail-closed errors. Callers should treat every non-nil error as a
// rejected transaction: the ledger is left unchanged.
var (
	ErrUnknownWallet      = errors.New("unknown wallet")
	ErrWalletExists       = errors.New("wallet already exists")
	ErrInvalidAmount      = errors.New("amount must be a positive integer of minor units")
	ErrInsufficientFunds  = errors.New("insufficient balance")
	ErrNonceReplay        = errors.New("nonce replay")
	ErrNonceOutOfOrder    = errors.New("nonce out of order")
	ErrBadSignature       = errors.New("signature verification failed")
	ErrMissingClassical   = errors.New("classical signature required")
	ErrMissingPQC         = errors.New("PQC signature required")
	ErrDowngrade          = errors.New("downgrade rejected")
	ErrClassicalRevoked   = errors.New("classical key revoked")
	ErrInvalidTransition  = errors.New("invalid migration transition")
	ErrCommitmentMismatch = errors.New("PQC public key does not match commitment")
	ErrCommitmentMissing  = errors.New("PQC commitment not registered")
	ErrAlreadyCommitted   = errors.New("PQC commitment already registered")
	ErrUnknownKind        = errors.New("unknown transaction kind")
	ErrUnknownPQCScheme   = errors.New("unknown PQC scheme")
	ErrSelfTransfer       = errors.New("from and to must differ")
	ErrOverflow           = errors.New("balance overflow")
)
