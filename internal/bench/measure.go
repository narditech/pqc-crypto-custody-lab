// Package bench measures signature sizes, serialized transaction sizes,
// simulated 1 MB block capacity, and sign/verify latency percentiles.
package bench

import (
	"fmt"
	"sort"
	"time"

	"github.com/narditech/pqc-crypto-custody-lab/internal/custody"
	"github.com/narditech/pqc-crypto-custody-lab/internal/schemes"
)

const blockBytes = 1_000_000

// Latency holds percentile timings for one operation.
type Latency struct {
	P50 time.Duration
	P95 time.Duration
	P99 time.Duration
}

// Result is one row of the comparison table.
type Result struct {
	Scheme            string
	Family            string
	PublicKeyBytes    int
	SignatureBytes    int
	TxBytes           int
	TxPerMB           int
	Sign              Latency
	Verify            Latency
	BatchVerifyPerSec float64
	Samples           int
}

// MeasureAll runs the reproducible comparison for every scheme in
// schemes.All. samples is the number of timed sign and verify calls
// after a short warmup. SLH-DSA uses fewer samples when samples is large
// because signing is slower.
func MeasureAll(samples int) ([]Result, error) {
	if samples < 5 {
		samples = 5
	}
	out := make([]Result, 0, len(schemes.All()))
	for _, s := range schemes.All() {
		n := samples
		if s.Name() == schemes.NameSLHDSA128f && n > 40 {
			n = 40
		}
		r, err := Measure(s, n)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, nil
}

// Measure times one scheme and builds a representative spend transaction
// so tx size includes public keys and signatures.
func Measure(s schemes.Scheme, samples int) (Result, error) {
	kp, err := s.Generate()
	if err != nil {
		return Result{}, err
	}
	// Every sample signs its own message. ML-DSA signs by rejection sampling,
	// so the cost depends on how many attempts a key and message need. This lab
	// signs deterministically: repeating one message would repeat one attempt
	// count and report the luck of the key instead of the scheme.
	message := func(i int) []byte {
		return fmt.Appendf(nil, "pqc-crypto-custody-lab benchmark message %08d", i)
	}

	// Warmup so the first sample is not dominated by lazy init.
	warm := 3
	if s.Name() == schemes.NameSLHDSA128f {
		warm = 1
	}
	for i := 0; i < warm; i++ {
		msg := message(-1 - i)
		sig, _, err := s.Sign(kp.PrivateKey, msg)
		if err != nil {
			return Result{}, err
		}
		if ok, _, err := s.Verify(kp.PublicKey, msg, sig); err != nil || !ok {
			return Result{}, fmt.Errorf("%s warmup verify failed", s.Name())
		}
	}

	signSamples := make([]time.Duration, samples)
	verifySamples := make([]time.Duration, samples)
	var lastMsg, lastSig []byte
	for i := 0; i < samples; i++ {
		msg := message(i)
		sig, elapsed, err := s.Sign(kp.PrivateKey, msg)
		if err != nil {
			return Result{}, err
		}
		signSamples[i] = elapsed
		ok, velapsed, err := s.Verify(kp.PublicKey, msg, sig)
		if err != nil || !ok {
			return Result{}, fmt.Errorf("%s verify failed during measurement", s.Name())
		}
		verifySamples[i] = velapsed
		lastMsg, lastSig = msg, sig
	}

	txBytes, err := serializedSpendSize(s, kp, lastSig)
	if err != nil {
		return Result{}, err
	}

	batchN := 200
	if s.Name() == schemes.NameSLHDSA128f {
		batchN = 50
	}
	start := time.Now()
	for i := 0; i < batchN; i++ {
		ok, _, err := s.Verify(kp.PublicKey, lastMsg, lastSig)
		if err != nil || !ok {
			return Result{}, fmt.Errorf("%s batch verify failed", s.Name())
		}
	}
	batchElapsed := time.Since(start)
	perSec := float64(batchN) / batchElapsed.Seconds()

	return Result{
		Scheme:            s.Name(),
		Family:            s.Family(),
		PublicKeyBytes:    len(kp.PublicKey),
		SignatureBytes:    len(lastSig),
		TxBytes:           txBytes,
		TxPerMB:           blockBytes / txBytes,
		Sign:              percentiles(signSamples),
		Verify:            percentiles(verifySamples),
		BatchVerifyPerSec: perSec,
		Samples:           samples,
	}, nil
}

func serializedSpendSize(s schemes.Scheme, kp schemes.KeyPair, sig []byte) (int, error) {
	tx := custody.Tx{
		Kind:   custody.KindSpend,
		From:   "alice",
		To:     "bob",
		Amount: 1000,
		Nonce:  1,
	}
	var classicalPub, pqcPub []byte
	switch s.Family() {
	case "classical":
		if s.Name() == schemes.NameEd25519 {
			tx.ClassicalSig = sig
			classicalPub = kp.PublicKey
		} else {
			// P-256 is a classical baseline in the scheme table; the
			// custody engine itself uses Ed25519. Encode the P-256
			// key and signature in the classical slots so size is honest.
			tx.ClassicalSig = sig
			classicalPub = kp.PublicKey
		}
	case "pqc":
		tx.PQCSig = sig
		pqcPub = kp.PublicKey
	case "hybrid":
		cPub, pPub, err := schemes.SplitHybridPublic(kp.PublicKey)
		if err != nil {
			return 0, err
		}
		cSig, pSig, err := schemes.SplitHybridSignature(sig)
		if err != nil {
			return 0, err
		}
		classicalPub, pqcPub = cPub, pPub
		tx.ClassicalSig, tx.PQCSig = cSig, pSig
	default:
		return 0, fmt.Errorf("unknown family %s", s.Family())
	}
	return len(tx.WireBytes(classicalPub, pqcPub)), nil
}

func percentiles(samples []time.Duration) Latency {
	cp := append([]time.Duration(nil), samples...)
	sort.Slice(cp, func(i, j int) bool { return cp[i] < cp[j] })
	return Latency{
		P50: percentile(cp, 0.50),
		P95: percentile(cp, 0.95),
		P99: percentile(cp, 0.99),
	}
}

func percentile(sorted []time.Duration, p float64) time.Duration {
	if len(sorted) == 0 {
		return 0
	}
	idx := int(float64(len(sorted)-1) * p)
	if idx < 0 {
		idx = 0
	}
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}

// FormatDuration prints a compact latency for tables.
func FormatDuration(d time.Duration) string {
	if d < time.Microsecond {
		return fmt.Sprintf("%dns", d.Nanoseconds())
	}
	if d < time.Millisecond {
		return fmt.Sprintf("%.1fµs", float64(d.Nanoseconds())/1e3)
	}
	return fmt.Sprintf("%.2fms", float64(d.Nanoseconds())/1e6)
}
