# pqc-crypto-custody-lab

A Go reference lab for post-quantum migration of crypto wallets, transaction
signing, and institutional custody. It is inspired by the current BIP-360,
EIP-7932, and NIST PQC migration debates. It is not an implementation of
those proposals.

> **Synthetic custody only.** Balances are demo integers, the ledger is
> in-memory, and nothing here talks to Bitcoin, Ethereum, an HSM, or a
> hardware wallet. This is an engineering study project, not a custody
> product and not financial advice.

## The problem

A classical signature (Ed25519, ECDSA) is enough until a cryptographically
relevant quantum computer exists. After that, a stolen classical key is
enough to drain a wallet. The migration window is the dangerous part:

- If a hybrid wallet still accepts a classical-only spend, an attacker
  can strip the PQC signature and downgrade.
- If a valid classical signature can carry an invalid PQC signature
  through verification, the hybrid is decorative.
- If a wallet can move backward from `PQC_ONLY` to `CLASSICAL_ONLY`,
  retirement of the classical key is reversible.
- If nonces are not monotonic, a captured transaction can be replayed.

This lab puts those rules in a fail-closed verifier, then measures what
the NIST schemes actually cost in public-key bytes, signature bytes,
serialized transaction size, and sign/verify latency.

## What it does

1. **Signature schemes** (`internal/schemes`) wrap Ed25519, ECDSA P-256,
   ML-DSA-65 (FIPS 204), and SLH-DSA-SHA2-128f (FIPS 205) behind one
   interface that returns marshalled public-key bytes, signature bytes,
   sign time, and verify time. Hybrid dual-signing is Ed25519 + ML-DSA-65.
2. **Custody engine** (`internal/custody`) is a wallet state machine:
   `CLASSICAL_ONLY` → `HYBRID_MIGRATING` → `PQC_ONLY`, with
   commit-and-migrate key rotation, anti-downgrade checks, monotonic
   nonces, integer minor-unit balances, and atomic ledger updates.
3. **Benchmarks** (`cmd/bench` and Go `Benchmark*`) measure real sizes
   and latencies on this machine.
4. **Guardrail tests** try the failure modes: downgrade, stripped or
   truncated PQC signatures, mixed valid/invalid hybrid signatures,
   nonce replay, classical spend after retirement, insufficient balance,
   and concurrent spends under `-race`.

Pure Go. No CGo. No liboqs. PQC implementations come from
[`github.com/cloudflare/circl`](https://github.com/cloudflare/circl).

## Architecture

```mermaid
flowchart LR
    Demo["cmd/demo"] --> Ledger["internal/custody<br/>fail-closed ledger"]
    Bench["cmd/bench"] --> Measure["internal/bench"]
    Measure --> Schemes["internal/schemes"]
    Ledger --> Schemes
    Schemes --> Ed["Ed25519 / P-256<br/>stdlib"]
    Schemes --> MLDSA["ML-DSA-65<br/>CIRCL FIPS 204"]
    Schemes --> SLH["SLH-DSA-SHA2-128f<br/>CIRCL FIPS 205"]
```

### Migration state machine

```text
                  commit PQC key
                  SHA-256(pqc_pk)
  CLASSICAL_ONLY ------------------> CLASSICAL_ONLY
        |                            (commitment stored;
        |                             spends still classical)
        |
        | activate hybrid
        | Ed25519 AND ML-DSA-65
        | reveal pk matching commitment
        v
  HYBRID_MIGRATING ---- spend requires BOTH signatures
        |
        | retire classical
        | BOTH signatures
        v
     PQC_ONLY --------- ML-DSA-65 or SLH-DSA required
                        classical key revoked
                        downgrade rejected
```

```mermaid
stateDiagram-v2
    [*] --> CLASSICAL_ONLY
    CLASSICAL_ONLY --> CLASSICAL_ONLY: commit_pqc
    CLASSICAL_ONLY --> HYBRID_MIGRATING: activate_hybrid<br/>both signatures
    HYBRID_MIGRATING --> PQC_ONLY: retire_classical<br/>both signatures
    HYBRID_MIGRATING --> HYBRID_MIGRATING: classical-only spend rejected
    PQC_ONLY --> PQC_ONLY: downgrade rejected
```

Commit-and-migrate:

1. The wallet registers `SHA-256(pqc_public_key)` while still
   `CLASSICAL_ONLY`. The commitment binds the future PQC key before it
   is used to spend.
2. Activation reveals the PQC public key, checks it against the
   commitment, and requires **both** a classical signature and a PQC
   signature. The wallet enters `HYBRID_MIGRATING`.
3. Every hybrid spend needs both signatures. A missing, truncated, or
   invalid PQC signature fails closed. There is no classical fallback.
4. Retirement is itself dual-signed. After `PQC_ONLY`, the classical
   key is revoked. A later classical-only spend is a downgrade and is
   rejected.

Failed transactions do not consume a nonce and do not move balances.

## Schemes

| Name | Standard | Public key | Signature | Role |
| --- | --- | --- | --- | --- |
| Ed25519 | RFC 8032 | 32 B | 64 B | Classical custody baseline |
| ECDSA P-256 | FIPS 186 | 65 B uncompressed | 64 B raw `r\|\|s` | Second classical baseline |
| ML-DSA-65 | NIST FIPS 204 | 1952 B | 3309 B | Hybrid and PQC_ONLY default |
| SLH-DSA-SHA2-128f | NIST FIPS 205 | 32 B | 17088 B | Alternate PQC_ONLY scheme |
| Hybrid | Ed25519 + ML-DSA-65 | 1984 B | 3373 B | `HYBRID_MIGRATING` |

SLH-DSA uses **SHA2-128f**, the FIPS 205 category-1 *fast* parameter set.
SHA2-128s has smaller signatures (7856 B) but signing is far slower, which
makes a local demo and CI impractical. Both keep a 32-byte public key.
The lab measures SHA2-128f and documents the trade-off.

P-256 signatures are raw `r||s` rather than ASN.1 DER so the size is
stable. ECDSA P-256 is measured as a classical baseline; the custody
engine itself uses Ed25519 as the classical key.

## Layout

```text
cmd/demo                 commit-and-migrate walkthrough, including rejections
cmd/bench                size, block-capacity, and latency report
internal/schemes         Ed25519, P-256, ML-DSA-65, SLH-DSA, hybrid
internal/custody         state machine, ledger, fail-closed verification
internal/bench           percentile measurement used by cmd/bench
```

## Run it

Requirements: Go 1.25 or newer (CIRCL v1.6.5). `CGO_ENABLED=0` is set by
the Makefile, except for `make test`: the race detector needs a C compiler.

```bash
make demo     # migration walkthrough
make test     # go test -race ./...
make bench    # Go Benchmark* plus cmd/bench
make vet
```

Or without Make:

```bash
go test -race ./...
go vet ./...
go run ./cmd/demo
go run ./cmd/bench -samples 1000
```

## Measured sizes and latency

Numbers below are from the commands in `make bench` on this environment:
Go 1.25.0, linux/amd64, Intel Xeon 2.30GHz, `CGO_ENABLED=0`, 1000 samples
(SLH-DSA capped at 40). Sign/verify timings start from marshalled key
bytes and include unmarshal. Re-run `make bench` on your machine before
citing them as local results.

### Size and simulated 1 MB block capacity

`tx` is a length-prefixed demo spend carrying public keys and signatures.
It is not a Bitcoin or Ethereum encoding. `tx/MB = floor(1_000_000 / tx)`.
Block headers and other overhead are ignored.

| Scheme | pk (B) | sig (B) | tx (B) | tx / 1 MB |
| --- | ---: | ---: | ---: | ---: |
| Ed25519 | 32 | 64 | 174 | 5747 |
| ECDSA-P256 | 65 | 64 | 207 | 4830 |
| ML-DSA-65 | 1952 | 3309 | 5339 | 187 |
| SLH-DSA-SHA2-128f | 32 | 17088 | 17198 | 58 |
| Hybrid-Ed25519-ML-DSA-65 | 1984 | 3373 | 5435 | 183 |

A hybrid spend is about 31× larger than the Ed25519 spend in this
encoding. An SLH-DSA-SHA2-128f spend is about 99× larger. PQC security is
not free in bytes, and any chain that adopts these signatures has to pay
for them in block space.

The two PQC schemes are not at the same security level: ML-DSA-65 is NIST
category 3 and SLH-DSA-SHA2-128f is category 1.

### Sign latency

| Scheme | p50 | p95 | p99 | n |
| --- | ---: | ---: | ---: | ---: |
| Ed25519 | 15.7µs | 17.3µs | 32.1µs | 1000 |
| ECDSA-P256 | 49.0µs | 73.4µs | 100.6µs | 1000 |
| ML-DSA-65 | 213.9µs | 655.3µs | 885.9µs | 1000 |
| SLH-DSA-SHA2-128f | 12.70ms | 13.18ms | 13.30ms | 40 |
| Hybrid-Ed25519-ML-DSA-65 | 234.2µs | 659.8µs | 993.5µs | 1000 |

ML-DSA signs by rejection sampling: it tries until a signature passes, about
five attempts on average for ML-DSA-65. That is why p99 is about four times
p50. The lab signs deterministically, so a repeated message repeats the same
number of attempts, and the result would describe one key and message instead
of the scheme. Every sample therefore signs a different message.

### Verify latency and batch throughput

| Scheme | p50 | p95 | p99 | batch verify/s |
| --- | ---: | ---: | ---: | ---: |
| Ed25519 | 37.1µs | 48.6µs | 56.2µs | 26914 |
| ECDSA-P256 | 64.8µs | 107.2µs | 120.2µs | 16328 |
| ML-DSA-65 | 81.1µs | 113.5µs | 208.8µs | 11766 |
| SLH-DSA-SHA2-128f | 776.7µs | 850.0µs | 859.7µs | 1219 |
| Hybrid-Ed25519-ML-DSA-65 | 121.9µs | 143.0µs | 199.8µs | 7716 |

Hybrid verification costs about the sum of the two halves. That is the
point: both must pass.

### Go `Benchmark*`

| Benchmark | ns/op |
| --- | ---: |
| Sign/Ed25519 | 18071 |
| Sign/ECDSA-P256 | 46421 |
| Sign/ML-DSA-65 | 267215 |
| Sign/SLH-DSA-SHA2-128f | 12981656 |
| Sign/Hybrid-Ed25519-ML-DSA-65 | 287071 |
| Verify/Ed25519 | 38100 |
| Verify/ECDSA-P256 | 64152 |
| Verify/ML-DSA-65 | 93391 |
| Verify/SLH-DSA-SHA2-128f | 844016 |
| Verify/Hybrid-Ed25519-ML-DSA-65 | 130860 |

## Guardrails

`go test -race ./...` covers:

- classical-only spend against `HYBRID_MIGRATING` or `PQC_ONLY` (downgrade)
- explicit transition back toward `CLASSICAL_ONLY`
- stripped PQC signature on a dual-signed tx
- truncated PQC signature
- valid classical signature paired with an invalid PQC signature
- nonce replay and out-of-order nonce
- classical key after retirement
- insufficient balance
- concurrent spends of the same nonce (exactly one winner)

A failed check returns an error and leaves the ledger unchanged. The tests
compare both wallets before and after every rejection.

## Honest Limits

- In-memory demo ledger. No persistence, no P2P, no mempool.
- Not connected to Bitcoin or Ethereum mainnet, testnet, or any custody
  vendor API. Transaction encoding is lab-specific.
- No HSM, secure element, or hardware-wallet firmware.
- No threshold / MPC PQC. Keys are ordinary process memory.
- Not a BIP-360 or EIP-7932 implementation. BIP-360 drafts an output type
  without the quantum-exposed key path and leaves PQC signatures to later
  proposals. EIP-7932 drafts a registry of signature algorithms. The
  migration states here are the lab's own design.
- SLH-DSA in this lab is SHA2-128f, not the smaller SHA2-128s set.
- The 1 MB block model ignores headers, witness discounts, and
  aggregation. It is a size ratio, not a fee market.
- Timings are from one Linux/amd64 environment. They are not a
  production SLA.
- CIRCL and the Go standard library are used as-is. This lab does not
  add a constant-time audit of those libraries.
- After `commit_pqc` and before `activate_hybrid`, spends are still
  classical. That window is intentional and documented; operators who
  need hybrid immediately must activate in the same procedure.

## License

MIT — see [LICENSE](LICENSE).

---

Built by [Nardi Tech](https://narditech.com).
