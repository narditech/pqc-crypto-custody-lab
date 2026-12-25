// Command bench prints a reproducible size and latency comparison of
// classical, post-quantum, and hybrid dual-signed transactions.
package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"

	"github.com/narditech/pqc-crypto-custody-lab/internal/bench"
)

func main() {
	samples := flag.Int("samples", 1000, "timed sign/verify samples per scheme (SLH-DSA capped at 40)")
	flag.Parse()

	fmt.Printf("pqc-crypto-custody-lab bench\n")
	fmt.Printf("go %s  %s/%s  samples=%d  CGO_ENABLED=%s\n\n", runtime.Version(), runtime.GOOS, runtime.GOARCH, *samples, os.Getenv("CGO_ENABLED"))

	results, err := bench.MeasureAll(*samples)
	if err != nil {
		fmt.Fprintf(os.Stderr, "bench: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Sizes and simulated 1 MB block capacity")
	fmt.Printf("%-28s %8s %8s %8s %8s\n", "scheme", "pk", "sig", "tx", "tx/MB")
	for _, r := range results {
		fmt.Printf("%-28s %8d %8d %8d %8d\n", r.Scheme, r.PublicKeyBytes, r.SignatureBytes, r.TxBytes, r.TxPerMB)
	}

	fmt.Println()
	fmt.Println("Sign latency")
	fmt.Printf("%-28s %10s %10s %10s %8s\n", "scheme", "p50", "p95", "p99", "n")
	for _, r := range results {
		fmt.Printf("%-28s %10s %10s %10s %8d\n", r.Scheme, bench.FormatDuration(r.Sign.P50), bench.FormatDuration(r.Sign.P95), bench.FormatDuration(r.Sign.P99), r.Samples)
	}

	fmt.Println()
	fmt.Println("Verify latency")
	fmt.Printf("%-28s %10s %10s %10s %12s\n", "scheme", "p50", "p95", "p99", "batch/s")
	for _, r := range results {
		fmt.Printf("%-28s %10s %10s %10s %12.0f\n", r.Scheme, bench.FormatDuration(r.Verify.P50), bench.FormatDuration(r.Verify.P95), bench.FormatDuration(r.Verify.P99), r.BatchVerifyPerSec)
	}

	fmt.Println()
	fmt.Println("Notes:")
	fmt.Println("- Sizes are measured marshalled bytes from this process, not copied from a spec sheet.")
	fmt.Println("- tx is a length-prefixed demo spend carrying public keys and signatures; it is not a Bitcoin or Ethereum encoding.")
	fmt.Println("- tx/MB = floor(1_000_000 / tx). Block headers and other overhead are ignored.")
	fmt.Println("- SLH-DSA uses FIPS 205 SLH-DSA-SHA2-128f (fast parameter set).")
	fmt.Println("- Hybrid is Ed25519 + ML-DSA-65; both signatures must verify.")
	fmt.Println("- Every sample signs a different message, so ML-DSA latency covers its rejection-sampling spread.")
	fmt.Println("- Sign/verify timings start from marshalled key bytes and include unmarshal.")
}
