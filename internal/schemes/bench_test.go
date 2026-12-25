package schemes

import (
	"fmt"
	"testing"
)

// BenchmarkSign signs a new message each time: deterministic ML-DSA repeats
// the same number of rejection-sampling attempts for a repeated message.
func BenchmarkSign(b *testing.B) {
	for _, s := range All() {
		s := s
		kp, err := s.Generate()
		if err != nil {
			b.Fatal(err)
		}
		b.Run(s.Name(), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				msg := fmt.Appendf(nil, "benchmark message for signature schemes %d", i)
				if _, _, err := s.Sign(kp.PrivateKey, msg); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

func BenchmarkVerify(b *testing.B) {
	msg := []byte("benchmark message for signature schemes")
	for _, s := range All() {
		s := s
		kp, err := s.Generate()
		if err != nil {
			b.Fatal(err)
		}
		sig, _, err := s.Sign(kp.PrivateKey, msg)
		if err != nil {
			b.Fatal(err)
		}
		b.Run(s.Name(), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
				ok, _, err := s.Verify(kp.PublicKey, msg, sig)
				if err != nil || !ok {
					b.Fatal("verify failed")
				}
			}
		})
	}
}
