package schemes

import "testing"

func BenchmarkSign(b *testing.B) {
	msg := []byte("benchmark message for signature schemes")
	for _, s := range All() {
		s := s
		kp, err := s.Generate()
		if err != nil {
			b.Fatal(err)
		}
		b.Run(s.Name(), func(b *testing.B) {
			b.ReportAllocs()
			for i := 0; i < b.N; i++ {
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
