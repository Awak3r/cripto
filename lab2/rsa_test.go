package main

import (
	"bytes"
	"math/big"
	"testing"
)

func TestEducationalRSAInteger(t *testing.T) {
	s := &RSA{keys: &keyPair{n: z(55), e: z(3), d: z(27)}}
	for _, msg := range []int64{0, 1, 5, 11, 54} {
		c, err := s.EncryptInt(z(msg))
		if err != nil {
			t.Fatal(err)
		}
		if msg == 5 && c.Cmp(z(15)) != 0 {
			t.Fatalf("encrypted 5 as %v", c)
		}
		plain, err := s.DecryptInt(c)
		if err != nil || plain.Cmp(z(msg)) != 0 {
			t.Fatalf("round trip %d: %v (%v)", msg, plain, err)
		}
	}
	for _, v := range []int64{-1, 55} {
		if _, err := s.EncryptInt(z(v)); err == nil {
			t.Fatalf("accepted %d", v)
		}
	}
	if _, err := (&RSA{}).DecryptInt(z(1)); err == nil {
		t.Fatal("accepted missing key")
	}
}

type acceptsAnyCandidate struct{}

func (acceptsAnyCandidate) Test(*big.Int, float64) (bool, error) { return true, nil }

func TestKeyGeneratorConfirmsCandidateEvenAtMinimumConfidence(t *testing.T) {
	for _, kind := range []TestKind{FermatTest, SolovayStrassenTest, MillerRabinTest} {
		rsa, err := NewRSA(kind, 0.5, 16)
		if err != nil {
			t.Fatal(err)
		}
		// Имитируем случай, когда выбранный тест пропустил составное число.
		rsa.generator.tester = acceptsAnyCandidate{}
		if ok, err := rsa.generator.candidatePasses(z(9)); ok || err != nil {
			t.Errorf("%s: candidate 9 accepted=%t, err=%v", kind, ok, err)
		}
		if ok, err := rsa.generator.candidatePasses(z(17)); !ok || err != nil {
			t.Errorf("%s: candidate 17 accepted=%t, err=%v", kind, ok, err)
		}
	}
}

func TestGenerateAndRegenerateRSA(t *testing.T) {
	for _, kind := range []TestKind{FermatTest, SolovayStrassenTest, MillerRabinTest} {
		s, err := NewRSA(kind, 0.999999999999, 16)
		if err != nil {
			t.Fatal(err)
		}
		old := new(big.Int)
		for i := 0; i < 2; i++ {
			if err := s.GenerateKeys(); err != nil {
				t.Fatal(err)
			}
			k := s.keys
			if k.n.Cmp(old) == 0 {
				t.Fatal("regeneration returned same modulus")
			}
			old.Set(k.n)
			if k.p.BitLen() != 16 || k.q.BitLen() != 16 {
				t.Fatal("incorrect prime size")
			}
			if !k.p.ProbablyPrime(20) || !k.q.ProbablyPrime(20) {
				t.Fatal("composite factor")
			}
			if !farEnough(k.p, k.q, 16) || !largeEnoughExponent(k.n, k.d) {
				t.Fatal("weak parameters")
			}
			if k.n.Cmp(new(big.Int).Mul(k.p, k.q)) != 0 {
				t.Fatal("wrong n")
			}
			phi := new(big.Int).Mul(new(big.Int).Sub(k.p, z(1)), new(big.Int).Sub(k.q, z(1)))
			if got := new(big.Int).Mod(new(big.Int).Mul(k.e, k.d), phi); got.Cmp(z(1)) != 0 {
				t.Fatalf("e*d mod phi = %v", got)
			}
		}
	}
}

func TestRSARejectsBadParameters(t *testing.T) {
	if _, err := NewRSA(FermatTest, 0.99, 2); err == nil {
		t.Fatal("accepted tiny bit length")
	}
	if _, err := NewRSA(FermatTest, 1, 16); err == nil {
		t.Fatal("accepted bad confidence")
	}
	if _, err := NewRSA(TestKind(-1), 0.99, 16); err == nil {
		t.Fatal("accepted unknown test")
	}
	if farEnough(z(65003), z(65011), 16) {
		t.Fatal("too close")
	}
	if !farEnough(z(40009), z(60013), 16) {
		t.Fatal("rejected distant factors")
	}
	if largeEnoughExponent(z(55), z(1)) || !largeEnoughExponent(z(55), z(27)) {
		t.Fatal("wrong d checks")
	}
}

func TestRSAByteBlocks(t *testing.T) {
	s, err := NewRSA(MillerRabinTest, 0.999999999999, 16)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.GenerateKeys(); err != nil {
		t.Fatal(err)
	}
	for _, msg := range [][]byte{nil, {0}, {0, 0, 255, 1, 0}, []byte("Привет, RSA!")} {
		c, err := s.Encrypt(msg)
		if err != nil {
			t.Fatal(err)
		}
		out, err := s.Decrypt(c)
		if err != nil || !bytes.Equal(out, msg) {
			t.Fatalf("round trip %x: %x (%v)", msg, out, err)
		}
		if len(c) > 1 {
			if _, err = s.Decrypt(c[:len(c)-1]); err == nil {
				t.Fatal("accepted truncated ciphertext")
			}
		}
	}
	if _, err = s.Decrypt(make([]byte, len(s.keys.n.Bytes()))); err == nil {
		t.Fatal("accepted invalid block marker")
	}
}
