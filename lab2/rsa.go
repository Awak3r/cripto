package main

import (
	"crypto/rand"
	"fmt"
	"math/big"
)

// RSA — учебное шифрование без безопасной схемы дополнения.
type RSA struct {
	arithmetic Arithmetic
	generator  keyGenerator
	keys       *keyPair
}

type keyPair struct {
	p, q    *big.Int
	n, e, d *big.Int
}

// В Go нет вложенных типов, поэтому отдельный генератор хранится полем в RSA.
type keyGenerator struct {
	arithmetic Arithmetic
	kind       TestKind
	tester     PrimalityTest
	confidence float64
	bits       int
}

// bits — длина каждого из двух кандидатов p и q, не длина модуля.
func NewRSA(kind TestKind, confidence float64, bits int) (*RSA, error) {
	if bits < 16 || bits > 4096 {
		return nil, fmt.Errorf("prime bits must be in [16, 4096]")
	}
	tester, err := newPrimeTest(kind)
	if err != nil {
		return nil, err
	}
	if _, err = tester.rounds(confidence); err != nil {
		return nil, err
	}
	return &RSA{generator: keyGenerator{kind: kind, tester: tester, confidence: confidence, bits: bits}}, nil
}

func (s *RSA) GenerateKeys() error {
	if s.generator.tester == nil {
		return fmt.Errorf("RSA generator not configured; call NewRSA")
	}
	for {
		k, err := s.generator.generate()
		if err != nil {
			return err
		}
		if s.keys == nil || k.n.Cmp(s.keys.n) != 0 {
			s.keys = k
			return nil
		}
	}
}

func (g keyGenerator) generate() (*keyPair, error) {
	one, e := big.NewInt(1), big.NewInt(65537)
	for {
		p, err := g.prime(e)
		if err != nil {
			return nil, err
		}
		q, err := g.prime(e)
		if err != nil {
			return nil, err
		}
		if !farEnough(p, q, g.bits) {
			continue
		}
		n := new(big.Int).Mul(p, q)
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))
		gcd, d, _ := g.arithmetic.ExtendedGCD(e, phi)
		if gcd.Cmp(one) != 0 {
			continue
		}
		d.Mod(d, phi)
		if !largeEnoughExponent(n, d) {
			continue
		}
		return &keyPair{p: p, q: q, n: n, e: e, d: d}, nil
	}
}

func (g keyGenerator) prime(e *big.Int) (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), uint(g.bits-2))
	one := big.NewInt(1)
	for {
		candidate, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, fmt.Errorf("choose candidate: %w", err)
		}
		candidate.Lsh(candidate, 1)
		candidate.SetBit(candidate, g.bits-1, 1) // ровно bits битов
		candidate.SetBit(candidate, 0, 1)        // нечётное число
		if g.arithmetic.GCD(e, new(big.Int).Sub(candidate, one)).Cmp(one) != 0 {
			continue
		}
		ok, err := g.candidatePasses(candidate)
		if err != nil {
			return nil, err
		}
		if ok {
			return candidate, nil
		}
	}
}

func (g keyGenerator) candidatePasses(candidate *big.Int) (bool, error) {
	ok, err := g.tester.Test(candidate, g.confidence)
	if err != nil || !ok {
		return ok, err
	}
	// Даже если для выбранного теста попросили один раунд, генератор
	// подтверждает кандидата отдельными раундами Миллера–Рабина.
	confirmation, _ := newPrimeTest(MillerRabinTest)
	return confirmation.Test(candidate, max(g.confidence, 0.999999999999))
}

func farEnough(p, q *big.Int, bits int) bool {
	// Учебный порог: |p-q| > 2^(bits-4). Он также исключает p=q.
	gap := new(big.Int).Sub(p, q)
	gap.Abs(gap)
	return gap.Cmp(new(big.Int).Lsh(big.NewInt(1), uint(bits-4))) > 0
}

func largeEnoughExponent(n, d *big.Int) bool {
	// Требуем d > sqrt(n), без вычислений с плавающей точкой.
	return d.Sign() > 0 && new(big.Int).Mul(d, d).Cmp(n) > 0
}

func (s *RSA) EncryptInt(message *big.Int) (*big.Int, error) {
	if s.keys == nil {
		return nil, fmt.Errorf("no RSA key")
	}
	return s.apply(message, s.keys.e)
}

func (s *RSA) DecryptInt(ciphertext *big.Int) (*big.Int, error) {
	if s.keys == nil {
		return nil, fmt.Errorf("no RSA key")
	}
	return s.apply(ciphertext, s.keys.d)
}

func (s *RSA) apply(input, exponent *big.Int) (*big.Int, error) {
	if input.Sign() < 0 || input.Cmp(s.keys.n) >= 0 {
		return nil, fmt.Errorf("RSA input must be in [0, n)")
	}
	return s.arithmetic.ModPow(input, exponent, s.keys.n), nil
}

// Encrypt делит данные на блоки и дописывает спереди 1, чтобы сохранить нулевые байты.
func (s *RSA) Encrypt(data []byte) ([]byte, error) {
	if s.keys == nil {
		return nil, fmt.Errorf("no RSA key")
	}
	payloadSize := (s.keys.n.BitLen()-1)/8 - 1
	if payloadSize < 1 {
		return nil, fmt.Errorf("modulus too small for byte blocks")
	}
	cipherSize := (s.keys.n.BitLen() + 7) / 8
	var result []byte
	for len(data) > 0 {
		size := min(len(data), payloadSize)
		block := make([]byte, size+1)
		block[0] = 1
		copy(block[1:], data[:size])
		encoded, err := s.EncryptInt(new(big.Int).SetBytes(block))
		if err != nil {
			return nil, err
		}
		result = append(result, encoded.FillBytes(make([]byte, cipherSize))...)
		data = data[size:]
	}
	return result, nil
}

func (s *RSA) Decrypt(data []byte) ([]byte, error) {
	if s.keys == nil {
		return nil, fmt.Errorf("no RSA key")
	}
	payloadSize := (s.keys.n.BitLen()-1)/8 - 1
	if payloadSize < 1 {
		return nil, fmt.Errorf("modulus too small for byte blocks")
	}
	cipherSize := (s.keys.n.BitLen() + 7) / 8
	if len(data)%cipherSize != 0 {
		return nil, fmt.Errorf("incomplete RSA ciphertext block")
	}
	var result []byte
	for len(data) > 0 {
		decoded, err := s.DecryptInt(new(big.Int).SetBytes(data[:cipherSize]))
		if err != nil {
			return nil, err
		}
		block := decoded.Bytes()
		if len(block) < 2 || len(block) > payloadSize+1 || block[0] != 1 {
			return nil, fmt.Errorf("invalid RSA block")
		}
		result = append(result, block[1:]...)
		data = data[cipherSize:]
	}
	return result, nil
}
