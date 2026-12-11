package rsa

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"lab2/internal/arithmetic"
	"lab2/internal/primality"
)

type RSA struct {
	arithmetic arithmetic.Arithmetic
	generator  keyGenerator
	keys       *keyPair
}

type keyPair struct {
	p, q    *big.Int
	n, e, d *big.Int
}

type keyGenerator struct {
	arithmetic arithmetic.Arithmetic
	tester     primality.PrimalityTest
	confirm    primality.PrimalityTest
	confidence float64
	bits       int
}

func newKeyGenerator(kind primality.TestKind, confidence float64, bits int) (keyGenerator, error) {
	if bits < 16 || bits > 4096 {
		return keyGenerator{}, fmt.Errorf("prime bits must be in [16, 4096]")
	}
	tester, err := primality.New(kind)
	if err != nil {
		return keyGenerator{}, err
	}
	if err := primality.ValidateConfidence(confidence); err != nil {
		return keyGenerator{}, err
	}
	confirm, err := primality.New(primality.MillerRabinTest)
	if err != nil {
		return keyGenerator{}, err
	}
	return keyGenerator{tester: tester, confirm: confirm, confidence: confidence, bits: bits}, nil
}

func NewRSA(kind primality.TestKind, confidence float64, bits int) (*RSA, error) {
	generator, err := newKeyGenerator(kind, confidence, bits)
	if err != nil {
		return nil, err
	}
	return &RSA{generator: generator}, nil
}

func (s *RSA) PublicKey() (n, e *big.Int) {
	if s.keys == nil {
		return nil, nil
	}
	return new(big.Int).Set(s.keys.n), new(big.Int).Set(s.keys.e)
}

func (s *RSA) ParametersOK() bool {
	return s.keys != nil && farEnough(s.keys.p, s.keys.q, s.generator.bits) && largeEnoughExponent(s.keys.n, s.keys.d)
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
		candidate.SetBit(candidate, g.bits-1, 1)
		candidate.SetBit(candidate, 0, 1)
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
	return g.confirm.Test(candidate, max(g.confidence, 0.999999999999))
}

func farEnough(p, q *big.Int, bits int) bool {
	gap := new(big.Int).Sub(p, q)
	gap.Abs(gap)
	return gap.Cmp(new(big.Int).Lsh(big.NewInt(1), uint(bits-4))) > 0
}

func largeEnoughExponent(n, d *big.Int) bool {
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

func (s *RSA) blockSizes() (payloadSize, cipherSize int, err error) {
	if s.keys == nil {
		return 0, 0, fmt.Errorf("no RSA key")
	}
	bits := s.keys.n.BitLen()
	payloadSize = (bits-1)/8 - 1
	if payloadSize < 1 {
		return 0, 0, fmt.Errorf("modulus too small for byte blocks")
	}
	return payloadSize, (bits + 7) / 8, nil
}

func (s *RSA) Encrypt(data []byte) ([]byte, error) {
	payloadSize, cipherSize, err := s.blockSizes()
	if err != nil {
		return nil, err
	}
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
	payloadSize, cipherSize, err := s.blockSizes()
	if err != nil {
		return nil, err
	}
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
