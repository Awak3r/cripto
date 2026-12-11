package wiener

import (
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"

	"lab2/internal/arithmetic"
	"lab2/internal/primality"
)

type Convergent struct {
	K *big.Int
	D *big.Int
}

func (c Convergent) String() string { return fmt.Sprintf("%s/%s", c.K, c.D) }

type AttackResult struct {
	Found       bool
	D           *big.Int
	Phi         *big.Int
	Convergents []Convergent
}

type wienerAttackService struct{}

func (s *wienerAttackService) attack(n, e *big.Int) (*AttackResult, error) {
	if n == nil || e == nil {
		return nil, errors.New("n and e must not be nil")
	}
	if n.Sign() <= 0 || e.Sign() <= 0 {
		return nil, errors.New("n and e must be positive")
	}
	if e.Cmp(n) >= 0 {
		return nil, errors.New("e must be less than n")
	}

	res := &AttackResult{Convergents: computeConvergents(continuedFraction(e, n))}

	one := big.NewInt(1)
	two := big.NewInt(2)
	four := big.NewInt(4)

	for _, conv := range res.Convergents {
		k, d := conv.K, conv.D
		if k.Sign() == 0 || d.Sign() == 0 {
			continue
		}

		phi, rem := new(big.Int).QuoRem(new(big.Int).Sub(new(big.Int).Mul(e, d), one), k, new(big.Int))
		if rem.Sign() != 0 {
			continue
		}

		sum := new(big.Int).Add(new(big.Int).Sub(n, phi), one)
		disc := new(big.Int).Sub(new(big.Int).Mul(sum, sum), new(big.Int).Mul(n, four))
		if disc.Sign() < 0 {
			continue
		}
		root := isqrt(disc)
		if new(big.Int).Mul(root, root).Cmp(disc) != 0 {
			continue
		}

		p := new(big.Int).Div(new(big.Int).Add(sum, root), two)
		q := new(big.Int).Div(new(big.Int).Sub(sum, root), two)
		if p.Sign() <= 0 || q.Sign() <= 0 || new(big.Int).Mul(p, q).Cmp(n) != 0 {
			continue
		}
		if new(big.Int).Mod(new(big.Int).Mul(e, d), phi).Cmp(one) != 0 {
			continue
		}

		res.Found = true
		res.D = new(big.Int).Set(d)
		res.Phi = new(big.Int).Set(phi)
		return res, nil
	}
	return res, nil
}

func continuedFraction(a, b *big.Int) []*big.Int {
	cf := []*big.Int{}
	curA, curB := new(big.Int).Set(a), new(big.Int).Set(b)
	for curB.Sign() != 0 {
		q, r := new(big.Int), new(big.Int)
		q.QuoRem(curA, curB, r)
		cf = append(cf, q)
		curA, curB = curB, r
	}
	return cf
}

func computeConvergents(cf []*big.Int) []Convergent {
	out := []Convergent{}
	h2, h1 := big.NewInt(0), big.NewInt(1)
	k2, k1 := big.NewInt(1), big.NewInt(0)
	for _, a := range cf {
		h := new(big.Int).Add(new(big.Int).Mul(a, h1), h2)
		k := new(big.Int).Add(new(big.Int).Mul(a, k1), k2)
		out = append(out, Convergent{K: h, D: k})
		h2, h1 = h1, h
		k2, k1 = k1, k
	}
	return out
}

type vulnerableKeyGenerator struct {
	Bits int
}

func newVulnerableKeyGenerator(bits int) (*vulnerableKeyGenerator, error) {
	if bits < 32 {
		return nil, errors.New("bit length must be at least 32")
	}
	return &vulnerableKeyGenerator{Bits: bits}, nil
}

func (g *vulnerableKeyGenerator) Generate() (n, e, d *big.Int, err error) {
	tester, err := primality.New(primality.MillerRabinTest)
	if err != nil {
		return nil, nil, nil, err
	}
	arith := arithmetic.Arithmetic{}
	one := big.NewInt(1)
	half := g.Bits / 2
	threshold := new(big.Int).Lsh(one, uint(half-2))

	for {
		p, err := randomPrime(half, tester)
		if err != nil {
			return nil, nil, nil, err
		}
		var q *big.Int
		for {
			if q, err = randomPrime(half, tester); err != nil {
				return nil, nil, nil, err
			}
			gap := new(big.Int).Abs(new(big.Int).Sub(p, q))
			if gap.Cmp(threshold) > 0 {
				break
			}
		}

		n = new(big.Int).Mul(p, q)
		phi := new(big.Int).Mul(new(big.Int).Sub(p, one), new(big.Int).Sub(q, one))

		maxD := new(big.Int).Div(isqrt(isqrt(n)), big.NewInt(3))
		if maxD.Cmp(big.NewInt(8)) < 0 {
			return nil, nil, nil, errors.New("bit length too small for Wiener-vulnerable key")
		}
		span := new(big.Int).Sub(maxD, big.NewInt(2))

		for {
			if d, err = rand.Int(rand.Reader, span); err != nil {
				return nil, nil, nil, err
			}
			d.Add(d, big.NewInt(2))
			if arith.GCD(d, phi).Cmp(one) == 0 {
				break
			}
		}

		if e = modInverse(d, phi); e != nil && e.Cmp(one) > 0 && e.Cmp(n) < 0 {
			return n, e, d, nil
		}
	}
}

func isqrt(n *big.Int) *big.Int {
	if n.Sign() == 0 {
		return big.NewInt(0)
	}
	x := new(big.Int).Lsh(big.NewInt(1), uint((n.BitLen()+1)/2))
	for {
		y := new(big.Int).Add(x, new(big.Int).Quo(n, x))
		y.Rsh(y, 1)
		if y.Cmp(x) >= 0 {
			return x
		}
		x = y
	}
}

func modInverse(a, m *big.Int) *big.Int {
	g, x, _ := (arithmetic.Arithmetic{}).ExtendedGCD(a, m)
	if g.Cmp(big.NewInt(1)) != 0 {
		return nil
	}
	return x.Mod(x, m)
}

func randomPrime(bits int, tester primality.PrimalityTest) (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), uint(bits))
	for {
		candidate, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return nil, err
		}
		candidate.SetBit(candidate, bits-1, 1)
		candidate.SetBit(candidate, 0, 1)
		if ok, err := tester.Test(candidate, 0.9999); err != nil {
			return nil, err
		} else if ok {
			return candidate, nil
		}
	}
}
