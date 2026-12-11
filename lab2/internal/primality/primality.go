package primality

import (
	"crypto/rand"
	"fmt"
	"math/big"

	"lab2/internal/arithmetic"
)

type TestKind int

const (
	FermatTest TestKind = iota
	SolovayStrassenTest
	MillerRabinTest
)

func (k TestKind) String() string {
	switch k {
	case FermatTest:
		return "Ферма"
	case SolovayStrassenTest:
		return "Соловей–Штрассен"
	case MillerRabinTest:
		return "Миллер–Рабин"
	default:
		return "неизвестный тест"
	}
}

type PrimalityTest interface {
	Test(n *big.Int, confidence float64) (probablyPrime bool, err error)
}

type Tester struct {
	round     func(n, a *big.Int) bool
	roundRisk float64
}

func New(kind TestKind) (Tester, error) {
	switch kind {
	case FermatTest:
		return Tester{fermatRound, 0.5}, nil
	case SolovayStrassenTest:
		return Tester{solovayStrassenRound, 0.5}, nil
	case MillerRabinTest:
		return Tester{millerRabinRound, 0.25}, nil
	default:
		return Tester{}, fmt.Errorf("unknown primality test: %d", kind)
	}
}

func ValidateConfidence(confidence float64) error {
	if !(0.5 <= confidence && confidence < 1) {
		return fmt.Errorf("confidence must be in [0.5, 1)")
	}
	return nil
}

func (t Tester) Rounds(confidence float64) (int, error) {
	if err := ValidateConfidence(confidence); err != nil {
		return 0, err
	}
	count, risk := 0, 1.0
	for risk > 1-confidence {
		count++
		risk *= t.roundRisk
	}
	return count, nil
}

func (t Tester) Test(n *big.Int, confidence float64) (bool, error) {
	count, err := t.Rounds(confidence)
	if err != nil {
		return false, err
	}
	two, three := big.NewInt(2), big.NewInt(3)
	if n.Cmp(two) < 0 {
		return false, nil
	}
	if n.Cmp(three) <= 0 {
		return true, nil
	}
	if n.Bit(0) == 0 {
		return false, nil
	}
	width := new(big.Int).Sub(n, three)
	for i := 0; i < count; i++ {
		a, err := rand.Int(rand.Reader, width)
		if err != nil {
			return false, fmt.Errorf("choose base: %w", err)
		}
		a.Add(a, two)
		if !t.passes(n, a) {
			return false, nil
		}
	}
	return true, nil
}

func (t Tester) RoundWithBase(n, a *big.Int) (bool, error) {
	if n.Cmp(big.NewInt(3)) <= 0 || n.Bit(0) == 0 || a.Cmp(big.NewInt(2)) < 0 || a.Cmp(new(big.Int).Sub(n, big.NewInt(2))) > 0 {
		return false, fmt.Errorf("expected odd n > 3 and 2 <= a <= n-2")
	}
	return t.passes(n, a), nil
}

func (t Tester) passes(n, a *big.Int) bool {
	s := arithmetic.Arithmetic{}
	return s.GCD(a, n).Cmp(big.NewInt(1)) == 0 && t.round(n, a)
}

func fermatRound(n, a *big.Int) bool {
	s := arithmetic.Arithmetic{}
	one := big.NewInt(1)
	return s.ModPow(a, new(big.Int).Sub(n, one), n).Cmp(one) == 0
}

func solovayStrassenRound(n, a *big.Int) bool {
	s := arithmetic.Arithmetic{}
	one := big.NewInt(1)
	exponent := new(big.Int).Sub(n, one)
	exponent.Rsh(exponent, 1)
	j := big.NewInt(int64(s.Jacobi(a, n)))
	j.Mod(j, n)
	return s.ModPow(a, exponent, n).Cmp(j) == 0
}

func millerRabinRound(n, a *big.Int) bool {
	s := arithmetic.Arithmetic{}
	one := big.NewInt(1)
	minusOne := new(big.Int).Sub(n, one)
	odd := new(big.Int).Set(minusOne)
	count := 0
	for odd.Bit(0) == 0 {
		odd.Rsh(odd, 1)
		count++
	}
	x := s.ModPow(a, odd, n)
	if x.Cmp(one) == 0 || x.Cmp(minusOne) == 0 {
		return true
	}
	for i := 1; i < count; i++ {
		x.Mul(x, x).Mod(x, n)
		if x.Cmp(minusOne) == 0 {
			return true
		}
		if x.Cmp(one) == 0 {
			return false
		}
	}
	return false
}
