package main

import (
	"crypto/rand"
	"fmt"
	"math/big"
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

// confidence задаёт допустимый риск 1-confidence для фиксированного составного n.
// Для чистого Ферма этот параметр задаёт число раундов, но не гарантирует такой риск.
type PrimalityTest interface {
	Test(n *big.Int, confidence float64) (probablyPrime bool, err error)
}

// Шаблонный метод: Test содержит общий цикл, round — проверку одного основания.
type primeTest struct {
	arithmetic Arithmetic
	round      func(n, a *big.Int) bool
	roundRisk  float64
}

func newPrimeTest(kind TestKind) (primeTest, error) {
	a := Arithmetic{}
	switch kind {
	case FermatTest:
		return primeTest{a, a.fermatRound, 0.5}, nil
	case SolovayStrassenTest:
		return primeTest{a, a.solovayStrassenRound, 0.5}, nil
	case MillerRabinTest:
		return primeTest{a, a.millerRabinRound, 0.25}, nil
	default:
		return primeTest{}, fmt.Errorf("unknown primality test: %d", kind)
	}
}

func (t primeTest) rounds(confidence float64) (int, error) {
	if !(0.5 <= confidence && confidence < 1) {
		return 0, fmt.Errorf("confidence must be in [0.5, 1)")
	}
	count, risk := 0, 1.0
	for risk > 1-confidence {
		count++
		risk *= t.roundRisk
	}
	return count, nil
}

func (t primeTest) Test(n *big.Int, confidence float64) (bool, error) {
	count, err := t.rounds(confidence)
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
	// rand.Int даёт [0, n-3), прибавляем 2, чтобы получить [2, n-2].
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

// roundWithBase нужен для воспроизводимой демонстрации одного раунда.
func (t primeTest) roundWithBase(n, a *big.Int) (bool, error) {
	if n.Cmp(big.NewInt(3)) <= 0 || n.Bit(0) == 0 || a.Cmp(big.NewInt(2)) < 0 || a.Cmp(new(big.Int).Sub(n, big.NewInt(2))) > 0 {
		return false, fmt.Errorf("expected odd n > 3 and 2 <= a <= n-2")
	}
	return t.passes(n, a), nil
}

func (t primeTest) passes(n, a *big.Int) bool {
	return t.arithmetic.GCD(a, n).Cmp(big.NewInt(1)) == 0 && t.round(n, a)
}

func (s Arithmetic) fermatRound(n, a *big.Int) bool {
	one := big.NewInt(1)
	return s.ModPow(a, new(big.Int).Sub(n, one), n).Cmp(one) == 0
}

func (s Arithmetic) solovayStrassenRound(n, a *big.Int) bool {
	one := big.NewInt(1)
	exponent := new(big.Int).Sub(n, one)
	exponent.Rsh(exponent, 1)
	j := big.NewInt(int64(s.Jacobi(a, n)))
	j.Mod(j, n) // Якоби -1 сравниваем с остатком n-1.
	return s.ModPow(a, exponent, n).Cmp(j) == 0
}

func (s Arithmetic) millerRabinRound(n, a *big.Int) bool {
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
