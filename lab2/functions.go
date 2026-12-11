package main

import (
	"fmt"
	"math"
	"math/big"
)

func (a Arithmetic) TotientCount(n *big.Int) *big.Int {
	if n.Sign() <= 0 {
		panic("TotientCount: expected n > 0")
	}
	one := big.NewInt(1)
	result := new(big.Int)
	for i := big.NewInt(1); i.Cmp(n) <= 0; i.Add(i, one) {
		if a.GCD(i, n).Cmp(one) == 0 {
			result.Add(result, one)
		}
	}
	return result
}

type primePower struct {
	prime *big.Int
	power *big.Int // p^k
}

// factor делит на 2, затем пробует нечётные делители до квадратного корня остатка.
func factor(n *big.Int) []primePower {
	if n.Sign() <= 0 {
		panic("factor: expected n > 0")
	}
	left := new(big.Int).Set(n)
	one, two := big.NewInt(1), big.NewInt(2)
	square, remainder := new(big.Int), new(big.Int)
	var factors []primePower
	for p := big.NewInt(2); square.Mul(p, p).Cmp(left) <= 0; {
		power := big.NewInt(1)
		for remainder.Mod(left, p).Sign() == 0 {
			left.Quo(left, p)
			power.Mul(power, p)
		}
		if power.Cmp(one) > 0 {
			factors = append(factors, primePower{new(big.Int).Set(p), power})
		}
		if p.Cmp(two) == 0 {
			p.Add(p, one)
		} else {
			p.Add(p, two)
		}
	}
	if left.Cmp(one) > 0 {
		factors = append(factors, primePower{left, new(big.Int).Set(left)})
	}
	return factors
}

func (f primePower) totient() *big.Int {
	// φ(p^k) = p^k - p^(k-1).
	return new(big.Int).Sub(f.power, new(big.Int).Quo(f.power, f.prime))
}

func (Arithmetic) TotientFactors(n *big.Int) *big.Int {
	result := big.NewInt(1)
	for _, f := range factor(n) {
		result.Mul(result, f.totient())
	}
	return result
}

const maxDFTInput int64 = 100_000

// TotientDFT считает только нужную частоту, а не все коэффициенты ДПФ.
func (a Arithmetic) TotientDFT(n *big.Int) (*big.Int, error) {
	if n.Sign() <= 0 || n.Cmp(big.NewInt(maxDFTInput)) > 0 {
		return nil, fmt.Errorf("DFT: expected 1 <= n <= %d", maxDFTInput)
	}
	size := n.Int64()
	sum, compensation := 0.0, 0.0
	k := new(big.Int)
	for i := int64(1); i <= size; i++ {
		gcd := a.GCD(k.SetInt64(i), n).Int64()
		term := float64(gcd) * math.Cos(2*math.Pi*float64(i)/float64(size))
		// Компенсация потери точности при суммировании (Кэхэн).
		corrected := term - compensation
		next := sum + corrected
		compensation = (next - sum) - corrected
		sum = next
	}
	rounded := math.Round(sum)
	if math.Abs(sum-rounded) > 1e-5 {
		return nil, fmt.Errorf("DFT: result %.10f is too far from an integer", sum)
	}
	return big.NewInt(int64(rounded)), nil
}

func (a Arithmetic) Carmichael(n *big.Int) *big.Int {
	result := big.NewInt(1)
	two, eight := big.NewInt(2), big.NewInt(8)
	for _, f := range factor(n) {
		term := f.totient()
		if f.prime.Cmp(two) == 0 && f.power.Cmp(eight) >= 0 {
			term.Rsh(f.power, 2) // λ(2^k) = 2^(k-2), k >= 3.
		}
		result.Quo(result, a.GCD(result, term)).Mul(result, term) // НОК
	}
	return result
}
