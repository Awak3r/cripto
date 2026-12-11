package main

import "math/big"

// Legendre: p должен быть нечётным простым. Используем критерий Эйлера.
func (a Arithmetic) Legendre(value, p *big.Int) int {
	if p.Cmp(big.NewInt(3)) < 0 || p.Bit(0) == 0 {
		panic("Legendre: expected an odd prime modulus")
	}
	exponent := new(big.Int).Sub(p, big.NewInt(1))
	exponent.Rsh(exponent, 1)
	r := a.ModPow(value, exponent, p)
	switch {
	case r.Sign() == 0:
		return 0
	case r.Cmp(big.NewInt(1)) == 0:
		return 1
	case r.Cmp(new(big.Int).Sub(p, big.NewInt(1))) == 0:
		return -1
	default:
		panic("Legendre: Euler criterion failed for the supplied modulus")
	}
}

// Jacobi считает символ без разложения знаменателя на простые множители.
func (Arithmetic) Jacobi(value, modulus *big.Int) int {
	if modulus.Sign() <= 0 || modulus.Bit(0) == 0 {
		panic("Jacobi: expected a positive odd modulus")
	}
	n := new(big.Int).Set(modulus)
	a := new(big.Int).Mod(value, n)
	sign := 1
	for a.Sign() != 0 {
		for a.Bit(0) == 0 {
			a.Rsh(a, 1)
			// Три младших бита дают остаток по 8.
			if n.Bit(1) != n.Bit(2) {
				sign = -sign
			}
		}
		// Закон квадратичной взаимности: знак меняется при a = n = 3 mod 4.
		if a.Bit(1) == 1 && n.Bit(1) == 1 {
			sign = -sign
		}
		a, n = n.Mod(n, a), a
	}
	if n.Cmp(big.NewInt(1)) == 0 {
		return sign
	}
	return 0
}
