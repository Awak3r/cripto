package arithmetic

import "math/big"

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

func (Arithmetic) Jacobi(value, modulus *big.Int) int {
	if modulus.Sign() <= 0 || modulus.Bit(0) == 0 {
		panic("Jacobi: expected a positive odd modulus")
	}
	n := new(big.Int).Set(modulus)
	a := new(big.Int).Mod(value, n)
	four, eight := big.NewInt(4), big.NewInt(8)
	r := new(big.Int)
	sign := 1
	for a.Sign() != 0 {
		mod8 := r.Mod(n, eight).Int64()
		for a.Bit(0) == 0 {
			a.Rsh(a, 1)
			if mod8 == 3 || mod8 == 5 {
				sign = -sign
			}
		}
		if r.Mod(a, four).Int64() == 3 && mod8%4 == 3 {
			sign = -sign
		}
		a, n = n.Mod(n, a), a
	}
	if n.Cmp(big.NewInt(1)) == 0 {
		return sign
	}
	return 0
}
