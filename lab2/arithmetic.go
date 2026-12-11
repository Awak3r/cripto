package main

import "math/big"

// Arithmetic не хранит состояние и не меняет переданные числа.
type Arithmetic struct{}

func (Arithmetic) GCD(a, b *big.Int) *big.Int {
	x := new(big.Int).Abs(a)
	y := new(big.Int).Abs(b)
	for y.Sign() != 0 {
		x, y = y, new(big.Int).Mod(x, y)
	}
	return x
}

// ExtendedGCD возвращает g, x, y из равенства ax + by = g.
func (Arithmetic) ExtendedGCD(a, b *big.Int) (g, x, y *big.Int) {
	r0, r1 := new(big.Int).Abs(a), new(big.Int).Abs(b)
	x0, x1 := big.NewInt(1), big.NewInt(0)
	y0, y1 := big.NewInt(0), big.NewInt(1)
	for r1.Sign() != 0 {
		q, r := new(big.Int), new(big.Int)
		q.QuoRem(r0, r1, r)
		r0, r1 = r1, r
		x0, x1 = x1, x0.Sub(x0, new(big.Int).Mul(q, x1))
		y0, y1 = y1, y0.Sub(y0, new(big.Int).Mul(q, y1))
	}
	if a.Sign() < 0 {
		x0.Neg(x0)
	}
	if b.Sign() < 0 {
		y0.Neg(y0)
	}
	return r0, x0, y0
}

func (Arithmetic) BinaryGCD(a, b *big.Int) *big.Int {
	x := new(big.Int).Abs(a)
	y := new(big.Int).Abs(b)
	if x.Sign() == 0 {
		return y
	}
	if y.Sign() == 0 {
		return x
	}
	var shift uint
	for x.Bit(0) == 0 && y.Bit(0) == 0 {
		x.Rsh(x, 1)
		y.Rsh(y, 1)
		shift++
	}
	for x.Sign() != 0 {
		if x.Bit(0) == 0 {
			x.Rsh(x, 1)
			continue
		}
		if y.Bit(0) == 0 {
			y.Rsh(y, 1)
			continue
		}
		if x.Cmp(y) < 0 {
			x, y = y, x
		}
		x.Sub(x, y)
	}
	return y.Lsh(y, shift)
}

// ModPow требует modulus > 0 и exponent >= 0.
func (Arithmetic) ModPow(base, exponent, modulus *big.Int) *big.Int {
	if modulus.Sign() <= 0 || exponent.Sign() < 0 {
		panic("ModPow: invalid modulus or exponent")
	}
	result := new(big.Int).Mod(big.NewInt(1), modulus)
	current := new(big.Int).Mod(base, modulus)
	k := new(big.Int).Set(exponent)
	for k.Sign() != 0 {
		if k.Bit(0) == 1 {
			result.Mul(result, current).Mod(result, modulus)
		}
		current.Mul(current, current).Mod(current, modulus)
		k.Rsh(k, 1)
	}
	return result
}
