package gf

import (
	"fmt"
	"math/big"
)

func divMod(a, b *big.Int) (*big.Int, *big.Int) {
	q, r := new(big.Int), new(big.Int).Set(a)
	var t big.Int
	for r.BitLen() >= b.BitLen() {
		shift := r.BitLen() - b.BitLen()
		q.SetBit(q, shift, 1)
		r.Xor(r, t.Lsh(b, uint(shift)))
	}
	return q, r
}

func gcd(a, b *big.Int) *big.Int {
	for b.Sign() != 0 {
		_, r := divMod(a, b)
		a, b = b, r
	}
	return a
}

func split(f *big.Int) *big.Int {
	type row struct{ rem, h *big.Int }
	n := f.BitLen() - 1
	basis := make([]row, n)
	for i := 1; i < n; i++ {
		h := new(big.Int).SetBit(new(big.Int), i, 1)
		square := new(big.Int).Lsh(h, uint(i))
		_, r := divMod(square.Xor(square, h), f)
		for r.Sign() != 0 {
			j := r.BitLen() - 1
			if basis[j].rem == nil {
				basis[j] = row{r, h}
				break
			}
			r.Xor(r, basis[j].rem)
			h.Xor(h, basis[j].h)
		}
		if r.Sign() == 0 {
			return gcd(f, h)
		}
	}
	return nil
}

func (Service) Factor(f *big.Int) ([]*big.Int, error) {
	if f == nil || f.Sign() <= 0 {
		return nil, fmt.Errorf("нужен ненулевой двоичный полином")
	}
	var factors []*big.Int
	var visit func(*big.Int)
	visit = func(p *big.Int) {
		if p.BitLen() == 1 {
			return
		}

		derivative := new(big.Int)
		for i := 1; i < p.BitLen(); i += 2 {
			derivative.SetBit(derivative, i-1, p.Bit(i))
		}
		if derivative.Sign() == 0 {
			root := new(big.Int)
			for i := 0; i < p.BitLen(); i += 2 {
				root.SetBit(root, i/2, p.Bit(i))
			}
			start := len(factors)
			visit(root)
			for _, v := range factors[start:] {
				factors = append(factors, new(big.Int).Set(v))
			}
			return
		}
		d := gcd(p, derivative)
		if d.BitLen() == 1 {
			d = split(p)
		}
		if d == nil {
			factors = append(factors, p)
			return
		}
		q, _ := divMod(p, d)
		visit(d)
		visit(q)
	}
	visit(new(big.Int).Set(f))
	return factors, nil
}
