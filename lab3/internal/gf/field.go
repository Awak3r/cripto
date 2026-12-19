package gf

import (
	"fmt"
	"math/bits"
)

type Service struct{}

func (Service) Add(a, b byte) byte { return a ^ b }

func (Service) Irreducible(mod byte) bool {
	for d := uint16(2); d < 32; d++ {
		r := 0x100 | uint16(mod)
		for r != 0 && bits.Len16(r) >= bits.Len16(d) {
			r ^= d << (bits.Len16(r) - bits.Len16(d))
		}
		if r == 0 {
			return false
		}
	}
	return true
}

func (s Service) Modules() []byte {
	var result []byte
	for i := range 256 {
		if s.Irreducible(byte(i)) {
			result = append(result, byte(i))
		}
	}
	return result
}

func multiply(a, b, mod byte) byte {
	var product byte
	for b != 0 {
		if b&1 != 0 {
			product ^= a
		}
		carry := a & 0x80
		a <<= 1
		if carry != 0 {
			a ^= mod
		}
		b >>= 1
	}
	return product
}

func (s Service) Multiply(a, b, mod byte) (byte, error) {
	if !s.Irreducible(mod) {
		return 0, fmt.Errorf("приводимый модуль 0x1%02x", mod)
	}
	return multiply(a, b, mod), nil
}

func (s Service) Inverse(a, mod byte) (byte, error) {
	if !s.Irreducible(mod) {
		return 0, fmt.Errorf("приводимый модуль 0x1%02x", mod)
	}
	if a == 0 {
		return 0, fmt.Errorf("у нуля нет обратного элемента")
	}

	result := byte(1)
	for k := 254; k > 0; k >>= 1 {
		if k&1 != 0 {
			result = multiply(result, a, mod)
		}
		a = multiply(a, a, mod)
	}
	return result, nil
}
