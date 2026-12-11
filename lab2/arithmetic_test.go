package main

import (
	"math/big"
	"testing"
)

func z(n int64) *big.Int { return big.NewInt(n) }

func TestGCDVariants(t *testing.T) {
	a := Arithmetic{}
	for _, c := range [][3]int64{{20, 12, 4}, {-17, 5, 1}, {0, -9, 9}, {0, 0, 0}, {48, 18, 6}} {
		x, y := z(c[0]), z(c[1])
		want := c[2]
		if got := a.GCD(x, y); got.Cmp(z(want)) != 0 {
			t.Errorf("GCD(%v,%v)=%v, want %v", x, y, got, want)
		}
		if got := a.BinaryGCD(x, y); got.Cmp(z(want)) != 0 {
			t.Errorf("BinaryGCD(%v,%v)=%v, want %v", x, y, got, want)
		}
		g, s, r := a.ExtendedGCD(x, y)
		lhs := new(big.Int).Add(new(big.Int).Mul(x, s), new(big.Int).Mul(y, r))
		if g.Cmp(z(want)) != 0 || lhs.Cmp(g) != 0 {
			t.Errorf("Bezout(%v,%v) gave gcd=%v and lhs=%v", x, y, g, lhs)
		}
		if x.Cmp(z(c[0])) != 0 || y.Cmp(z(c[1])) != 0 {
			t.Fatal("inputs mutated")
		}
	}
}

func TestModPow(t *testing.T) {
	a := Arithmetic{}
	for _, c := range [][4]int64{{5, 13, 7, 5}, {-5, 3, 7, 1}, {2, 0, 1, 0}, {5, 0, 7, 1}} {
		if got := a.ModPow(z(c[0]), z(c[1]), z(c[2])); got.Cmp(z(c[3])) != 0 {
			t.Errorf("ModPow%v=%v", c, got)
		}
	}
	large := new(big.Int).Lsh(z(1), 200)
	large.Add(large, z(1)) // 2^200 + 1 gives remainder 5 modulo 7.
	if got := a.ModPow(large, z(13), z(7)); got.Cmp(z(5)) != 0 {
		t.Fatalf("large base: %v", got)
	}
}
