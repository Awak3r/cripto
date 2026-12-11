package main

import "testing"

func TestLegendre(t *testing.T) {
	a := Arithmetic{}
	for _, c := range [][3]int64{{2, 7, 1}, {3, 7, -1}, {14, 7, 0}, {-1, 7, -1}, {-5, 7, 1}} {
		if v := a.Legendre(z(c[0]), z(c[1])); int64(v) != c[2] {
			t.Fatalf("Legendre%v got %v", c, v)
		}
	}
}

func TestJacobi(t *testing.T) {
	a := Arithmetic{}
	for _, c := range [][3]int64{{2, 15, 1}, {6, 35, -1}, {12, 35, 1}, {14, 21, 0}, {-1, 7, -1}, {0, 1, 1}, {0, 9, 0}, {10, 21, -1}} {
		if v := a.Jacobi(z(c[0]), z(c[1])); int64(v) != c[2] {
			t.Fatalf("Jacobi%v got %v", c, v)
		}
	}
}
