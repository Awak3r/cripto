package main

import "testing"

func TestTotientThreeWays(t *testing.T) {
	a := Arithmetic{}
	for _, c := range [][2]int64{{1, 1}, {6, 2}, {8, 4}, {12, 4}, {35, 24}, {49, 42}, {101, 100}, {187, 160}} {
		if got := a.TotientCount(z(c[0])); got.Cmp(z(c[1])) != 0 {
			t.Errorf("count φ(%d)=%v", c[0], got)
		}
		if got := a.TotientFactors(z(c[0])); got.Cmp(z(c[1])) != 0 {
			t.Errorf("factors φ(%d)=%v", c[0], got)
		}
		if got, err := a.TotientDFT(z(c[0])); err != nil || got.Cmp(z(c[1])) != 0 {
			t.Errorf("DFT φ(%d)=%v (%v)", c[0], got, err)
		}
	}
	if _, err := a.TotientDFT(z(0)); err == nil {
		t.Error("DFT accepted zero")
	}
	if _, err := a.TotientDFT(z(100001)); err == nil {
		t.Error("DFT accepted an input beyond its documented limit")
	}
}

func TestCarmichael(t *testing.T) {
	a := Arithmetic{}
	for _, c := range [][2]int64{{1, 1}, {2, 1}, {4, 2}, {8, 2}, {16, 4}, {36, 6}, {187, 80}, {561, 80}} {
		if got := a.Carmichael(z(c[0])); got.Cmp(z(c[1])) != 0 {
			t.Errorf("lambda(%d)=%v want %d", c[0], got, c[1])
		}
	}
}
