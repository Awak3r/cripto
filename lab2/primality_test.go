package main

import "testing"

func TestOneRoundForEachTest(t *testing.T) {
	for _, c := range []struct {
		kind TestKind
		n, a int64
		want bool
	}{
		{FermatTest, 17, 3, true}, {SolovayStrassenTest, 17, 3, true}, {MillerRabinTest, 17, 3, true},
		{FermatTest, 561, 2, true}, {SolovayStrassenTest, 561, 2, true}, {MillerRabinTest, 561, 2, false},
		{SolovayStrassenTest, 561, 5, false}, {FermatTest, 15, 2, false},
		{MillerRabinTest, 341, 2, false}, {SolovayStrassenTest, 25, 7, true},
		{FermatTest, 15, 3, false}, {SolovayStrassenTest, 15, 3, false}, {MillerRabinTest, 15, 3, false},
	} {
		tester, err := newPrimeTest(c.kind)
		if err != nil {
			t.Fatal(err)
		}
		got, err := tester.roundWithBase(z(c.n), z(c.a))
		if err != nil || got != c.want {
			t.Errorf("%v: n=%d a=%d got %v (%v), want %v", c.kind, c.n, c.a, got, err, c.want)
		}
	}
}

func TestProbabilisticTestAndInputs(t *testing.T) {
	for _, kind := range []TestKind{FermatTest, SolovayStrassenTest, MillerRabinTest} {
		var test PrimalityTest
		runner, err := newPrimeTest(kind)
		if err != nil {
			t.Fatal(err)
		}
		test = runner
		for _, n := range []int64{2, 3, 7, 101} {
			if pass, err := test.Test(z(n), 0.99); !pass || err != nil {
				t.Fatalf("%v rejected %v (%v)", kind, n, err)
			}
		}
		for _, n := range []int64{-5, 0, 1, 4, 10} {
			if pass, err := test.Test(z(n), 0.99); pass || err != nil {
				t.Fatalf("%v accepted %v (%v)", kind, n, err)
			}
		}
		if _, err := test.Test(z(17), 1); err == nil {
			t.Fatal("accepted invalid probability")
		}
	}
}

func TestRoundCounts(t *testing.T) {
	for _, c := range []struct {
		kind TestKind
		want int
	}{{FermatTest, 7}, {SolovayStrassenTest, 7}, {MillerRabinTest, 4}} {
		s, _ := newPrimeTest(c.kind)
		if got, err := s.rounds(0.99); got != c.want || err != nil {
			t.Fatalf("kind %v: got %d (%v), want %d", c.kind, got, err, c.want)
		}
	}
}
