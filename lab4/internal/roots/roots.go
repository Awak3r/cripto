package roots

import "math/bits"

func primeDivisors(n int) []int {
	var primes []int
	for p := 2; p <= n/p; p++ {
		if n%p != 0 {
			continue
		}
		primes = append(primes, p)
		for n%p == 0 {
			n /= p
		}
	}
	if n > 1 {
		primes = append(primes, n)
	}
	return primes
}

func Phi(n int) int {
	result := n
	for _, p := range primeDivisors(n) {
		result -= result / p
	}
	return result
}

func Exists(n int) bool {
	if n == 2 || n == 4 {
		return true
	}
	if n < 2 || n%4 == 0 {
		return false
	}
	if n%2 == 0 {
		n /= 2
	}
	return len(primeDivisors(n)) == 1
}

func multiply(a, b, n int) int {
	hi, lo := bits.Mul64(uint64(a), uint64(b))
	_, r := bits.Div64(hi, lo, uint64(n))
	return int(r)
}

func power(g, k, n int) int {
	result := 1
	for k > 0 {
		if k&1 != 0 {
			result = multiply(result, g, n)
		}
		g = multiply(g, g, n)
		k >>= 1
	}
	return result
}

func generator(n, order int, primes []int) int {
candidates:
	for g := 1; g < n; g++ {
		if power(g, order, n) != 1 {
			continue
		}
		for _, p := range primes {
			if power(g, order/p, n) == 1 {
				continue candidates
			}
		}
		return g
	}
	return 0
}

func All(n int) []int {
	if !Exists(n) {
		return nil
	}
	order := Phi(n)
	primes := primeDivisors(order)
	g := generator(n, order, primes)
	skip := make([]bool, order+1)
	for _, p := range primes {
		for i := p; i <= order; i += p {
			skip[i] = true
		}
	}
	roots := make([]int, 0, Phi(order))
	step := multiply(g, g, n)
	value := g
	for i := 1; i <= order; i += 2 {
		if !skip[i] {
			roots = append(roots, value)
		}
		value = multiply(value, step, n)
	}
	return roots
}
