package wiener

import (
	"fmt"
	"io"
	"math/big"
)

func Demonstrate(out io.Writer) error {
	const bits, keys = 64, 2
	fmt.Fprintln(out, "\n4. Атака Винера на учебных ключах")
	fmt.Fprintf(out, "Генерация %d ключей RSA (%d бит), уязвимых к атаке Винера...\n", keys, bits)

	gen, err := newVulnerableKeyGenerator(bits)
	if err != nil {
		return err
	}

	service := wienerAttackService{}
	for index := 0; index < keys; index++ {
		n, e, dOriginal, err := gen.Generate()
		if err != nil {
			return err
		}
		bound := new(big.Int).Div(isqrt(isqrt(n)), big.NewInt(3))

		fmt.Fprintf(out, "\n--- Ключ %d ---\n", index+1)
		fmt.Fprintf(out, "Открытый ключ:\n  n = %s\n  e = %s\n", n, e)
		fmt.Fprintf(out, "Приватная экспонента (для проверки):\n  d = %s\n", dOriginal)
		fmt.Fprintf(out, "  n^(1/4)/3 = %s\n", bound)
		fmt.Fprintf(out, "  d < n^(1/4)/3? %v\n", dOriginal.Cmp(bound) < 0)

		fmt.Fprintln(out, "Выполнение атаки Винера...")
		res, err := service.attack(n, e)
		if err != nil {
			return err
		}

		fmt.Fprintf(out, "Вычислено подходящих дробей: %d\n", len(res.Convergents))
		for i, c := range res.Convergents {
			fmt.Fprintf(out, "  [%2d] %s\n", i+1, c)
		}

		if !res.Found || res.D.Cmp(dOriginal) != 0 {
			return fmt.Errorf("attack failed for key %d", index+1)
		}
		if new(big.Int).Mod(new(big.Int).Mul(e, res.D), res.Phi).Cmp(big.NewInt(1)) != 0 {
			return fmt.Errorf("recovered exponents do not satisfy e*d ≡ 1 (mod φ(n))")
		}

		fmt.Fprintln(out, "Атака успешна!")
		fmt.Fprintf(out, "  Восстановленная d     = %s\n", res.D)
		fmt.Fprintf(out, "  Восстановленная φ(n)  = %s\n", res.Phi)
		fmt.Fprintf(out, "  d совпадает с исходной? %v\n", res.D.Cmp(dOriginal) == 0)
	}
	return nil
}
