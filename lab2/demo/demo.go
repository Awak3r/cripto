package demo

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"math/big"

	"lab2/internal/arithmetic"
	"lab2/internal/primality"
	"lab2/internal/rsa"
	"lab2/internal/wiener"
)

type example struct {
	rsa     *rsa.RSA
	kind    primality.TestKind
	bits    int
	message []byte
}

func RunCLI(out, diagnostics io.Writer, args []string) int {
	flags := flag.NewFlagSet("lab2", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	name := flags.String("test", "mr", "тест для ключей: fermat, ss или mr")
	bits := flags.Int("bits", 32, "битовая длина каждого из p и q")
	confidence := flags.Float64("confidence", 0.999999999999, "параметр проверки простоты: от 0.5 до 1, не включая 1")
	message := flags.String("message", "Привет, RSA!", "текст для шифрования")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 {
		fmt.Fprintln(diagnostics, "Используйте именованные параметры; справка: -h")
		return 2
	}
	kinds := map[string]primality.TestKind{
		"fermat": primality.FermatTest,
		"ss":     primality.SolovayStrassenTest,
		"mr":     primality.MillerRabinTest,
	}
	kind, ok := kinds[*name]
	if !ok {
		fmt.Fprintf(diagnostics, "неизвестный тест: %s\n", *name)
		return 2
	}
	service, err := rsa.NewRSA(kind, *confidence, *bits)
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 2
	}

	d := example{service, kind, *bits, []byte(*message)}
	buffered := bufio.NewWriter(out)
	steps := []func(io.Writer) error{showArithmetic, showPrimality, d.showRSA, wiener.Demonstrate}
	for _, show := range steps {
		if err := show(buffered); err != nil {
			fmt.Fprintln(diagnostics, err)
			return 1
		}
	}
	if err := buffered.Flush(); err != nil {
		fmt.Fprintf(diagnostics, "вывод результата: %v\n", err)
		return 1
	}
	return 0
}

func showArithmetic(out io.Writer) error {
	num := big.NewInt
	a := arithmetic.Arithmetic{}
	fmt.Fprintln(out, "1. Арифметика")
	fmt.Fprintf(out, "НОД(48, 18): Евклид = %v, бинарный = %v\n", a.GCD(num(48), num(18)), a.BinaryGCD(num(48), num(18)))
	g, x, y := a.ExtendedGCD(num(17), num(5))
	fmt.Fprintf(out, "Безу: 17 × (%v) + 5 × (%v) = %v\n", x, y, g)
	fmt.Fprintf(out, "5^13 mod 7 = %v\n", a.ModPow(num(5), num(13), num(7)))
	fmt.Fprintf(out, "Лежандр(3/7) = %d; Якоби(12/35) = %d\n", a.Legendre(num(3), num(7)), a.Jacobi(num(12), num(35)))
	n := num(187)
	dft, err := a.TotientDFT(n)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "φ(187): %v, %v, %v (перебор, разложение, ДПФ)\n", a.TotientCount(n), a.TotientFactors(n), dft)
	fmt.Fprintf(out, "λ(187) = %v\n", a.Carmichael(n))
	return nil
}

func showPrimality(out io.Writer) error {
	fmt.Fprintln(out, "\n2. Тесты простоты: одно основание a = 2, n = 561")
	for _, kind := range []primality.TestKind{primality.FermatTest, primality.SolovayStrassenTest, primality.MillerRabinTest} {
		tester, err := primality.New(kind)
		if err != nil {
			return err
		}
		ok, err := tester.RoundWithBase(big.NewInt(561), big.NewInt(2))
		if err != nil {
			return err
		}
		verdict := "составное"
		if ok {
			verdict = "прошёл (простота не доказана)"
		}
		fmt.Fprintf(out, "%s: %s\n", kind, verdict)
	}
	return nil
}

func (d example) showRSA(out io.Writer) error {
	fmt.Fprintln(out, "\n3. Учебный RSA без OAEP. Не для защиты данных.")
	a := arithmetic.Arithmetic{}
	n := big.NewInt(55)
	toyCipher := a.ModPow(big.NewInt(5), big.NewInt(3), n)
	toyPlain := a.ModPow(toyCipher, big.NewInt(27), n)
	fmt.Fprintf(out, "Из примера на защите: n=55, e=3, d=27: 5 → %v → %v\n", toyCipher, toyPlain)

	for i := 0; i < 2; i++ {
		if err := d.rsa.GenerateKeys(); err != nil {
			return err
		}
		if !d.rsa.ParametersOK() {
			return fmt.Errorf("ключ RSA не прошёл проверку параметров")
		}
		cipher, err := d.rsa.Encrypt(d.message)
		if err != nil {
			return err
		}
		plain, err := d.rsa.Decrypt(cipher)
		if err != nil {
			return err
		}
		if !bytes.Equal(plain, d.message) {
			return fmt.Errorf("расшифрованные данные не совпадают с исходными")
		}

		modulus, exponent := d.rsa.PublicKey()
		if i == 0 {
			fmt.Fprintf(out, "Сгенерирован ключ: тест %s, по %d бит на множитель, n=%v, e=%v\n", d.kind, d.bits, modulus, exponent)
			fmt.Fprintln(out, "Кандидаты дополнительно проверены Миллером–Рабином.")
			fmt.Fprintln(out, "Прошёл проверки параметров: да (p и q не слишком близки, d² > n)")
			fmt.Fprintf(out, "Исходный текст: %s\nШифртекст (hex): %x\nРасшифровано: %s\n", d.message, cipher, plain)
		} else {
			fmt.Fprintf(out, "Новый модуль: %v\n", modulus)
			fmt.Fprintln(out, "Повторное шифрование новым ключом: расшифровано верно")
		}
	}
	return nil
}
