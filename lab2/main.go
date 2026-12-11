package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
)

func main() { os.Exit(runCLI(os.Stdout, os.Stderr, os.Args[1:])) }

func runCLI(out, diagnostics io.Writer, args []string) int {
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
	var kind TestKind
	switch *name {
	case "fermat":
		kind = FermatTest
	case "ss":
		kind = SolovayStrassenTest
	case "mr":
		kind = MillerRabinTest
	default:
		fmt.Fprintf(diagnostics, "неизвестный тест: %s\n", *name)
		return 2
	}
	rsa, err := NewRSA(kind, *confidence, *bits)
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 2
	}
	buffered := bufio.NewWriter(out)
	if err := demo(buffered, rsa, []byte(*message)); err != nil {
		fmt.Fprintln(diagnostics, err)
		return 1
	}
	if err := buffered.Flush(); err != nil {
		fmt.Fprintf(diagnostics, "вывод результата: %v\n", err)
		return 1
	}
	return 0
}

func demo(out io.Writer, rsa *RSA, message []byte) error {
	num := big.NewInt
	a := Arithmetic{}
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

	fmt.Fprintln(out, "\n2. Тесты простоты: одно основание a = 2, n = 561")
	for _, kind := range []TestKind{FermatTest, SolovayStrassenTest, MillerRabinTest} {
		tester, _ := newPrimeTest(kind)
		ok, err := tester.roundWithBase(num(561), num(2))
		if err != nil {
			return err
		}
		verdict := "составное"
		if ok {
			verdict = "прошёл (простота не доказана)"
		}
		fmt.Fprintf(out, "%s: %s\n", kind, verdict)
	}

	fmt.Fprintln(out, "\n3. Учебный RSA без OAEP. Не для защиты данных.")
	toy := RSA{keys: &keyPair{n: num(55), e: num(3), d: num(27)}}
	toyCipher, err := toy.EncryptInt(num(5))
	if err != nil {
		return err
	}
	toyPlain, err := toy.DecryptInt(toyCipher)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Из примера на защите: n=55, e=3, d=27: 5 → %v → %v\n", toyCipher, toyPlain)
	if err := rsa.GenerateKeys(); err != nil {
		return err
	}
	fmt.Fprintf(out, "Сгенерирован ключ: тест %s, по %d бит на множитель, n=%v, e=%v\n", rsa.generator.kind, rsa.generator.bits, rsa.keys.n, rsa.keys.e)
	fmt.Fprintln(out, "Кандидаты дополнительно проверены Миллером–Рабином.")
	if !farEnough(rsa.keys.p, rsa.keys.q, rsa.generator.bits) || !largeEnoughExponent(rsa.keys.n, rsa.keys.d) {
		return fmt.Errorf("RSA parameter checks did not pass")
	}
	fmt.Fprintln(out, "Прошёл проверки параметров: да (p и q не слишком близки, d² > n)")
	cipher, err := rsa.Encrypt(message)
	if err != nil {
		return err
	}
	plain, err := rsa.Decrypt(cipher)
	if err != nil {
		return err
	}
	if !bytes.Equal(plain, message) {
		return fmt.Errorf("расшифрованные данные не совпадают с исходными")
	}
	fmt.Fprintf(out, "Исходный текст: %s\nШифртекст (hex): %s\nРасшифровано: %s\n", message, hex.EncodeToString(cipher), plain)
	if err := rsa.GenerateKeys(); err != nil {
		return err
	}
	fmt.Fprintf(out, "Новый модуль: %v\n", rsa.keys.n)
	return nil
}
