package demo

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"

	"lab4/internal/roots"
)

func RunCLI(out, diagnostics io.Writer, args []string) int {
	if len(args) == 1 && args[0] == "bob" {
		if err := bob(os.Stdin, out); err != nil {
			fmt.Fprintln(diagnostics, err)
			return 1
		}
		return 0
	}
	flags := flag.NewFlagSet("lab4", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	n := flags.Int("n", 0, "показать все корни для одного n вместо перебора диапазона")
	limit := flags.Int("limit", 100000, "верхняя граница перебора от 2 до 100000")
	onlyDH := flags.Bool("dh", false, "только обмен ключом")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if flags.NArg() != 0 || *limit < 2 || *limit > 100000 || (*n != 0 && (*n < 2 || *n > 100000)) {
		fmt.Fprintln(diagnostics, "Проверьте параметры: -h")
		return 2
	}
	w := bufio.NewWriter(out)
	if !*onlyDH {
		fmt.Fprintln(w, "1. Первообразные корни по модулю n")
		if *n != 0 {
			show(w, *n, roots.All(*n))
		} else if err := enumerate(w, *limit); err != nil {
			fmt.Fprintln(diagnostics, err)
			return 1
		}
	}
	if err := alice(w, diagnostics); err != nil {
		fmt.Fprintln(diagnostics, err)
		return 1
	}
	if err := w.Flush(); err != nil {
		fmt.Fprintln(diagnostics, err)
		return 1
	}
	return 0
}

func show(out io.Writer, n int, values []int) {
	fmt.Fprintf(out, "n=%d, φ(n)=%d, корней: %d, значения: %v\n", n, roots.Phi(n), len(values), values)
}

func enumerate(out io.Writer, limit int) error {
	var total int64
	count := 0
	for n := 2; n <= limit; n++ {
		values := roots.All(n)
		if n <= 20 {
			show(out, n, values)
		}
		if len(values) == 0 {
			continue
		}
		if len(values) != roots.Phi(roots.Phi(n)) {
			return fmt.Errorf("неверное количество корней для n=%d", n)
		}
		total += int64(len(values))
		count++
	}
	fmt.Fprintf(out, "Диапазон 2…%d: модулей с корнями — %d, всего корней — %d\n", limit, count, total)
	return nil
}
