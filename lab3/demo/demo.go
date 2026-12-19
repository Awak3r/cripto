package demo

import (
	"bufio"
	"bytes"
	"flag"
	"fmt"
	"io"
	"math/big"
	"math/rand"
	"os"
	"path/filepath"

	"lab3/internal/gf"
	"lab3/internal/interfaces"
	cryptoctx "lab3/internal/models"
	"lab3/rijndael"
)

type modeEntry struct {
	name string
	mode cryptoctx.CipherMode
}

var modes = []modeEntry{
	{"ECB", cryptoctx.ECB},
	{"CBC", cryptoctx.CBC},
	{"PCBC", cryptoctx.PCBC},
	{"CFB", cryptoctx.CFB},
	{"OFB", cryptoctx.OFB},
	{"CTR", cryptoctx.CTR},
	{"RandomDelta", cryptoctx.RandomDelta},
}

var paddings = []struct {
	name string
	mode cryptoctx.PaddingMode
}{
	{"Zeros", cryptoctx.Zeros},
	{"ANSIX923", cryptoctx.ANSIX923},
	{"PKCS7", cryptoctx.PKCS7},
	{"ISO10126", cryptoctx.ISO10126},
}

func RunCLI(out, diagnostics io.Writer, args []string) int {
	flags := flag.NewFlagSet("lab3", flag.ContinueOnError)
	flags.SetOutput(diagnostics)
	dir := flags.String("data", "../lab1/data", "каталог с файлами (пустая строка отключает файловое демо)")
	poly := flags.String("poly", "0x101", "полином для разложения, например 0b11011")
	if err := flags.Parse(args); err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	f, ok := new(big.Int).SetString(*poly, 0)
	if !ok || flags.NArg() != 0 {
		fmt.Fprintln(diagnostics, "Проверьте параметры: -h")
		return 2
	}
	w := bufio.NewWriter(out)
	err := run(w, f, *dir)
	if flushErr := w.Flush(); err == nil {
		err = flushErr
	}
	if err != nil {
		fmt.Fprintln(diagnostics, err)
		return 1
	}
	return 0
}

func run(out io.Writer, f *big.Int, dir string) error {
	fmt.Fprintln(out, "1. Арифметика GF(2^8) и разложение полиномов")
	field := gf.Service{}
	mods := field.Modules()
	if len(mods) != 30 {
		return fmt.Errorf("ожидалось 30 неприводимых модулей, получено %d", len(mods))
	}
	fmt.Fprintf(out, "Неприводимые модули (%d), без старшего бита: % x\n", len(mods), mods)
	product, err := field.Multiply(0x57, 0x13, 0x1b)
	if err != nil {
		return err
	}
	inv, err := field.Inverse(0x53, 0x1b)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "GF(2^8), модуль 0x11b: 57 + 13 = %02x, 57 × 13 = %02x, 53⁻¹ = %02x\n", field.Add(0x57, 0x13), product, inv)
	if _, err := field.Multiply(1, 2, 1); err != nil {
		fmt.Fprintln(out, "Умножение:", err)
	}
	if _, err := field.Inverse(2, 1); err != nil {
		fmt.Fprintln(out, "Обращение:", err)
	}
	factors, err := field.Factor(f)
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "Разложение над GF(2): %#b = ", f)
	if len(factors) == 0 {
		fmt.Fprint(out, "1")
	}
	for i, v := range factors {
		if i > 0 {
			fmt.Fprint(out, " × ")
		}
		fmt.Fprintf(out, "%#b", v)
	}
	fmt.Fprintln(out, "\n\n2. Rijndael: блок и ключ в битах")
	sizes := []int{16, 24, 32}
	for _, size := range sizes {
		for _, keySize := range sizes {
			if err := blockDemo(out, size, keySize); err != nil {
				return err
			}
		}
	}
	fmt.Fprintln(out, "\n3. Шифрование и расшифрование байтов и файлов")
	rng := rand.New(rand.NewSource(1))
	count := 0
	for _, size := range sizes {
		for _, keySize := range sizes {
			for _, m := range modes {
				for _, p := range paddings {
					mod := mods[count%len(mods)]
					ctx, err := context(rng, size, keySize, mod, m.mode, p.mode)
					if err != nil {
						return err
					}
					if err := roundtripBytes(ctx, sample(rng, 100)); err != nil {
						return fmt.Errorf("%s/%s: %w", m.name, p.name, err)
					}
					count++
				}
			}
		}
	}
	fmt.Fprintf(out, "Псевдослучайные байты: проверено комбинаций — %d (режимов: %d, набивок: %d, модулей: %d) — OK\n", count, len(modes), len(paddings), len(mods))
	if dir == "" {
		return nil
	}
	return files(out, rng, dir, mods)
}

func blockDemo(out io.Writer, size, keySize int) error {
	c, err := rijndael.NewCipher(size, 0x1b)
	if err != nil {
		return err
	}
	key := make([]byte, keySize)
	for i := range key {
		key[i] = byte(i)
	}
	c.SetKey(key)
	block := make([]byte, size)
	for i := range block {
		block[i] = byte(17 * i)
	}
	encrypted := c.Encrypt(block)
	if !bytes.Equal(c.Decrypt(encrypted), block) {
		return fmt.Errorf("ошибка расшифрования блока %d/%d", 8*size, 8*keySize)
	}
	fmt.Fprintf(out, "Rijndael %d/%d: %x → %x → OK\n", 8*size, 8*keySize, block, encrypted)
	return nil
}

func context(rng *rand.Rand, size, keySize int, mod byte, mode cryptoctx.CipherMode, padding cryptoctx.PaddingMode) (*cryptoctx.Context, error) {
	c, err := rijndael.NewCipher(size, mod)
	if err != nil {
		return nil, err
	}
	var params []any
	if mode == cryptoctx.RandomDelta {
		params = []any{257}
	}
	return cryptoctx.NewContext(func() interfaces.BlockCipher { return c }, mode, padding, sample(rng, keySize), sample(rng, size), params...), nil
}

func sample(rng *rand.Rand, n int) []byte {
	data := make([]byte, n)
	for i := range data {
		data[i] = byte(rng.Intn(256))
	}

	if n > 0 && data[n-1] == 0 {
		data[n-1] = 1
	}
	return data
}

func roundtripBytes(c *cryptoctx.Context, data []byte) error {
	enc := <-c.EncryptBytes(data, nil)
	if enc.Err != nil {
		return fmt.Errorf("encrypt: %w", enc.Err)
	}
	dec := <-c.DecryptBytes(enc.Data, nil)
	if dec.Err != nil {
		return fmt.Errorf("decrypt: %w", dec.Err)
	}
	if !bytes.Equal(data, dec.Data) {
		return fmt.Errorf("расшифрованные байты отличаются от исходных")
	}
	return nil
}

func files(out io.Writer, rng *rand.Rand, dir string, mods []byte) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	tmp, err := os.MkdirTemp("", "lab3-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(tmp)
	enc, dec := filepath.Join(tmp, "encrypted"), filepath.Join(tmp, "decrypted")
	count := 0
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			continue
		}
		src := filepath.Join(dir, entry.Name())

		m, p := modes[count%len(modes)], paddings[1+count%3]
		size, keySize, mod := 16+8*(count%3), 16+8*((count+1)%3), mods[count%len(mods)]
		ctx, err := context(rng, size, keySize, mod, m.mode, p.mode)
		if err != nil {
			return err
		}
		if err := <-ctx.EncryptFile(src, enc); err != nil {
			return err
		}
		if err := <-ctx.DecryptFile(enc, dec); err != nil {
			return err
		}
		if err := compareFiles(src, dec); err != nil {
			return fmt.Errorf("%s: %w", src, err)
		}
		fmt.Fprintf(out, "%s: %d/%d, 0x1%02x, %s/%s — OK\n", entry.Name(), size*8, keySize*8, mod, m.name, p.name)
		count++
	}
	if count == 0 {
		return fmt.Errorf("нет файлов в %s", dir)
	}
	return nil
}

func compareFiles(src, dec string) error {
	a, err := os.Open(src)
	if err != nil {
		return err
	}
	defer a.Close()

	b, err := os.Open(dec)
	if err != nil {
		return err
	}
	defer b.Close()

	x, y := make([]byte, 64*1024), make([]byte, 64*1024)
	for {
		n, errA := io.ReadFull(a, x)
		m, errB := io.ReadFull(b, y)
		if errA != nil && errA != io.EOF && errA != io.ErrUnexpectedEOF {
			return errA
		}
		if errB != nil && errB != io.EOF && errB != io.ErrUnexpectedEOF {
			return errB
		}
		if n != m || !bytes.Equal(x[:n], y[:m]) {
			return fmt.Errorf("расшифрованный файл отличается от исходного")
		}
		if errA != nil {
			return nil
		}
	}
}
