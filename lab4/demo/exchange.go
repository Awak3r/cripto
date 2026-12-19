package demo

import (
	"bytes"
	"fmt"
	"io"
	"os"
	"os/exec"

	"lab1/des"
	"lab3/rijndael"
	"lab4/internal/dh"
)

type session struct {
	rijndael *rijndael.Cipher
	des      *des.Cipher
}

func exchange(in io.Reader, out io.Writer) (*session, error) {
	participant, err := dh.New()
	if err != nil {
		return nil, err
	}
	if _, err = out.Write(participant.Public()); err != nil {
		return nil, err
	}
	peer := make([]byte, dh.PublicSize)
	if _, err = io.ReadFull(in, peer); err != nil {
		return nil, err
	}
	master, err := participant.Key(peer)
	if err != nil {
		return nil, err
	}
	rijndaelKey, desKey, err := dh.SessionKeys(master)
	if err != nil {
		return nil, err
	}
	cipher, err := rijndael.NewCipher(16, 0x1b)
	if err != nil {
		return nil, err
	}
	cipher.SetKey(rijndaelKey)
	d := des.NewCipher()
	d.SetKey(desKey)
	return &session{cipher, d}, nil
}

func (s *session) encrypt(text, tag string) []byte {
	return append(s.rijndael.Encrypt([]byte(text)), s.des.Encrypt([]byte(tag))...)
}

func (s *session) read(in io.Reader, text, tag string) ([]byte, error) {
	n := s.rijndael.BlockSize()
	data := make([]byte, n+s.des.BlockSize())
	if _, err := io.ReadFull(in, data); err != nil {
		return nil, err
	}
	if !bytes.Equal(s.rijndael.Decrypt(data[:n]), []byte(text)) {
		return nil, fmt.Errorf("сообщение Rijndael не совпало")
	}
	if !bytes.Equal(s.des.Decrypt(data[n:]), []byte(tag)) {
		return nil, fmt.Errorf("сообщение DES не совпало")
	}
	return data, nil
}

func bob(in io.Reader, out io.Writer) error {
	cipher, err := exchange(in, out)
	if err != nil {
		return err
	}
	if _, err = cipher.read(in, "Hello from Alice", "Hi, Bob!"); err != nil {
		return err
	}
	_, err = out.Write(cipher.encrypt("Message received", "Hi Alice"))
	return err
}

func alice(out, diagnostics io.Writer) error {
	path, err := os.Executable()
	if err != nil {
		return err
	}
	child := exec.Command(path, "bob")
	child.Stderr = diagnostics
	toBob, err := child.StdinPipe()
	if err != nil {
		return err
	}
	defer toBob.Close()
	fromBob, err := child.StdoutPipe()
	if err != nil {
		return err
	}
	defer fromBob.Close()
	if err = child.Start(); err != nil {
		return err
	}
	fmt.Fprintf(out, "2. Диффи — Хеллман: Алиса (PID %d), Боб (PID %d)\n", os.Getpid(), child.Process.Pid)
	err = dialog(out, fromBob, toBob)
	toBob.Close()
	waitErr := child.Wait()
	if err != nil {
		return err
	}
	return waitErr
}

func dialog(out io.Writer, in io.Reader, toBob io.Writer) error {
	cipher, err := exchange(in, toBob)
	if err != nil {
		return err
	}
	encrypted := cipher.encrypt("Hello from Alice", "Hi, Bob!")
	if _, err = toBob.Write(encrypted); err != nil {
		return err
	}
	reply, err := cipher.read(in, "Message received", "Hi Alice")
	if err != nil {
		return err
	}
	n := cipher.rijndael.BlockSize()
	fmt.Fprintf(out, "Rijndael-128: Алиса → Боб: %x, ответ: %x → Message received\n", encrypted[:n], reply[:n])
	fmt.Fprintf(out, "DES: Алиса → Боб: %x, ответ: %x → Hi Alice\n", encrypted[n:], reply[n:])
	fmt.Fprintln(out, "Оба процесса расшифровали сообщения. Ключи по каналу не передавались.")
	return nil
}
