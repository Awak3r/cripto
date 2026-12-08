package client

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"unicode"

	cryptostorage "coursework/crypto/internal/crypto"
	"coursework/crypto/internal/protocol"
	"golang.org/x/term"
)

const guestMenu = "\n1. Зарегистрироваться\n2. Войти\n0. Закрыть программу"
const accountMenu = "\n1. Показать мои файлы\n2. Загрузить файл\n3. Скачать файл\n4. Удалить файл\n5. Выйти из аккаунта\n0. Закрыть программу"

var errBack = errors.New("возврат в меню")
var errEnd = errors.New("ввод завершён")
var errLongLine = errors.New("слишком длинная строка")

type terminalIO struct {
	io.Reader
	io.Writer
}

func (t terminalIO) Read(p []byte) (int, error) {
	return t.Reader.Read(p[:min(len(p), 1)])
}

type console struct {
	ctx   context.Context
	api   *Client
	term  terminalIO
	line  *bufio.Reader
	fd    int
	token string
}

func Run(ctx context.Context, api *Client) error {
	fd := int(os.Stdin.Fd())
	if !term.IsTerminal(fd) {
		return errors.New("запустите клиент в интерактивном терминале")
	}
	rw := terminalIO{os.Stdin, os.Stdout}
	c := console{ctx: ctx, api: api, term: rw, line: bufio.NewReaderSize(rw, 4096), fd: fd}
	fmt.Fprintln(c.term, "CryptoStorage. В полях Enter без значения возвращает в меню.")
	return c.loop()
}

func (c *console) loop() error {
	for c.ctx.Err() == nil {
		signedIn := c.token != ""
		if signedIn {
			fmt.Fprintln(c.term, accountMenu)
		} else {
			fmt.Fprintln(c.term, guestMenu)
		}
		choice, err := c.read("> ")
		if err == nil {
			choice = strings.TrimSpace(choice)
			if choice == "0" {
				return nil
			}
			err = c.action(choice, signedIn)
		}
		switch {
		case errors.Is(err, errEnd):
			return nil
		case err == nil || errors.Is(err, errBack):
			continue
		default:
			var response *HTTPError
			if signedIn && errors.As(err, &response) && response.StatusCode == http.StatusUnauthorized {
				c.token = ""
			}
			fmt.Fprintln(c.term, describeError(err, signedIn))
		}
	}
	return c.ctx.Err()
}

func (c *console) action(choice string, signedIn bool) error {
	if !signedIn {
		if choice == "1" || choice == "2" {
			return c.credentials(choice == "1")
		}
	} else {
		switch choice {
		case "1":
			return c.list()
		case "2", "3":
			return c.transfer(choice == "2")
		case "4":
			return c.remove()
		case "5":
			c.token = ""
			fmt.Fprintln(c.term, "Вы вышли из аккаунта.")
			return nil
		}
	}
	fmt.Fprintln(c.term, "Нет такого пункта.")
	return nil
}

func (c *console) read(prompt string) (string, error) {
	fmt.Fprint(c.term, prompt)
	line, err := c.line.ReadSlice('\n')
	if errors.Is(err, bufio.ErrBufferFull) {
		for errors.Is(err, bufio.ErrBufferFull) {
			_, err = c.line.ReadSlice('\n')
		}
		return "", errLongLine
	}
	if errors.Is(err, io.EOF) {
		return "", errEnd
	}
	return strings.TrimSuffix(strings.TrimSuffix(string(line), "\n"), "\r"), err
}

func (c *console) field(prompt string) (string, error) {
	value, err := c.read(prompt)
	if err == nil && value == "" {
		err = errBack
	}
	return value, err
}

func (c *console) secret(prompt string) (value string, err error) {
	state, err := term.MakeRaw(c.fd)
	if err != nil {
		return "", fmt.Errorf("не удалось включить скрытый ввод: %w", err)
	}
	defer func() { err = errors.Join(err, term.Restore(c.fd, state)) }()
	value, err = term.NewTerminal(c.term, "").ReadPassword(prompt)
	if errors.Is(err, io.EOF) {
		fmt.Fprint(c.term, "\r\n")
		return "", errEnd
	}
	if err == nil && value == "" {
		err = errBack
	}
	return value, err
}

func (c *console) perform(job func(context.Context) error) error {
	ctx, stop := signal.NotifyContext(c.ctx, os.Interrupt)
	defer stop()
	done := make(chan error, 1)
	fmt.Fprintln(c.term, "Выполняется операция. Ctrl+C — отмена.")
	go func() { done <- job(ctx) }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		fmt.Fprintln(c.term, "Отменяем операцию…")
		return <-done
	}
}

func (c *console) credentials(register bool) error {
	login, err := c.field("Логин: ")
	if err != nil {
		return err
	}
	password, err := c.secret("Пароль (ввод скрыт): ")
	if err != nil {
		return err
	}
	if register {
		if err := c.perform(func(ctx context.Context) error { return c.api.Register(ctx, login, password) }); err != nil {
			return err
		}
		fmt.Fprintln(c.term, "Аккаунт создан. Теперь войдите.")
		return nil
	}
	var session protocol.Session
	if err := c.perform(func(ctx context.Context) error {
		var err error
		session, err = c.api.Login(ctx, login, password)
		return err
	}); err != nil {
		return err
	}
	c.token = session.Token
	fmt.Fprintln(c.term, "Вход выполнен.")
	return nil
}

func (c *console) list() error {
	var files []protocol.File
	if err := c.perform(func(ctx context.Context) error {
		var err error
		files, err = c.api.List(ctx, c.token)
		return err
	}); err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Fprintln(c.term, "Файлов пока нет.")
	}
	for _, file := range files {
		fmt.Fprintf(c.term, "%s (%d байт)\n", safeLine(file.Path), file.Size)
	}
	return nil
}

func (c *console) virtualPath() (string, error) {
	path, err := c.field("Путь в хранилище: ")
	if err != nil {
		return "", err
	}
	return path, protocol.ValidateVirtualPath(path)
}

func (c *console) transfer(upload bool) error {
	var local string
	var err error
	if upload {
		local, err = c.field("Локальный файл: ")
		if err != nil {
			return err
		}
	}
	path, err := c.virtualPath()
	if err != nil {
		return err
	}
	if !upload {
		local, err = c.field("Сохранить как: ")
		if err != nil {
			return err
		}
	}
	choice, err := c.field("Шифр (1 — MAGENTA, 2 — RC6): ")
	if err != nil {
		return err
	}
	var algorithm cryptostorage.Algorithm
	switch strings.TrimSpace(choice) {
	case "1":
		algorithm = cryptostorage.MAGENTA
	case "2":
		algorithm = cryptostorage.RC6
	default:
		return errors.New("выберите шифр: 1 или 2")
	}
	var mode cryptostorage.Mode
	if upload {
		value, err := c.field("Режим (1 — CTR без набивки, 2 — CBC с PKCS#7): ")
		if err != nil {
			return err
		}
		switch strings.TrimSpace(value) {
		case "1":
			mode = cryptostorage.CTR
		case "2":
			mode = cryptostorage.CBC
		default:
			return errors.New("выберите режим: 1 или 2")
		}
	}
	hexKey, err := c.secret("Ключ файла (hex, ввод скрыт): ")
	if err != nil {
		return err
	}
	key, err := cryptostorage.ParseKey(hexKey)
	if err != nil {
		return err
	}
	defer clear(key)
	if upload {
		err = c.perform(func(ctx context.Context) error { return c.api.Upload(ctx, c.token, local, path, algorithm, mode, key) })
		if err == nil {
			fmt.Fprintln(c.term, "Файл зашифрован и загружен.")
		}
	} else {
		err = c.perform(func(ctx context.Context) error { return c.api.Download(ctx, c.token, path, local, algorithm, key) })
		if err == nil {
			fmt.Fprintln(c.term, "Подлинность файла проверена. Файл сохранён.")
		}
	}
	return err
}

func (c *console) remove() error {
	path, err := c.virtualPath()
	if err != nil {
		return err
	}
	answer, err := c.read("Удалить файл? [д/Н]: ")
	if err != nil {
		return err
	}
	if !strings.EqualFold(strings.TrimSpace(answer), "д") {
		return nil
	}
	if err := c.perform(func(ctx context.Context) error { return c.api.Delete(ctx, c.token, path) }); err != nil {
		return err
	}
	fmt.Fprintln(c.term, "Файл удалён.")
	return nil
}

func describeError(err error, signedIn bool) string {
	var server *HTTPError
	var network *url.Error
	var timeout net.Error
	switch {
	case errors.Is(err, context.Canceled):
		return "Операция отменена."
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &timeout) && timeout.Timeout():
		return "Сервер не ответил вовремя. Попробуйте ещё раз."
	case errors.Is(err, cryptostorage.ErrAuthentication):
		return "Не удалось проверить подлинность файла. Проверьте ключ и алгоритм; файл мог быть повреждён."
	case errors.As(err, &server) && server.StatusCode == http.StatusUnauthorized:
		if signedIn {
			return "Сеанс недействителен или истёк. Войдите снова."
		}
		return "Не удалось войти. Проверьте логин и пароль."
	case server != nil && server.StatusCode >= 300 && server.StatusCode < 400:
		return "Сервер перенаправляет запрос. Проверьте адрес в параметре -url."
	case server != nil && !signedIn:
		switch server.StatusCode {
		case http.StatusBadRequest, http.StatusRequestEntityTooLarge:
			return "Сервер отклонил запрос. Проверьте длину логина и пароля; в логине не должно быть пробелов."
		case http.StatusConflict:
			return "Такой логин уже занят. Выберите другой или войдите."
		default:
			return fmt.Sprintf("Не удалось выполнить запрос (HTTP %d).", server.StatusCode)
		}
	case errors.As(err, &network):
		return "Не удалось связаться с сервером. Проверьте сеть и адрес в параметре -url."
	default:
		return "Ошибка: " + safeLine(err.Error())
	}
}

func safeLine(s string) string {
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || r == '\u2028' || r == '\u2029' {
			return ' '
		}
		return r
	}, s)
}
