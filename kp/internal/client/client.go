package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	cryptostorage "coursework/crypto/internal/crypto"
	"coursework/crypto/internal/protocol"
)

const (
	maxEnvelopeSize = protocol.MaxEnvelopeSize
	maxJSONSize     = 8 << 20
	maxErrorSize    = 64 << 10
)

var errDestinationExists = errors.New("файл уже существует; укажите другой путь для сохранения")

type Client struct {
	baseURL *url.URL
	http    *http.Client
}

type HTTPError struct {
	StatusCode int
	Message    string
}

func (e *HTTPError) Error() string {
	if e.Message != "" {
		return fmt.Sprintf("сервер вернул HTTP %d: %s", e.StatusCode, e.Message)
	}
	return fmt.Sprintf("сервер вернул HTTP %d", e.StatusCode)
}

func New(baseURL string, httpClient *http.Client) (*Client, error) {
	base, err := url.Parse(baseURL)
	if err != nil || (base.Scheme != "http" && base.Scheme != "https") || base.Hostname() == "" ||
		base.User != nil || base.ForceQuery || base.RawQuery != "" || base.Fragment != "" {
		return nil, errors.New("укажите URL сервера (http:// или https://) без учётных данных, запроса или фрагмента")
	}
	configured := http.Client{Timeout: 2 * time.Minute}
	if httpClient != nil {
		configured = *httpClient
	}
	configured.CheckRedirect = func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	}
	return &Client{baseURL: base, http: &configured}, nil
}

func (c *Client) Register(ctx context.Context, login, password string) error {
	return c.credentials(ctx, protocol.RegisterPath, login, password, http.StatusCreated, nil)
}

func (c *Client) Login(ctx context.Context, login, password string) (protocol.Session, error) {
	var session protocol.Session
	if err := c.credentials(ctx, protocol.LoginPath, login, password, http.StatusOK, &session); err != nil {
		return protocol.Session{}, err
	}
	if session.Token == "" {
		return protocol.Session{}, errors.New("сервер не вернул токен сеанса")
	}
	return session, nil
}

func (c *Client) credentials(ctx context.Context, endpoint, login, password string, status int, dst any) error {
	body, err := json.Marshal(protocol.Credentials{Login: login, Password: password})
	if err != nil {
		return err
	}

	payload := &credentialBody{reader: bytes.NewReader(body), data: body}
	req, err := c.request(ctx, http.MethodPost, endpoint, "", "", payload)
	if err != nil {
		_ = payload.Close()
		return err
	}
	req.ContentLength = int64(len(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.do(req, status)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if dst != nil {
		return readJSON(resp.Body, maxJSONSize, dst)
	}
	return nil
}

type credentialBody struct {
	mu     sync.Mutex
	reader *bytes.Reader
	data   []byte
}

func (b *credentialBody) Read(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.reader == nil {
		return 0, io.ErrClosedPipe
	}
	return b.reader.Read(p)
}

func (b *credentialBody) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	clear(b.data)
	b.reader, b.data = nil, nil
	return nil
}

func (c *Client) List(ctx context.Context, token string) ([]protocol.File, error) {
	req, err := c.request(ctx, http.MethodGet, protocol.FilesPath, "", token, nil)
	if err != nil {
		return nil, err
	}
	resp, err := c.do(req, http.StatusOK)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var files []protocol.File
	if err := readJSON(resp.Body, maxJSONSize, &files); err != nil {
		return nil, err
	}
	return files, nil
}

func (c *Client) Upload(ctx context.Context, token, localPath, virtualPath string, algorithm cryptostorage.Algorithm, mode cryptostorage.Mode, key []byte) error {
	req, err := c.request(ctx, http.MethodPut, protocol.FilePath, virtualPath, token, nil)
	if err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	info, err := os.Stat(localPath)
	if err != nil {
		return err
	}
	if err := validateSource(info); err != nil {
		return err
	}
	source, err := os.Open(localPath)
	if err != nil {
		return err
	}
	defer source.Close()
	info, err = source.Stat()
	if err != nil {
		return err
	}
	if err := validateSource(info); err != nil {
		return err
	}
	size := info.Size()

	sealed, err := os.CreateTemp("", "cryptostorage-upload-*")
	if err != nil {
		return err
	}
	defer os.Remove(sealed.Name())
	defer sealed.Close()

	input := &io.LimitedReader{R: contextReader{ctx, source}, N: size + 1}
	if err := cryptostorage.Encrypt(sealed, input, algorithm, mode, key); err != nil {
		return fmt.Errorf("не удалось зашифровать файл: %w", err)
	}
	if input.N != 1 {
		return errors.New("размер исходного файла изменился во время чтения")
	}
	sealedInfo, err := sealed.Stat()
	if err != nil {
		return err
	}
	length := sealedInfo.Size()
	req.Body = io.NopCloser(io.NewSectionReader(sealed, 0, length))
	req.ContentLength = length
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set(protocol.OriginalSizeHeader, strconv.FormatInt(size, 10))
	resp, err := c.do(req, http.StatusCreated)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func validateSource(info os.FileInfo) error {
	if !info.Mode().IsRegular() {
		return errors.New("для загрузки выберите обычный файл")
	}
	if info.Size() > protocol.MaxFileSize {
		return fmt.Errorf("размер файла превышает %d МиБ", protocol.MaxFileSize>>20)
	}
	return nil
}

func (c *Client) Download(ctx context.Context, token, virtualPath, localPath string, algorithm cryptostorage.Algorithm, key []byte) error {
	dir, name := filepath.Split(localPath)
	if name == "" || name == "." || name == ".." {
		return errors.New("укажите путь для сохранения файла")
	}
	if _, err := os.Lstat(localPath); err == nil {
		return errDestinationExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if dir == filepath.VolumeName(dir) {
		dir += "."
	}
	req, err := c.request(ctx, http.MethodGet, protocol.FilePath, virtualPath, token, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req, http.StatusOK)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.ContentLength > maxEnvelopeSize {
		return errors.New("зашифрованный файл превышает допустимый размер")
	}

	sealed, err := os.CreateTemp("", "cryptostorage-download-*")
	if err != nil {
		return err
	}
	defer os.Remove(sealed.Name())
	defer sealed.Close()
	limit := &io.LimitedReader{R: contextReader{ctx, resp.Body}, N: maxEnvelopeSize + 1}
	if _, err := io.Copy(sealed, limit); err != nil {
		return fmt.Errorf("не удалось получить зашифрованный файл: %w", err)
	}
	if limit.N == 0 {
		return errors.New("зашифрованный файл превышает допустимый размер")
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if _, err := sealed.Seek(0, io.SeekStart); err != nil {
		return err
	}

	plain, err := os.CreateTemp(dir, ".cryptostorage-*")
	if err != nil {
		return err
	}
	defer os.Remove(plain.Name())
	defer plain.Close()
	input := struct {
		io.Reader
		io.Seeker
	}{contextReader{ctx, sealed}, sealed}
	if err := cryptostorage.Decrypt(plain, input, algorithm, key); err != nil {
		return fmt.Errorf("не удалось расшифровать файл: %w", err)
	}
	if err := plain.Close(); err != nil {
		return err
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	if err := os.Link(plain.Name(), localPath); err != nil {
		if errors.Is(err, os.ErrExist) {
			return errDestinationExists
		}
		return fmt.Errorf("не удалось сохранить новый файл: %w", err)
	}
	return nil
}

func (c *Client) Delete(ctx context.Context, token, virtualPath string) error {
	req, err := c.request(ctx, http.MethodDelete, protocol.FilePath, virtualPath, token, nil)
	if err != nil {
		return err
	}
	resp, err := c.do(req, http.StatusNoContent)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	return nil
}

func (c *Client) request(ctx context.Context, method, endpoint, virtualPath, token string, body io.Reader) (*http.Request, error) {
	u := c.baseURL.JoinPath(endpoint)
	if endpoint == protocol.FilePath {
		if err := protocol.ValidateVirtualPath(virtualPath); err != nil {
			return nil, err
		}
		u.RawQuery = url.Values{protocol.PathQuery: {virtualPath}}.Encode()
	}
	if (endpoint == protocol.FilePath || endpoint == protocol.FilesPath) && token == "" {
		return nil, errors.New("сначала войдите в аккаунт")
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), body)
	if err != nil {
		return nil, err
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	return req, nil
}

func (c *Client) do(req *http.Request, status int) (*http.Response, error) {
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != status {
		defer resp.Body.Close()
		var wire protocol.Error
		if err := readJSON(resp.Body, maxErrorSize, &wire); err != nil {
			wire.Error = ""
		}
		return nil, &HTTPError{StatusCode: resp.StatusCode, Message: wire.Error}
	}
	return resp, nil
}

func readJSON(body io.Reader, maxBytes int64, dst any) error {
	data, err := io.ReadAll(io.LimitReader(body, maxBytes+1))
	if err != nil {
		return fmt.Errorf("не удалось прочитать ответ сервера: %w", err)
	}
	if int64(len(data)) > maxBytes {
		return errors.New("ответ сервера превышает допустимый размер")
	}
	if err := json.Unmarshal(data, dst); err != nil {
		return errors.New("сервер вернул некорректный JSON")
	}
	return nil
}

type contextReader struct {
	ctx context.Context
	io.Reader
}

func (r contextReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.Reader.Read(p)
}
