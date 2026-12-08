package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"coursework/crypto/internal/protocol"
)

const (
	blobPrefix        = "blob-"
	maxCiphertext     = protocol.MaxEnvelopeSize
	fileNotFound      = "Файл не найден"
	fileTooLarge      = "Размер файла превышает допустимые 64 МиБ"
	wrongCipherLength = "Длина шифротекста не соответствует исходному размеру файла"
)

func (s *Server) listFiles(w http.ResponseWriter, r *http.Request, userID int64) {
	rows, err := s.db.QueryContext(r.Context(), `SELECT path, size FROM files WHERE user_id = ? ORDER BY path`, userID)
	if err != nil {
		internalError(w, "list files", err)
		return
	}
	defer rows.Close()
	files := make([]protocol.File, 0)
	for rows.Next() {
		var f protocol.File
		if err := rows.Scan(&f.Path, &f.Size); err != nil {
			internalError(w, "read file metadata", err)
			return
		}
		files = append(files, f)
	}
	if err := rows.Err(); err != nil {
		internalError(w, "list files", err)
		return
	}
	writeJSON(w, http.StatusOK, files)
}

func (s *Server) serveFile(w http.ResponseWriter, r *http.Request, userID int64) {
	query, err := url.ParseQuery(r.URL.RawQuery)
	paths := query[protocol.PathQuery]
	if err != nil || len(paths) != 1 {
		writeError(w, http.StatusBadRequest, "Укажите один виртуальный путь файла в параметре path")
		return
	}
	path := paths[0]
	if err := protocol.ValidateVirtualPath(path); err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	switch r.Method {
	case http.MethodPut:
		s.upload(w, r, userID, path)
	case http.MethodGet:
		s.download(w, r, userID, path)
	case http.MethodDelete:
		s.deleteFile(w, r, userID, path)
	}
}

func (s *Server) upload(w http.ResponseWriter, r *http.Request, userID int64, path string) {
	size, status := originalSize(r)
	switch status {
	case http.StatusBadRequest:
		writeError(w, status, "Заголовок X-Original-Size должен содержать исходный размер файла в байтах")
		return
	case http.StatusRequestEntityTooLarge:
		writeError(w, status, fileTooLarge)
		return
	}
	maxLength := protocol.EnvelopeSize(size, protocol.EnvelopeCBC)
	if r.ContentLength > maxCiphertext {
		writeError(w, http.StatusRequestEntityTooLarge, fileTooLarge)
		return
	}
	if r.ContentLength > 0 && r.ContentLength != maxLength && r.ContentLength != protocol.EnvelopeSize(size, protocol.EnvelopeCTR) {
		writeError(w, http.StatusBadRequest, wrongCipherLength)
		return
	}

	staged, err := os.CreateTemp(s.blobDir, blobPrefix)
	if err != nil {
		internalError(w, "stage ciphertext", err)
		return
	}
	keep := false
	defer func() {
		_ = staged.Close()
		if !keep {
			removeBlob(staged.Name())
		}
	}()

	ctx := r.Context()
	body := &uploadBody{ctx: ctx, reader: http.MaxBytesReader(w, r.Body, maxCiphertext)}

	n, err := io.Copy(staged, io.LimitReader(body, maxLength+1))
	var tooLarge *http.MaxBytesError
	switch {
	case errors.As(body.err, &tooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, fileTooLarge)
		return
	case ctx.Err() != nil || body.err != nil:
		writeError(w, http.StatusBadRequest, "Не удалось полностью получить шифротекст")
		return
	case err != nil:
		internalError(w, "write staged ciphertext", err)
		return
	case !validEnvelopeSize(staged, size, n):
		writeError(w, http.StatusBadRequest, wrongCipherLength)
		return
	}
	if err := staged.Sync(); err != nil {
		internalError(w, "sync staged ciphertext", err)
		return
	}
	if err := staged.Close(); err != nil {
		internalError(w, "close staged ciphertext", err)
		return
	}

	s.filesMu.Lock()
	defer s.filesMu.Unlock()
	conn, err := s.db.Conn(ctx)
	if err != nil {
		if ctx.Err() != nil {
			writeError(w, http.StatusBadRequest, "Загрузка прервана")
		} else {
			internalError(w, "reserve connection for upload", err)
		}
		return
	}
	defer conn.Close()
	if ctx.Err() != nil {
		writeError(w, http.StatusBadRequest, "Загрузка прервана")
		return
	}

	res, err := conn.ExecContext(context.WithoutCancel(ctx), `INSERT INTO files (user_id, path, size, blob) VALUES (?, ?, ?, ?) ON CONFLICT(user_id, path) DO NOTHING`, userID, path, size, filepath.Base(staged.Name()))
	keep = true
	if err != nil {
		internalError(w, "publish ciphertext", err)
		return
	}
	count, err := res.RowsAffected()
	if err != nil {
		internalError(w, "check upload result", err)
		return
	}
	if count == 0 {
		keep = false
		writeError(w, http.StatusConflict, "Файл с таким путём уже существует")
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func validEnvelopeSize(f *os.File, original, total int64) bool {
	var prefix [5]byte
	if _, err := f.ReadAt(prefix[:], 0); err != nil || string(prefix[:4]) != "CSTO" {
		return false
	}
	version := prefix[4]
	return (version == protocol.EnvelopeCTR || version == protocol.EnvelopeCBC) && total == protocol.EnvelopeSize(original, version)
}

func originalSize(r *http.Request) (int64, int) {
	values := r.Header.Values(protocol.OriginalSizeHeader)
	if len(values) != 1 || !decimal(values[0]) {
		return 0, http.StatusBadRequest
	}
	n, err := strconv.ParseUint(values[0], 10, 64)
	if errors.Is(err, strconv.ErrRange) || n > protocol.MaxFileSize {
		return 0, http.StatusRequestEntityTooLarge
	}
	if err != nil {
		return 0, http.StatusBadRequest
	}
	return int64(n), 0
}

type uploadBody struct {
	ctx    context.Context
	reader io.Reader
	err    error
}

func (b *uploadBody) Read(p []byte) (int, error) {
	if err := b.ctx.Err(); err != nil {
		b.err = err
		return 0, err
	}
	n, err := b.reader.Read(p)
	if err != nil && err != io.EOF {
		b.err = err
	}
	return n, err
}

func (s *Server) download(w http.ResponseWriter, r *http.Request, userID int64, path string) {
	f, size, err := s.openFile(r.Context(), userID, path)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, fileNotFound)
		return
	}
	if err != nil {
		internalError(w, "open ciphertext", err)
		return
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		internalError(w, "stat ciphertext", err)
		return
	}
	if !info.Mode().IsRegular() || !validEnvelopeSize(f, size, info.Size()) {
		internalError(w, "check ciphertext", fmt.Errorf("invalid blob size or type: %s", info.Name()))
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	w.WriteHeader(http.StatusOK)
	if _, err := io.CopyN(w, f, info.Size()); err != nil {
		slog.Error("stream ciphertext", "error", err)
	}
}

func (s *Server) openFile(ctx context.Context, userID int64, path string) (*os.File, int64, error) {
	s.filesMu.Lock()
	defer s.filesMu.Unlock()
	var blob string
	var size int64
	if err := s.db.QueryRowContext(ctx, `SELECT blob, size FROM files WHERE user_id = ? AND path = ?`, userID, path).Scan(&blob, &size); err != nil {
		return nil, 0, err
	}
	if !validBlobName(blob) {
		return nil, 0, fmt.Errorf("invalid blob name in metadata")
	}
	f, err := os.Open(filepath.Join(s.blobDir, blob))
	return f, size, err
}

func (s *Server) deleteFile(w http.ResponseWriter, r *http.Request, userID int64, path string) {
	s.filesMu.Lock()
	defer s.filesMu.Unlock()
	ctx := r.Context()
	var blob string
	err := s.db.QueryRowContext(ctx, `SELECT blob FROM files WHERE user_id = ? AND path = ?`, userID, path).Scan(&blob)
	if errors.Is(err, sql.ErrNoRows) {
		writeError(w, http.StatusNotFound, fileNotFound)
		return
	}
	if err != nil {
		internalError(w, "look up ciphertext for deletion", err)
		return
	}
	if !validBlobName(blob) {
		internalError(w, "look up ciphertext for deletion", fmt.Errorf("invalid blob name in metadata"))
		return
	}
	if ctx.Err() != nil {
		writeError(w, http.StatusBadRequest, "Удаление прервано")
		return
	}
	if _, err := s.db.ExecContext(context.WithoutCancel(ctx), `DELETE FROM files WHERE user_id = ? AND path = ?`, userID, path); err != nil {
		internalError(w, "delete file metadata", err)
		return
	}

	removeBlob(filepath.Join(s.blobDir, blob))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) cleanOrphanBlobs() error {
	rows, err := s.db.Query(`SELECT blob FROM files`)
	if err != nil {
		return err
	}
	defer rows.Close()
	referenced := make(map[string]bool)
	for rows.Next() {
		var blob string
		if err := rows.Scan(&blob); err != nil {
			return err
		}
		referenced[blob] = true
	}
	if err := rows.Err(); err != nil {
		return err
	}
	entries, err := os.ReadDir(s.blobDir)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.IsDir() && validBlobName(entry.Name()) && !referenced[entry.Name()] {
			removeBlob(filepath.Join(s.blobDir, entry.Name()))
		}
	}
	return nil
}

func removeBlob(path string) {
	if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
		slog.Error("remove unreferenced ciphertext; will retry on restart", "error", err)
	}
}

func validBlobName(name string) bool {
	suffix, ok := strings.CutPrefix(name, blobPrefix)
	return ok && decimal(suffix)
}

func decimal(value string) bool {
	if value == "" {
		return false
	}
	for i := range len(value) {
		if value[i] < '0' || value[i] > '9' {
			return false
		}
	}
	return true
}
