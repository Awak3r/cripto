package server

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"coursework/crypto/internal/protocol"

	"golang.org/x/crypto/bcrypt"
	_ "modernc.org/sqlite"
)

const schema = `
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY,
    login TEXT COLLATE BINARY NOT NULL UNIQUE,
    password_hash BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    token_digest BLOB NOT NULL PRIMARY KEY CHECK (length(token_digest) = 32),
    user_id INTEGER NOT NULL REFERENCES users(id),
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
CREATE TABLE IF NOT EXISTS files (
    user_id INTEGER NOT NULL REFERENCES users(id),
    path TEXT COLLATE BINARY NOT NULL,
    size INTEGER NOT NULL,
    blob TEXT NOT NULL UNIQUE,
    PRIMARY KEY (user_id, path)
);`

type Server struct {
	db        *sql.DB
	blobDir   string
	dummyHash []byte
	now       func() time.Time

	filesMu sync.Mutex
}

var _ http.Handler = (*Server)(nil)

func Open(dataDir string) (*Server, error) {
	if dataDir == "" {
		return nil, fmt.Errorf("empty data directory")
	}
	dataDir, err := filepath.Abs(dataDir)
	if err != nil {
		return nil, fmt.Errorf("resolve data directory: %w", err)
	}
	blobDir := filepath.Join(dataDir, "blobs")
	if err := os.MkdirAll(blobDir, 0o700); err != nil {
		return nil, fmt.Errorf("create blob directory: %w", err)
	}
	dbPath := filepath.Join(dataDir, "storage.sqlite")

	f, err := os.OpenFile(dbPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("prepare database file: %w", err)
	}
	if err := f.Close(); err != nil {
		return nil, fmt.Errorf("close database file: %w", err)
	}
	uriPath := filepath.ToSlash(dbPath)
	if !strings.HasPrefix(uriPath, "/") {
		uriPath = "/" + uriPath
	}
	dsn := url.URL{Scheme: "file", Path: uriPath, RawQuery: "mode=rw&_fk=on&_timeout=5000"}
	db, err := sql.Open("sqlite", dsn.String())
	if err != nil {
		return nil, fmt.Errorf("open SQLite: %w", err)
	}
	db.SetMaxOpenConns(1)
	s := &Server{db: db, blobDir: blobDir, now: time.Now}
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize SQLite: %w", err)
	}
	if err := s.cleanOrphanBlobs(); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("scan blob storage: %w", err)
	}
	s.dummyHash, err = bcrypt.GenerateFromPassword([]byte("unused dummy password"), bcrypt.DefaultCost)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("initialize bcrypt: %w", err)
	}
	return s, nil
}

func (s *Server) Close() error { return s.db.Close() }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	switch r.URL.Path {
	case protocol.HealthPath:
		if requireMethod(w, r, http.MethodGet) {
			if err := s.db.PingContext(r.Context()); err != nil {
				slog.Error("SQLite health check failed", "error", err)
				writeError(w, http.StatusServiceUnavailable, "Хранилище временно недоступно")
				return
			}
			w.WriteHeader(http.StatusOK)
		}
	case protocol.RegisterPath:
		if requireMethod(w, r, http.MethodPost) {
			s.register(w, r)
		}
	case protocol.LoginPath:
		if requireMethod(w, r, http.MethodPost) {
			s.login(w, r)
		}
	case protocol.FilesPath:
		if requireMethod(w, r, http.MethodGet) {
			if userID, ok := s.authenticate(w, r); ok {
				s.listFiles(w, r, userID)
			}
		}
	case protocol.FilePath:
		if requireMethod(w, r, http.MethodGet, http.MethodPut, http.MethodDelete) {
			if userID, ok := s.authenticate(w, r); ok {
				s.serveFile(w, r, userID)
			}
		}
	default:
		writeError(w, http.StatusNotFound, "Адрес не найден")
	}
}

func requireMethod(w http.ResponseWriter, r *http.Request, methods ...string) bool {
	for _, method := range methods {
		if r.Method == method {
			return true
		}
	}
	w.Header().Set("Allow", strings.Join(methods, ", "))
	writeError(w, http.StatusMethodNotAllowed, "Метод запроса не поддерживается")
	return false
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	if err := json.NewEncoder(w).Encode(value); err != nil {
		slog.Error("write JSON response", "error", err)
	}
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, protocol.Error{Error: message})
}

func internalError(w http.ResponseWriter, operation string, err error) {
	slog.Error(operation, "error", err)
	writeError(w, http.StatusInternalServerError, "Внутренняя ошибка хранилища")
}
