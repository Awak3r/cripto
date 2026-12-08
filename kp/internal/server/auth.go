package server

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"coursework/crypto/internal/protocol"

	"golang.org/x/crypto/bcrypt"
)

const (
	maxCredentialsBody = 8 << 10
	maxLoginBytes      = 64
	maxPasswordBytes   = 72
	tokenBytes         = 32
	sessionTTL         = 24 * time.Hour
)

func readCredentials(w http.ResponseWriter, r *http.Request) (*protocol.Credentials, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxCredentialsBody))
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		writeError(w, http.StatusRequestEntityTooLarge, "Запрос слишком большой")
		return nil, false
	}
	var credentials *protocol.Credentials
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err != nil || !utf8.Valid(body) || dec.Decode(&credentials) != nil || credentials == nil || dec.Decode(new(any)) != io.EOF {
		writeError(w, http.StatusBadRequest, "Ожидается JSON с полями login и password")
		return nil, false
	}
	return credentials, true
}

func validLogin(login string) bool {
	return len(login) > 0 && len(login) <= maxLoginBytes && !strings.ContainsFunc(login, func(r rune) bool {
		return unicode.IsSpace(r) || unicode.IsControl(r) || unicode.Is(unicode.Cf, r)
	})
}

func validPassword(password string) bool {
	return len(password) > 0 && len(password) <= maxPasswordBytes && !strings.ContainsRune(password, 0)
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	credentials, ok := readCredentials(w, r)
	if !ok {
		return
	}
	if !validLogin(credentials.Login) {
		writeError(w, http.StatusBadRequest, "Логин должен занимать от 1 до 64 байт и не содержать пробельных или управляющих символов")
		return
	}
	if !validPassword(credentials.Password) {
		writeError(w, http.StatusBadRequest, "Пароль должен занимать от 1 до 72 байт и не содержать нулевой символ")
		return
	}
	hash, err := bcrypt.GenerateFromPassword([]byte(credentials.Password), bcrypt.DefaultCost)
	if err != nil {
		internalError(w, "hash password", err)
		return
	}
	res, err := s.db.ExecContext(r.Context(), `INSERT INTO users (login, password_hash) VALUES (?, ?) ON CONFLICT(login) DO NOTHING`, credentials.Login, hash)
	if err != nil {
		internalError(w, "register user", err)
		return
	}
	count, err := res.RowsAffected()
	if err != nil {
		internalError(w, "check registration result", err)
		return
	}
	if count == 0 {
		writeError(w, http.StatusConflict, "Этот логин уже занят")
		return
	}
	w.WriteHeader(http.StatusCreated)
}

func (s *Server) login(w http.ResponseWriter, r *http.Request) {
	credentials, ok := readCredentials(w, r)
	if !ok {
		return
	}
	const invalid = "Неверный логин или пароль"
	if !validLogin(credentials.Login) || !validPassword(credentials.Password) {
		writeError(w, http.StatusUnauthorized, invalid)
		return
	}
	var userID int64
	var hash []byte
	err := s.db.QueryRowContext(r.Context(), `SELECT id, password_hash FROM users WHERE login = ?`, credentials.Login).Scan(&userID, &hash)
	missing := errors.Is(err, sql.ErrNoRows)
	if missing {

		hash = s.dummyHash
	} else if err != nil {
		internalError(w, "look up user", err)
		return
	}
	if err := bcrypt.CompareHashAndPassword(hash, []byte(credentials.Password)); err != nil && !errors.Is(err, bcrypt.ErrMismatchedHashAndPassword) {
		internalError(w, "verify password hash", err)
		return
	} else if missing || err != nil {
		writeError(w, http.StatusUnauthorized, invalid)
		return
	}

	var secret [tokenBytes]byte
	rand.Read(secret[:])
	token := base64.RawURLEncoding.EncodeToString(secret[:])
	digest := sha256.Sum256([]byte(token))
	now := s.now().UTC().Truncate(time.Second)
	expiresAt := now.Add(sessionTTL)
	if _, err := s.db.ExecContext(r.Context(), `DELETE FROM sessions WHERE expires_at <= ?`, now.Unix()); err != nil {
		internalError(w, "prune expired sessions", err)
		return
	}
	if _, err := s.db.ExecContext(r.Context(), `INSERT INTO sessions (token_digest, user_id, expires_at) VALUES (?, ?, ?)`, digest[:], userID, expiresAt.Unix()); err != nil {
		internalError(w, "create session", err)
		return
	}
	writeJSON(w, http.StatusOK, protocol.Session{Token: token, ExpiresAt: expiresAt})
}

func (s *Server) authenticate(w http.ResponseWriter, r *http.Request) (int64, bool) {
	const invalid = "Требуется действующий токен доступа. Войдите снова"
	headers := r.Header.Values("Authorization")
	if len(headers) == 1 {
		parts := strings.Fields(headers[0])
		if len(parts) == 2 && strings.EqualFold(parts[0], "Bearer") && len(parts[1]) == base64.RawURLEncoding.EncodedLen(tokenBytes) {
			digest := sha256.Sum256([]byte(parts[1]))
			var userID int64
			err := s.db.QueryRowContext(r.Context(), `SELECT user_id FROM sessions WHERE token_digest = ? AND expires_at > ?`, digest[:], s.now().Unix()).Scan(&userID)
			if err == nil {
				return userID, true
			}
			if !errors.Is(err, sql.ErrNoRows) {
				internalError(w, "look up session", err)
				return 0, false
			}
		}
	}
	w.Header().Set("WWW-Authenticate", "Bearer")
	writeError(w, http.StatusUnauthorized, invalid)
	return 0, false
}
