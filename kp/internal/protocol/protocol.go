package protocol

import (
	"errors"
	"path"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	RegisterPath = "/v1/register"
	LoginPath    = "/v1/login"
	FilesPath    = "/v1/files"
	FilePath     = "/v1/file"
	HealthPath   = "/healthz"

	PathQuery          = "path"
	OriginalSizeHeader = "X-Original-Size"
	MaxFileSize        = 64 << 20

	EnvelopeOverhead  = 86
	EnvelopeBlockSize = 16
	EnvelopeCTR       = 1
	EnvelopeCBC       = 2
	MaxEnvelopeSize   = MaxFileSize + EnvelopeOverhead + EnvelopeBlockSize
)

func EnvelopeSize(size int64, version byte) int64 {
	if version == EnvelopeCBC {
		return size + EnvelopeOverhead + EnvelopeBlockSize - size%EnvelopeBlockSize
	}
	return size + EnvelopeOverhead
}

type Credentials struct {
	Login    string `json:"login"`
	Password string `json:"password"`
}

type Session struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expires_at"`
}

type File struct {
	Path string `json:"path"`
	Size int64  `json:"size"`
}

type Error struct {
	Error string `json:"error"`
}

func ValidateVirtualPath(value string) error {
	if value == "/" || len(value) > 1024 || !strings.HasPrefix(value, "/") ||
		path.Clean(value) != value || strings.Contains(value, "\\") || !utf8.ValidString(value) ||
		strings.ContainsFunc(value, func(r rune) bool {
			return unicode.IsControl(r) || unicode.In(r, unicode.Cf, unicode.Zl, unicode.Zp)
		}) {
		return errors.New("укажите абсолютный виртуальный путь, например /docs/report.pdf, без . или ..")
	}
	return nil
}
