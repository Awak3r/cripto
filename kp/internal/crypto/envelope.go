package crypto

import (
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"

	"coursework/crypto/internal/protocol"
	"coursework/crypto/magenta"
	"coursework/crypto/rc6"
)

type Algorithm string
type Mode byte

const (
	MAGENTA Algorithm = "MAGENTA"
	RC6     Algorithm = "RC6"
	CTR     Mode      = protocol.EnvelopeCTR
	CBC     Mode      = protocol.EnvelopeCBC
)

const (
	magic           = "CSTO"
	magentaID       = 1
	rc6ID           = 2
	versionOffset   = len(magic)
	algorithmOffset = versionOffset + 1
	saltOffset      = algorithmOffset + 1
	counterOffset   = saltOffset + 32
	headerSize      = counterOffset + 16
	tagSize         = sha256.Size
)

var ErrAuthentication = errors.New("не удалось проверить подлинность контейнера")

func ParseKey(value string) ([]byte, error) {
	if len(value)%2 != 0 || !validKeySize(hex.DecodedLen(len(value))) {
		return nil, errors.New("шестнадцатеричный ключ должен содержать 32, 48 или 64 символа")
	}
	key, err := hex.DecodeString(value)
	if err != nil {
		return nil, errors.New("ключ должен содержать только шестнадцатеричные цифры (0–9, A–F)")
	}
	return key, nil
}

func Encrypt(dst io.Writer, src io.Reader, algorithm Algorithm, mode Mode, key []byte) error {
	id, newBlock, err := cipherParameters(algorithm, key)
	if err != nil {
		return err
	}

	var header [headerSize]byte
	copy(header[:], magic)
	if mode != CTR && mode != CBC {
		return errors.New("неподдерживаемый режим шифрования")
	}
	header[versionOffset] = byte(mode)
	header[algorithmOffset] = id
	rand.Read(header[saltOffset:])

	encryptionKey, macKey, err := deriveKeys(algorithm, mode, key, header[saltOffset:counterOffset])
	if err != nil {
		return err
	}
	block, err := newBlock(encryptionKey)
	if err != nil {
		return fmt.Errorf("не удалось создать шифр %s: %w", algorithm, err)
	}
	mac := hmac.New(sha256.New, macKey)
	authenticatedDst := io.MultiWriter(dst, mac)
	if _, err := authenticatedDst.Write(header[:]); err != nil {
		return fmt.Errorf("не удалось записать заголовок контейнера: %w", err)
	}

	limited := &io.LimitedReader{R: src, N: protocol.MaxFileSize}
	iv := header[counterOffset:]
	if mode == CBC {
		err = encryptCBC(authenticatedDst, limited, cipher.NewCBCEncrypter(block, iv))
	} else {
		_, err = io.Copy(authenticatedDst, &cipher.StreamReader{S: cipher.NewCTR(block, iv), R: limited})
	}
	if err != nil {
		return fmt.Errorf("не удалось зашифровать файл: %w", err)
	}
	if limited.N == 0 {
		var extra [1]byte
		switch _, err := io.ReadFull(src, extra[:]); {
		case err == nil:
			return fileSizeError()
		case err != io.EOF:
			return fmt.Errorf("не удалось проверить размер исходного файла: %w", err)
		}
	}
	tag := mac.Sum(nil)
	n, err := dst.Write(tag)
	if err == nil && n != len(tag) {
		err = io.ErrShortWrite
	}
	if err != nil {
		return fmt.Errorf("не удалось записать код аутентификации контейнера: %w", err)
	}
	return nil
}

func Decrypt(dst io.Writer, src io.ReadSeeker, algorithm Algorithm, key []byte) error {
	id, newBlock, err := cipherParameters(algorithm, key)
	if err != nil {
		return err
	}

	start, err := src.Seek(0, io.SeekCurrent)
	if err != nil {
		return fmt.Errorf("не удалось определить начало контейнера: %w", err)
	}
	end, err := src.Seek(0, io.SeekEnd)
	if err != nil {
		return fmt.Errorf("не удалось определить размер контейнера: %w", err)
	}
	if end-start < int64(headerSize+tagSize) {
		return fmt.Errorf("%w: контейнер обрезан", ErrAuthentication)
	}
	ciphertextSize := end - start - int64(headerSize+tagSize)
	if end-start > protocol.MaxEnvelopeSize {
		return fileSizeError()
	}
	if _, err := src.Seek(start, io.SeekStart); err != nil {
		return fmt.Errorf("не удалось перейти к началу контейнера: %w", err)
	}

	var header [headerSize]byte
	if _, err := io.ReadFull(src, header[:]); err != nil {
		return fmt.Errorf("не удалось прочитать заголовок контейнера: %w", err)
	}
	if string(header[:versionOffset]) != magic {
		return fmt.Errorf("%w: неверная сигнатура CSTO", ErrAuthentication)
	}
	mode := Mode(header[versionOffset])
	if mode != CTR && mode != CBC {
		return fmt.Errorf("%w: версия контейнера %d не поддерживается", ErrAuthentication, header[versionOffset])
	}
	if mode == CTR && ciphertextSize > protocol.MaxFileSize {
		return fileSizeError()
	}
	if mode == CBC && (ciphertextSize == 0 || ciphertextSize%protocol.EnvelopeBlockSize != 0) {
		return fmt.Errorf("%w: некорректная длина CBC", ErrAuthentication)
	}
	switch header[algorithmOffset] {
	case magentaID, rc6ID:
		if header[algorithmOffset] != id {
			return fmt.Errorf("%w: алгоритм контейнера не совпадает с выбранным (%s)", ErrAuthentication, algorithm)
		}
	default:
		return fmt.Errorf("%w: неизвестный код алгоритма %d", ErrAuthentication, header[algorithmOffset])
	}

	encryptionKey, macKey, err := deriveKeys(algorithm, mode, key, header[saltOffset:counterOffset])
	if err != nil {
		return err
	}
	mac := hmac.New(sha256.New, macKey)
	mac.Write(header[:])
	if _, err := io.CopyN(mac, src, ciphertextSize); err != nil {
		return fmt.Errorf("не удалось прочитать шифротекст для проверки: %w", err)
	}
	var tag [tagSize]byte
	if _, err := io.ReadFull(src, tag[:]); err != nil {
		return fmt.Errorf("не удалось прочитать код аутентификации контейнера: %w", err)
	}
	if !hmac.Equal(tag[:], mac.Sum(nil)) {
		return fmt.Errorf("%w: неверный ключ или данные повреждены", ErrAuthentication)
	}

	block, err := newBlock(encryptionKey)
	if err != nil {
		return fmt.Errorf("не удалось создать шифр %s: %w", algorithm, err)
	}
	if _, err := src.Seek(start+int64(headerSize), io.SeekStart); err != nil {
		return fmt.Errorf("не удалось вернуться к началу шифротекста: %w", err)
	}
	iv := header[counterOffset:]
	if mode == CBC {
		err = decryptCBC(dst, src, ciphertextSize, cipher.NewCBCDecrypter(block, iv))
	} else {
		_, err = io.CopyN(dst, &cipher.StreamReader{S: cipher.NewCTR(block, iv), R: src}, ciphertextSize)
	}
	if err != nil {
		return fmt.Errorf("не удалось расшифровать файл: %w", err)
	}
	return nil
}

func validKeySize(size int) bool {
	return size == 16 || size == 24 || size == 32
}

func cipherParameters(algorithm Algorithm, key []byte) (byte, func([]byte) (cipher.Block, error), error) {
	if !validKeySize(len(key)) {
		return 0, nil, errors.New("длина ключа должна составлять 16, 24 или 32 байта")
	}
	switch algorithm {
	case MAGENTA:
		return magentaID, magenta.NewCipher, nil
	case RC6:
		return rc6ID, rc6.NewCipher, nil
	default:
		return 0, nil, fmt.Errorf("неподдерживаемый алгоритм %q: выберите MAGENTA или RC6", algorithm)
	}
}

func deriveKeys(algorithm Algorithm, mode Mode, key, salt []byte) ([]byte, []byte, error) {
	context := fmt.Sprintf("CryptoStorage/v%d/%s", mode, algorithm)
	encryptionKey, err := hkdf.Key(sha256.New, key, salt, context+"/encryption", len(key))
	if err != nil {
		return nil, nil, fmt.Errorf("не удалось вывести ключ шифрования: %w", err)
	}
	macKey, err := hkdf.Key(sha256.New, key, salt, context+"/authentication", sha256.Size)
	if err != nil {
		return nil, nil, fmt.Errorf("не удалось вывести ключ аутентификации: %w", err)
	}
	return encryptionKey, macKey, nil
}

func fileSizeError() error {
	return fmt.Errorf("размер файла превышает допустимый предел (%d байт)", protocol.MaxFileSize)
}
