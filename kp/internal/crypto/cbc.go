package crypto

import (
	"crypto/cipher"
	"io"

	"coursework/crypto/internal/protocol"
)

const cbcChunk = 32 << 10

func encryptCBC(dst io.Writer, src io.Reader, mode cipher.BlockMode) error {
	buf := make([]byte, cbcChunk+mode.BlockSize())
	for {
		n, err := io.ReadFull(src, buf[:cbcChunk])
		last := err == io.EOF || err == io.ErrUnexpectedEOF
		if err != nil && !last {
			return err
		}
		if last {
			pad := mode.BlockSize() - n%mode.BlockSize()
			for i := range buf[n : n+pad] {
				buf[n+i] = byte(pad)
			}
			n += pad
		}
		mode.CryptBlocks(buf[:n], buf[:n])
		if err := writeChunk(dst, buf[:n]); err != nil || last {
			return err
		}
	}
}

func decryptCBC(dst io.Writer, src io.Reader, size int64, mode cipher.BlockMode) error {
	buf := make([]byte, cbcChunk)
	var written int64
	for size > 0 {
		n := int(min(size, cbcChunk))
		if _, err := io.ReadFull(src, buf[:n]); err != nil {
			return err
		}
		mode.CryptBlocks(buf[:n], buf[:n])
		size -= int64(n)
		if size == 0 {
			pad := int(buf[n-1])
			if pad < 1 || pad > mode.BlockSize() {
				return ErrAuthentication
			}
			for _, value := range buf[n-pad : n] {
				if value != byte(pad) {
					return ErrAuthentication
				}
			}
			n -= pad
		}
		written += int64(n)
		if written > protocol.MaxFileSize {
			return fileSizeError()
		}
		if err := writeChunk(dst, buf[:n]); err != nil {
			return err
		}
	}
	return nil
}

func writeChunk(dst io.Writer, data []byte) error {
	n, err := dst.Write(data)
	if err == nil && n != len(data) {
		return io.ErrShortWrite
	}
	return err
}
