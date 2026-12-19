package rijndael

import (
	"bytes"
	"fmt"
	"math/bits"
	"sync"

	"lab3/internal/gf"
	"lab3/internal/interfaces"
)

type Cipher struct {
	size              int
	mod               byte
	keys              [][]byte
	forward, backward sync.Once
	box, inverse      [256]byte
	mul               [15][256]byte
}

var _ interfaces.BlockCipher = (*Cipher)(nil)
var _ interfaces.KeyExpansion = (*Cipher)(nil)
var _ interfaces.RoundTransform = (*Cipher)(nil)

func validSize(n int) bool { return n == 16 || n == 24 || n == 32 }

func NewCipher(size int, mod byte) (*Cipher, error) {
	if !validSize(size) {
		return nil, fmt.Errorf("размер блока: %d байт, нужно 16, 24 или 32", size)
	}
	c := &Cipher{size: size, mod: mod}
	field := gf.Service{}
	for _, k := range []byte{2, 3, 9, 11, 13, 14} {
		for i := range 256 {
			product, err := field.Multiply(k, byte(i), mod)
			if err != nil {
				return nil, err
			}
			c.mul[k][i] = product
		}
	}
	return c, nil
}

func (c *Cipher) BlockSize() int    { return c.size }
func (c *Cipher) SetKey(key []byte) { c.keys = c.Expand(key) }

func (c *Cipher) reciprocal(x byte) byte {
	if x == 0 {
		return 0
	}
	y, err := (gf.Service{}).Inverse(x, c.mod)
	if err != nil {
		panic(err)
	}
	return y
}

func (c *Cipher) initBox() {
	for i := range c.box {
		x := c.reciprocal(byte(i))
		c.box[i] = x ^ bits.RotateLeft8(x, 1) ^ bits.RotateLeft8(x, 2) ^ bits.RotateLeft8(x, 3) ^ bits.RotateLeft8(x, 4) ^ 0x63
	}
}

func (c *Cipher) initInverse() {
	for i := range c.inverse {
		x := byte(i)
		c.inverse[i] = c.reciprocal(bits.RotateLeft8(x, 1) ^ bits.RotateLeft8(x, 3) ^ bits.RotateLeft8(x, 6) ^ 0x05)
	}
}

func (c *Cipher) Expand(key []byte) [][]byte {
	if !validSize(len(key)) {
		panic("Rijndael: ключ должен содержать 16, 24 или 32 байта")
	}
	c.forward.Do(c.initBox)
	rounds := 6 + max(c.size, len(key))/4
	schedule := make([]byte, (rounds+1)*c.size)
	copy(schedule, key)
	rcon := byte(1)
	for i := len(key); i < len(schedule); i += 4 {
		word := [4]byte(schedule[i-4 : i])
		switch {
		case i%len(key) == 0:
			word = [4]byte{c.box[word[1]] ^ rcon, c.box[word[2]], c.box[word[3]], c.box[word[0]]}
			rcon = c.mul[2][rcon]
		case len(key) == 32 && i%32 == 16:
			for j, b := range word {
				word[j] = c.box[b]
			}
		}
		for j, b := range word {
			schedule[i+j] = schedule[i+j-len(key)] ^ b
		}
	}
	keys := make([][]byte, rounds+1)
	for i := range keys {
		keys[i] = schedule[i*c.size : (i+1)*c.size : (i+1)*c.size]
	}
	return keys
}

func (c *Cipher) state(block interfaces.Block) interfaces.Block {
	if len(block) != c.size || len(c.keys) == 0 {
		panic("Rijndael: неверная длина блока или не задан ключ")
	}
	return bytes.Clone(block)
}

func (c *Cipher) Encrypt(block interfaces.Block) interfaces.Block {
	s := c.state(block)
	addRoundKey(s, c.keys[0])
	last := len(c.keys) - 1
	for i := 1; i < last; i++ {
		s = c.Transform(s, c.keys[i])
	}
	c.subShift(s, false)
	addRoundKey(s, c.keys[last])
	return s
}

func (c *Cipher) Decrypt(block interfaces.Block) interfaces.Block {
	s := c.state(block)
	c.backward.Do(c.initInverse)
	last := len(c.keys) - 1
	addRoundKey(s, c.keys[last])
	for i := last - 1; i > 0; i-- {
		c.subShift(s, true)
		addRoundKey(s, c.keys[i])
		c.mixColumns(s, true)
	}
	c.subShift(s, true)
	addRoundKey(s, c.keys[0])
	return s
}
