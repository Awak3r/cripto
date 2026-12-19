package rijndael

import (
	"lab3/internal/gf"
	"lab3/internal/interfaces"
)

func addRoundKey(s, key []byte) {
	field := gf.Service{}
	for i := range s {
		s[i] = field.Add(s[i], key[i])
	}
}

func (c *Cipher) subShift(s []byte, inverse bool) {
	shifts := [4]int{0, 1, 2, 3}
	if c.size == 32 {
		shifts = [4]int{0, 1, 3, 4}
	}
	box := &c.box
	if inverse {
		box = &c.inverse
	}
	var tmp [32]byte
	for row, shift := range shifts {
		if inverse {
			shift = c.size/4 - shift
		}
		src := row + 4*shift
		for dst := row; dst < c.size; dst += 4 {
			if src >= c.size {
				src -= c.size
			}
			tmp[dst] = box[s[src]]
			src += 4
		}
	}
	copy(s, tmp[:c.size])
}

func (c *Cipher) mixColumns(s []byte, inverse bool) {
	m := &c.mul
	for i := 0; i < len(s); i += 4 {
		a, b, d, e := s[i], s[i+1], s[i+2], s[i+3]
		if inverse {
			s[i] = m[14][a] ^ m[11][b] ^ m[13][d] ^ m[9][e]
			s[i+1] = m[9][a] ^ m[14][b] ^ m[11][d] ^ m[13][e]
			s[i+2] = m[13][a] ^ m[9][b] ^ m[14][d] ^ m[11][e]
			s[i+3] = m[11][a] ^ m[13][b] ^ m[9][d] ^ m[14][e]
		} else {
			s[i] = m[2][a] ^ m[3][b] ^ d ^ e
			s[i+1] = a ^ m[2][b] ^ m[3][d] ^ e
			s[i+2] = a ^ b ^ m[2][d] ^ m[3][e]
			s[i+3] = m[3][a] ^ b ^ d ^ m[2][e]
		}
	}
}

func (c *Cipher) Transform(block interfaces.Block, key []byte) interfaces.Block {
	c.forward.Do(c.initBox)
	c.subShift(block, false)
	c.mixColumns(block, false)
	addRoundKey(block, key)
	return block
}
