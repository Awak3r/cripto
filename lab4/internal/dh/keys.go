package dh

import "lab3/rijndael"

func double(block []byte) {
	var carry byte
	for i := len(block) - 1; i >= 0; i-- {
		block[i], carry = block[i]<<1|carry, block[i]>>7
	}
	if carry != 0 {
		block[15] ^= 0x87
	}
}

func cmac(c *rijndael.Cipher, key, data []byte) []byte {
	c.SetKey(key)
	state := make([]byte, 16)
	subkey := c.Encrypt(state)
	double(subkey)
	for len(data) > 16 {
		for i := range state {
			state[i] ^= data[i]
		}
		state = c.Encrypt(state)
		data = data[16:]
	}
	if len(data) < 16 {
		state[len(data)] ^= 0x80
		double(subkey)
	}
	for i, b := range data {
		state[i] ^= b
	}
	for i := range state {
		state[i] ^= subkey[i]
	}
	return c.Encrypt(state)
}

func prf(key, label []byte) ([]byte, error) {
	c, err := rijndael.NewCipher(16, 0x1b)
	if err != nil {
		return nil, err
	}
	if len(key) != 16 {
		key = cmac(c, make([]byte, 16), key)
	}
	return cmac(c, key, label), nil
}

func SessionKeys(master []byte) (rijndaelKey, desKey []byte, err error) {
	rijndaelKey, err = prf(master, []byte("lab4/Rijndael-128"))
	if err != nil {
		return nil, nil, err
	}
	desKey, err = prf(master, []byte("lab4/DES"))
	if err != nil {
		return nil, nil, err
	}
	return rijndaelKey, desKey[:8], nil
}
