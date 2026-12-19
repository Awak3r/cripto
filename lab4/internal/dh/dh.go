package dh

import (
	"fmt"
	"io"
	"math/big"
	"os"
)

const group14Hex = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1" +
	"29024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
	"EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245" +
	"E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
	"EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D" +
	"C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
	"83655D23DCA3AD961C62F356208552BB9ED529077096966D" +
	"670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
	"E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9" +
	"DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
	"15728E5A8AACAA68FFFFFFFFFFFFFFFF"

const PublicSize = len(group14Hex) / 2

var prime, _ = new(big.Int).SetString(group14Hex, 16)

type Participant struct{ private *big.Int }

func New() (*Participant, error) {
	source, err := os.Open("/dev/urandom")
	if err != nil {
		return nil, err
	}
	defer source.Close()
	var buf [40]byte
	if _, err := io.ReadFull(source, buf[:]); err != nil {
		return nil, err
	}
	x := new(big.Int).SetBytes(buf[:])
	x.Add(x, big.NewInt(2))
	return &Participant{x}, nil
}

func power(base, exponent *big.Int) *big.Int {
	result := big.NewInt(1)
	for i := exponent.BitLen() - 1; i >= 0; i-- {
		result.Mul(result, result).Mod(result, prime)
		if exponent.Bit(i) == 1 {
			result.Mul(result, base).Mod(result, prime)
		}
	}
	return result
}

func (p *Participant) Public() []byte {
	return power(big.NewInt(2), p.private).FillBytes(make([]byte, PublicSize))
}

func (p *Participant) Key(peer []byte) ([]byte, error) {
	y := new(big.Int).SetBytes(peer)
	one := big.NewInt(1)
	q := new(big.Int).Rsh(prime, 1)
	if len(peer) != PublicSize || y.Cmp(one) <= 0 || y.Cmp(prime) >= 0 || power(y, q).Cmp(one) != 0 {
		return nil, fmt.Errorf("недопустимое открытое значение")
	}
	secret := power(y, p.private).FillBytes(make([]byte, PublicSize))
	return prf(secret, []byte("lab4/DH"))
}
