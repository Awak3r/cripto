package des

import "lab1/internal/des"

type Cipher = des.Cipher

func NewCipher() *Cipher { return des.NewCipher() }
