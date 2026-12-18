package xmine

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
)

// cfb8 implements AES-128-CFB8 (8-bit cipher feedback), the exact stream mode
// used by Minecraft Java Edition after Encryption Response. Go's stdlib
// cipher.NewCFBEncrypter/NewCFBDecrypter implements CFB-128 (full-block
// feedback) and is NOT wire-compatible with vanilla Minecraft clients.
type cfb8 struct {
	b       cipher.Block
	sr      [aes.BlockSize]byte
	out     [aes.BlockSize]byte
	decrypt bool
}

func newCFB8(key, iv []byte, decrypt bool) (cipher.Stream, error) {
	if len(key) != aes.BlockSize || len(iv) != aes.BlockSize {
		return nil, errors.New("xwall xmine: cfb8 requires 16-byte key and IV")
	}
	b, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	c := &cfb8{b: b, decrypt: decrypt}
	copy(c.sr[:], iv)
	return c, nil
}

func newCFB8Encrypter(key, iv []byte) (cipher.Stream, error) {
	return newCFB8(key, iv, false)
}

func newCFB8Decrypter(key, iv []byte) (cipher.Stream, error) {
	return newCFB8(key, iv, true)
}

func (c *cfb8) XORKeyStream(dst, src []byte) {
	if len(dst) < len(src) {
		panic("xwall xmine: cfb8 output smaller than input")
	}
	for i, s := range src {
		c.b.Encrypt(c.out[:], c.sr[:])
		d := s ^ c.out[0]
		copy(c.sr[:aes.BlockSize-1], c.sr[1:])
		if c.decrypt {
			c.sr[aes.BlockSize-1] = s
		} else {
			c.sr[aes.BlockSize-1] = d
		}
		dst[i] = d
	}
}
