package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"math/big"
)

const lanRelayHKDFInfo = "LanDesk-LanRelay-v1"

var (
	x25519P         *big.Int
	x25519PMinus2   *big.Int
	x25519A24       = big.NewInt(121665)
	x25519Basepoint = [32]byte{9}
)

func init() {
	one := big.NewInt(1)
	x25519P = new(big.Int).Lsh(one, 255)
	x25519P.Sub(x25519P, big.NewInt(19))
	x25519PMinus2 = new(big.Int).Sub(x25519P, big.NewInt(2))
}

func decodeLE25519(in []byte) *big.Int {
	var buf [32]byte
	copy(buf[:], in)
	// Reverse little-endian to big-endian for math/big
	for i := 0; i < 16; i++ {
		buf[i], buf[31-i] = buf[31-i], buf[i]
	}
	return new(big.Int).SetBytes(buf[:])
}

func encodeLE25519(v *big.Int) [32]byte {
	var out [32]byte
	m := new(big.Int).Mod(v, x25519P)
	be := m.Bytes()
	for i := 0; i < len(be) && i < 32; i++ {
		out[i] = be[len(be)-1-i]
	}
	return out
}

func feMod(x *big.Int) *big.Int {
	x.Mod(x, x25519P)
	if x.Sign() < 0 {
		x.Add(x, x25519P)
	}
	return x
}

func cswapBig(swap int, a, b *big.Int) {
	if swap == 1 {
		ta := new(big.Int).Set(a)
		a.Set(b)
		b.Set(ta)
	}
}

// X25519ScalarMult computes RFC 7748 X25519(scalar, uCoord) using math/big (Go 1.19 compatible).
func X25519ScalarMult(scalar, uCoord [32]byte) ([32]byte, error) {
	var kBytes [32]byte
	copy(kBytes[:], scalar[:])
	kBytes[0] &= 248
	kBytes[31] &= 127
	kBytes[31] |= 64

	var uBytes [32]byte
	copy(uBytes[:], uCoord[:])
	uBytes[31] &= 127

	k := decodeLE25519(kBytes[:])
	x1 := feMod(decodeLE25519(uBytes[:]))
	x2 := big.NewInt(1)
	z2 := big.NewInt(0)
	x3 := new(big.Int).Set(x1)
	z3 := big.NewInt(1)
	swap := 0

	a := new(big.Int)
	aa := new(big.Int)
	b := new(big.Int)
	bb := new(big.Int)
	e := new(big.Int)
	c := new(big.Int)
	d := new(big.Int)
	da := new(big.Int)
	cb := new(big.Int)
	tmp1 := new(big.Int)
	tmp2 := new(big.Int)

	for t := 254; t >= 0; t-- {
		kt := int(k.Bit(t))
		swap ^= kt
		cswapBig(swap, x2, x3)
		cswapBig(swap, z2, z3)
		swap = kt

		feMod(a.Add(x2, z2))
		feMod(aa.Mul(a, a))
		feMod(b.Sub(x2, z2))
		feMod(bb.Mul(b, b))
		feMod(e.Sub(aa, bb))
		feMod(c.Add(x3, z3))
		feMod(d.Sub(x3, z3))
		feMod(da.Mul(d, a))
		feMod(cb.Mul(c, b))

		tmp1.Add(da, cb)
		feMod(x3.Mul(tmp1, tmp1))

		tmp1.Sub(da, cb)
		feMod(tmp2.Mul(tmp1, tmp1))
		feMod(z3.Mul(x1, tmp2))

		feMod(x2.Mul(aa, bb))

		feMod(tmp1.Mul(x25519A24, e))
		feMod(tmp2.Add(aa, tmp1))
		feMod(z2.Mul(e, tmp2))
	}

	cswapBig(swap, x2, x3)
	cswapBig(swap, z2, z3)

	z2Inv := new(big.Int).Exp(z2, x25519PMinus2, x25519P)
	res := feMod(new(big.Int).Mul(x2, z2Inv))
	out := encodeLE25519(res)
	var zero [32]byte
	if out == zero {
		return zero, errors.New("x25519 produced zero shared secret")
	}
	return out, nil
}

// GenerateX25519Keypair returns base64-encoded raw 32-byte (privKey, pubKey).
func GenerateX25519Keypair() (privB64, pubB64 string, err error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return "", "", err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := X25519ScalarMult(priv, x25519Basepoint)
	if err != nil {
		return "", "", err
	}
	return base64.StdEncoding.EncodeToString(priv[:]), base64.StdEncoding.EncodeToString(pub[:]), nil
}

func hkdfSHA256Derive(shared []byte, info string, length int) []byte {
	// RFC 5869 extract with zero salt (32 zero bytes for SHA-256)
	var zeroSalt [sha256.Size]byte
	ext := hmac.New(sha256.New, zeroSalt[:])
	ext.Write(shared)
	prk := ext.Sum(nil)

	// RFC 5869 expand (single block suffices for length <= 32)
	exp := hmac.New(sha256.New, prk)
	exp.Write([]byte(info))
	exp.Write([]byte{0x01})
	okm := exp.Sum(nil)
	if len(okm) > length {
		return okm[:length]
	}
	return okm
}

func deriveBridgeAEAD(privB64, peerPubB64 string) (cipher.AEAD, error) {
	privRaw, err := base64.StdEncoding.DecodeString(privB64)
	if err != nil || len(privRaw) != 32 {
		return nil, errors.New("invalid bridge private key")
	}
	peerRaw, err := base64.StdEncoding.DecodeString(peerPubB64)
	if err != nil || len(peerRaw) != 32 {
		return nil, errors.New("invalid peer public key")
	}
	var privArr, peerArr [32]byte
	copy(privArr[:], privRaw)
	copy(peerArr[:], peerRaw)
	shared, err := X25519ScalarMult(privArr, peerArr)
	if err != nil {
		return nil, err
	}
	key := hkdfSHA256Derive(shared[:], lanRelayHKDFInfo, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

// BridgeEncrypt encrypts plaintext into 12B nonce || ciphertext || 16B GCM tag (aad=nil).
func BridgeEncrypt(privB64, peerPubB64 string, plaintext []byte) ([]byte, error) {
	aead, err := deriveBridgeAEAD(privB64, peerPubB64)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return aead.Seal(nonce, nonce, plaintext, nil), nil
}

// BridgeDecrypt decrypts 12B nonce || ciphertext || 16B GCM tag (aad=nil).
func BridgeDecrypt(privB64, peerPubB64 string, blob []byte) ([]byte, error) {
	if len(blob) < 28 {
		return nil, errors.New("ciphertext too short")
	}
	aead, err := deriveBridgeAEAD(privB64, peerPubB64)
	if err != nil {
		return nil, err
	}
	return aead.Open(nil, blob[:12], blob[12:], nil)
}
