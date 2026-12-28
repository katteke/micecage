package main

// One-time codes (RFC 6238): the seed as base32, or an otpauth:// address
// with its secret, digits, period and algorithm.

import (
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type totpSpec struct {
	secret []byte
	digits int
	period int64
	algo   func() hash.Hash
}

func parseTOTP(seed string) (totpSpec, error) {
	spec := totpSpec{digits: 6, period: 30, algo: sha1.New}
	raw := strings.TrimSpace(seed)
	if raw == "" {
		return spec, errors.New("it has no one-time code seed")
	}
	if strings.HasPrefix(strings.ToLower(raw), "otpauth://") {
		u, err := url.Parse(raw)
		if err != nil || !strings.EqualFold(u.Host, "totp") {
			return spec, errors.New("the seed is an otpauth address but not a totp one")
		}
		q := u.Query()
		raw = q.Get("secret")
		if d := q.Get("digits"); d != "" {
			n, err := strconv.Atoi(d)
			if err != nil || n < 6 || n > 8 {
				return spec, errors.New("digits must be 6 to 8")
			}
			spec.digits = n
		}
		if p := q.Get("period"); p != "" {
			n, err := strconv.ParseInt(p, 10, 64)
			if err != nil || n < 15 || n > 300 {
				return spec, errors.New("period must be 15 to 300 seconds")
			}
			spec.period = n
		}
		switch strings.ToUpper(q.Get("algorithm")) {
		case "", "SHA1":
		case "SHA256":
			spec.algo = sha256.New
		case "SHA512":
			spec.algo = sha512.New
		default:
			return spec, errors.New("algorithm must be SHA1, SHA256 or SHA512")
		}
	}
	clean := strings.ToUpper(strings.NewReplacer(" ", "", "-", "", "=", "").Replace(raw))
	secret, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(clean)
	if err != nil || len(secret) < 10 {
		return spec, errors.New("the seed is not base32 of at least 10 bytes")
	}
	spec.secret = secret
	return spec, nil
}

func (s totpSpec) at(t time.Time) string {
	counter := uint64(t.Unix() / s.period)
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(s.algo, s.secret)
	mac.Write(msg[:])
	sum := mac.Sum(nil)
	off := sum[len(sum)-1] & 0x0f
	bin := binary.BigEndian.Uint32(sum[off:off+4]) & 0x7fffffff
	mod := uint32(1)
	for i := 0; i < s.digits; i++ {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", s.digits, bin%mod)
}

// totpNow is the current code and how many seconds it stays valid.
func totpNow(seed string, now time.Time) (string, int64, error) {
	spec, err := parseTOTP(seed)
	if err != nil {
		return "", 0, err
	}
	defer wipe(spec.secret)
	return spec.at(now), spec.period - now.Unix()%spec.period, nil
}
