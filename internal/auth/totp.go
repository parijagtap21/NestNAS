package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"fmt"
	"time"
)

// Time-based one-time codes (RFC 6238): HMAC-SHA1, 30-second steps, 6 digits.
// These are the settings authenticator apps use by default.

const totpPeriod = 30

var totpEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewTOTPSecret returns a random 160-bit secret as base32 text.
func NewTOTPSecret() string {
	b := make([]byte, 20)
	_, _ = rand.Read(b) // never returns an error since Go 1.24
	return totpEncoding.EncodeToString(b)
}

// hotp is the code for one counter value (RFC 4226).
func hotp(key []byte, counter uint64, digits int) string {
	var msg [8]byte
	binary.BigEndian.PutUint64(msg[:], counter)
	mac := hmac.New(sha1.New, key)
	mac.Write(msg[:])
	sum := mac.Sum(nil)

	offset := sum[len(sum)-1] & 0x0f
	n := binary.BigEndian.Uint32(sum[offset:offset+4]) & 0x7fffffff

	mod := uint32(1)
	for range digits {
		mod *= 10
	}
	return fmt.Sprintf("%0*d", digits, n%mod)
}

// MatchTOTP checks a 6-digit code, allowing one step of clock drift either side.
// Steps up to lastStep are refused, so a code can't be used twice. On success it
// returns the matched step, which the caller must save as the new lastStep.
func MatchTOTP(secret, code string, now time.Time, lastStep int64) (int64, bool) {
	key, err := totpEncoding.DecodeString(secret)
	if err != nil || len(key) == 0 {
		return 0, false
	}
	current := now.Unix() / totpPeriod
	for step := current - 1; step <= current+1; step++ {
		if step <= lastStep {
			continue
		}
		if subtle.ConstantTimeCompare([]byte(hotp(key, uint64(step), 6)), []byte(code)) == 1 {
			return step, true
		}
	}
	return 0, false
}
