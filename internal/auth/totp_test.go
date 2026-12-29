package auth

import (
	"testing"
	"time"
)

// The SHA-1 test vectors from RFC 6238, appendix B (8 digits).
func TestTOTPVectors(t *testing.T) {
	key := []byte("12345678901234567890")
	for _, v := range []struct {
		unix int64
		want string
	}{
		{59, "94287082"},
		{1111111109, "07081804"},
		{1111111111, "14050471"},
		{1234567890, "89005924"},
		{2000000000, "69279037"},
		{20000000000, "65353130"},
	} {
		if got := hotp(key, uint64(v.unix/totpPeriod), 8); got != v.want {
			t.Errorf("time %d: got %s, want %s", v.unix, got, v.want)
		}
	}
}

func TestMatchTOTPDriftAndReplay(t *testing.T) {
	secret := NewTOTPSecret()
	key, err := totpEncoding.DecodeString(secret)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Unix(1_000_000_000, 0)
	current := now.Unix() / totpPeriod

	for _, offset := range []int64{-2, -1, 0, 1, 2} {
		code := hotp(key, uint64(current+offset), 6)
		_, ok := MatchTOTP(secret, code, now, 0)
		if want := offset >= -1 && offset <= 1; ok != want {
			t.Errorf("offset %d: accepted=%v, want %v", offset, ok, want)
		}
	}

	code := hotp(key, uint64(current), 6)
	step, ok := MatchTOTP(secret, code, now, 0)
	if !ok {
		t.Fatal("a fresh code was refused")
	}
	if _, ok := MatchTOTP(secret, code, now, step); ok {
		t.Fatal("a used code was accepted again")
	}
}
