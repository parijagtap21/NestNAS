package config

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/Saransh-Jainbu/nestnas/internal/auth"
)

const recoveryCodeCount = 8

// hashRecoveryCode is the stored form of a recovery code. The codes are long random
// strings, so unlike passwords they can't be guessed and a fast hash is enough.
func hashRecoveryCode(code string) string {
	sum := sha256.Sum256([]byte(strings.ToLower(strings.TrimSpace(code))))
	return hex.EncodeToString(sum[:])
}

// updateUser applies change to the named user and saves. change returns false to
// leave everything as it is. A failed save is undone.
func (s *Store) updateUser(name string, change func(u *User) bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.c.Users {
		if s.c.Users[i].Name != name {
			continue
		}
		before := s.c.Users[i]
		if !change(&s.c.Users[i]) {
			return ErrInvalid
		}
		if err := s.save(); err != nil {
			s.c.Users[i] = before
			return err
		}
		return nil
	}
	return ErrNotFound
}

// EnableTOTP turns two-factor login on. step is the time step of the code that
// confirmed the secret. The returned recovery codes are not stored as they are,
// so this is the only time they can be shown.
func (s *Store) EnableTOTP(name, secret string, step int64) ([]string, error) {
	codes := make([]string, recoveryCodeCount)
	hashes := make([]string, recoveryCodeCount)
	for i := range codes {
		codes[i] = auth.Token(10)
		hashes[i] = hashRecoveryCode(codes[i])
	}
	err := s.updateUser(name, func(u *User) bool {
		u.TOTPSecret, u.TOTPLastStep, u.RecoveryCodes = secret, step, hashes
		return true
	})
	if err != nil {
		return nil, err
	}
	return codes, nil
}

// DisableTOTP turns two-factor login off and forgets the recovery codes.
func (s *Store) DisableTOTP(name string) error {
	return s.updateUser(name, func(u *User) bool {
		u.TOTPSecret, u.TOTPLastStep, u.RecoveryCodes = "", 0, nil
		return true
	})
}

// UseTOTPCode reports whether code is valid now, and marks it used. Checking and
// saving happen under one lock, so two requests can't both use the same code.
func (s *Store) UseTOTPCode(name, code string, now time.Time) bool {
	return s.updateUser(name, func(u *User) bool {
		step, ok := auth.MatchTOTP(u.TOTPSecret, code, now, u.TOTPLastStep)
		if ok {
			u.TOTPLastStep = step
		}
		return ok
	}) == nil
}

// UseRecoveryCode reports whether code is one of the unused recovery codes, and removes it.
func (s *Store) UseRecoveryCode(name, code string) bool {
	hash := hashRecoveryCode(code)
	return s.updateUser(name, func(u *User) bool {
		i := slices.Index(u.RecoveryCodes, hash)
		if u.TOTPSecret == "" || i < 0 {
			return false
		}
		// Clone first: copies of this user handed out earlier share the old slice.
		u.RecoveryCodes = slices.Delete(slices.Clone(u.RecoveryCodes), i, i+1)
		return true
	}) == nil
}
