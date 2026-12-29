package server

import (
	"net/http"
	"strings"
	"time"

	"github.com/Saransh-Jainbu/nestnas/internal/auth"
	"github.com/Saransh-Jainbu/nestnas/internal/config"
	"github.com/Saransh-Jainbu/nestnas/internal/qr"
)

// ---------- two-step login settings (each user for their own account) ----------

type totpRequest struct{ Password, Secret, Code string }

func (s *Server) totpStatus(w http.ResponseWriter, _ *http.Request, u config.User) {
	jsonOut(w, 200, map[string]interface{}{"enabled": u.TOTPSecret != "", "recovery_left": len(u.RecoveryCodes)})
}

// totpConfirm reads the request and checks the user's password, so that a browser
// left signed in is not enough to change how the account is protected.
func (s *Server) totpConfirm(w http.ResponseWriter, r *http.Request, u config.User) (totpRequest, bool) {
	var d totpRequest
	if r.Method != http.MethodPost {
		jerr(w, 405, "POST only")
		return d, false
	}
	if !readJSON(w, r, &d) {
		return d, false
	}
	done, allowed := s.beginAttempt(clientIP(r))
	if !allowed {
		jerr(w, 429, tooManyMsg)
		return d, false
	}
	_, ok := s.st.Authenticate(u.Name, d.Password)
	done(!ok)
	if !ok {
		jerr(w, 403, "Current password is wrong")
		return d, false
	}
	return d, true
}

// totpSetup makes a new secret. Nothing is saved until totpEnable confirms it.
// The QR code is returned here, so the secret never appears in an address.
func (s *Server) totpSetup(w http.ResponseWriter, r *http.Request, u config.User) {
	if _, ok := s.totpConfirm(w, r, u); !ok {
		return
	}
	secret := auth.NewTOTPSecret()
	c, err := qr.Encode("otpauth://totp/NestNAS:" + u.Name + "?secret=" + secret + "&issuer=NestNAS")
	if err != nil {
		jerr(w, 500, "couldn't make the QR code")
		return
	}
	jsonOut(w, 200, map[string]string{"secret": secret, "svg": c.SVG()})
}

func (s *Server) totpEnable(w http.ResponseWriter, r *http.Request, u config.User) {
	d, ok := s.totpConfirm(w, r, u)
	if !ok {
		return
	}
	if u.TOTPSecret != "" {
		jerr(w, 409, "Two-step login is already on")
		return
	}
	done, allowed := s.beginAttempt(clientIP(r))
	if !allowed {
		jerr(w, 429, tooManyMsg)
		return
	}
	step, match := auth.MatchTOTP(d.Secret, strings.TrimSpace(d.Code), time.Now(), 0)
	match = match && len(d.Secret) == 32 // only a full-length secret, as totpSetup makes
	done(!match)
	if !match {
		jerr(w, 400, "That code is wrong. Check the time on your phone and try again.")
		return
	}
	codes, err := s.st.EnableTOTP(u.Name, d.Secret, step)
	if err != nil {
		jerr(w, 500, "couldn't save the setting")
		return
	}
	s.keepOnlySession(r, u) // sign out everywhere else
	jsonOut(w, 200, map[string]interface{}{"recovery_codes": codes})
}

func (s *Server) totpDisable(w http.ResponseWriter, r *http.Request, u config.User) {
	if _, ok := s.totpConfirm(w, r, u); !ok {
		return
	}
	if err := s.st.DisableTOTP(u.Name); err != nil {
		jerr(w, 500, "couldn't save the setting")
		return
	}
	jsonOut(w, 200, map[string]bool{"ok": true})
}
