package server

import (
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/Saransh-Jainbu/nestnas/internal/config"
)

func TestLoginWithTwoFactor(t *testing.T) {
	dir := t.TempDir()
	st, err := config.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Setup("admin", "password123", filepath.Join(dir, "storage"), config.GB); err != nil {
		t.Fatal(err)
	}
	codes, err := st.EnableTOTP("admin", "JBSWY3DPEHPK3PXP", 0)
	if err != nil {
		t.Fatal(err)
	}
	s := New(st, "test", 0)

	login := func(code string) int {
		body := `{"username":"admin","password":"password123","code":"` + code + `"}`
		w := httptest.NewRecorder()
		s.login(w, httptest.NewRequest("POST", "/api/login", strings.NewReader(body)))
		return w.Code
	}

	if got := login(""); got != 401 {
		t.Fatalf("password alone: got %d, want 401", got)
	}
	if got := login(codes[0]); got != 200 {
		t.Fatalf("recovery code: got %d, want 200", got)
	}
	if got := login(codes[0]); got != 401 {
		t.Fatalf("used recovery code: got %d, want 401", got)
	}
}
