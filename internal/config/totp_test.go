package config

import (
	"path/filepath"
	"testing"
)

func TestRecoveryCodes(t *testing.T) {
	dir := t.TempDir()
	st, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := st.Setup("admin", "password123", filepath.Join(dir, "storage"), GB); err != nil {
		t.Fatal(err)
	}

	codes, err := st.EnableTOTP("admin", "JBSWY3DPEHPK3PXP", 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(codes) != 8 {
		t.Fatalf("got %d recovery codes, want 8", len(codes))
	}
	if !st.UseRecoveryCode("admin", codes[0]) {
		t.Fatal("a fresh recovery code was refused")
	}

	// Reopen, to check that the used code stays used after a restart.
	st, err = Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if st.UseRecoveryCode("admin", codes[0]) {
		t.Fatal("a used recovery code was accepted again")
	}
	if !st.UseRecoveryCode("admin", codes[1]) {
		t.Fatal("an unused recovery code was refused")
	}

	if err := st.DisableTOTP("admin"); err != nil {
		t.Fatal(err)
	}
	if st.UseRecoveryCode("admin", codes[2]) {
		t.Fatal("a recovery code worked with two-factor login off")
	}
}
