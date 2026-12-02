package main

import (
	"bytes"
	"strings"
	"testing"

	"github.com/Fabrimat/CentralMCP/internal/config"
)

func TestHashPasswordCommand(t *testing.T) {
	var out bytes.Buffer
	if err := hashPassword(strings.NewReader("correct horse\r\n"), &out); err != nil {
		t.Fatal(err)
	}
	h := strings.TrimSpace(out.String())
	if config.ValidatePasswordHash(h) != nil || !config.PasswordMatchesHash("correct horse", h) {
		t.Fatalf("hash %q", h)
	}
	if err := hashPassword(strings.NewReader("\n"), &out); err == nil {
		t.Fatal("an empty password was hashed")
	}
}
