package config

import (
	"errors"
	"strings"

	"golang.org/x/crypto/bcrypt"
)

// MinPasswordHashCost is the lowest bcrypt cost accepted for
// CENTRALMCP_ADMIN_PASSWORD_HASH; HashPassword uses PasswordHashCost.
const (
	MinPasswordHashCost = 10
	PasswordHashCost    = 12
)

// MaxPasswordLen is the longest password bcrypt can hash: it ignores what
// comes after 72 bytes, so longer ones are refused rather than cut.
const MaxPasswordLen = 72

// ValidatePasswordHash checks a bcrypt hash ($2a$, $2b$ or $2y$) of at
// least MinPasswordHashCost.
func ValidatePasswordHash(h string) error {
	if !strings.HasPrefix(h, "$2a$") && !strings.HasPrefix(h, "$2b$") && !strings.HasPrefix(h, "$2y$") {
		return errors.New("must be a bcrypt hash, as printed by 'centralmcp hash-password'")
	}
	cost, err := bcrypt.Cost([]byte(h))
	if err != nil {
		return errors.New("is not a valid bcrypt hash")
	}
	if cost < MinPasswordHashCost {
		return errors.New("bcrypt cost is too low (at least 10)")
	}
	return nil
}

// HashPassword returns the bcrypt hash of a password for
// CENTRALMCP_ADMIN_PASSWORD_HASH.
func HashPassword(password string) (string, error) {
	if password == "" {
		return "", errors.New("the password is empty")
	}
	if len(password) > MaxPasswordLen {
		return "", errors.New("the password is longer than 72 bytes, which bcrypt cannot hash")
	}
	h, err := bcrypt.GenerateFromPassword([]byte(password), PasswordHashCost)
	return string(h), err
}

// PasswordMatchesHash reports whether password matches a bcrypt hash.
func PasswordMatchesHash(password, hash string) bool {
	if len(password) > MaxPasswordLen {
		return false
	}
	return bcrypt.CompareHashAndPassword([]byte(hash), []byte(password)) == nil
}
