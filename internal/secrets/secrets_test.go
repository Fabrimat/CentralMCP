package secrets

import (
	"bytes"
	"crypto/rand"
	"errors"
	"testing"
)

func newBox(t *testing.T) *Box {
	t.Helper()
	key := make([]byte, KeySize)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	b, err := New(key)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestNewRejectsBadKeys(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := New(make([]byte, n)); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("New(%d bytes) err = %v, want ErrInvalidKey", n, err)
		}
	}
}

func TestRoundTrip(t *testing.T) {
	b := newBox(t)
	tests := []struct {
		name  string
		value []byte
	}{
		{"empty", []byte{}},
		{"nil", nil},
		{"short", []byte("tok")},
		{"bearer", []byte("Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig")},
		{"binary", bytes.Repeat([]byte{0, 1, 2, 255}, 1024)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sealed, err := b.Seal(tt.value)
			if err != nil {
				t.Fatal(err)
			}
			if len(tt.value) > 0 && bytes.Contains(sealed, tt.value) {
				t.Fatal("sealed value contains the plaintext")
			}
			got, err := b.Open(sealed)
			if err != nil {
				t.Fatal(err)
			}
			if got == nil || !bytes.Equal(got, tt.value) {
				t.Fatalf("Open = %q, want %q", got, tt.value)
			}
		})
	}
}

func TestSealUsesFreshNonce(t *testing.T) {
	b := newBox(t)
	a, _ := b.Seal([]byte("same"))
	c, _ := b.Seal([]byte("same"))
	if bytes.Equal(a, c) {
		t.Fatal("two seals of the same value are identical")
	}
	if bytes.Equal(a[:12], c[:12]) {
		t.Fatal("nonce reused")
	}
}

func TestTamperDetection(t *testing.T) {
	b := newBox(t)
	sealed, err := b.Seal([]byte("secret value"))
	if err != nil {
		t.Fatal(err)
	}
	for i := range sealed {
		mod := bytes.Clone(sealed)
		mod[i] ^= 0x01
		if _, err := b.Open(mod); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("flipping byte %d: err = %v, want ErrDecrypt", i, err)
		}
	}
	for _, n := range []int{0, 1, 12, 27, len(sealed) - 1} {
		if _, err := b.Open(sealed[:n]); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("truncated to %d: err = %v, want ErrDecrypt", n, err)
		}
	}
	if _, err := b.Open(append(bytes.Clone(sealed), 0)); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("extended: err = %v, want ErrDecrypt", err)
	}
}

func TestWrongKey(t *testing.T) {
	sealed, err := newBox(t).Seal([]byte("secret value"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := newBox(t).Open(sealed); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("err = %v, want ErrDecrypt", err)
	}
}
