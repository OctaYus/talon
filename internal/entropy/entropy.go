// Package entropy provides Shannon-entropy scoring used to filter
// low-signal placeholder values out of generic secret matches.
package entropy

import "math"

// Shannon returns the Shannon entropy (in bits per character) of s.
func Shannon(s string) float64 {
	if s == "" {
		return 0
	}
	var freq [256]float64
	for i := 0; i < len(s); i++ {
		freq[s[i]]++
	}
	n := float64(len(s))
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := c / n
		h -= p * math.Log2(p)
	}
	return h
}

// LooksLikePlaceholder returns true for obviously fake / example values that
// should never be reported regardless of entropy.
func LooksLikePlaceholder(s string) bool {
	low := toLower(s)
	for _, bad := range placeholders {
		if contains(low, bad) {
			return true
		}
	}
	return false
}

var placeholders = []string{
	"your_", "yourkey", "your-", "example", "changeme", "change_me",
	"placeholder", "xxxx", "0000000000", "1234567890", "abcdefgh",
	"test_key", "testkey", "dummy", "insert_", "replace_me", "<your",
	"todo", "foobar", "s3cr3t", "sample", "notreal", "fake_",
}

func toLower(s string) string {
	b := []byte(s)
	for i := range b {
		if b[i] >= 'A' && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

func contains(s, sub string) bool {
	if len(sub) > len(s) {
		return false
	}
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}
	return false
}
