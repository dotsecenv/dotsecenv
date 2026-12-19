package config

import (
	"fmt"

	"gopkg.in/yaml.v3"
)

// PostQuantumLevel is how strictly dotsecenv enforces post-quantum
// encryption (an ML-KEM subkey, RFC 9980). The empty value means "not set".
type PostQuantumLevel string

const (
	// PostQuantumOff makes no checks and encrypts to the classical subkey
	// when a key has both kinds.
	PostQuantumOff PostQuantumLevel = "off"
	// PostQuantumWarn prefers the post-quantum subkey and warns about keys,
	// gpg versions and stored values that are not post-quantum.
	PostQuantumWarn PostQuantumLevel = "warn"
	// PostQuantumRequire prefers the post-quantum subkey and refuses to
	// encrypt to a key without one.
	PostQuantumRequire PostQuantumLevel = "require"
)

// postQuantumRank orders the levels from least to most strict.
var postQuantumRank = map[PostQuantumLevel]int{
	"":                 0,
	PostQuantumOff:     1,
	PostQuantumWarn:    2,
	PostQuantumRequire: 3,
}

// UnmarshalYAML accepts off, warn and require, and rejects anything else so a
// typo cannot silently turn enforcement off.
func (l *PostQuantumLevel) UnmarshalYAML(node *yaml.Node) error {
	level := PostQuantumLevel(node.Value)
	switch level {
	case PostQuantumOff, PostQuantumWarn, PostQuantumRequire:
		*l = level
		return nil
	}
	return fmt.Errorf("line %d: behavior.post_quantum_encryption must be off, warn or require, got %q", node.Line, node.Value)
}

// StricterPostQuantum returns the stricter of two levels. A set level is
// stricter than an unset one.
func StricterPostQuantum(a, b PostQuantumLevel) PostQuantumLevel {
	if postQuantumRank[b] > postQuantumRank[a] {
		return b
	}
	return a
}

// PostQuantumEncryption returns the effective level, off when not set.
func (c *Config) PostQuantumEncryption() PostQuantumLevel {
	if c.Behavior.PostQuantumEncryption == "" {
		return PostQuantumOff
	}
	return c.Behavior.PostQuantumEncryption
}
