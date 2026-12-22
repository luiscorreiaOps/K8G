package remediation

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

// Signer produces an Ed25519 signature over the exact bytes it is given,
// with the key whose base64 public key PublicKey returns. Every signature is
// verified against that public key before an approval is accepted.
type Signer interface {
	PublicKey() string
	Sign(ctx context.Context, message []byte) ([]byte, error)
}

type localSigner struct {
	private ed25519.PrivateKey
	public  string
}

func (s localSigner) PublicKey() string { return s.public }
func (s localSigner) Sign(_ context.Context, message []byte) ([]byte, error) {
	return ed25519.Sign(s.private, message), nil
}

// Signer returns the in-process signer for a local seed file.
func (k SigningKey) Signer() (Signer, error) {
	seed, err := base64.StdEncoding.DecodeString(k.Seed)
	if err != nil || len(seed) != ed25519.SeedSize {
		return nil, errors.New("invalid approval signing key")
	}
	private := ed25519.NewKeyFromSeed(seed)
	return localSigner{private: private, public: base64.StdEncoding.EncodeToString(private.Public().(ed25519.PublicKey))}, nil
}

// SignerConfigVersion identifies the external signer configuration format.
const SignerConfigVersion = "k8g-signer-v1"

const (
	defaultSignerTimeout = 30 * time.Second
	maxSignerTimeout     = 2 * time.Minute
	maxSignerArgs        = 32
	maxSignerArgBytes    = 4096
	// maxSignerOutput bounds what is read from the command's stdout; a
	// base64 Ed25519 signature is 88 bytes.
	maxSignerOutput = 1024
	// MaxSignedPayload is the largest approval payload handed to a signer.
	// AWS KMS signs at most 4096 bytes of raw message, the smallest limit
	// among the documented backends.
	MaxSignedPayload = 4096
)

// SignerConfig keeps the approval key outside K8G (KMS, HSM, Vault). K8G
// runs Command directly (argv, never a shell) with the bytes to sign on
// stdin and expects the base64 standard-encoded 64-byte Ed25519 signature
// on stdout. PublicKey is the base64 32-byte public key the signature must
// verify against; it must also be trusted by the policy.
type SignerConfig struct {
	Version        string   `json:"version"`
	Command        []string `json:"command"`
	PublicKey      string   `json:"publicKey"`
	TimeoutSeconds int      `json:"timeoutSeconds,omitempty"`
}

// CommandSigner is the Signer for a SignerConfig.
type CommandSigner struct {
	argv    []string
	public  ed25519.PublicKey
	encoded string
	timeout time.Duration
	// Stderr receives the command's stderr; nil discards it. K8G never
	// copies the command's output into its own errors.
	Stderr io.Writer
}

// Signer validates c and returns its CommandSigner.
func (c SignerConfig) Signer() (*CommandSigner, error) {
	if c.Version != SignerConfigVersion {
		return nil, errors.New("signer config version must be " + SignerConfigVersion)
	}
	if len(c.Command) == 0 || len(c.Command) > maxSignerArgs || !filepath.IsAbs(c.Command[0]) {
		return nil, fmt.Errorf("signer command must be a non-empty argv of at most %d elements whose first element is an absolute path", maxSignerArgs)
	}
	for _, arg := range c.Command {
		if len(arg) > maxSignerArgBytes || strings.ContainsRune(arg, 0) {
			return nil, errors.New("signer command arguments must be at most 4096 bytes without NUL")
		}
	}
	public, err := base64.StdEncoding.DecodeString(c.PublicKey)
	if err != nil || len(public) != ed25519.PublicKeySize {
		return nil, errors.New("signer publicKey must be a base64 32-byte Ed25519 public key")
	}
	timeout := defaultSignerTimeout
	if c.TimeoutSeconds != 0 {
		timeout = time.Duration(c.TimeoutSeconds) * time.Second
		if c.TimeoutSeconds < 1 || timeout > maxSignerTimeout {
			return nil, errors.New("signer timeoutSeconds must be between 1 and 120")
		}
	}
	return &CommandSigner{argv: append([]string(nil), c.Command...), public: ed25519.PublicKey(public), encoded: c.PublicKey, timeout: timeout}, nil
}

func (s *CommandSigner) PublicKey() string { return s.encoded }

// boundedBuffer keeps the first max bytes and counts the rest, so a
// chatty command is never blocked on a full pipe and still fails cleanly.
type boundedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	if room := b.max - b.buf.Len(); room > 0 {
		if len(p) > room {
			b.buf.Write(p[:room])
			b.overflow = true
		} else {
			b.buf.Write(p)
		}
	} else if len(p) > 0 {
		b.overflow = true
	}
	return len(p), nil
}

// Sign runs the command once. Errors name the failure (start, exit status,
// timeout, malformed or non-verifying output) but never include the
// command's output.
func (s *CommandSigner) Sign(ctx context.Context, message []byte) ([]byte, error) {
	if len(message) > MaxSignedPayload {
		return nil, fmt.Errorf("approval payload exceeds %d bytes", MaxSignedPayload)
	}
	ctx, cancel := context.WithTimeout(ctx, s.timeout)
	defer cancel()
	// #nosec G204 -- argv comes from the operator's private signer config
	// (validated absolute path) and runs without a shell.
	cmd := exec.CommandContext(ctx, s.argv[0], s.argv[1:]...)
	cmd.Stdin = bytes.NewReader(message)
	out := &boundedBuffer{max: maxSignerOutput}
	cmd.Stdout = out
	cmd.Stderr = s.Stderr
	killProcessGroup(cmd)
	// Stop waiting for pipes held open by grandchildren once the command
	// itself has exited or been killed.
	cmd.WaitDelay = 2 * time.Second
	err := cmd.Run()
	switch ctx.Err() {
	case context.DeadlineExceeded:
		return nil, fmt.Errorf("external signer timed out after %s", s.timeout)
	case context.Canceled:
		return nil, errors.New("external signer cancelled")
	}
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return nil, fmt.Errorf("external signer failed: exit status %d", exitErr.ExitCode())
		}
		return nil, fmt.Errorf("external signer could not run: %w", err)
	}
	if out.overflow {
		return nil, fmt.Errorf("external signer output exceeds %d bytes", maxSignerOutput)
	}
	signature, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out.buf.String()))
	if err != nil || len(signature) != ed25519.SignatureSize {
		return nil, errors.New("external signer did not return a base64 64-byte Ed25519 signature")
	}
	if !ed25519.Verify(s.public, message, signature) {
		return nil, errors.New("external signer returned a signature that does not verify against the configured public key")
	}
	return signature, nil
}

// LoadSignerConfig strictly reads a private signer config file.
func LoadSignerConfig(path string) (*CommandSigner, error) {
	var c SignerConfig
	if err := ReadPrivate(path, &c); err != nil {
		return nil, err
	}
	return c.Signer()
}

// LoadSigner returns the signer for exactly one of a local key file or an
// external signer config file. stderr receives an external signer's stderr.
func LoadSigner(keyPath, signerConfigPath string, stderr io.Writer) (Signer, error) {
	switch {
	case keyPath != "" && signerConfigPath != "":
		return nil, errors.New("a local signing key and an external signer config are mutually exclusive")
	case keyPath != "":
		var key SigningKey
		if err := ReadPrivate(keyPath, &key); err != nil {
			return nil, err
		}
		return key.Signer()
	case signerConfigPath != "":
		s, err := LoadSignerConfig(signerConfigPath)
		if err != nil {
			return nil, err
		}
		s.Stderr = stderr
		return s, nil
	default:
		return nil, errors.New("a local signing key or an external signer config is required")
	}
}

// signWith signs message and checks the result against the signer's own
// public key, whatever the signer implementation.
func signWith(ctx context.Context, s Signer, message []byte) (string, error) {
	public, err := base64.StdEncoding.DecodeString(s.PublicKey())
	if err != nil || len(public) != ed25519.PublicKeySize {
		return "", errors.New("signer public key invalid")
	}
	signature, err := s.Sign(ctx, message)
	if err != nil {
		return "", err
	}
	if len(signature) != ed25519.SignatureSize || !ed25519.Verify(ed25519.PublicKey(public), message, signature) {
		return "", errors.New("signature does not verify against the signer's public key")
	}
	return base64.StdEncoding.EncodeToString(signature), nil
}
