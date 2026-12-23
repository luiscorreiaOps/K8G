package cli

import (
	"context"
	"crypto/ed25519"
	"fmt"
	"path/filepath"
	"slices"
	"strings"

	"github.com/luiscorreiaOps/K8G/internal/config"
	"github.com/luiscorreiaOps/K8G/internal/learn"
	"github.com/luiscorreiaOps/K8G/internal/learnedpack"
	"github.com/luiscorreiaOps/K8G/internal/logx"
)

// learnedDecl is the learned section of the --config file, if one was
// given. It is this machine's declaration; a flag may repeat it but never
// silently replace it.
type learnedDecl struct {
	cfg *config.Config
}

func (d *learnedDecl) file() *config.Learned {
	if d == nil || d.cfg == nil {
		return nil
	}
	return d.cfg.Learned
}

func (d *learnedDecl) source() string {
	if d == nil || d.cfg == nil {
		return ""
	}
	return d.cfg.Source
}

// declared turns a flag or config value into a comparable declaration:
// "off", or the cleaned absolute paths of the keys.
func declared(values []string) ([]string, error) {
	if len(values) == 1 && values[0] == "off" {
		return values, nil
	}
	out := make([]string, 0, len(values))
	for _, v := range values {
		if v == "off" {
			return nil, fmt.Errorf("off cannot be combined with key files")
		}
		abs, err := filepath.Abs(v)
		if err != nil {
			return nil, err
		}
		out = append(out, abs)
	}
	slices.Sort(out)
	return slices.Compact(out), nil
}

// resolve picks the declaration of a flag and of the config file. When
// both declare something and it differs, the command stops: neither
// overrides the other.
func (d *learnedDecl) resolve(flag string, flagValues, fileValues []string) ([]string, string, error) {
	fromFlag, err := declared(flagValues)
	if err != nil {
		return nil, "", fail(2, flag+": "+err.Error())
	}
	fromFile, err := declared(fileValues)
	if err != nil {
		return nil, "", fail(2, "config "+d.source()+": "+err.Error())
	}
	switch {
	case len(fromFlag) > 0 && len(fromFile) > 0 && !slices.Equal(fromFlag, fromFile):
		return nil, "", fail(2, fmt.Sprintf("%s %s conflicts with the learned section of %s (%s): neither overrides the other, so change one of them", flag, strings.Join(flagValues, ","), d.source(), strings.Join(fileValues, ",")))
	case len(fromFlag) > 0:
		return fromFlag, flag, nil
	case len(fromFile) > 0:
		return fromFile, "config " + d.source(), nil
	}
	return nil, "", nil
}

// signer resolves --sign-key (a key file, or off) with the config file's
// learned.signing.
func (d *learnedDecl) signer(ctx context.Context, flag string) (learn.Signer, error) {
	var fromFile []string
	if c := d.file(); c != nil {
		switch c.Signing {
		case "on":
			fromFile = []string{c.SignKey}
		case "off":
			fromFile = []string{"off"}
		}
	}
	var fromFlag []string
	if flag != "" {
		fromFlag = []string{flag}
	}
	decl, source, err := d.resolve("--sign-key", fromFlag, fromFile)
	if err != nil {
		return learn.Signer{}, err
	}
	log := logx.From(ctx).Named("learn")
	switch {
	case len(decl) == 0:
		return learn.Signer{}, nil
	case decl[0] == "off":
		log.Infof("new learned pack generations are not signed, as declared by %s", source)
		return learn.Signer{Off: true}, nil
	}
	key, err := learnedpack.LoadPrivateKey(decl[0])
	if err != nil {
		return learn.Signer{}, fail(2, err.Error())
	}
	pub, _ := key.Public().(ed25519.PublicKey)
	log.Infof("new learned pack generations are signed with key %s, as declared by %s", learnedpack.KeyID(pub), source)
	return learn.Signer{Key: key}, nil
}

// trusted resolves --learned-trust (key files, or off) with the config
// file's learned.verify. nil means generations are not checked.
func (d *learnedDecl) trusted(ctx context.Context, flag string, values []string) ([]ed25519.PublicKey, error) {
	var fromFile []string
	if c := d.file(); c != nil {
		switch c.Verify {
		case "required":
			fromFile = c.TrustedKeys
		case "off":
			fromFile = []string{"off"}
		}
	}
	if len(values) > config.MaxTrustedKeys {
		return nil, fail(2, fmt.Sprintf("at most %d %s", config.MaxTrustedKeys, flag))
	}
	decl, source, err := d.resolve(flag, values, fromFile)
	if err != nil || len(decl) == 0 {
		return nil, err
	}
	log := logx.From(ctx).Named("learned")
	if decl[0] == "off" {
		log.Infof("learned pack signatures are not checked, as declared by %s", source)
		return nil, nil
	}
	var keys []ed25519.PublicKey
	var ids []string
	for _, path := range decl {
		k, err := learnedpack.LoadPublicKey(path)
		if err != nil {
			return nil, fail(2, err.Error())
		}
		keys = append(keys, k)
		ids = append(ids, learnedpack.KeyID(k))
	}
	log.Infof("only learned pack generations signed by key %s are used, as declared by %s", strings.Join(ids, " or "), source)
	return keys, nil
}

// signatureState is a generation's signature for list and show: unsigned,
// signed (not checked: no trusted key declared), verified or untrusted,
// and the key ID.
func signatureState(p *learnedpack.Pack, trusted []ed25519.PublicKey) (string, string) {
	switch {
	case p.Signature == nil && len(trusted) > 0:
		// Readers that require these keys skip it.
		return "untrusted", "-"
	case p.Signature == nil:
		return "unsigned", "-"
	case len(trusted) == 0:
		return "signed", p.Signature.KeyID
	case p.Verify(trusted) == nil:
		return "verified", p.Signature.KeyID
	}
	return "untrusted", p.Signature.KeyID
}
