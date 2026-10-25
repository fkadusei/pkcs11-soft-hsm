package control

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"example.com/soft-hsm/internal/p11"
	"filippo.io/age"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const EngineVersion = "SoftHSM 2.7.0+pqc.9ad87341"

const archiveLimit = 64 << 20

type Manifest struct {
	Partition string      `json:"partition,omitempty"`
	Format    int         `json:"format"`
	Engine    string      `json:"engine"`
	Created   string      `json:"created"`
	Policy    Policy      `json:"policy"`
	Tokens    []p11.Token `json:"tokens"`
}

func (s *Store) Backup(tokenDir, recipient string, inventories ...[]p11.Token) ([]byte, error) {
	r, err := age.ParseX25519Recipient(recipient)
	if err != nil {
		return nil, errors.New("invalid age X25519 recipient")
	}
	var plain bytes.Buffer
	tw := tar.NewWriter(&plain)
	s.mu.Lock()
	policy := s.Policy
	s.mu.Unlock()
	var tokens []p11.Token
	if len(inventories) > 0 {
		for _, token := range inventories[0] {
			if token.Initialized {
				tokens = append(tokens, token)
			}
		}
	}
	partition := ""
	if s.partition != nil {
		partition = s.partition.UID
	}
	manifest, _ := json.Marshal(Manifest{Partition: partition, Format: 1, Engine: EngineVersion, Created: time.Now().UTC().Format(time.RFC3339), Policy: policy, Tokens: tokens})
	if err = tw.WriteHeader(&tar.Header{Name: "manifest.json", Mode: 0600, Size: int64(len(manifest))}); err != nil {
		return nil, err
	}
	if _, err = tw.Write(manifest); err != nil {
		return nil, err
	}
	err = filepath.WalkDir(tokenDir, func(path string, d fs.DirEntry, e error) error {
		if e != nil {
			return e
		}
		if d.Type()&os.ModeSymlink != 0 {
			return errors.New("token store contains a symbolic link")
		}
		if d.IsDir() {
			return nil
		}
		info, e := d.Info()
		if e != nil {
			return e
		}
		if !info.Mode().IsRegular() {
			return errors.New("unexpected token-store entry")
		}
		if info.Size() > archiveLimit || int64(plain.Len())+info.Size() > archiveLimit {
			return errors.New("backup exceeds 64 MiB lab limit")
		}
		rel, e := filepath.Rel(tokenDir, path)
		if e != nil {
			return e
		}
		if e = tw.WriteHeader(&tar.Header{Name: "tokens/" + filepath.ToSlash(rel), Mode: 0600, Size: info.Size()}); e != nil {
			return e
		}
		f, e := os.Open(path)
		if e != nil {
			return e
		}
		defer f.Close()
		_, e = io.Copy(tw, f)
		return e
	})
	if err != nil {
		return nil, err
	}
	if err = tw.Close(); err != nil {
		return nil, err
	}
	var encrypted bytes.Buffer
	w, err := age.Encrypt(&encrypted, r)
	if err != nil {
		return nil, err
	}
	if _, err = w.Write(plain.Bytes()); err != nil {
		return nil, err
	}
	if err = w.Close(); err != nil {
		return nil, err
	}
	return encrypted.Bytes(), nil
}

func StageRestore(parent string, encrypted []byte, identity string) (string, Manifest, error) {
	var manifest Manifest
	key, err := age.ParseX25519Identity(strings.TrimSpace(identity))
	if err != nil {
		return "", manifest, errors.New("invalid age recovery identity")
	}
	reader, err := age.Decrypt(bytes.NewReader(encrypted), key)
	if err != nil {
		return "", manifest, errors.New("backup cannot be decrypted")
	}
	// Read the entire authenticated stream before trusting archive contents.
	plain, err := io.ReadAll(io.LimitReader(reader, archiveLimit+1))
	if err != nil || len(plain) > archiveLimit {
		return "", manifest, errors.New("backup authentication or size check failed")
	}
	stage, err := os.MkdirTemp(parent, "restore-")
	if err != nil {
		return "", manifest, err
	}
	success := false
	defer func() {
		if !success {
			_ = os.RemoveAll(stage)
		}
	}()
	if err = os.Mkdir(filepath.Join(stage, "tokens"), 0700); err != nil {
		return "", manifest, err
	}
	tr := tar.NewReader(bytes.NewReader(plain))
	seen := map[string]bool{}
	hasManifest := false
	files := 0
	for {
		h, e := tr.Next()
		if e == io.EOF {
			break
		}
		if e != nil {
			return "", manifest, errors.New("invalid backup archive")
		}
		name := h.Name
		if h.Typeflag != tar.TypeReg || h.Size < 0 || h.Size > archiveLimit || seen[name] || strings.Contains(name, "\\") || filepath.IsAbs(name) || filepath.ToSlash(filepath.Clean(name)) != name {
			return "", manifest, errors.New("unsafe backup entry")
		}
		seen[name] = true
		if name == "manifest.json" {
			if h.Size > 65536 {
				return "", manifest, errors.New("manifest too large")
			}
			b, e := io.ReadAll(tr)
			if e != nil || json.Unmarshal(b, &manifest) != nil {
				return "", manifest, errors.New("invalid manifest")
			}
			hasManifest = true
			continue
		}
		if !strings.HasPrefix(name, "tokens/") || strings.HasPrefix(name, "tokens/../") {
			return "", manifest, errors.New("unexpected backup entry")
		}
		parts := strings.Split(name, "/")
		if len(parts) != 3 || parts[1] == "." || parts[1] == ".." || parts[1] == "" || parts[2] == "." || parts[2] == ".." || parts[2] == "" {
			return "", manifest, errors.New("unexpected token-store layout")
		}
		path := filepath.Join(stage, filepath.FromSlash(name))
		if err = os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			return "", manifest, err
		}
		f, e := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if e != nil {
			return "", manifest, e
		}
		_, e = io.Copy(f, tr)
		closeErr := f.Close()
		if e != nil {
			return "", manifest, e
		}
		if closeErr != nil {
			return "", manifest, closeErr
		}
		files++
		if files > 20000 {
			return "", manifest, errors.New("too many backup entries")
		}
	}
	if !hasManifest || manifest.Format != 1 || (manifest.Engine != EngineVersion && manifest.Engine != "SoftHSM 2.7.0") {
		return "", manifest, errors.New("backup format or engine version is incompatible")
	}
	if err = ValidatePolicy(manifest.Policy); err != nil {
		return "", manifest, fmt.Errorf("invalid backup policy: %w", err)
	}
	success = true
	return stage, manifest, nil
}
