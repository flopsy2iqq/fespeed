package install

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
)

// WintunFileName is the name of the Wintun driver library next to fespeed.exe.
const WintunFileName = "wintun.dll"

// wintunSHA256 is the SHA-256 of wintun.dll 0.14.1 for amd64.
const wintunSHA256 = "e5da8447dc2c320edc0fc52fa01885c103de8c118481f683643cacc3220dafce"

//go:embed wintun/amd64/wintun.dll
var wintunDLL []byte

// EnsureWintun writes the embedded wintun.dll into dir when it is missing,
// is not a regular file (for example a link) or its SHA-256 differs. The file
// is written to a temporary file and renamed into place. dir must exist.
func EnsureWintun(dir string) error {
	if runtime.GOARCH != "amd64" {
		return fmt.Errorf("install: embedded wintun.dll is for amd64, not %s", runtime.GOARCH)
	}
	if got := sha256Hex(wintunDLL); got != wintunSHA256 {
		return fmt.Errorf("install: embedded wintun.dll is corrupt (sha256 %s)", got)
	}
	dst := filepath.Join(dir, WintunFileName)
	ok, err := regularFileHasSHA256(dst, wintunSHA256)
	if err != nil {
		return fmt.Errorf("install: check %s: %w", dst, err)
	}
	if ok {
		return nil
	}
	if err := writeFileReplace(dst, bytes.NewReader(wintunDLL)); err != nil {
		return fmt.Errorf("install: write %s: %w", dst, err)
	}
	ok, err = regularFileHasSHA256(dst, wintunSHA256)
	if err != nil {
		return fmt.Errorf("install: verify %s: %w", dst, err)
	}
	if !ok {
		return fmt.Errorf("install: verify %s: content differs after writing", dst)
	}
	return nil
}

// regularFileHasSHA256 reports whether path is a regular file (not a link or
// other reparse point) whose content hashes to want. A missing file is not an
// error.
func regularFileHasSHA256(path, want string) (bool, error) {
	st, err := os.Lstat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	if !st.Mode().IsRegular() {
		return false, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return false, err
	}
	return hex.EncodeToString(h.Sum(nil)) == want, nil
}

func sha256Hex(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
