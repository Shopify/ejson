package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/Shopify/ejson"
	"github.com/Shopify/ejson/crypto"
	ejsonjson "github.com/Shopify/ejson/json"
)

func TestCLIV2KeygenEncryptDecryptAndReencrypt(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "ejson")
	if runtime.GOOS == "windows" {
		binary += ".exe"
	}
	if out, err := exec.Command("go", "build", "-o", binary, ".").CombinedOutput(); err != nil {
		t.Fatalf("build CLI: %v\n%s", err, out)
	}

	keydir := filepath.Join(dir, "keys")
	if err := os.MkdirAll(keydir, 0o700); err != nil {
		t.Fatal(err)
	}

	// 1. keygen --pqc -w writes 64-hex seed under ejv2-<sha384> filename with mode 0400.
	out, err := exec.Command(binary, "--keydir", keydir, "keygen", "--pqc", "-w").CombinedOutput()
	if err != nil {
		t.Fatalf("keygen --pqc -w: %v\n%s", err, out)
	}
	v2Pub := strings.TrimSpace(string(out))
	if !strings.HasPrefix(v2Pub, "v2:") {
		t.Fatalf("expected v2: public key, got %q", v2Pub)
	}
	entries, err := os.ReadDir(keydir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("expected 1 key file in keydir, got %v (err=%v)", entries, err)
	}
	keyID := entries[0].Name()
	if !strings.HasPrefix(keyID, crypto.HybridKeyIDPrefix) || len(keyID) != 101 {
		t.Fatalf("keydir filename must be 101-char ejv2-<sha384>, got %q", keyID)
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(filepath.Join(keydir, keyID))
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0o400 {
			t.Fatalf("expected key file mode 0400, got %04o", info.Mode().Perm())
		}
	}

	// 2. Generate a v1 keypair and create an encrypted v1 file.
	v1Out, err := exec.Command(binary, "--keydir", keydir, "keygen", "-w").CombinedOutput()
	if err != nil {
		t.Fatalf("keygen v1: %v\n%s", err, v1Out)
	}
	v1Pub := strings.TrimSpace(string(v1Out))

	ejsonFile := filepath.Join(dir, "secrets.ejson")
	if err := os.WriteFile(ejsonFile, []byte("{\n  \"_public_key\": \""+v1Pub+"\",\n  \"old\": \"v1-val\"\n}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binary, "encrypt", ejsonFile).CombinedOutput(); err != nil {
		t.Fatalf("encrypt v1: %v\n%s", err, out)
	}

	// 3. Whole-file v1 -> v2 migration via `ejson reencrypt --to-public-key <v2Pub>`.
	if out, err := exec.Command(binary, "--keydir", keydir, "reencrypt", "--to-public-key", v2Pub, ejsonFile).CombinedOutput(); err != nil {
		t.Fatalf("reencrypt v1 -> v2: %v\n%s", err, out)
	}
	migrated, err := os.ReadFile(ejsonFile)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(migrated), "EJ[1:") || !strings.Contains(string(migrated), "EJ[2:") {
		t.Fatalf("expected pure EJ[2:...] after migration:\n%s", migrated)
	}

	// 4. Add a second secret offline (no keydir needed) -> adds second session.
	withSecond := strings.Replace(string(migrated), "\n}\n", ",\n  \"fresh\": \"v2-val\"\n}\n", 1)
	if err := os.WriteFile(ejsonFile, []byte(withSecond), 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command(binary, "encrypt", ejsonFile).CombinedOutput(); err != nil {
		t.Fatalf("encrypt v2 session 2: %v\n%s", err, out)
	}
	twoSessionsRaw, err := os.ReadFile(ejsonFile)
	if err != nil {
		t.Fatal(err)
	}
	twoSessions, err := ejsonjson.ExtractSessions(twoSessionsRaw)
	if err != nil || len(twoSessions) != 2 {
		t.Fatalf("expected 2 sessions before compaction, got %d (err=%v)", len(twoSessions), err)
	}

	// 5. Decrypt via CLI.
	decOut, err := exec.Command(binary, "--keydir", keydir, "decrypt", ejsonFile).CombinedOutput()
	if err != nil {
		t.Fatalf("decrypt v2: %v\n%s", err, decOut)
	}
	if !strings.Contains(string(decOut), `"old": "v1-val"`) || !strings.Contains(string(decOut), `"fresh": "v2-val"`) {
		t.Fatalf("unexpected CLI decrypt output:\n%s", decOut)
	}

	// 6. Compact 2 sessions -> 1 via `ejson reencrypt`.
	if out, err := exec.Command(binary, "--keydir", keydir, "reencrypt", ejsonFile).CombinedOutput(); err != nil {
		t.Fatalf("reencrypt compact: %v\n%s", err, out)
	}
	compacted, err := os.ReadFile(ejsonFile)
	if err != nil {
		t.Fatal(err)
	}
	sessions, err := ejsonjson.ExtractSessions(compacted)
	if err != nil || len(sessions) != 1 {
		t.Fatalf("expected 1 session after compaction, got %d (err=%v)", len(sessions), err)
	}

	// 7. Library DecryptFile matches CLI output.
	libDec, err := ejson.DecryptFile(ejsonFile, keydir, "")
	if err != nil {
		t.Fatalf("DecryptFile: %v", err)
	}
	if !strings.Contains(string(libDec), `"old": "v1-val"`) || !strings.Contains(string(libDec), `"fresh": "v2-val"`) {
		t.Fatalf("unexpected library decrypt:\n%s", libDec)
	}
}
