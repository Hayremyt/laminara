package manifest

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"testing"
)

func zipBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range entries {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatalf("create %s: %v", name, err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatalf("write %s: %v", name, err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("close zip: %v", err)
	}
	return buf.Bytes()
}

func TestNestedJarsCollectsRecursivelyAndDedupes(t *testing.T) {
	innermost := zipBytes(t, map[string][]byte{"org/sqlite/JDBC.class": []byte("JDBC bytes")})
	inner := zipBytes(t, map[string][]byte{
		"META-INF/libraries/sqlite-jdbc.jar": innermost,
		"com/example/Main.class":             []byte("main bytes"),
	})
	outer := zipBytes(t, map[string][]byte{
		"META-INF/jarjar/gadgets.jar": inner,
		"META-INF/jarjar/copy.jar":    inner,
	})

	dir := t.TempDir()
	path := filepath.Join(dir, "gadgets.jar")
	if err := os.WriteFile(path, outer, 0o644); err != nil {
		t.Fatal(err)
	}

	jars := nestedJars([]string{path})
	if len(jars) != 2 {
		t.Fatalf("ожидали 2 уникальных вложенных jar (уровни 1 и 2), получили %d", len(jars))
	}
	sizes := map[uint64]bool{}
	for _, jar := range jars {
		if len(jar.Blake3) != 32 {
			t.Fatalf("хеш не 32 байта: %d", len(jar.Blake3))
		}
		sizes[jar.Size] = true
	}
	if !sizes[uint64(len(inner))] {
		t.Fatalf("нет уровня 1 (size=%d)", len(inner))
	}
	if !sizes[uint64(len(innermost))] {
		t.Fatalf("нет уровня 2 (size=%d)", len(innermost))
	}
}

func TestNestedJarsSkipsBrokenArchives(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.jar")
	if err := os.WriteFile(bad, []byte("not a zip"), 0o644); err != nil {
		t.Fatal(err)
	}
	if jars := nestedJars([]string{bad, filepath.Join(dir, "missing.jar")}); len(jars) != 0 {
		t.Fatalf("ожидали пустой список, получили %d", len(jars))
	}
}
