package manifest

import (
	"archive/zip"
	"bytes"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

func zipBytes(t *testing.T, entries map[string][]byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	names := make([]string, 0, len(entries))
	for name := range entries {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		body := entries[name]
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

func TestNestedJarsStopsAtBudget(t *testing.T) {
	first := zipBytes(t, map[string][]byte{"a/A.class": []byte("first nested jar")})
	second := zipBytes(t, map[string][]byte{"b/B.class": []byte("second nested jar")})
	outer := zipBytes(t, map[string][]byte{
		"META-INF/a.jar": first,
		"META-INF/b.jar": second,
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "outer.jar")
	if err := os.WriteFile(path, outer, 0o644); err != nil {
		t.Fatal(err)
	}

	// Бюджета хватает ровно на первый вложенный jar.
	budget := int64(len(first))
	jars := nestedJarsBudget([]string{path}, budget)
	if len(jars) != 1 {
		t.Fatalf("при бюджете %d ожидали 1 jar, получили %d", budget, len(jars))
	}
	if jars[0].Size != uint64(len(first)) {
		t.Fatalf("собран не первый вложенный jar: size=%d, want=%d", jars[0].Size, len(first))
	}

	// Второй jar больше остатка бюджета — пропущен целиком, не обрезан.
	partial := int64(len(first)) + int64(len(second)) - 1
	jars = nestedJarsBudget([]string{path}, partial)
	if len(jars) != 1 {
		t.Fatalf("обрезанный по бюджету jar попал в список: %d записей", len(jars))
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
