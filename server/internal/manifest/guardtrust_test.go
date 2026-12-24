package manifest

import "testing"

func TestGuardTrustedClassesAcceptsPackageAndClass(t *testing.T) {
	prefixes := []string{"org.sqlite.", "org.sqlite.JDBC", "dh_sqlite."}
	if err := validateGuardTrustedClasses(prefixes); err != nil {
		t.Fatalf("штатные префиксы должны приниматься: %v", err)
	}
}

func TestGuardTrustedClassesRejectsGarbage(t *testing.T) {
	cases := map[string]string{
		"пустой":         "",
		"пробелы":        " ",
		"wildcard":       "org.sqlite.*",
		"слэш":           "org/sqlite/",
		"ведущая точка":  ".org.sqlite.",
		"двойная точка":  "org..sqlite.",
		"голый пакет":    "org",
		"цифра в начале": "1org.sqlite.",
		"повтор":         "дубль",
	}
	list := []string{"org.sqlite.", "org.sqlite."}
	if err := validateGuardTrustedClasses(list); err == nil {
		t.Fatal("повтор префикса должен отвергаться")
	}
	delete(cases, "повтор")
	for name, prefix := range cases {
		if err := validateGuardTrustedClasses([]string{prefix}); err == nil {
			t.Fatalf("%s (%q) должен отвергаться", name, prefix)
		}
	}
}

func TestGuardTrustedClassesTrimmed(t *testing.T) {
	if err := validateGuardTrustedClasses([]string{"  org.sqlite.JDBC  "}); err != nil {
		t.Fatalf("пробелы по краям должны срезаться: %v", err)
	}
}
