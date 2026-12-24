package manifest

import (
	"fmt"
	"io/fs"
	"path/filepath"
	"strings"

	corev1 "github.com/laminara/laminara/gen/go/laminara/core/v1"
	"github.com/laminara/laminara/server/internal/pathpolicy"
)

func ValidateSettings(sources []Sources, value Settings) error {
	if err := validateBuildArgs(value.JvmArgs, value.GameArgs, value.Classpath); err != nil {
		return err
	}
	if err := pathpolicy.ValidatePatterns("verifyExclusion", value.VerifyExclusion); err != nil {
		return err
	}
	if err := pathpolicy.ValidatePatterns("liveVerify", value.LiveVerify); err != nil {
		return err
	}
	if err := validateExclusionCoverage(value.VerifyExclusion); err != nil {
		return err
	}
	if err := validateGuardTrustedClasses(value.GuardTrustedClasses); err != nil {
		return err
	}
	if len(sources) == 0 {
		return validateFeatures(featureModelFromSpec(value.Features), map[string]corev1.FilePolicy{})
	}
	for _, source := range sources {
		policy := map[string]corev1.FilePolicy{}
		var excluded []string
		for index, root := range []string{source.Shared, source.Platform} {
			if index == 1 && root == source.Shared {
				continue
			}
			err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, walkErr error) error {
				if walkErr != nil {
					return walkErr
				}
				if entry.IsDir() {
					if entry.Name() == internalDir || (index == 0 && path != root && entry.Name() == platformsDirName && filepath.Dir(path) == root) {
						return filepath.SkipDir
					}
					return nil
				}
				if entry.Name() == SettingsFileName {
					return nil
				}
				if entry.Type()&fs.ModeSymlink != 0 {
					return fmt.Errorf("в сборке есть ссылка %s; замените её настоящим файлом", path)
				}
				relative, err := filepath.Rel(root, path)
				if err != nil {
					return err
				}
				relative = filepath.ToSlash(relative)
				rule, skipped, _ := pathpolicy.ResolveGroups(relative, value.VerifyExclusion, value.LiveVerify, value.Enforced, value.UserWritable)
				if skipped {
					excluded = append(excluded, relative)
					return nil
				}
				policy[relative] = rule
				return nil
			})
			if err != nil {
				return err
			}
		}
		files := make([]*corev1.ManifestFile, 0, len(policy))
		for path, rule := range policy {
			files = append(files, &corev1.ManifestFile{Path: path, Policy: rule})
		}
		if err := validateExclusionPaths(excluded); err != nil {
			return err
		}
		if err := validatePolicies(files); err != nil {
			return err
		}
		if err := validateFeatures(featureModelFromSpec(value.Features), policy); err != nil {
			return err
		}
	}
	return nil
}

// validateGuardTrustedClasses — префиксы имён классов для сторожа.
// Формат — Java-идентификаторы с точками: "org.sqlite." или точное имя
// "org.sqlite.JDBC". Префикс обязан кончаться точкой или быть полным
// именем класса: голое "org.sqlite" открыл бы весь пакет целиком без
// ведома оператора. Подчёркивания в идентификаторах легальны
// (dh_sqlite — пакет Distant Horizons). Пустые строки и wildcards
// не допускаются — префикс и так шире точного имени.
func validateGuardTrustedClasses(prefixes []string) error {
	seen := map[string]bool{}
	for _, raw := range prefixes {
		prefix := strings.TrimSpace(raw)
		if prefix == "" {
			return fmt.Errorf("guardTrustedClasses: пустой префикс")
		}
		if strings.ContainsAny(prefix, "*?/$ ") {
			return fmt.Errorf("guardTrustedClasses: %q — только имя пакета с точками или полное имя класса, без wildcards и слэшей", prefix)
		}
		if strings.HasPrefix(prefix, ".") || strings.Contains(prefix, "..") {
			return fmt.Errorf("guardTrustedClasses: %q — не похоже на имя класса или пакета", prefix)
		}
		// Голый пакет ("org", "dh_sqlite") шире, чем хочет оператор:
		// префикс обязан включать последний сегмент целиком.
		body := strings.TrimSuffix(prefix, ".")
		segments := strings.Split(body, ".")
		if !strings.HasSuffix(prefix, ".") && len(segments) < 2 {
			return fmt.Errorf("guardTrustedClasses: %q — укажите пакет целиком (%s.) или полное имя класса", prefix, prefix)
		}
		for _, part := range segments {
			if part == "" {
				return fmt.Errorf("guardTrustedClasses: %q — пустой сегмент имени", prefix)
			}
			for index, r := range part {
				if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r == '_' || (r >= '0' && r <= '9' && index > 0)) {
					return fmt.Errorf("guardTrustedClasses: %q — %q не символ Java-идентификатора", prefix, string(r))
				}
			}
		}
		key := strings.ToLower(prefix)
		if seen[key] {
			return fmt.Errorf("guardTrustedClasses: %q повторяется", prefix)
		}
		seen[key] = true
	}
	return nil
}
