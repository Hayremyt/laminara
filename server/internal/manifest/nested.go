package manifest

import (
	"archive/zip"
	"bytes"
	"io"
	"os"
	"strings"

	"lukechampine.com/blake3"

	corev1 "github.com/laminara/laminara/gen/go/laminara/core/v1"
)

// maxNestedTotalBytes — общий бюджет чтения вложенных jar (как в клиенте):
// защита от zip-бомб и гигантских вложений. При исчерпании сбор просто
// останавливается — дальше клиент получит честный file-outside-manifest,
// а не зависнет на распаковке.
const maxNestedTotalBytes int64 = 1024 * 1024 * 1024

// nestedJars собирает blake3+размер всех jar-записей внутри jar-файлов
// манифеста рекурсивно (jar-in-jar). Имена записей не участвуют: загрузчик
// на части платформ переименовывает извлечённые копии. Дубликаты по хешу не
// повторяются; цикл невозможен (дедуп + бюджет). Список кладётся в
// подписанный манифест, поэтому подделать J-список на клиенте нельзя.
func nestedJars(jarPaths []string) []*corev1.NestedJar {
	return nestedJarsBudget(jarPaths, maxNestedTotalBytes)
}

func nestedJarsBudget(jarPaths []string, budget int64) []*corev1.NestedJar {
	out := make([]*corev1.NestedJar, 0)
	seen := make(map[[32]byte]struct{})
	var total int64
	for _, p := range jarPaths {
		f, err := os.Open(p)
		if err != nil {
			continue
		}
		info, err := f.Stat()
		if err == nil && info.Size() > 0 {
			collectNested(f, info.Size(), budget, &out, seen, &total)
		}
		_ = f.Close()
	}
	return out
}

func collectNested(r io.ReaderAt, size, budget int64, out *[]*corev1.NestedJar,
	seen map[[32]byte]struct{}, total *int64) {
	archive, err := zip.NewReader(r, size)
	if err != nil {
		return
	}
	for _, entry := range archive.File {
		if *total >= budget {
			return
		}
		base := entry.Name
		if i := strings.LastIndexByte(base, '/'); i >= 0 {
			base = base[i+1:]
		}
		if !strings.HasSuffix(base, ".jar") {
			continue
		}
		budgetLeft := budget - *total
		if budgetLeft <= 0 {
			return
		}
		rc, err := entry.Open()
		if err != nil {
			continue
		}
		// Читаем на байт больше бюджета: обрезанный хвост — не настоящий jar,
		// его хеш в списке доверия разрешал бы файл, которого нет в моде.
		data, err := io.ReadAll(io.LimitReader(rc, budgetLeft+1))
		_ = rc.Close()
		if err != nil || int64(len(data)) > budgetLeft {
			continue
		}
		*total += int64(len(data))
		digest := blake3.Sum256(data)
		if _, dup := seen[digest]; dup {
			continue
		}
		seen[digest] = struct{}{}
		hash := make([]byte, len(digest))
		copy(hash, digest[:])
		*out = append(*out, &corev1.NestedJar{
			Blake3: hash,
			Size:   uint64(len(data)),
		})
		collectNested(bytes.NewReader(data), int64(len(data)), budget, out, seen, total)
	}
}
