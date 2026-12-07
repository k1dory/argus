package scripts_test

// Пакет трассировки Go-сервисов: канон — engine/internal/telemetry, копии в
// collector/ и mcp/ (у коллектора свой контекст сборки docker без buildx — общий
// модуль с replace туда не попадёт). Копии должны совпадать побайтно, а версии
// go.opentelemetry.io — во всех модулях одни. Обновить копии: make telemetry-sync.

import (
	"bufio"
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTelemetryCopiesInSync(t *testing.T) {
	root := ".."
	canon := filepath.Join(root, "engine", "internal", "telemetry")
	files, err := filepath.Glob(filepath.Join(canon, "*.go"))
	if err != nil || len(files) == 0 {
		t.Fatalf("канон %s: %v", canon, err)
	}
	for _, mod := range []string{"collector", "mcp"} {
		dir := filepath.Join(root, mod, "internal", "telemetry")
		copies, _ := filepath.Glob(filepath.Join(dir, "*.go"))
		if len(copies) != len(files) {
			t.Errorf("%s: %d файлов, в каноне %d — make telemetry-sync", dir, len(copies), len(files))
		}
		for _, f := range files {
			want, _ := os.ReadFile(f)
			got, err := os.ReadFile(filepath.Join(dir, filepath.Base(f)))
			if err != nil || !bytes.Equal(got, want) {
				t.Errorf("%s/%s расходится с каноном — make telemetry-sync", dir, filepath.Base(f))
			}
		}
	}
	versions := map[string]map[string]string{} // модуль otel → go.mod → версия
	for _, mod := range []string{"engine", "collector", "mcp"} {
		f, err := os.Open(filepath.Join(root, mod, "go.mod"))
		if err != nil {
			t.Fatal(err)
		}
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			fields := strings.Fields(strings.TrimPrefix(strings.TrimSpace(sc.Text()), "require "))
			if len(fields) >= 2 && strings.HasPrefix(fields[0], "go.opentelemetry.io/otel") {
				if versions[fields[0]] == nil {
					versions[fields[0]] = map[string]string{}
				}
				versions[fields[0]][mod] = fields[1]
			}
		}
		f.Close()
	}
	for dep, byMod := range versions {
		seen := ""
		for _, v := range byMod {
			if seen != "" && v != seen {
				t.Errorf("%s: разные версии по модулям %v", dep, byMod)
				break
			}
			seen = v
		}
	}
}
