package scripts_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Docker пишет только трассу. Дешифратор умеет вернуть валидный архив с
// ненулевым кодом: до завершения всей цепочки менять хранилища ещё рано.
const restoreDocker = `#!/usr/bin/env bash
set -euo pipefail
case "$*" in
 "compose config"*) echo '{"name":"example"}' ;;
 "compose ps"*) echo "${SERVICES:-clickhouse}" ;;
 *"system.tables"*) echo "${TABLES:-0}" ;;
 *"RESTORE DATABASE"*)
   echo "restore $*" >>"$TRACE"
   [ "$(cat "$TRACE.owner")" = clickhouse ] || { echo "CANNOT_OPEN_FILE: Permission denied" >&2; exit 243; }
   exit "${DB_EXIT:-0}" ;;
 "compose cp"*) echo copy >>"$TRACE"; echo host >"$TRACE.owner" ;; # права и владелец — как на хосте
 "compose exec"*"-u 0 clickhouse"*"chown clickhouse:clickhouse"*"/backups/restore-"*)
   [ -z "${CHOWN_EXIT:-}" ] || exit "$CHOWN_EXIT"
   echo clickhouse >"$TRACE.owner" ;;
 "compose exec"*"rm -f /var/lib/clickhouse/backups/restore-"*) echo unstage >>"$TRACE" ;;
 "compose exec"*) : ;;
 "volume create"*) echo temp ;;
 "volume rm"*) echo cleanup >>"$TRACE" ;;
 run*)
   case "$*" in
    *"rm -rf /v"*) echo destructive >>"$TRACE"; cat >/dev/null ;;
    *"/stage:ro"*) echo install >>"$TRACE" ;;
    *"/stage"*) echo stage >>"$TRACE"; gzip -dc | tar tf - >/dev/null ;;
    *) exit "${DEST_EXIT:-0}" ;;
   esac ;;
 *) echo "unexpected docker $*" >&2; exit 2 ;;
esac
`

func restoreFixture(t *testing.T, option string) (string, string, error) {
	t.Helper()
	root := t.TempDir()
	bin := filepath.Join(root, "bin")
	for _, p := range []string{bin, filepath.Join(root, "scripts")} {
		if err := os.Mkdir(p, 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(p string, b []byte) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(root, p), b, 0700); err != nil {
			t.Fatal(err)
		}
	}
	src, err := os.ReadFile("restore.sh")
	if err != nil {
		t.Fatal(err)
	}
	write("scripts/restore.sh", src)
	write("bin/docker", []byte(restoreDocker))
	write("scripts/argus", []byte("#!/bin/sh\necho \"argus $*\" >>\"$TRACE\"\n"))
	if option == "readonly" {
		write("bin/flock", []byte("#!/bin/sh\nexit 0\n"))
		// Воспроизводим невозможность создать файл блокировки даже под root.
		if err := os.Mkdir(filepath.Join(root, ".backup.lock"), 0500); err != nil {
			t.Fatal(err)
		}
	}
	write("bin/age", []byte(`#!/bin/bash
cat "$4"
if [[ "$4" == *collector-state* ]]; then exit "${AGE_EXIT:-0}"; fi
`))
	const name = "argus-20261213T010101Z"
	write(name+".zip", []byte("snapshot"))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&tar.Header{Name: "state", Mode: 0600}); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gz.Close(); err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"-shipper-state.tar.gz", "-web-auth.tar.gz.age", "-collector-state.tar.gz.age"} {
		b := buf.Bytes()
		if strings.Contains(s, "collector-state") {
			if option == "missing" {
				continue
			}
			if option == "broken" {
				b = []byte("invalid gzip")
			}
		}
		write(name+s, b)
	}
	trace := filepath.Join(root, "trace")
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "bash", filepath.Join(root, "scripts", "restore.sh"), name)
	cmd.Env = []string{"PATH=" + bin + ":" + os.Getenv("PATH"), "BACKUP_DIR=" + root, "TRACE=" + trace, "BACKUP_AGE_IDENTITY=dummy", "CLICKHOUSE_PASSWORD=test"}
	if strings.Contains(option, "=") {
		cmd.Env = append(cmd.Env, option)
	}
	out, err := cmd.CombinedOutput()
	b, _ := os.ReadFile(trace)
	return string(b), string(out), err
}

func TestRestoreNonemptyDatabase(t *testing.T) {
	trace, out, err := restoreFixture(t, "TABLES=1")
	if err == nil || strings.Contains(trace, "restore ") || strings.Contains(trace, "copy") || !strings.Contains(out, "argus") {
		t.Fatalf("must reject populated DB before copy: %v\n%s\n%s", err, trace, out)
	}
}

func TestRestorePreflight(t *testing.T) {
	for _, option := range []string{"AGE_EXIT=1", "broken", "missing", "DEST_EXIT=1", "SERVICES=clickhouse\ncollector"} {
		t.Run(option, func(t *testing.T) {
			trace, out, err := restoreFixture(t, option)
			if err == nil || strings.Contains(trace, "restore ") || strings.Contains(trace, "install") || strings.Contains(trace, "destructive") || strings.Contains(trace, "copy") {
				t.Fatalf("preflight failed too late: %v\n%s\n%s", err, trace, out)
			}
			if strings.Contains(trace, "stage") && !strings.Contains(trace, "cleanup") {
				t.Fatal("temporary volume leaked")
			}
		})
	}
}

func TestRestoreValidatedVolumes(t *testing.T) {
	for _, option := range []string{"", "DB_EXIT=1"} {
		trace, out, err := restoreFixture(t, option)
		before, after, ok := strings.Cut(trace, "restore ")
		if !ok || strings.Count(before, "stage") != 3 || strings.Contains(trace, "allow_non_empty_tables=true") || strings.Contains(trace, "destructive") || !strings.Contains(after, "cleanup") {
			t.Fatalf("wrong restore ordering: %v\n%s\n%s", err, trace, out)
		}
		if option == "" {
			// Тома новые: установка должна узнать их и после docker compose down.
			_, claimed, _ := strings.Cut(after, "install")
			if err != nil || !strings.Contains(claimed, "argus claim ") || !strings.Contains(claimed, "_web-auth ") || !strings.Contains(claimed, "_shipper-state ") || !strings.Contains(claimed, "_collector-state") {
				t.Fatalf("restore failed: %v\n%s\n%s", err, trace, out)
			}
		} else if err == nil || strings.Contains(trace, "install") || strings.Contains(trace, "claim") {
			t.Fatalf("must not install volumes if RESTORE fails: %v\n%s\n%s", err, trace, out)
		}
	}
}

func TestRestoreReadOnlyBackup(t *testing.T) {
	trace, out, err := restoreFixture(t, "readonly")
	if err != nil || !strings.Contains(trace, "install") {
		t.Fatalf("read-only backup failed: %v %s", err, out)
	}
}

// Архив на хосте закрыт (0600), сервер в контейнере работает не под root: без
// смены владельца копии RESTORE падал с Permission denied. Копию убираем всегда.
func TestRestoreStagedCopy(t *testing.T) {
	for _, option := range []string{"", "DB_EXIT=1", "CHOWN_EXIT=1"} {
		t.Run(option, func(t *testing.T) {
			trace, out, err := restoreFixture(t, option)
			if (err == nil) != (option == "") {
				t.Fatalf("unexpected result: %v\n%s\n%s", err, trace, out)
			}
			if _, after, ok := strings.Cut(trace, "copy"); !ok || !strings.Contains(after, "unstage") {
				t.Fatalf("copy left in container:\n%s", trace)
			}
			if option == "CHOWN_EXIT=1" && strings.Contains(trace, "restore ") {
				t.Fatalf("RESTORE from unreadable copy:\n%s", trace)
			}
		})
	}
}
