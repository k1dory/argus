package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/devitex-soft/argus/engine/internal/rules"
)

// Слишком длинная инструкция одного пользовательского правила не отключает ни его, ни
// остальной каталог — на старте, при перечитывании и в CLI. Причина видна в GET /rules.
func TestLongInstructionKeepsUserRules(t *testing.T) {
	shipped, user := t.TempDir(), t.TempDir()
	write := func(dir, id, instruction string) {
		t.Helper()
		body := "title: " + id + "\nid: " + id + "\nlevel: high\ndetection:\n  selection:\n    action: " + id + "\nanalyst:\n  instruction: " + instruction + "\n"
		if err := os.WriteFile(filepath.Join(dir, id+".yml"), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	write(shipped, "r-ship", "ok")
	write(user, "r-long", strings.Repeat("a", rules.MaxInstruction+1))
	write(user, "r-near", "ok")
	dirs := ruleSet{shipped: shipped, user: user}

	started, rejected := loadForRun(dirs)
	if len(started) != 3 || len(rejected) != 0 {
		t.Fatalf("старт: правил %d, отказы %v", len(started), rejected)
	}
	if cli, bad, err := dirs.load(); err != nil || len(cli) != 3 || len(bad) != 0 {
		t.Fatalf("rules list/test: правил %d, отказы %v, %v", len(cli), bad, err)
	}

	e := &engine{dirs: dirs, token: "secret"}
	e.rules.Store(&started)
	if bad := e.maybeReload(true); len(bad) != 0 || len(e.current()) != 3 {
		t.Fatalf("перечитывание: правил %d, отказы %v", len(e.current()), bad)
	}
	code, body := do(t, e.handler(), "GET", "/rules", "secret", "")
	var items []struct{ ID, Instruction, InstructionVersion, InstructionProblem string }
	if err := json.Unmarshal([]byte(body), &items); code != 200 || err != nil {
		t.Fatalf("%d %v", code, err)
	}
	for _, it := range items {
		long := it.ID == "r-long"
		if long != (it.Instruction == "") || long != (it.InstructionVersion == "") || long != strings.Contains(it.InstructionProblem, "analyst.instruction") {
			t.Errorf("%s: инструкция %d байт, версия %q, проблема %q", it.ID, len(it.Instruction), it.InstructionVersion, it.InstructionProblem)
		}
	}
}
