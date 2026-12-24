package rules

import (
	"bytes"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const instructionRule = `title: t
id: t-1
level: high
detection:
  selection:
    event.action: x
analyst:
  profile: on-prem-strict
`

func loadInstruction(t *testing.T, extra string) (*Rule, error) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "r.yml")
	if err := os.WriteFile(p, []byte(instructionRule+extra), 0o600); err != nil {
		t.Fatal(err)
	}
	return LoadFile(p)
}

func TestInstructionVersionFollowsText(t *testing.T) {
	none, err := loadInstruction(t, "")
	if err != nil || none.Analyst.InstructionVersion() != "" {
		t.Fatalf("без инструкции версии нет: %q, %v", none.Analyst.InstructionVersion(), err)
	}
	a, err := loadInstruction(t, "  instruction: |\n    Проверь вход.\n")
	if err != nil {
		t.Fatal(err)
	}
	same, _ := loadInstruction(t, "  instruction: 'Проверь вход.'\n")
	other, _ := loadInstruction(t, "  instruction: Проверь выход.\n")
	v := a.Analyst.InstructionVersion()
	if len(v) != 12 || same.Analyst.InstructionVersion() != v || other.Analyst.InstructionVersion() == v {
		t.Fatalf("версия зависит только от текста: %q %q %q", v, same.Analyst.InstructionVersion(), other.Analyst.InstructionVersion())
	}
}

// Слишком длинная инструкция не применяется целиком и с предупреждением, а правило
// остаётся: отказ файла отключил бы весь пользовательский каталог.
func TestInstructionTooLong(t *testing.T) {
	var logs bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, nil)))
	t.Cleanup(func() { slog.SetDefault(prev) })
	for _, field := range []string{"instruction", "instruction_en"} {
		logs.Reset()
		r, err := loadInstruction(t, "  "+field+": "+strings.Repeat("a", MaxInstruction+1)+"\n")
		if err != nil {
			t.Fatalf("%s: правило отвергнуто: %v", field, err)
		}
		if r.Analyst.Instruction != "" || r.Analyst.InstructionEN != "" || r.Analyst.InstructionVersion() != "" {
			t.Fatalf("%s: инструкция применена", field)
		}
		if !strings.Contains(r.Analyst.InstructionProblem, "analyst."+field+":") || !strings.Contains(logs.String(), "analyst."+field+":") || !strings.Contains(logs.String(), "t-1") {
			t.Fatalf("%s: нет предупреждения: %q, журнал %s", field, r.Analyst.InstructionProblem, logs.String())
		}
		logs.Reset()
		r, err = loadInstruction(t, "  "+field+": "+strings.Repeat("a", MaxInstruction)+"\n")
		if err != nil || r.Analyst.InstructionProblem != "" || logs.Len() != 0 || len(r.Analyst.Instruction+r.Analyst.InstructionEN) != MaxInstruction {
			t.Fatalf("%s: ровно предел: %v, %q, журнал %s", field, err, r.Analyst.InstructionProblem, logs.String())
		}
	}
}

// Поставляемая инструкция всегда на двух языках: иначе английская установка
// отдала бы агенту русский текст.
func TestShippedInstructionsBilingual(t *testing.T) {
	files, err := filepath.Glob("../../../rules/*.yml")
	if err != nil || len(files) == 0 {
		t.Fatalf("правила не найдены: %v", err)
	}
	n := 0
	for _, f := range files {
		r, err := LoadFile(f)
		if err != nil {
			t.Fatalf("%s: %v", f, err)
		}
		if (r.Analyst.Instruction == "") != (r.Analyst.InstructionEN == "") {
			t.Errorf("%s: инструкция есть только на одном языке", f)
		}
		if r.Analyst.InstructionProblem != "" {
			t.Errorf("%s: %s", f, r.Analyst.InstructionProblem)
		}
		if r.Analyst.Instruction != "" {
			n++
		}
	}
	if n < 5 {
		t.Errorf("инструкций %d, ожидалось не меньше 5", n)
	}
}
