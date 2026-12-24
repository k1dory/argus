package rules

import (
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

func TestInstructionTooLong(t *testing.T) {
	for _, field := range []string{"instruction", "instruction_en"} {
		_, err := loadInstruction(t, "  "+field+": "+strings.Repeat("a", MaxInstruction+1)+"\n")
		if err == nil || !strings.Contains(err.Error(), "analyst."+field) {
			t.Fatalf("%s: ожидался отказ, получено %v", field, err)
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
		if r.Analyst.Instruction != "" {
			n++
		}
	}
	if n < 5 {
		t.Errorf("инструкций %d, ожидалось не меньше 5", n)
	}
}
