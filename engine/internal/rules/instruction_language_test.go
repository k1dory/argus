package rules

import (
	"strings"
	"testing"
)

// Слишком длинный вариант одного языка не влияет на другой и не подменяется им.
func TestInstructionTooLongPerLanguage(t *testing.T) {
	long := strings.Repeat("a", MaxInstruction+1)
	for _, tc := range []struct {
		name, ru, en string
		english      bool
		want         string
		problem      bool
	}{
		{"обе в пределах, ru", "ru", "en", false, "ru", false},
		{"обе в пределах, en", "ru", "en", true, "en", false},
		{"en нет", "ru", "", true, "ru", false},
		{"длинная en, установка ru", "ru", long, false, "ru", true},
		{"длинная en, установка en", "ru", long, true, "", true},
		{"длинная ru, установка en", long, "en", true, "en", true},
		{"длинная ru, установка ru", long, "en", false, "", true},
	} {
		a := Analyst{Instruction: tc.ru, InstructionEN: tc.en}
		a.resolveInstruction(tc.english)
		if a.Instruction != tc.want || (a.InstructionProblem != "") != tc.problem {
			t.Errorf("%s: %.20q, проблема %q", tc.name, a.Instruction, a.InstructionProblem)
		}
	}
}
