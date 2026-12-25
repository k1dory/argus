package main

import (
	"strings"
	"testing"
)

// Инструкция есть, но движок её не применил: агент узнаёт причину, а не «инструкции нет».
// Прежняя консоль поля не присылает — тогда ответ прежний.
func TestInstructionProblemReachesAgent(t *testing.T) {
	const problem = "analyst.instruction: 9000 байт, не больше 8192 — инструкция не применена"
	const base = `{"incident_id":"INC-7","rule_id":"r-1","rule_title":"T","instruction":null`
	for _, profileName := range []string{profileFull, profileTriage} {
		get := func(body string) (string, bool) {
			return sessionTo(t, answers(body), profileName).call("get_instruction", map[string]any{"id": "INC-7"})
		}
		out, isErr := get(base + `,"instruction_problem":"` + problem + `"}`)
		if isErr || !strings.Contains(out, problem) || strings.Contains(out, "нет инструкции") || !strings.Contains(out, generalOrder) || !strings.Contains(out, `instruction_version: ""`) {
			t.Errorf("%s, с причиной: %s", profileName, out)
		}
		for _, body := range []string{base + `}`, base + `,"instruction_problem":""}`, base + `,"instruction_problem":null}`} {
			if out, isErr := get(body); isErr || !strings.Contains(out, noInstruction) || strings.Contains(out, "не применена") {
				t.Errorf("%s, без причины: %s", profileName, out)
			}
		}
		if out, isErr := get(base + `,"instruction_problem":{"a":1}}`); !isErr {
			t.Errorf("%s, поле не того типа: %s", profileName, out)
		}
		// Та же редакция, что у текста инструкции.
		out, _ = get(base + `,"instruction_problem":"password=hunter2secret user=i.petrov"}`)
		if strings.Contains(out, "hunter2secret") || profileName == profileTriage && strings.Contains(out, "i.petrov") {
			t.Errorf("%s: не отредактировано: %s", profileName, out)
		}
	}
}

func TestTrialQueueShowsInstructionProblem(t *testing.T) {
	const body = `{"rule_id":"r-1","agent":"agent","instruction_version":"","instruction_problem":"слишком длинная password=hunter2secret","queue":{"total":0,"done":0,"incidents":[]}}`
	for _, profileName := range []string{profileFull, profileTriage} {
		out, isErr := sessionTo(t, answers(body), profileName).call("trial_queue", map[string]any{"rule_id": "r-1"})
		if isErr || !strings.Contains(out, `"instruction_problem":"слишком длинная`) || strings.Contains(out, "hunter2secret") {
			t.Errorf("%s: %s", profileName, out)
		}
	}
}
