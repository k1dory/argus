package main

import (
	"encoding/json"
	"strings"
)

// Проверка ответа консоли до выдачи модели. Код 200 и JSON ещё не значат, что ответ
// по существу: {"incident":{"error":"…"}} после формы полей стал бы пустой карточкой, а
// {"rows":false} — «ничего не найдено». Проверяется только главное: тип списков, поля,
// по которым строка или объект опознаются, и что ответ — про то, о чём спрашивали.
// Пустой список — нормальный ответ, незнакомые поля допустимы.

// answerCheck — ответ похож на ответ этого метода API.
type answerCheck func(doc map[string]any) bool

func object(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func filled(v any) bool {
	s, ok := v.(string)
	return ok && s != ""
}

func isNumber(v any) bool {
	_, ok := v.(json.Number)
	return ok
}

// listOf — массив, каждый элемент которого проходит проверку.
func listOf(v any, item func(any) bool) bool {
	list, ok := v.([]any)
	if !ok {
		return false
	}
	for _, x := range list {
		if !item(x) {
			return false
		}
	}
	return true
}

// rowsWith — список key из объектов с непустым полем field.
func rowsWith(key, field string) answerCheck {
	return func(doc map[string]any) bool {
		return listOf(doc[key], func(x any) bool { return filled(object(x)[field]) })
	}
}

// sameIncident — один и тот же инцидент без учёта регистра и ведущих нулей.
func sameIncident(got any, want string) bool {
	s, _ := got.(string)
	id, err := incidentID(s)
	return err == nil && incidentNumber(id) == incidentNumber(want)
}

func incidentNumber(id string) string {
	return strings.TrimLeft(strings.TrimPrefix(strings.ToUpper(id), "INC-"), "0")
}

func validIncidentID(v any) bool {
	s, ok := v.(string)
	return ok && incidentIDRe.MatchString(s)
}

func incidentRowOK(v any) bool {
	row := object(v)
	return validIncidentID(row["incident_id"]) && filled(row["rule_id"])
}

func incidentsAnswer(doc map[string]any) bool { return listOf(doc["rows"], incidentRowOK) }

func cardAnswer(id string) answerCheck {
	return func(doc map[string]any) bool {
		return incidentRowOK(doc["incident"]) && sameIncident(object(doc["incident"])["incident_id"], id)
	}
}

// sourcesAnswer — имя источника может быть пустой строкой: так его записал отправитель.
func sourcesAnswer(doc map[string]any) bool {
	return listOf(doc["sources"], func(x any) bool { _, ok := object(x)["source"].(string); return ok })
}

func instructionAnswer(id string) answerCheck {
	return func(doc map[string]any) bool {
		v, ok := doc["instruction"] // null — у правила её нет; нет поля — ответ не консоли
		in := object(v)
		return ok && sameIncident(doc["incident_id"], id) && filled(doc["rule_id"]) &&
			(v == nil || filled(in["text"]) && filled(in["version"]))
	}
}

func trialAnswer(rule string) answerCheck {
	return func(doc map[string]any) bool {
		_, version := doc["instruction_version"].(string) // пусто — у правила нет инструкции
		q := object(doc["queue"])
		return version && doc["rule_id"] == rule && isNumber(q["total"]) && isNumber(q["done"]) && listOf(q["incidents"], validIncidentID)
	}
}

// resolveAnswer — status и число персон согласованы, как в resolveStatus консоли.
func resolveAnswer(alias string) answerCheck {
	norm := func(s string) string { return strings.TrimSpace(strings.Trim(s, "\ufeff")) }
	return func(doc map[string]any) bool {
		got, ok := doc["alias"].(string)
		if !ok || !strings.EqualFold(norm(got), norm(alias)) || !rowsWith("matches", "person_id")(doc) {
			return false
		}
		n := len(doc["matches"].([]any))
		switch doc["status"] {
		case "resolved":
			return n == 1
		case "unbound":
			return n == 0
		case "ambiguous":
			return n > 1
		}
		return false
	}
}

// actorAnswer — паспорт этой персоны; инциденты и таймлайн консоль отдаёт всегда, раздел,
// который не загрузился, — пустым списком и строкой в missing.
func actorAnswer(personID string) answerCheck {
	return func(doc map[string]any) bool {
		if object(doc["person"])["person_id"] != personID ||
			!rowsWith("timeline", "ts")(doc) || !listOf(doc["incidents"], func(x any) bool { return validIncidentID(object(x)["id"]) }) {
			return false
		}
		for _, k := range []string{"logins", "hosts", "network", "apps", "changes", "aliases", "ambiguous", "sources"} {
			if v, ok := doc[k]; ok && !listOf(v, func(x any) bool { return object(x) != nil }) {
				return false
			}
		}
		return true
	}
}
