package main

import (
	"encoding/json"
	"strings"
)

// Проверка ответа консоли до выдачи модели. Код 200 и JSON ещё не значат, что ответ
// по существу: {"incident":{"error":"…"}} после формы полей стал бы пустой карточкой, а
// {"rows":false} — «ничего не найдено». Проверяется только главное: тип списков, поля,
// по которым строка или объект опознаются, и что ответ — про то, о чём спрашивали.
// Пустой список — нормальный ответ, незнакомые поля допустимы. Проверяется каждый
// вложенный список и объект, который форма профиля (redact.Shape) урезает: иначе
// {"error":"…"} внутри него превратился бы в {} (TestErrorInAnyNestedObjectIsError).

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

func isString(v any) bool {
	_, ok := v.(string)
	return ok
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

// optional — поля нет либо оно проходит проверку.
func optional(doc map[string]any, key string, check func(any) bool) bool {
	v, ok := doc[key]
	return !ok || check(v)
}

// listWith — список объектов, у каждого из которых поле field проходит проверку.
func listWith(field string, check func(any) bool) func(any) bool {
	return func(v any) bool {
		return listOf(v, func(x any) bool { return check(object(x)[field]) })
	}
}

// rowsWith — список key из объектов с непустым полем field.
func rowsWith(key, field string) answerCheck {
	return func(doc map[string]any) bool {
		return listWith(field, filled)(doc[key])
	}
}

// searchAnswer — строки и, если есть, фасеты.
func searchAnswer(doc map[string]any) bool {
	return rowsWith("rows", "time")(doc) && optional(doc, "facets", func(v any) bool {
		return listOf(v, func(x any) bool {
			f := object(x)
			return filled(f["field"]) && listOf(f["values"], func(y any) bool {
				val := object(y)
				return isString(val["value"]) && isNumber(val["count"])
			})
		})
	})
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
		return incidentRowOK(doc["incident"]) && sameIncident(object(doc["incident"])["incident_id"], id) &&
			optional(doc, "history", listWith("changed_at", filled)) && optional(doc, "actions", listWith("ts", filled)) &&
			optional(doc, "comments", listWith("created_at", filled)) &&
			optional(doc, "verdict", func(v any) bool { // null — анализа нет или он скрыт до ответа человека
				return v == nil || sameIncident(object(v)["incident_id"], id) && filled(object(v)["evaluated_at"])
			})
	}
}

// sourcesAnswer — имя источника может быть пустой строкой: так его записал отправитель.
func sourcesAnswer(doc map[string]any) bool {
	return listWith("source", isString)(doc["sources"])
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

// jsSpace — что убирает String.prototype.trim, которым консоль обрезает alias: пробелы и
// переводы строк ECMAScript. unicode.IsSpace не подходит: в нём есть U+0085 и нет U+FEFF.
const jsSpace = "\t\n\v\f\r \u00a0\u1680\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200a\u2028\u2029\u202f\u205f\u3000\ufeff"

func jsTrim(s string) string { return strings.Trim(s, jsSpace) }

// resolveAnswer — status и число персон согласованы, как в resolveStatus консоли.
func resolveAnswer(alias string) answerCheck {
	return func(doc map[string]any) bool {
		got, ok := doc["alias"].(string)
		if !ok || !strings.EqualFold(jsTrim(got), jsTrim(alias)) || !rowsWith("matches", "person_id")(doc) {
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
		if object(doc["person"])["person_id"] != personID || !rowsWith("timeline", "ts")(doc) || !listWith("id", validIncidentID)(doc["incidents"]) {
			return false
		}
		for _, k := range []string{"logins", "hosts", "network", "apps", "changes"} { // те же строки, что в таймлайне
			if !optional(doc, k, listWith("ts", filled)) {
				return false
			}
		}
		alias := func(v any) bool {
			return listOf(v, func(x any) bool { return filled(object(x)["kind"]) && isString(object(x)["value"]) })
		}
		return optional(doc, "aliases", alias) && optional(doc, "ambiguous", alias) && optional(doc, "sources", listWith("source", isString)) &&
			optional(doc, "range", func(v any) bool { return filled(object(v)["from"]) && filled(object(v)["to"]) }) &&
			optional(doc, "summary", func(v any) bool {
				sum := object(v)
				return isNumber(sum["events"]) && listWith("node", filled)(sum["nodes"]) && listWith("src_ip", filled)(sum["src_ips"])
			})
	}
}
