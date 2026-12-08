package telemetry

import (
	"errors"
	"net/url"
	"regexp"
	"strings"
	"unicode/utf8"
)

// maxText — потолок текста ошибки в спане (символов).
const maxText = 256

var (
	// Адрес: остаются схема и хост; учётка, путь (в нём бывает токен —
	// api.telegram.org/bot<токен>/…), query (SQL ClickHouse) и фрагмент вырезаются.
	urlRe = regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.\-]*)://(?:[^\s/?#"'<>@]*@)?([^\s/?#"'<>]*)[^\s"<>]*`)
	// Пара «ключ=значение» / «ключ: значение» с секретным ключом.
	kvRe = regexp.MustCompile(`(?i)\b((?:[a-z0-9_\-]*_)?(?:authorization|bearer|token|secret|password|passwd|pwd|api[_\-]?key|apikey|access[_\-]?key|private[_\-]?key|signature|cookie|session|credential)s?)(\s*[:=]\s*)("[^"]*"|'[^']*'|[^\s,;&"']+)`)
	// Схема авторизации со значением: «Bearer <токен>», «Basic <base64>».
	authRe = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[^\s,;"']+`)
	// Длинная непрозрачная строка: токен, ключ, хеш, JWT.
	opaqueRe = regexp.MustCompile(`[A-Za-z0-9+/_\-]{32,}(?:\.[A-Za-z0-9+/_\-]{8,})*={0,2}`)
)

// Redact — текст, который можно положить в спан или журнал телеметрии: адреса
// без учётки, пути и query, значения секретных ключей и длинные непрозрачные
// строки — [REDACTED]; не длиннее maxText символов.
func Redact(s string) string {
	s = strings.ToValidUTF8(s, "?")
	s = urlRe.ReplaceAllString(s, "$1://$2")
	s = authRe.ReplaceAllString(s, "$1 [REDACTED]") // до kvRe: «Authorization: Bearer x»
	s = kvRe.ReplaceAllString(s, "$1$2[REDACTED]")
	s = opaqueRe.ReplaceAllString(s, "[REDACTED]")
	if utf8.RuneCountInString(s) > maxText {
		r := []rune(s)
		s = string(r[:maxText]) + "…"
	}
	return s
}

// ErrorText — текст ошибки для спана. Ошибка http.Client (*url.Error) несёт
// полный адрес запроса — с SQL в query ClickHouse или токеном в пути: от него
// остаются операция и хост.
func ErrorText(err error) string {
	if err == nil {
		return ""
	}
	var ue *url.Error
	if errors.As(err, &ue) {
		host := "?"
		if u, perr := url.Parse(ue.URL); perr == nil && u.Host != "" {
			host = u.Host
		}
		inner := "error"
		if ue.Err != nil {
			inner = ue.Err.Error()
		}
		return Redact(ue.Op + " " + host + ": " + inner)
	}
	return Redact(err.Error())
}
