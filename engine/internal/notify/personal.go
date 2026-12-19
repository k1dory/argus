package notify

import (
	"fmt"
	"sort"
	"strings"
	"sync"
	"time"
)

// PersonalChange — изменение инцидента для личного письма ответственному.
// Все поля — собственные данные ARGUS: номер, заголовок правила, статус,
// фиксированная фраза о сути изменения и имя пользователя консоли. Текст
// событий, причины и заметки сюда не попадают.
type PersonalChange struct {
	IncidentID string
	Title      string // заголовок правила
	Status     string // статус после изменения (код)
	What       string // фиксированная фраза: «назначен вам», «новые события» …
	By         string // кто изменил: пользователь консоли или ARGUS
	Events     uint32 // событий в инциденте после изменения, 0 — не менялось
	// Urgent — действие человека (назначение, снятие): ящик получателя
	// отправляется в течение PersonalDigest.urgent, а не через calm.
	Urgent bool
}

// PersonalMessage — готовое письмо одному сотруднику консоли.
type PersonalMessage struct {
	Recipient string // имя пользователя консоли, адрес ищет вызывающий
	Subject   string
	Body      string
}

// PersonalDigest копит изменения по получателю: первое изменение открывает
// ящик, по истечении окна все накопленные изменения уходят одним письмом.
// Окно короткое, если в ящике есть действие человека, и длинное, если только
// работа корреляции (новые события по инциденту приходят каждый цикл).
// Так у одного сотрудника не больше письма в минуту при групповом назначении
// и не больше письма в calm при непрерывно растущем инциденте.
type PersonalDigest struct {
	mu     sync.Mutex
	urgent time.Duration
	calm   time.Duration
	nowFn  func() time.Time
	boxes  map[string]*personalBox
}

// personalMaxItems — потолок инцидентов в одном ящике: дальше только счёт.
const personalMaxItems = 200

// personalShown — сколько инцидентов перечисляется в письме.
const personalShown = 30

type personalBox struct {
	start   time.Time
	urgent  bool
	items   map[string]*personalItem
	order   []string
	dropped map[string]bool // инциденты сверх personalMaxItems
}

type personalItem struct {
	id, title, status string
	events            uint32
	what              []string
	by                []string
}

func NewPersonalDigest(urgent, calm time.Duration) *PersonalDigest {
	if urgent <= 0 {
		urgent = time.Minute
	}
	if calm < urgent {
		calm = urgent
	}
	return &PersonalDigest{urgent: urgent, calm: calm, nowFn: time.Now, boxes: map[string]*personalBox{}}
}

// Add кладёт изменение в ящик получателя.
func (d *PersonalDigest) Add(recipient string, c PersonalChange) {
	if recipient == "" || c.IncidentID == "" {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	b := d.boxes[recipient]
	if b == nil {
		b = &personalBox{start: d.nowFn(), items: map[string]*personalItem{}}
		d.boxes[recipient] = b
	}
	b.urgent = b.urgent || c.Urgent
	it := b.items[c.IncidentID]
	if it == nil {
		if len(b.items) >= personalMaxItems {
			if b.dropped == nil {
				b.dropped = map[string]bool{}
			}
			b.dropped[c.IncidentID] = true
			return
		}
		it = &personalItem{id: c.IncidentID}
		b.items[c.IncidentID] = it
		b.order = append(b.order, c.IncidentID)
	}
	if c.Title != "" {
		it.title = oneLine(c.Title)
	}
	if c.Status != "" {
		it.status = c.Status
	}
	if c.Events > 0 {
		it.events = c.Events
	}
	it.what = appendOnce(it.what, c.What)
	it.by = appendOnce(it.by, c.By)
}

// Flush — письма по ящикам, чьё окно истекло; вызывать каждый цикл движка.
// consoleURL без завершающего «/»; пустой — ссылки в письме нет.
func (d *PersonalDigest) Flush(consoleURL string) []PersonalMessage {
	d.mu.Lock()
	defer d.mu.Unlock()
	now := d.nowFn()
	var due []string
	for rcpt, b := range d.boxes {
		window := d.calm
		if b.urgent {
			window = d.urgent
		}
		if now.Sub(b.start) >= window {
			due = append(due, rcpt)
		}
	}
	sort.Strings(due)
	out := make([]PersonalMessage, 0, len(due))
	for _, rcpt := range due {
		b := d.boxes[rcpt]
		delete(d.boxes, rcpt)
		out = append(out, b.message(rcpt, consoleURL))
	}
	return out
}

func (b *personalBox) message(rcpt, consoleURL string) PersonalMessage {
	total := len(b.order) + len(b.dropped)
	var subject string
	if total == 1 {
		it := b.items[b.order[0]]
		subject = fmt.Sprintf("[ARGUS] %s: %s", it.id, strings.Join(it.what, ", "))
	} else {
		subject = fmt.Sprintf("[ARGUS] изменения по %d инцидентам, где вы ответственный", total)
	}
	var sb strings.Builder
	sb.WriteString("Изменения по инцидентам, где вы ответственный (или были им до изменения).\n")
	for i, id := range b.order {
		if i == personalShown {
			break
		}
		it := b.items[id]
		sb.WriteString("\n")
		sb.WriteString(it.id)
		if it.title != "" {
			sb.WriteString(" · " + it.title)
		}
		sb.WriteString("\n  " + strings.Join(it.what, "; "))
		if it.events > 0 {
			fmt.Fprintf(&sb, "; событий всего: %d", it.events)
		}
		sb.WriteString("\n")
		if it.status != "" {
			sb.WriteString("  статус: " + StatusText(it.status))
		}
		if len(it.by) > 0 {
			sb.WriteString(" · изменил: " + strings.Join(it.by, ", "))
		}
		sb.WriteString("\n")
		if consoleURL != "" {
			sb.WriteString("  " + consoleURL + "/incidents/" + it.id + "\n")
		}
	}
	if rest := total - min(len(b.order), personalShown); rest > 0 {
		fmt.Fprintf(&sb, "\nи ещё %d — откройте очередь «Мои» в консоли.\n", rest)
	}
	return PersonalMessage{Recipient: rcpt, Subject: subject, Body: sb.String()}
}

var statusText = map[string]string{
	"new": "новый", "in_progress": "в работе", "waiting_owner": "ждёт ответственного",
	"escalated": "эскалирован", "observing": "наблюдение", "closed": "закрыт",
	"false_positive": "ложное срабатывание",
}

// StatusText — подпись статуса для письма; неизвестный код — как есть.
func StatusText(code string) string {
	if t, ok := statusText[code]; ok {
		return t
	}
	return code
}

func appendOnce(list []string, v string) []string {
	if v == "" {
		return list
	}
	for _, x := range list {
		if x == v {
			return list
		}
	}
	return append(list, v)
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}
