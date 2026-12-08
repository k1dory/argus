// collector — приёмник событий ARGUS: syslog (RFC 5424/3164, CEF, LEEF),
// NetFlow v9 / IPFIX, вебхуки Kubernetes audit и GitLab. Всё нормализуется
// в единую схему и пишется батчами в argus.events.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	_ "time/tzdata" // пояса SYSLOG_PEER_TZ и в образе без /usr/share/zoneinfo

	"gopkg.in/yaml.v3"

	"github.com/devitex-soft/argus/collector/internal/asn"
	"github.com/devitex-soft/argus/collector/internal/listen"
	"github.com/devitex-soft/argus/collector/internal/model"
	"github.com/devitex-soft/argus/collector/internal/normalize"
	"github.com/devitex-soft/argus/collector/internal/parse"
	"github.com/devitex-soft/argus/collector/internal/pull"
	"github.com/devitex-soft/argus/collector/internal/sink"

	"github.com/devitex-soft/argus/collector/internal/telemetry"
)

// TLSConfig — приёмник RFC 5425. Пустой Addr — выключен; с непустым Addr в
// проде обязательны Cert и Key.
type TLSConfig struct {
	Addr     string `yaml:"addr"` // ":6514" — RFC 5425; пусто — выключено
	Cert     string `yaml:"cert"`
	Key      string `yaml:"key"`
	ClientCA string `yaml:"client_ca"` // PEM с CA клиентов → mTLS
}

// check — можно ли стартовать с такой конфигурацией: addr без cert/key вне
// стенда — отказ, а не самоподписанный сертификат в проде.
func (t TLSConfig) check(dev bool) error {
	if t.Addr != "" && (t.Cert == "" || t.Key == "") && !dev {
		return fmt.Errorf("syslog tls: задан addr %q без cert/key — в проде самоподписанный сертификат недопустим; задайте SYSLOG_TLS_CERT/SYSLOG_TLS_KEY или SYSLOG_TLS_ADDR= (пусто — выключить)", t.Addr)
	}
	return nil
}

type Config struct {
	Listeners struct {
		Syslog struct {
			UDP           string    `yaml:"udp"`
			TCP           string    `yaml:"tcp"`
			TLS           TLSConfig `yaml:"tls"`
			MaxConns      int       `yaml:"max_conns"`        // одновременных TCP/TLS-соединений (SYSLOG_TCP_MAX_CONNS)
			MaxConnsPerIP int       `yaml:"max_conns_per_ip"` // с одного IP (SYSLOG_TCP_MAX_CONNS_PER_IP)
		} `yaml:"syslog"`
		NetFlow struct {
			UDP       string `yaml:"udp"`
			Source    string `yaml:"source"`
			Exporters string `yaml:"exporters"` // CIDR через запятую; пусто — все (NETFLOW_EXPORTERS)
		} `yaml:"netflow"`
		HTTP struct {
			Addr  string `yaml:"addr"`
			Token string `yaml:"token"`
		} `yaml:"http"`
		// Файлы на хосте (bind-mount): audit-лог WAF в JSON, error-лог, JSON-лог Caddy.
		Files []struct {
			Path      string `yaml:"path"`
			Format    string `yaml:"format"`     // waf-audit | waf-coraza | lines
			Source    string `yaml:"source"`     // метка для health/metrics
			FromStart bool   `yaml:"from_start"` // читать с начала, а не с конца
			// Node — узел для событий, в которых отправитель его не назвал (Coraza в
			// error-логе пишет адрес контейнера, не имя); Attrs — постоянные атрибуты
			// файла (container: имя контейнера WAF). Пустые значения не ставятся.
			Node  string            `yaml:"node"`
			Attrs map[string]string `yaml:"attrs"`
		} `yaml:"files"`
	} `yaml:"listeners"`
	Sources   []normalize.SourceRule `yaml:"sources"`
	PIIFields []string               `yaml:"pii_fields"`
	K8s       struct {
		Cluster string `yaml:"cluster"`
	} `yaml:"k8s"`
	Batch struct {
		Size         int `yaml:"size"`
		FlushMs      int `yaml:"flush_ms"`
		PendingRows  int `yaml:"pending_rows"`  // потолок очереди батчей к ClickHouse по строкам (SINK_PENDING_ROWS)
		PendingBytes int `yaml:"pending_bytes"` // и по байтам (SINK_PENDING_BYTES, 512 МБ)
	} `yaml:"batch"`
	Falcon pull.FalconConfig `yaml:"falcon"`
	S3     []pull.S3Config   `yaml:"s3"`
}

func loadConfig(path string) (Config, error) {
	var c Config
	c.Listeners.Syslog.UDP, c.Listeners.Syslog.TCP = ":5514", ":5514"
	c.Listeners.NetFlow.UDP, c.Listeners.NetFlow.Source = ":2055", "netflow.core"
	c.Listeners.HTTP.Addr = ":8088"
	c.K8s.Cluster = "k8s"
	c.Batch.Size, c.Batch.FlushMs = 2000, 1000
	if path != "" {
		raw, err := os.ReadFile(path)
		if err != nil {
			return c, err
		}
		if err := yaml.Unmarshal([]byte(expandEnv(string(raw))), &c); err != nil {
			return c, err
		}
	}
	// переменные окружения — поверх файла, чтобы compose мог задать лимиты без правки yml
	if v, err := strconv.Atoi(os.Getenv("SYSLOG_TCP_MAX_CONNS")); err == nil && v > 0 {
		c.Listeners.Syslog.MaxConns = v
	}
	if v, err := strconv.Atoi(os.Getenv("SYSLOG_TCP_MAX_CONNS_PER_IP")); err == nil && v > 0 {
		c.Listeners.Syslog.MaxConnsPerIP = v
	}
	if v := os.Getenv("NETFLOW_EXPORTERS"); v != "" {
		c.Listeners.NetFlow.Exporters = v
	}
	if v := os.Getenv("SYSLOG_TLS_CLIENT_CA"); v != "" {
		c.Listeners.Syslog.TLS.ClientCA = v
	}
	if v, err := strconv.Atoi(os.Getenv("SINK_PENDING_ROWS")); err == nil && v > 0 {
		c.Batch.PendingRows = v
	}
	if c.Batch.PendingRows <= 0 {
		c.Batch.PendingRows = 200_000
	}
	if v, err := strconv.Atoi(os.Getenv("SINK_PENDING_BYTES")); err == nil && v > 0 {
		c.Batch.PendingBytes = v
	}
	if c.Batch.PendingBytes <= 0 {
		c.Batch.PendingBytes = sink.DefaultPendingBytes
	}
	return c, nil
}

func firstNonEmpty(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

// mergeAttrs — постоянные атрибуты источника (attrs: в collector.yml): только
// непустые значения и только там, где событие их не назвало само.
func mergeAttrs(e *model.Event, attrs map[string]string) {
	for k, v := range attrs {
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k == "" || v == "" || e.Attrs[k] != "" {
			continue
		}
		if e.Attrs == nil {
			e.Attrs = map[string]string{}
		}
		e.Attrs[k] = v
	}
}

// parseSyslogLine — одна строка syslog/файла/HTTP в событие. Разборщик выбирается по
// объявленному формату источника, а не по содержимому строки:
//  1. формат объявлен — только его разборщик, без проверок маркеров ModSecurity или CEF
//     в тексте: cef/leef — запись, с которой начинается сообщение приложения, waf-coraza —
//     только JSON Caddy. Не разобралось — syslog (и waf_unparsed=1, если это строка WAF);
//  2. формат не объявлен — syslog и вендорные разборщики. Похожее на CEF/LEEF/WAF
//     содержимое разборщик не выбирает: только предупреждение «необъявленный формат», а
//     строка WAF — syslog с waf_unparsed=1 (её не должен забрать Squid или Jenkins).
//
// Объявление — конфигурация (peer.Format: SYSLOG_PEER_FORMAT по адресу отправителя,
// files[].format), а если она молчит — SD-параметр [argus format="…"] от доверенного
// отправителя: HTTP-приём с токеном (агент) или TLS с проверенным клиентским сертификатом;
// от UDP/TCP/TLS без сертификата это просто данные.
// Происхождение (peer, peer_cn, scope) ставит только коллектор; в конце — повторная
// чистка значений, записанных после Ensure нормализатора.
func parseSyslogLine(norm *normalize.Normalizer, zones parse.PeerZones, line string, peer listen.Peer) (model.Event, bool) {
	sl, _ := parse.ParseSyslog(line)
	sl = sl.InZone(zones.Lookup(peer.Addr))
	format := peer.Format
	if format == "" && (peer.Transport == "http" || peer.CN != "") {
		if f := strings.TrimSpace(sl.Structured["argus.format"]); parse.ValidFormat(f) {
			format = f
		}
	}
	// Полезная нагрузка: текст после заголовка syslog, если он есть.
	payload := line
	if sl.Format != "raw" {
		payload = sl.Message
	}
	var e model.Event
	unparsedWAF := false
	switch format {
	case parse.FormatCEF:
		if rec, ok := appRecord(line, sl, "CEF:"); ok {
			if c, ok := parse.ParseCEF(rec); ok {
				e = norm.FromCEF(c, sl, line)
				break
			}
		}
		unparsedWAF = isWAFText(line, payload)
		e = norm.FromSyslog(sl, line)
		unrecognizedRecord(peer, format)
	case parse.FormatLEEF:
		if rec, ok := appRecord(line, sl, "LEEF:"); ok {
			if l, ok := parse.ParseLEEF(rec); ok {
				e = norm.FromLEEF(l, sl, line)
				break
			}
		}
		unparsedWAF = isWAFText(line, payload)
		e = norm.FromSyslog(sl, line)
		unrecognizedRecord(peer, format)
	case parse.FormatWAFCoraza:
		wf, ok := parse.ParseCorazaLine(payload)
		if !ok {
			unparsedWAF = isWAFText(line, payload)
			e = norm.FromSyslog(sl, line)
			break
		}
		if !wf.Final {
			return model.Event{}, false // промежуточная строка Warning по одному правилу
		}
		e = norm.FromWAF(wf, line)
		wafNode(&e, sl.Hostname, peer)
	default:
		// QNAP опознаётся по заголовку (qulogd): имя файла в его журнале доступа может
		// содержать «CEF:», «LEEF:» или «ModSecurity:» и разборщик не меняет.
		if qn, ok := parse.ParseQNAP(sl); ok {
			e = qn
			break
		}
		// Запись CEF/LEEF (в тех же трёх формах, что у объявленного) или строка WAF без
		// объявления — syslog с предупреждением, раньше вендорных разборщиков: URL
		// запроса в ней («/credentials») не должен выбрать Jenkins.
		if waf := isWAFText(line, payload); waf || recordMarker(line, sl) != "" {
			unparsedWAF = waf
			e = norm.FromSyslog(sl, line)
			undeclaredFormat(peer)
		} else if sq, ok := parse.ParseSquid(sl.Message, sl.Hostname); ok {
			e = sq
		} else if jk, ok := parse.ParseJenkins(sl.Message, sl.Hostname); ok {
			e = jk
		} else if mt, ok := parse.ParseMikroTik(sl); ok {
			e = mt
		} else if vr, ok := parse.ParseVRP(sl); ok {
			e = vr
		} else {
			e = norm.FromSyslog(sl, line)
			// По всей строке: ParseSyslog может съесть «CEF:» как TAG или часть HOSTNAME.
			if hasCEF(line) || hasLEEF(line) {
				undeclaredFormat(peer)
			}
		}
	}
	if unparsedWAF {
		if e.Attrs == nil {
			e.Attrs = map[string]string{}
		}
		e.Attrs["waf_unparsed"] = "1"
	}
	if e.Node == "" {
		e.Node = firstNonEmpty(peer.Node, peer.Addr)
	}
	// Отклонённый тег syslog (FromSyslog → syslog.generic + attrs.tag) — ключ поиска
	// прежнего источника: SD и чистка ключей ниже (ta<DEL>g → tag) не должны его стереть.
	rejectedTag := ""
	if e.Source == "syslog.generic" {
		rejectedTag = e.Attrs["tag"]
	}
	attrsFromStructured(&e, sl.Structured)
	// ПДн — после любого разборщика, общей проверкой: новый разборщик (VRP, MikroTik,
	// QNAP…) не может её пропустить, а analyst.Route по pii=1 держит инцидент локально.
	if e.PII == 0 && (normalize.HasPII(payload) || normalize.HasPII(sl.AppName)) {
		e.PII = 1
	}
	// Происхождение ставит только коллектор: peer — адрес соединения, peer_cn — только
	// из проверенного клиентского сертификата, scope считает emit по адресам.
	if e.Attrs == nil {
		e.Attrs = map[string]string{}
	}
	e.Attrs["peer"] = peer.Addr
	if peer.CN != "" {
		e.Attrs["peer_cn"] = peer.CN
	} else {
		delete(e.Attrs, "peer_cn")
	}
	delete(e.Attrs, "scope")
	// Узел из заголовка syslog и атрибуты SD пишутся после Ensure нормализатора:
	// повторная чистка — управляющие символы, ANSI и потолок длины.
	e.Sanitize()
	if rejectedTag != "" {
		e.Attrs["tag"] = rejectedTag
		e.Sanitize()
	}
	return e, true
}

// wafAuditEvent — транзакция audit-лога из POST /ingest/modsecurity: тот же
// выбор узла, что у файла и error-лога, и чистка после него.
func wafAuditEvent(norm *normalize.Normalizer, obj json.RawMessage, peer listen.Peer) (model.Event, bool) {
	wf, ok := parse.ParseWAFAudit(obj)
	if !ok {
		return model.Event{}, false
	}
	e := norm.FromWAF(wf, string(obj))
	wafNode(&e, "", peer)
	e.Sanitize()
	return e, true
}

// wafNode — узел события WAF, одно правило для error-лога, файла audit и
// POST /ingest/modsecurity:
//  1. имя хоста из заголовка syslog (агент на хосте WAF знает своё имя);
//  2. node: источника (WAF_NODE) — оператор назвал хост явно;
//  3. server_id audit-лога — тоже задаёт оператор в конфиге WAF, но для многих
//     серверов он один и тот же или пуст, поэтому ниже явного имени;
//  4. адрес сервера (host_ip audit-лога или, у Coraza, IP сокета из [hostname]) —
//     разные серверы дают разные узлы, на этом держится правило
//     waf-scanner-multihost;
//  5. адрес отправителя.
//
// [hostname] ModSecurity и заголовок Host присылает клиент: ни узлом, ни адресом
// сервера они не бывают, даже в виде IP (FromWAF кладёт их в attrs.http_host).
func wafNode(e *model.Event, senderHost string, peer listen.Peer) {
	e.Node = firstNonEmpty(strings.TrimSpace(senderHost), strings.TrimSpace(peer.Node), e.Node,
		e.Attrs["server_addr"], e.DstIP, peer.Addr)
}

// sdAttrKeys — параметры SD-элемента «argus», которые агент на хосте может
// передать в заголовке RFC 5424: то, чего нет в строке лога. Остальное —
// происхождение (peer, peer_cn, transport, scope, server_addr…) — ставит только
// коллектор; иначе любой отправитель syslog подделал бы его.
var sdAttrKeys = map[string]bool{"container": true, "pod": true, "namespace": true, "service": true}

// sdAttrMax — потолок значения из SD: имена контейнеров и подов короче 253 байт.
const sdAttrMax = 253

// attrsFromStructured — разрешённые параметры SD-элемента «argus» → атрибуты
// события. Значение чистится и режется (обрезка — attrs.truncated=1); своё
// значение события важнее.
func attrsFromStructured(e *model.Event, sd map[string]string) {
	for k, v := range sd {
		name, ok := strings.CutPrefix(k, "argus.")
		if !ok || !sdAttrKeys[name] {
			continue
		}
		v, cut := model.Clean(strings.TrimSpace(v))
		if len(v) > sdAttrMax {
			v = strings.ToValidUTF8(v[:sdAttrMax], "")
			cut = true
		}
		if v == "" || e.Attrs[name] != "" {
			continue
		}
		if e.Attrs == nil {
			e.Attrs = map[string]string{}
		}
		e.Attrs[name] = v
		if cut {
			e.Attrs["truncated"] = "1"
		}
	}
}

// openASN — таблица ASN из ASN_DB_FILE (TSV iptoasn.com, можно .gz) с проверкой
// раз в ASN_DB_RELOAD (по умолчанию минута) и порогом ASN_DB_MIN_ROWS диапазонов.
// Без ASN_DB_FILE таблицы нет: поля ASN только удаляются из входящих событий.
func openASN(ctx context.Context) (*asn.DB, error) {
	path := strings.TrimSpace(os.Getenv("ASN_DB_FILE"))
	if path == "" {
		return nil, nil
	}
	minRows, err := asnMinRows()
	if err != nil {
		return nil, err
	}
	every := time.Minute
	if raw := os.Getenv("ASN_DB_RELOAD"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d < time.Second {
			return nil, fmt.Errorf("ASN_DB_RELOAD — длительность не меньше 1s: %q", raw)
		}
		every = d
	}
	db := asn.Open(path, minRows)
	go db.Watch(ctx, every)
	return db, nil
}

// asnMinRows — порог ASN_DB_MIN_ROWS (по умолчанию 10000) для коллектора и asn-check.
func asnMinRows() (int, error) {
	raw := os.Getenv("ASN_DB_MIN_ROWS")
	if raw == "" {
		return 10000, nil
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("ASN_DB_MIN_ROWS должен быть положительным числом: %q", raw)
	}
	return n, nil
}

// asnCheck — `collector asn-check FILE`: та же проверка таблицы ASN, что при
// загрузке (asn.Parse, ASN_DB_MIN_ROWS). Её зовёт scripts/asn-update.sh до замены
// файла. 0 — годна, 1 — нет, 2 — неверный вызов.
func asnCheck(args []string) int {
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "usage: collector asn-check FILE")
		return 2
	}
	minRows, err := asnMinRows()
	if err != nil {
		fmt.Fprintln(os.Stderr, "asn-check:", err)
		return 2
	}
	f, err := os.Open(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, "asn-check:", err)
		return 1
	}
	defer f.Close()
	t, err := asn.Parse(f, minRows)
	if err != nil {
		fmt.Fprintln(os.Stderr, "asn-check:", err)
		return 1
	}
	fmt.Println(t.Rows())
	return 0
}

func env(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// stats — счётчики событий по источнику за текущую минуту (для heartbeat).
type stats struct {
	mu       sync.Mutex
	perMin   map[string]uint32
	listener map[string]string
	total    atomic.Uint64
	dropped  atomic.Uint64
	bySource map[string]uint64 // накопительно, для /metrics
	lastSeen map[string]int64  // unix-время последнего события источника
}

func (s *stats) hit(source, listener string) {
	s.total.Add(1)
	s.mu.Lock()
	s.perMin[source]++
	s.bySource[source]++
	s.listener[source] = listener
	if s.lastSeen == nil {
		s.lastSeen = map[string]int64{}
	}
	s.lastSeen[source] = time.Now().Unix()
	s.mu.Unlock()
}

// prometheus — текстовый формат без клиентской библиотеки. Без full — только
// агрегаты: имена источников — это карта инфраструктуры, её не отдаём без токена.
func (s *stats) prometheus(queue, pending, pendingBytes int, ws *sink.Stats, full bool) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	var b strings.Builder
	fmt.Fprintf(&b, "argus_collector_events_total %d\n", s.total.Load())
	fmt.Fprintf(&b, "argus_collector_events_dropped_total %d\n", s.dropped.Load())
	fmt.Fprintf(&b, "argus_collector_queue_length %d\n", queue)
	fmt.Fprintf(&b, "argus_collector_pending_rows %d\n", pending)
	fmt.Fprintf(&b, "argus_collector_pending_bytes %d\n", pendingBytes)
	fmt.Fprintf(&b, "argus_collector_pending_dropped_total %d\n", ws.PendingDropped.Load())
	fmt.Fprintf(&b, "argus_collector_inserted_total %d\n", ws.Inserted.Load())
	fmt.Fprintf(&b, "argus_collector_insert_retries_total %d\n", ws.Retries.Load())
	fmt.Fprintf(&b, "argus_collector_insert_requeued_total %d\n", ws.Requeued.Load())
	fmt.Fprintf(&b, "argus_collector_dead_letter_total %d\n", ws.DeadLetter.Load())
	fmt.Fprintf(&b, "argus_collector_rejects_failed_total %d\n", ws.RejectsFailed.Load())
	lm := listen.Metrics
	fmt.Fprintf(&b, "argus_collector_panics_total %d\n", lm.Panics.Load())
	fmt.Fprintf(&b, "argus_collector_oversize_total %d\n", lm.Oversize.Load())
	fmt.Fprintf(&b, "argus_collector_conn_rejected_total %d\n", lm.ConnRejected.Load())
	fmt.Fprintf(&b, "argus_collector_active_conns %d\n", lm.ActiveConns.Load())
	fmt.Fprintf(&b, "argus_collector_sources %d\n", len(s.bySource))
	if !full {
		return b.String()
	}
	now := time.Now().Unix()
	for src, n := range s.bySource {
		fmt.Fprintf(&b, "argus_collector_source_events_total{source=%q,listener=%q} %d\n", src, s.listener[src], n)
		// сколько секунд источник молчит — для алерта «источник пропал»
		fmt.Fprintf(&b, "argus_collector_source_last_seen_seconds{source=%q} %d\n", src, now-s.lastSeen[src])
	}
	return b.String()
}

func (s *stats) snapshot() []sink.HealthRow {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := model.FormatTS(time.Now())[:19]
	rows := make([]sink.HealthRow, 0, len(s.perMin))
	for src, n := range s.perMin {
		rows = append(rows, sink.HealthRow{Source: src, Listener: s.listener[src], SeenAt: now, Events1m: n})
		s.perMin[src] = 0
	}
	return rows
}

func main() {
	slog.SetDefault(slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: logLevel()})))
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "replay-pcap":
			os.Exit(replayPcap(os.Args[2:]))
		case "healthcheck":
			os.Exit(healthcheck(healthURL(env("COLLECTOR_CONFIG", "")), 3*time.Second))
		case "asn-check":
			os.Exit(asnCheck(os.Args[2:]))
		}
	}
	cfg, err := loadConfig(env("COLLECTOR_CONFIG", ""))
	if err != nil {
		slog.Error("config", "err", err)
		os.Exit(1)
	}
	dev := os.Getenv("ARGUS_DEV") == "1"
	ch := sink.New(env("CLICKHOUSE_URL", "http://localhost:8123"), env("CLICKHOUSE_DB", "argus"),
		env("CLICKHOUSE_USER", "default"), env("CLICKHOUSE_PASSWORD", ""))
	norm := &normalize.Normalizer{Rules: cfg.Sources, PIIFields: cfg.PIIFields}
	st := &stats{perMin: map[string]uint32{}, listener: map[string]string{}, bySource: map[string]uint64{}}

	sigCtx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Отмена изнутри (приёмник не открыл порт) — отдельно от сигналов: обработчики
	// SIGINT/SIGTERM снимаются только при выходе из main, после дренажа. Иначе SIGTERM
	// от compose stop посреди дозаписи батча убивал бы процесс и терял батч.
	ctx, cancel := context.WithCancel(sigCtx)
	defer cancel()
	// Трассировка (OpenTelemetry) — только при заданном OTEL_EXPORTER_OTLP_ENDPOINT;
	// отказ настройки приём не останавливает. Досылка спанов — после дренажа.
	stopTracing, err := telemetry.Setup(ctx, "argus-collector", env("APP_VERSION", "dev"))
	if err != nil {
		slog.Error("трассировка не включена", "err", err)
	}
	defer func() {
		sctx, scancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer scancel()
		if err := stopTracing(sctx); err != nil {
			telemetry.ExportError(err)
		}
	}()
	// Дренаж ограничен: источник, который не слушает отмену (зависшее чтение файла
	// курсора, сетевой вызов без контекста), иначе держал бы wg.Wait вечно — процесс
	// без приёма, но живой, и compose его не перезапускает. После ARGUS_SHUTDOWN_TIMEOUT
	// или по второму SIGINT/SIGTERM — лог с незавершёнными задачами и выход с кодом 1;
	// принятое уже лежит в spool на диске и дошлётся после перезапуска.
	shutdownTimeout := 30 * time.Second
	if raw := os.Getenv("ARGUS_SHUTDOWN_TIMEOUT"); raw != "" {
		d, err := time.ParseDuration(raw)
		if err != nil || d <= 0 {
			slog.Error("ARGUS_SHUTDOWN_TIMEOUT: нужна положительная длительность, например 30s", "value", raw)
			os.Exit(1)
		}
		shutdownTimeout = d
	}
	var activeMu sync.Mutex
	active := map[string]int{}
	activeNames := func() []string {
		activeMu.Lock()
		defer activeMu.Unlock()
		names := make([]string, 0, len(active))
		for name, n := range active {
			if n > 0 {
				names = append(names, name)
			}
		}
		sort.Strings(names)
		return names
	}
	sigs := make(chan os.Signal, 4)
	signal.Notify(sigs, syscall.SIGINT, syscall.SIGTERM)
	defer signal.Stop(sigs)
	drained := make(chan struct{})
	defer close(drained)
	go func() {
		var deadline <-chan time.Time
		done := ctx.Done()
		received := 0
		for {
			select {
			case <-drained:
				return
			case <-done:
				done = nil
				deadline = time.After(shutdownTimeout)
			case sig := <-sigs:
				// Первый сигнал запускает (или не прерывает) штатный дренаж, второй — выход.
				if received++; received >= 2 {
					forceExit("повторный сигнал — выход без дренажа", "signal", sig.String(), "unfinished", activeNames())
				}
			case <-deadline:
				forceExit("дренаж не уложился в ARGUS_SHUTDOWN_TIMEOUT — выход", "timeout", shutdownTimeout.String(), "unfinished", activeNames())
			}
		}
	}()

	skew := newSkewWatch(clockSkewMax())
	asnDB, err := openASN(ctx)
	if err != nil {
		slog.Error("ASN_DB", "err", err)
		os.Exit(1)
	}
	queue := make(chan queuedEvent, cfg.Batch.PendingRows)
	// emit всегда сам проставляет attrs.transport: значение из тела события
	// (например, /ingest/events с "transport":"tls") доверять нельзя — по нему
	// движок решает, можно ли автоблокировать.
	emit := func(e model.Event, listener, transport string) {
		if e.Attrs == nil {
			e.Attrs = map[string]string{}
		}
		e.Attrs["transport"] = transport
		// ASN — тоже только свой: по src_asn движок склеивает сканы.
		asn.Enrich(e.Attrs, e.SrcIP, e.DstIP, asnDB.Table())
		// Часы источника впереди — ts = время приёма, исходное в attrs.ts_original.
		skew.apply(&e, model.Now())
		// Направление для любого события с двумя адресами (NGFW, firewall, syslog), не только
		// NetFlow: правила про «снаружи внутрь» одни на все источники.
		// Присланному scope не доверяем: его считает только коллектор по адресам.
		setScope(e.Attrs, e.SrcIP, e.DstIP, norm.FlowScope)
		item := queuedEvent{event: e}
		if transport != "udp" {
			item.ack = make(chan error, 1)
		}
		select {
		case queue <- item:
			if item.ack == nil {
				st.hit(e.Source, listener)
				return
			}
		case <-ctx.Done():
			st.dropped.Add(1)
			slog.Warn("остановка приёмника, событие не принято", "source", e.Source)
			return
		}
		select {
		case err := <-item.ack:
			if err == nil {
				st.hit(e.Source, listener)
			} else {
				st.dropped.Add(1)
				slog.Error("событие не записано в spool", "source", e.Source, "err", err)
			}
		case <-ctx.Done():
			st.dropped.Add(1)
		}
	}
	if cfg.Listeners.HTTP.Token == "" {
		// Без токена /ingest/* принимает всё от кого угодно. В проде это отказ
		// в запуске; стенд и e2e явно включают ARGUS_DEV=1.
		if !dev {
			slog.Error("ARGUS_INGEST_TOKEN не задан: HTTP-приём без проверки допустим только на стенде (ARGUS_DEV=1)")
			os.Exit(2)
		}
		slog.Warn("ARGUS_DEV=1: /ingest/* принимает всё без проверки — только для стенда")
	}
	tlsCfg := cfg.Listeners.Syslog.TLS
	if err := tlsCfg.check(dev); err != nil {
		slog.Error(err.Error())
		os.Exit(2)
	}

	// Пояс отправителей, у которых в заголовке RFC 3164 местное время без смещения.
	peerZones, err := parse.ParsePeerZones(os.Getenv("SYSLOG_PEER_TZ"))
	if err != nil {
		slog.Error("SYSLOG_PEER_TZ", "err", err)
		os.Exit(1)
	}
	// Объявленные форматы отправителей: разборщик CEF/LEEF/Coraza выбирается по ним, а
	// не по содержимому строки (SYSLOG_PEER_FORMAT="10.0.0.5=cef,10.1.0.0/16=leef").
	peerFormats, err := parse.ParsePeerFormats(os.Getenv("SYSLOG_PEER_FORMAT"))
	if err != nil {
		slog.Error("SYSLOG_PEER_FORMAT", "err", err)
		os.Exit(1)
	}
	parseLine := func(line string, peer listen.Peer) (model.Event, bool) {
		if peer.Format == "" {
			peer.Format = peerFormats.Lookup(peer.Addr)
		}
		return parseSyslogLine(norm, peerZones, line, peer)
	}
	lines := func(line string, peer listen.Peer) {
		if e, ok := parseLine(line, peer); ok {
			emit(e, "syslog", peer.Transport)
		}
	}

	// Файлы на хосте: audit-лог WAF (JSON), error-лог ModSecurity/Coraza, JSON-лог Caddy.
	for _, fcfg := range cfg.Listeners.Files {
		if fcfg.Path == "" {
			continue
		}
		fcfg := fcfg
		src := fcfg.Source
		if src == "" {
			src = "file"
		}
		var handle func(string)
		if fcfg.Format == "waf-audit" {
			handle = func(line string) {
				if wf, ok := parse.ParseWAFAudit([]byte(line)); ok {
					e := norm.FromWAF(wf, line)
					wafNode(&e, "", listen.Peer{Addr: src, Transport: "file", Node: fcfg.Node})
					mergeAttrs(&e, fcfg.Attrs)
					e.Sanitize()
					emit(e, "file:"+src, "file")
				}
			}
		} else {
			// lines — строки syslog/текста; waf-coraza — JSON-лог Caddy с Coraza. Error-лог
			// ModSecurity источником WAF не бывает — только waf-audit (SecAuditLogFormat JSON).
			peer := listen.Peer{Addr: src, Transport: "file", Node: fcfg.Node}
			if fcfg.Format == parse.FormatWAFCoraza {
				peer.Format = parse.FormatWAFCoraza
			}
			handle = func(line string) {
				if e, ok := parseLine(line, peer); ok {
					mergeAttrs(&e, fcfg.Attrs)
					e.Sanitize()
					emit(e, "syslog", peer.Transport)
				}
			}
		}
		go (&listen.TailFile{Path: fcfg.Path, Source: src, FromStart: fcfg.FromStart, Handle: handle}).Run(ctx)
	}

	if v := strings.TrimSpace(os.Getenv("INTERNAL_NETS")); v != "" {
		for _, c := range strings.Split(v, ",") {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			pfx, perr := netip.ParsePrefix(c)
			if perr == nil {
				pfx, perr = normalize.UnmapPrefix(pfx)
			}
			if perr != nil {
				slog.Error("INTERNAL_NETS", "cidr", c, "err", perr)
				os.Exit(1)
			}
			norm.InternalNets = append(norm.InternalNets, pfx)
		}
	}
	if v := strings.TrimSpace(os.Getenv("FLOW_NAT_ADDRS")); v != "" {
		for _, c := range strings.Split(v, ",") {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			if !strings.Contains(c, "/") {
				c += "/32"
				if strings.Contains(c, ":") {
					c = strings.TrimSuffix(c, "/32") + "/128"
				}
			}
			pfx, perr := netip.ParsePrefix(c)
			if perr == nil {
				pfx, perr = normalize.UnmapPrefix(pfx)
			}
			if perr != nil {
				slog.Error("FLOW_NAT_ADDRS", "addr", c, "err", perr)
				os.Exit(1)
			}
			norm.NATAddrs = append(norm.NATAddrs, pfx)
		}
	}
	dec := parse.NewDecoder()
	if dec.Allow, err = parse.ParseCIDRs(cfg.Listeners.NetFlow.Exporters); err != nil {
		slog.Error("NETFLOW_EXPORTERS", "err", err)
		os.Exit(1)
	}
	packets := func(pkt []byte, exporter string) {
		flows, err := dec.Decode(exporter, pkt)
		if err != nil {
			slog.Debug("netflow", "err", err, "exporter", exporter)
			return
		}
		for _, f := range flows {
			emit(norm.FromFlow(f, cfg.Listeners.NetFlow.Source, exporter), "netflow", "udp")
		}
	}

	ws := &sink.Stats{}
	spoolBytes := int64(8 << 30)
	if raw := os.Getenv("SINK_SPOOL_BYTES"); raw != "" {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 {
			spoolBytes = n
		} else {
			slog.Error("SINK_SPOOL_BYTES должен быть положительным числом", "value", raw)
			os.Exit(2)
		}
	}
	pq, err := sink.NewDurableQueue(env("SINK_SPOOL_DIR", "/state/spool"), spoolBytes, ws)
	if err != nil {
		slog.Error("spool", "err", err)
		os.Exit(2)
	}
	emitHTTPBatch := func(requestCtx context.Context, events []model.Event) error {
		if len(events) == 0 {
			return nil
		}
		rows := make([]any, len(events))
		for i := range events {
			if events[i].Attrs == nil {
				events[i].Attrs = map[string]string{}
			}
			events[i].Attrs["transport"] = "http"
			asn.Enrich(events[i].Attrs, events[i].SrcIP, events[i].DstIP, asnDB.Table())
			skew.apply(&events[i], model.Now())
			// Направление — и для готовых событий NDJSON (агенты Vector, журналы фаерволов).
			setScope(events[i].Attrs, events[i].SrcIP, events[i].DstIP, norm.FlowScope)
			rows[i] = events[i]
		}
		if err := pq.PushContext(requestCtx, rows); err != nil {
			st.dropped.Add(uint64(len(events)))
			slog.Error("http spool", "rows", len(events), "err", err)
			return err
		}
		for _, e := range events {
			st.hit(e.Source, "http")
		}
		return nil
	}
	handlers := &listen.HTTPHandlers{
		Token: cfg.Listeners.HTTP.Token, K8sCluster: cfg.K8s.Cluster,
		EmitBatch: emitHTTPBatch,
		ParseLine: parseLine,
		ParseWAFAudit: func(obj json.RawMessage, peer listen.Peer) (model.Event, bool) {
			return wafAuditEvent(norm, obj, peer)
		},
		Health: func() any {
			return map[string]any{"status": "ok", "events_total": st.total.Load(), "dropped": st.dropped.Load(),
				"queue": len(queue), "pending_rows": pq.Rows(), "pending_bytes": pq.Bytes(), "spool_bytes": pq.SpoolBytes(), "spool_capacity_bytes": pq.SpoolCapacityBytes(), "dead_letter": ws.DeadLetter.Load(), "panics": listen.Metrics.Panics.Load()}
		},
		Metrics: func(full bool) string {
			return st.prometheus(len(queue), pq.Rows(), pq.Bytes(), ws, full) + fmt.Sprintf("argus_collector_spool_bytes %d\nargus_collector_spool_capacity_bytes %d\nargus_collector_spool_head_stuck_seconds %d\nargus_collector_sink_stalled_passes_total %d\nargus_collector_undeclared_format_total %d\nargus_collector_unrecognized_record_total %d\nargus_collector_clock_skew_total %d\n",
				pq.SpoolBytes(), pq.SpoolCapacityBytes(), int64(pq.StuckFor(time.Now()).Seconds()), ws.StalledPasses.Load(), undeclaredFormatTotal.Load(), unrecognizedRecordTotal.Load(), skew.total.Load())
		},
	}

	var wg sync.WaitGroup
	// Приёмник, который не смог открыть порт (занят, нет прав), останавливает весь
	// коллектор: процесс без HTTP- или syslog-приёма выглядел бы живым и молча терял
	// события. Остановка штатная — принятое дописывается, затем код выхода 1.
	var listenerFailed atomic.Bool
	run := func(name string, f func() error) {
		wg.Add(1)
		activeMu.Lock()
		active[name]++
		activeMu.Unlock()
		go func() {
			defer wg.Done()
			defer func() {
				activeMu.Lock()
				active[name]--
				activeMu.Unlock()
			}()
			if err := f(); err != nil && !errors.Is(err, http.ErrServerClosed) {
				slog.Error(name, "err", err)
			}
		}()
	}
	runListener := func(name string, f func() error) {
		run(name, func() error {
			err := f()
			if err != nil && !errors.Is(err, http.ErrServerClosed) && ctx.Err() == nil {
				listenerFailed.Store(true)
				cancel()
			}
			return err
		})
	}
	tcpOpts := listen.TCPOptions{MaxConns: cfg.Listeners.Syslog.MaxConns, MaxConnsPerIP: cfg.Listeners.Syslog.MaxConnsPerIP}
	if a := cfg.Listeners.Syslog.UDP; a != "" {
		runListener("syslog udp", func() error { return listen.SyslogUDP(ctx, a, lines) })
	}
	if a := cfg.Listeners.Syslog.TCP; a != "" {
		runListener("syslog tcp", func() error { return listen.SyslogTCP(ctx, a, tcpOpts, lines) })
	}
	if a := tlsCfg.Addr; a != "" {
		to := listen.TLSOptions{Cert: tlsCfg.Cert, Key: tlsCfg.Key, ClientCA: tlsCfg.ClientCA, Dev: dev}
		runListener("syslog tls", func() error { return listen.SyslogTLS(ctx, a, to, tcpOpts, lines) })
	}
	if a := cfg.Listeners.NetFlow.UDP; a != "" {
		runListener("netflow udp", func() error { return listen.NetFlowUDP(ctx, a, packets) })
	}
	// Опрашиваемые источники: CrowdStrike Falcon, S3-бакеты (Yandex/VK Cloud).
	if cfg.Falcon.ClientID != "" {
		f := pull.NewFalcon(cfg.Falcon, func(e model.Event) { emit(e, "falcon", "pull") })
		run("falcon", func() error { listen.Guard("falcon", func() { f.Run(ctx) }); return nil })
	}
	for _, sc := range cfg.S3 {
		src := pull.NewS3(sc, func(e model.Event) { emit(e, "s3", "pull") })
		run("s3 "+sc.Name, func() error { listen.Guard("s3 "+sc.Name, func() { src.Run(ctx) }); return nil })
	}
	srv := &http.Server{Addr: cfg.Listeners.HTTP.Addr, Handler: handlers.Mux(), ReadHeaderTimeout: 5 * time.Second}
	runListener("http", func() error {
		slog.Info("http listening", "addr", cfg.Listeners.HTTP.Addr)
		return srv.ListenAndServe()
	})
	go func() { <-ctx.Done(); _ = srv.Shutdown(context.Background()) }()

	// Батчер собирает батчи в дисковую очередь pending, писатели (4 потока)
	// вставляют параллельно: вставка в ClickHouse не блокирует приём. Транспортная
	// ошибка — повторы с backoff, потом батч обратно в pending. При заполнении
	// диска приём блокируется; ошибка данных кладёт весь батч в ingest_rejects.
	// Остановка: батчер дочитывает queue, делает последний Push и закрывает
	// pending; писатели завершаются только по Close — иначе финальный батч терялся.
	var writers sync.WaitGroup
	for i := 0; i < 4; i++ {
		writers.Add(1)
		w := sink.NewWriter(ch, pq, ws)
		go func() { defer writers.Done(); listen.Guard("writer", func() { w.Run(ctx) }) }()
	}
	run("batcher", func() error {
		durableBatcher(ctx, queue, pq, cfg.Batch.Size, time.Duration(cfg.Batch.FlushMs)*time.Millisecond, 2*time.Second)
		writers.Wait()
		return nil
	})
	stall := &stallWatch{after: stallAfter(), stuck: pq.StuckFor, pending: pq.Rows,
		passes: ws.StalledPasses.Load, insert: ch.InsertEvents}
	run("sink-stall", func() error { listen.Guard("sink-stall", func() { stall.run(ctx) }); return nil })
	// Сводка расхождения часов источников — раз в минуту, обычной очередью.
	run("clock-skew", func() error {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case now := <-t.C:
				for _, e := range skew.flush(now) {
					emit(e, "internal", "internal")
				}
			case <-ctx.Done():
				return nil
			}
		}
	})
	// Heartbeat раз в минуту — источник виден живым даже без событий.
	run("heartbeat", func() error {
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-t.C:
				if rows := st.snapshot(); len(rows) > 0 {
					if err := ch.InsertHealth(context.Background(), rows); err != nil {
						slog.Warn("heartbeat", "err", err)
					}
				}
			case <-ctx.Done():
				return nil
			}
		}
	})

	slog.Info("collector started", "batch", strconv.Itoa(cfg.Batch.Size), "sources", len(cfg.Sources),
		"max_conns", tcpOpts.MaxConns, "pending_rows", cfg.Batch.PendingRows, "netflow_exporters", len(dec.Allow))
	wg.Wait()
	if listenerFailed.Load() {
		slog.Error("приёмник не запустился — коллектор остановлен")
		// Тесты вызывают main() в своём процессе и ждут его возврата.
		if !testing.Testing() {
			os.Exit(1)
		}
	}
}

// forceExit — принудительный выход при зависшем дренаже. Запись в журнал может
// заблокироваться сама (stderr — pipe, читатель встал), поэтому сообщение пишется
// в отдельной горутине и ждётся не дольше forceExitLogWait: выход — в любом случае.
func forceExit(msg string, args ...any) {
	logged := make(chan struct{})
	go func() {
		slog.Error(msg, args...)
		close(logged)
	}()
	select {
	case <-logged:
	case <-time.After(forceExitLogWait):
	}
	os.Exit(1)
}

const forceExitLogWait = time.Second

// drainIdle — тишина в queue, после которой при остановке считаем остаток вычитанным.
const drainIdle = 100 * time.Millisecond

type queuedEvent struct {
	event model.Event
	ack   chan error
}

// durableBatcher подтверждает источникам TCP/TLS/file/pull запись лишь после
// fsync батча. UDP не имеет подтверждения на уровне протокола, но тоже попадает
// в тот же spool до отправки в ClickHouse.
func durableBatcher(ctx context.Context, queue <-chan queuedEvent, pq *sink.Queue, size int, flushEvery, drainTimeout time.Duration) {
	if size <= 0 {
		size = 2000
	}
	if flushEvery <= 0 {
		flushEvery = 100 * time.Millisecond
	}
	batch := make([]any, 0, size)
	acks := make([]chan error, 0, size)
	ticker := time.NewTicker(flushEvery)
	defer ticker.Stop()
	flush := func(writeCtx context.Context, stopping bool) {
		if len(batch) == 0 {
			return
		}
		var err error
		for {
			err = pq.PushContext(writeCtx, batch)
			if err == nil || writeCtx.Err() != nil {
				break
			}
			slog.Error("spool: запись батча не удалась, повторяю", "rows", len(batch), "err", err)
			select {
			case <-writeCtx.Done():
			case <-time.After(time.Second):
			}
		}
		// Keep the current batch for the shutdown flush with a fresh deadline.
		if err != nil && !stopping && ctx.Err() != nil {
			return
		}
		for _, ack := range acks {
			if ack != nil {
				ack <- err
			}
		}
		if err != nil {
			slog.Error("spool: батч не сохранён", "rows", len(batch), "err", err)
		}
		batch = make([]any, 0, size)
		acks = acks[:0]
	}
	add := func(e queuedEvent, writeCtx context.Context, stopping bool) {
		batch = append(batch, e.event)
		acks = append(acks, e.ack)
		if len(batch) >= size {
			flush(writeCtx, stopping)
		}
	}
	for {
		select {
		case e := <-queue:
			add(e, ctx, false)
		case <-ticker.C:
			flush(ctx, false)
		case <-ctx.Done():
			writeCtx, cancel := context.WithTimeout(context.Background(), drainTimeout+10*time.Second)
			defer cancel()
			deadline, idle := time.NewTimer(drainTimeout), time.NewTimer(drainIdle)
			defer deadline.Stop()
			defer idle.Stop()
		drain:
			for {
				select {
				case e := <-queue:
					add(e, writeCtx, true)
					idle.Reset(drainIdle)
				case <-idle.C:
					break drain
				case <-deadline.C:
					break drain
				}
			}
			flush(writeCtx, true)
			pq.Close()
			return
		}
	}
}

// healthURL — адрес /healthz по конфигу (порт HTTP-приёмника); без конфига — :8088.
func healthURL(cfgPath string) string {
	addr := ":8088"
	if cfg, err := loadConfig(cfgPath); err == nil && cfg.Listeners.HTTP.Addr != "" {
		addr = cfg.Listeners.HTTP.Addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return "http://127.0.0.1:8088/healthz"
	}
	if host == "" || host == "0.0.0.0" || host == "::" {
		host = "127.0.0.1"
	}
	return "http://" + net.JoinHostPort(host, port) + "/healthz"
}

// healthcheck — `collector healthcheck`: GET /healthz, 0 при 200, иначе 1.
// В distroless нет wget/curl — контейнерный healthcheck зовёт сам бинарь.
func healthcheck(url string, timeout time.Duration) int {
	resp, err := (&http.Client{Timeout: timeout}).Get(url)
	if err != nil {
		fmt.Fprintln(os.Stderr, "healthcheck:", err)
		return 1
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusOK {
		fmt.Fprintln(os.Stderr, "healthcheck:", resp.Status)
		return 1
	}
	return 0
}

func logLevel() slog.Level {
	switch strings.ToLower(os.Getenv("LOG_LEVEL")) {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	}
	return slog.LevelInfo
}

// hasCEF/hasLEEF — поиск маркера по строке, как прежде. Выбор разборщика по содержимому
// строки подделывается данными запроса (URI, User-Agent в JSON Caddy), а каждая строковая
// эвристика ломала настоящие CEF/LEEF (ревью #16, круги 2–5). Решение — отдельной задачей:
// формат по источнику/транспорту (collector.yml), тесты в review/codex-waf-dispatch.
// undeclaredFormat — строка похожа на CEF/LEEF/WAF, но формат источника не объявлен:
// разбирается как syslog. На переходный релиз — счётчик в /metrics и предупреждение
// не чаще раза в минуту на отправителя, чтобы при переходе ничего не ушло молча.
// Таблица отправителей ограничена undeclaredMaxPeers: при переполнении записи старше
// минуты удаляются, а если места всё равно нет — одно сводное предупреждение в минуту
// вместо поштучных (смена адресов UDP не раздувает память).
const undeclaredMaxPeers = 1024

var (
	undeclaredFormatTotal atomic.Uint64
	undeclaredWarned      sync.Map      // peer.Addr → time.Time последнего предупреждения
	undeclaredStores      atomic.Uint64 // записей в undeclaredWarned (оценка сверху)
	undeclaredSeen        atomic.Uint64 // новых отправителей — для периодической чистки
	undeclaredMu          sync.Mutex
	undeclaredOverflowAt  time.Time
)

func undeclaredFormat(peer listen.Peer) {
	undeclaredFormatTotal.Add(1)
	now := time.Now()
	if last, ok := undeclaredWarned.Load(peer.Addr); ok && now.Sub(last.(time.Time)) < time.Minute {
		return
	}
	undeclaredMu.Lock()
	defer undeclaredMu.Unlock()
	if _, known := undeclaredWarned.Load(peer.Addr); !known {
		// Раз в 64 новых отправителя и при заполнении — чистка записей старше минуты
		// (им и так положено новое предупреждение).
		if full := undeclaredStores.Load() >= undeclaredMaxPeers; full && now.Sub(undeclaredOverflowAt) < time.Minute {
			return
		} else if full || undeclaredSeen.Add(1)%64 == 0 {
			n := uint64(0)
			undeclaredWarned.Range(func(k, v any) bool {
				if now.Sub(v.(time.Time)) >= time.Minute {
					undeclaredWarned.Delete(k)
				} else {
					n++
				}
				return true
			})
			undeclaredStores.Store(n)
			if n >= undeclaredMaxPeers {
				undeclaredOverflowAt = now
				slog.Warn("необъявленный формат у многих отправителей: строки похожи на CEF/LEEF/WAF, разобраны как syslog — объявите SYSLOG_PEER_FORMAT, files[].format или [argus format=…]",
					"peers_over", undeclaredMaxPeers, "total", undeclaredFormatTotal.Load())
				return
			}
		}
		undeclaredStores.Add(1)
	}
	undeclaredWarned.Store(peer.Addr, now)
	slog.Warn("необъявленный формат: строка похожа на CEF/LEEF/WAF, разобрана как syslog — объявите SYSLOG_PEER_FORMAT, files[].format или [argus format=…]",
		"peer", peer.Addr, "transport", peer.Transport)
}

// unrecognizedRecord — формат cef/leef объявлен, но строка не в форме записи
// (appRecord): разобрана как syslog. Счётчик в /metrics и предупреждение не чаще
// раза в минуту на отправителя (та же таблица, что у undeclaredFormat).
var unrecognizedRecordTotal atomic.Uint64

func unrecognizedRecord(peer listen.Peer, format string) {
	unrecognizedRecordTotal.Add(1)
	now := time.Now()
	key := "declared|" + peer.Addr
	if last, ok := undeclaredWarned.Load(key); ok && now.Sub(last.(time.Time)) < time.Minute {
		return
	}
	if undeclaredStores.Load() >= undeclaredMaxPeers {
		return // таблица полна: предупреждение о необъявленном формате важнее
	}
	if _, known := undeclaredWarned.Swap(key, now); !known {
		undeclaredStores.Add(1)
	}
	slog.Warn("объявлен "+format+", запись не распознана: строка разобрана как syslog", "peer", peer.Addr, "transport", peer.Transport)
}

// appRecord — запись CEF/LEEF ровно в трёх формах, всё остальное — не запись:
//  1. RFC 5424: MSG (после SD, её выделил парсер) начинается с маркера; BOM и
//     пробелы перед ним допустимы;
//  2. строка или строка после PRI начинается прямо с маркера (допустим BOM);
//  3. строгий заголовок RFC 3164: PRI, дата «Mmm dd hh:mm:ss» (обязательна), HOSTNAME
//     из ограниченного алфавита (без «{», кавычек и пробелов), необязательный TAG
//     «имя[pid]: » — и сразу маркер. Так пишут FortiGate и Check Point.
//
// Ни «первого вхождения», ни места TAG сверх этого: по RFC 3164 §4.3.2 после PRI
// без даты идёт CONTENT, и JSON-префикс не становится HOSTNAME, а маркер в нём — TAG.
func appRecord(line string, sl parse.Syslog, marker string) (string, bool) {
	line = strings.TrimRight(line, "\r\n")
	if sl.Format == "rfc5424" {
		if msg := strings.TrimLeft(sl.Message, "\ufeff "); strings.HasPrefix(msg, marker) {
			return msg, true
		}
		return "", false
	}
	for _, re := range recordForms {
		if m := re.FindStringSubmatchIndex(line); m != nil && line[m[2]:m[3]]+":" == marker {
			return line[m[2]:], true
		}
	}
	return "", false
}

// recordForms — формы 2 и 3 appRecord; первая группа — маркер без двоеточия.
var recordForms = []*regexp.Regexp{
	regexp.MustCompile(`^(?:<\d{1,3}>)?\x{FEFF}?(CEF|LEEF):`),
	regexp.MustCompile(`^<\d{1,3}>[A-Z][a-z]{2} [ 0-3]\d \d\d:\d\d:\d\d [A-Za-z0-9._:-]{1,255} (?:[A-Za-z0-9._/-]{1,48}(?:\[\d+\])?: )?(CEF|LEEF):`),
}

// recordMarker — строка в одной из форм записи CEF/LEEF (appRecord): «CEF:»,
// «LEEF:» или "" — не запись.
func recordMarker(line string, sl parse.Syslog) string {
	for _, m := range []string{"CEF:", "LEEF:"} {
		if _, ok := appRecord(line, sl, m); ok {
			return m
		}
	}
	return ""
}

// isWAFText — строка error-лога WAF: маркер в строке (в том числе TAG «ModSecurity:»)
// или в декодированном msg JSON Caddy в сообщении приложения (маркер может прийти
// экранированным, «Coraza:\u0020»).
func isWAFText(line, payload string) bool {
	return parse.IsWAFErrorLine(line) || parse.IsWAFErrorLine(payload)
}

func hasCEF(s string) bool  { return strings.Contains(s, "CEF:") }
func hasLEEF(s string) bool { return strings.Contains(s, "LEEF:") }

// replayPcap: collector replay-pcap file.pcap [--to http://host:8088] [--token T]
// Достаёт UDP/TCP-полезную нагрузку из записи tcpdump и шлёт построчно в /ingest/syslog.
func replayPcap(args []string) int {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "collector replay-pcap FILE [--to URL] [--token T]")
		return 2
	}
	path, to, token := args[0], "http://localhost:8088", os.Getenv("ARGUS_INGEST_TOKEN")
	for i := 1; i+1 < len(args); i += 2 {
		switch args[i] {
		case "--to":
			to = args[i+1]
		case "--token":
			token = args[i+1]
		}
	}
	f, err := os.Open(path)
	if err != nil {
		slog.Error("pcap", "err", err)
		return 1
	}
	defer f.Close()
	var lines []string
	err = parse.PcapPayloads(f, func(p []byte, src string, dport uint16) {
		for _, l := range strings.Split(strings.TrimRight(string(p), "\n"), "\n") {
			if l = strings.TrimSpace(l); l != "" {
				lines = append(lines, l)
			}
		}
	})
	if err != nil {
		slog.Error("pcap", "err", err)
		return 1
	}
	sent := 0
	for i := 0; i < len(lines); i += 500 {
		end := min(i+500, len(lines))
		req, _ := http.NewRequest(http.MethodPost, strings.TrimRight(to, "/")+"/ingest/syslog", strings.NewReader(strings.Join(lines[i:end], "\n")))
		req.Header.Set("X-Argus-Token", token)
		resp, err := (&http.Client{Timeout: 60 * time.Second}).Do(req)
		if err != nil {
			slog.Error("send", "err", err)
			return 1
		}
		resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			slog.Error("send", "status", resp.Status)
			return 1
		}
		sent += end - i
	}
	fmt.Printf("→ %d строк из %s отправлено в %s\n", sent, path, to)
	return 0
}

// expandEnv — ${VAR} и ${VAR:-default}: os.ExpandEnv не знает синтаксис
// умолчаний и молча подставлял пустоту вместо "${WAF_AUDIT_LOG:-}".
var envRe = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)

func expandEnv(s string) string {
	return envRe.ReplaceAllStringFunc(s, func(m string) string {
		sub := envRe.FindStringSubmatch(m)
		if v, ok := os.LookupEnv(sub[1]); ok && v != "" {
			return v
		}
		return sub[2]
	})
}

// setScope — attrs.scope только по адресам события: присланное значение (NDJSON,
// S3, CEF/LEEF) затирается, без двух адресов направления нет. Правила «снаружи
// внутрь» и автоответ решают по нему, поэтому держателю ingest-токена его не задать.
func setScope(attrs map[string]string, src, dst string, flowScope func(string, string) string) {
	if src != "" && dst != "" {
		attrs["scope"] = flowScope(src, dst)
		return
	}
	delete(attrs, "scope")
}
