package main

import (
	"context"
	"fmt"
	"github.com/devitex-soft/argus/engine/internal/registry"
	"log/slog"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"github.com/devitex-soft/argus/engine/internal/analyst"
	"github.com/devitex-soft/argus/engine/internal/enrich"
	"github.com/devitex-soft/argus/engine/internal/eval"
	"github.com/devitex-soft/argus/engine/internal/identity"
	"github.com/devitex-soft/argus/engine/internal/incidents"
	"github.com/devitex-soft/argus/engine/internal/model"
	"github.com/devitex-soft/argus/engine/internal/notify"
	"github.com/devitex-soft/argus/engine/internal/respond"
	"github.com/devitex-soft/argus/engine/internal/rules"
	"github.com/devitex-soft/argus/engine/internal/store"
	"github.com/devitex-soft/argus/engine/internal/telemetry"
	"github.com/devitex-soft/argus/engine/internal/webhook"
)

/* ===== run ===== */

type metrics struct {
	incidentsCreated atomic.Int64
	incidentsClosed  atomic.Int64
	incidentsDropped atomic.Int64 // не заведены сверх ARGUS_MAX_NEW_INCIDENTS за цикл
	stateWriteErrors atomic.Int64 // переход не попал в журнал после записи снимка или запроса оператора
	eventsPolled     atomic.Int64
	analystErrors    atomic.Int64
	analystRuns      atomic.Int64
	analystRejected  atomic.Int64 // cooldown / суточный лимит
	pollErrors       atomic.Int64
	reloads          atomic.Int64
	reloadFailures   atomic.Int64 // перечитываний, в которых правила отвергнуты (набор частично прежний)
	rulesRejected    atomic.Int64 // отвергнутых правил в последней загрузке
	uncleanRestarts  atomic.Int64 // старт после оборванного прошлого запуска (lifecycle.go)
	lastRun          atomic.Int64
	diskFreePermille atomic.Int64 // свободно на самом заполненном диске ClickHouse, ‰
	autoBlocks       atomic.Int64
	simulatedBlocks  atomic.Int64
	blockFailures    atomic.Int64
	untrustedSkips   atomic.Int64 // автоблокировка не выполнена: недоверенный источник события
	notifySuppressed atomic.Int64 // уведомления, ушедшие в сводку или отброшенные лимитом
	bufferEvents     atomic.Int64 // кандидатов в буфере после последнего цикла
	bufferEvicted    atomic.Int64 // кандидатов выброшено сверх ENGINE_BUFFER_MAX (окно урезано)
	absenceGroups    atomic.Int64 // групп правил «молчание» в отдельном состоянии (eval.AbsenceState)
}

type engine struct {
	rules    atomic.Pointer[[]*rules.Rule]
	dirs     ruleSet    // поставляемые и пользовательские правила (ruleset.go)
	reloadMu sync.Mutex // rulesSig и перечитывание: цикл и POST /reload
	// Отказы правил: файлы, отвергнутые сейчас, и события rules.rejected/recovered,
	// ещё не записанные в argus.events (повтор на следующем цикле). Под reloadMu.
	rulesBad     map[string]bool
	rulesPending []*model.Event
	workflowMu   sync.Mutex // единственный писатель переходов и снимков инцидентов
	rulesSig     string
	ch           *store.ClickHouse
	an           *analyst.Analyst
	en           *enrich.Enricher
	tg           *notify.Telegram
	mail         *notify.Email
	agg          *notify.Aggregator
	hooks        *webhook.Dispatcher // nil — исходящие вебхуки не настроены
	resp         *respond.Responder
	acfg         analyst.Config
	reg          *incidents.Registry
	m            metrics
	sched        *scheduler
	ctx          context.Context // жизнь процесса: разборы и HTTP-ручки отменяются при остановке
	token        string          // ENGINE_TOKEN; пусто только при ARGUS_DEV=1
	mtoken       string          // METRICS_TOKEN (по умолчанию = ENGINE_TOKEN)
	bufferMax    int             // ENGINE_BUFFER_MAX: потолок буфера кандидатов, 0 — без предела
	lookback     time.Duration   // ENGINE_LOOKBACK_MAX: потолок глубины буфера и стартового курсора

	sysMu  sync.Mutex
	storms map[string]*incidents.Incident // rule_id → открытый инцидент «шторм»

	respMu     sync.Mutex
	respState  map[string]respEntry // incident_id → что автоответ уже решил
	respCycles int                  // циклов с последней чистки respState по возрасту
	// Автомат блокировки адреса (respond_key.go): ключ «incident_id|адрес».
	respKeys     map[string]*respKey             // состояние ключа
	respFlight   map[string]bool                 // ключ → идёт попытка (единственный владелец)
	respSlots    map[string]map[string]time.Time // потолок «режим|правило|подсеть» → ключ → время места
	respRestored bool                            // решения из response_log прочитаны
	// respRestoreMu — одно восстановление журнала на движок; под ним же — очередь
	// инцидентов, отложенных до чтения журнала.
	respRestoreMu     sync.Mutex
	respDeferred      map[string]*incidents.Incident
	respExcluded      map[string]exclusion // адрес → исключение из автоблокировки (решение оператора со сроком)
	respDeferredOrder []string

	// absence — последние события групп правил «молчание», вне буфера кандидатов:
	// потолок буфера (ENGINE_BUFFER_MAX) их не выбрасывает. Пишет и читает только
	// главный цикл (loop → ingest → cycle).
	absence *eval.AbsenceState

	cgroupEvents string // memory.events cgroup: счётчик oom_kill для engine.restarted

	excWarnMu sync.Mutex
	excWarned map[string]bool

	// Паспорт субъекта: алиасы из событий identity.alias и из IDENTITIES_FILE.
	identity   *identity.Observer
	identFile  string     // IDENTITIES_FILE; пусто — алиасы только из событий и API
	identMu    sync.Mutex // identSig и перечитывание файла: цикл и POST /reload
	identSig   string
	identRetry []*model.Event // события алиасов, не записанные из-за хранилища: повтор на следующем цикле
}

// identRetryMax — потолок очереди повтора алиасов: при недоступном хранилище
// старые события отбрасываются с предупреждением. Очередь живёт только в
// памяти — рестарт движка её теряет. И обрезка, и рестарт не фатальны:
// экспортеры повторяют снимки алиасов (VPN-контроллер — каждые несколько
// минут), а IdP-выдачи можно переслать повторно; ReplacingMergeTree
// схлопывает дубли.
const identRetryMax = 10000

type respEntry struct {
	state string // waiting | done
	at    time.Time
}

func (e *engine) current() []*rules.Rule { return *e.rules.Load() }

func (e *engine) ruleFor(id string) *rules.Rule {
	for _, r := range e.current() {
		if r.ID == id {
			return r
		}
	}
	return nil
}

// signature — отпечаток каталога правил (с подкаталогами): имя, размер,
// mtime каждого файла.
func signature(dir string) string {
	paths, _ := rules.Files(dir)
	var b strings.Builder
	for _, p := range paths {
		if st, err := os.Stat(p); err == nil {
			// права — тоже: после chmod файл мог стать (не)читаемым, и набор меняется
			fmt.Fprintf(&b, "%s|%d|%d|%o;", p, st.Size(), st.ModTime().UnixNano(), st.Mode())
		}
	}
	return b.String()
}

// maybeReload перечитывает правила, если каталог изменился; force — без проверки
// отпечатка. Отвергнутое правило (разбор, неизвестное поле детекта, повтор id) не
// роняет набор: остальные применяются, а для отвергнутого файла остаётся его прежняя
// версия. Повтор id проверяется уже после этого слияния: принятый файл не может
// занять id, который держит сохранённая версия другого файла (DedupeIDs оставляет
// правило того файла, что был активен с этим id). Оба каталога (ruleset.go) идут
// через один механизм; поставляемое правило главнее пользовательского с тем же id
// (shipped_id_taken), битый пользовательский каталог отвергается целиком.
// Возвращает отвергнутые (для /reload).
func (e *engine) maybeReload(force bool) []rules.RuleError {
	e.reloadMu.Lock()
	defer e.reloadMu.Unlock()
	sig := e.dirs.signature()
	if !force && sig == e.rulesSig {
		return nil
	}
	shipped, user, rejected, err := e.dirs.loadEach()
	e.rulesSig = sig
	if err != nil {
		e.m.reloadFailures.Add(1)
		slog.Warn("rules reload: каталог не прочитан — оставляю прежний набор", "err", err)
		return []rules.RuleError{{File: e.dirs.shipped, Reason: "invalid_value", Err: err}}
	}
	prevByKey := map[string]*rules.Rule{}
	activeShipped, activeUser := map[string]string{}, map[string]string{}
	for _, r := range e.current() {
		prevByKey[ruleKey(r)] = r
		if r.User {
			activeUser[r.ID] = r.File
		} else {
			activeShipped[r.ID] = r.File
		}
	}
	retained := map[string]bool{}
	var rs []*rules.Rule
	for done := 0; ; {
		for _, re := range rejected[done:] {
			k := rejectKey(re)
			if old := prevByKey[k]; old != nil && !retained[k] {
				retained[k] = true
				if old.User {
					user = append(user, old)
				} else {
					shipped = append(shipped, old)
				}
			}
		}
		done = len(rejected)
		var dup []rules.RuleError
		shipped, user, dup = resolveRuleSet(shipped, user, activeShipped, activeUser)
		if len(dup) == 0 {
			rs = append(shipped, user...)
			break
		}
		rejected = append(rejected, dup...)
	}
	rejected = uniqueRejections(rejected)
	sort.SliceStable(rs, func(i, j int) bool { return ruleKey(rs[i]) < ruleKey(rs[j]) })
	for _, re := range rejected {
		slog.Warn("rules reload: правило отвергнуто — оставляю прежний набор для этого файла", "file", rejectKey(re), "reason", re.Reason, "err", re.Err)
	}
	if len(rejected) > 0 {
		e.m.reloadFailures.Add(1)
	}
	e.m.rulesRejected.Store(int64(len(rejected)))
	e.rules.Store(&rs)
	e.noteRejected(rejected, rs, time.Now())
	e.noteRecovered(time.Now())
	if len(rejected) == 0 {
		e.m.reloads.Add(1)
		slog.Info("rules reloaded", "rules", len(rs))
	}
	return rejected
}

// loadForRun — правила при старте: отвергнутые записываются в журнал и пропускаются,
// остальные работают (прежней версии для них нет; при повторе id внутри каталога
// остаётся файл, первый по пути). Нечитаемый каталог поставляемых правил — выход;
// битый пользовательский каталог отвергается целиком, поставляемые работают.
func loadForRun(dirs ruleSet) ([]*rules.Rule, []rules.RuleError) {
	shipped, user, rejected, err := dirs.loadEach()
	if err != nil {
		slog.Error("rules", "err", err)
		os.Exit(1)
	}
	shipped, user, dup := resolveRuleSet(shipped, user, nil, nil)
	rejected = append(rejected, dup...)
	for _, re := range rejected {
		slog.Error("rules: правило отвергнуто и не работает", "file", rejectKey(re), "reason", re.Reason, "err", re.Err)
	}
	return append(shipped, user...), rejected
}

// observeIdentities применяет события identity.alias(.revoke) к таблицам
// паспорта; счётчики — в /metrics (argus_engine_identity_alias_total).
// Не записанные из-за хранилища события повторяются на следующем цикле
// вместе с новыми: курсор событий общий, и сбой проекции алиасов не должен
// ни терять их, ни останавливать правила.
func (e *engine) observeIdentities(ctx context.Context, events []*model.Event) {
	if len(e.identRetry) > 0 {
		events = append(append([]*model.Event{}, e.identRetry...), events...)
	}
	st := e.identity.Observe(ctx, events)
	if len(st.Retry) > identRetryMax {
		slog.Warn("identity: очередь повтора переполнена, старые события отброшены", "dropped", len(st.Retry)-identRetryMax)
		st.Retry = st.Retry[len(st.Retry)-identRetryMax:]
	}
	e.identRetry = st.Retry
	if st.Invalid > 0 || st.Errors > 0 {
		slog.Warn("identity: алиасы из событий", "ok", st.OK, "invalid", st.Invalid, "errors", st.Errors, "retry", len(e.identRetry))
	} else if st.OK > 0 {
		slog.Debug("identity: алиасы из событий", "ok", st.OK)
	}
}

// maybeSyncIdentities перечитывает IDENTITIES_FILE, если он изменился (размер,
// mtime), и синхронизирует его с хранилищем; force — без проверки отпечатка.
// Ошибка разбора — в лог, отпечаток запоминается (без повтора каждый цикл);
// ошибка хранилища — повтор на следующем цикле.
func (e *engine) maybeSyncIdentities(ctx context.Context, force bool) {
	if e.identFile == "" {
		return
	}
	e.identMu.Lock()
	defer e.identMu.Unlock()
	sig := identity.Signature(e.identFile)
	if !force && sig == e.identSig {
		return
	}
	if sig == "" {
		slog.Warn("identities: файл недоступен, оставляю прежние алиасы", "file", e.identFile)
		e.identSig = sig
		return
	}
	set, err := identity.LoadFile(e.identFile)
	if err != nil {
		slog.Warn("identities: файл не разобран, оставляю прежние алиасы", "err", err)
		e.identSig = sig
		return
	}
	if err := e.identity.SyncFile(ctx, set); err != nil {
		slog.Warn("identities: синхронизация не удалась, повторю", "err", err)
		return
	}
	e.identSig = sig
	slog.Info("identities reloaded", "file", e.identFile, "persons", len(set.Persons), "aliases", len(set.Aliases))
}

func (e *engine) syncRespondMode(ctx context.Context) {
	v, err := e.ch.ConsoleSetting(ctx, "respond_mode")
	if err != nil {
		slog.Debug("respond mode", "err", err)
		return
	}
	if !e.resp.SetMode(v) { // "" — вернуться к конфигу
		slog.Warn("respond mode: неизвестное значение из консоли, игнорирую", "value", v)
	}
}

func newEngine(ctx context.Context, dirs ruleSet, rs []*rules.Rule, acfg analyst.Config, ch *store.ClickHouse, token, mtoken string) *engine {
	e := &engine{
		dirs: dirs, rulesSig: dirs.signature(), ch: ch, acfg: acfg, ctx: ctx, token: token, mtoken: mtoken,
		an: analyst.New(acfg), en: enrich.New(ch, env("CMDB_FILE", "")),
		tg: notify.NewTelegram(os.Getenv("TELEGRAM_BOT_TOKEN"), acfg.Notify.Telegram.ChatID),
		mail: notify.NewEmail(acfg.Notify.Email.Host, acfg.Notify.Email.Port, acfg.Notify.Email.From,
			acfg.Notify.Email.User, acfg.Notify.Email.Password, acfg.Notify.Email.To, acfg.Notify.Email.StartTLS),
		agg:       notify.NewAggregator(time.Minute, 5),
		resp:      respond.New(acfg.Respond),
		storms:    map[string]*incidents.Incident{},
		respState: map[string]respEntry{},
		respKeys:  map[string]*respKey{}, respFlight: map[string]bool{}, respSlots: map[string]map[string]time.Time{},
		respDeferred: map[string]*incidents.Incident{}, respExcluded: map[string]exclusion{},
		excWarned: map[string]bool{}, cgroupEvents: cgroupMemoryEvents,
		identFile: env("IDENTITIES_FILE", ""),
		absence:   eval.NewAbsenceState(0),
	}
	e.rules.Store(&rs)
	var identStore identity.Store
	if ch != nil {
		identStore = ch
	}
	e.identity = identity.New(identStore)
	routes, problems := webhook.Build(acfg.Notify.Webhooks, os.Getenv)
	for _, p := range problems {
		slog.Error("webhook config: цель выключена", "problem", p)
	}
	var hookStore webhook.Store
	if ch != nil {
		hookStore = ch
	}
	e.hooks = webhook.New(routes, hookStore, webhook.Options{ConsoleURL: os.Getenv("ARGUS_CONSOLE_URL")})
	for _, r := range routes {
		slog.Info("webhook: цель включена", "target", r.Name, "min_level", r.MinLevel)
	}
	e.sched = newScheduler(envInt("ANALYST_CONCURRENCY", 4), envInt("ANALYST_DAILY_LIMIT", 500), 5*time.Minute)
	if e.tg != nil {
		e.tg.SetLimit(envInt("NOTIFY_TELEGRAM_PER_MINUTE", 20))
	}
	if e.mail != nil {
		e.mail.SetLimit(envInt("NOTIFY_EMAIL_PER_MINUTE", 20))
	}
	return e
}

// logShippedRegistry — реестр поставляемого набора (internal/registry) при
// старте: корреляции он не нужен, но выкатка видит в логе, что образ несёт
// копию набора и её хватает для engine dataset export. Без реестра — warn, не
// отказ: движок работает и без него.
func logShippedRegistry() {
	if err := registry.LoadEnv(); err != nil {
		slog.Warn("registry: поставляемый набор не загружен — engine dataset export откажет", "err", err)
		return
	}
	r, s, a := registry.Stats()
	slog.Info("registry", "rules", r, "sources", s, "actions", a)
}

func run(dirs ruleSet) {
	rs, rejected := loadForRun(dirs)
	logShippedRegistry()
	acfg, err := analyst.LoadConfig(env("ANALYST_CONFIG", ""))
	if err != nil {
		slog.Error("analyst config", "err", err)
		os.Exit(1)
	}
	if msg := configureWazuh(&acfg, os.Getenv("ARGUS_INTEGRATION_WAZUH"), os.Getenv("WAZUH_API_URL"), os.Getenv("WAZUH_API_PASSWORD")); msg != "" && os.Getenv("ARGUS_DEV") != "1" {
		slog.Error(msg)
		os.Exit(1)
	}
	token := strings.TrimSpace(os.Getenv("ENGINE_TOKEN"))
	if token == "" && os.Getenv("ARGUS_DEV") != "1" {
		slog.Error("ENGINE_TOKEN не задан: управляющий API движка (/reload, /rules, /respond/*, /incidents/*, /metrics) без токена открыт всем в сети compose. Задайте ENGINE_TOKEN в .env или ARGUS_DEV=1 для стенда")
		os.Exit(1)
	}
	if token == "" {
		slog.Warn("ARGUS_DEV=1: управляющий API без токена — только для стенда")
	}
	ch := store.New(env("CLICKHOUSE_URL", "http://localhost:8123"), env("CLICKHOUSE_DB", "argus"),
		env("CLICKHOUSE_USER", "default"), env("CLICKHOUSE_PASSWORD", ""))
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	// Трассировка (OpenTelemetry) — только при заданном OTEL_EXPORTER_OTLP_ENDPOINT;
	// отказ настройки не останавливает движок.
	stopTracing, err := telemetry.Setup(ctx, "argus-engine", env("APP_VERSION", "dev"))
	if err != nil {
		slog.Error("трассировка не включена", "err", err)
	}
	defer func() {
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := stopTracing(sctx); err != nil {
			telemetry.ExportError(err)
		}
	}()
	e := newEngine(ctx, dirs, rs, acfg, ch, token, env("METRICS_TOKEN", token))
	e.m.rulesRejected.Store(int64(len(rejected)))
	e.noteRejected(rejected, rs, time.Now())
	for _, msg := range e.resp.ConfigErrors() {
		slog.Warn("respond config", "msg", msg)
	}
	poll, _ := time.ParseDuration(env("POLL_INTERVAL", "30s"))
	e.bufferMax = defaultBufferMax
	e.lookback = defaultLookback
	if v := strings.TrimSpace(os.Getenv("ENGINE_LOOKBACK_MAX")); v != "" {
		if d, err := time.ParseDuration(v); err == nil && d > 0 {
			e.lookback = d
		} else {
			slog.Warn("ENGINE_LOOKBACK_MAX: ожидается длительность > 0, оставлен по умолчанию", "value", v, "default", defaultLookback)
		}
	}
	if v := strings.TrimSpace(os.Getenv("ENGINE_BUFFER_MAX")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 0 {
			e.bufferMax = n
		} else {
			slog.Warn("ENGINE_BUFFER_MAX: ожидается целое ≥ 0, оставлен по умолчанию", "value", v, "default", defaultBufferMax)
		}
	}
	if poll <= 0 {
		poll = 30 * time.Second
	}
	e.startAnalystWorkers()
	e.hooks.Start(ctx)
	go e.serveHTTP(ctx, env("LISTEN_ADDR", ":8090"))
	if addr := env("ENGINE_PPROF_ADDR", ""); addr != "" {
		if e.mtoken == "" && os.Getenv("ARGUS_DEV") != "1" {
			slog.Error("ENGINE_PPROF_ADDR без METRICS_TOKEN/ENGINE_TOKEN — pprof не поднят")
		} else {
			go e.servePprof(ctx, addr)
		}
	}
	if raw := env("RISK_REPORT_INTERVAL", ""); raw != "" {
		interval, err := time.ParseDuration(raw)
		if err != nil || interval < time.Hour {
			slog.Error("RISK_REPORT_INTERVAL: ожидается длительность не меньше 1h", "value", raw)
		} else if e.mail == nil || strings.TrimSpace(os.Getenv("SMTP_FROM")) == "" || strings.TrimSpace(os.Getenv("SMTP_TO")) == "" {
			slog.Error("risk report: SMTP_HOST, SMTP_FROM и SMTP_TO обязательны")
		} else {
			go e.runReports(ctx, interval)
		}
	}

	for {
		open, maxN, err := ch.OpenIncidents(ctx)
		if err == nil {
			reg := incidents.NewRegistry(maxN, open)
			reg.SetMaxNew(envInt("ARGUS_MAX_NEW_INCIDENTS", 200))
			// HTTP уже слушает (healthcheck), а /analyze через analystLimitIncident
			// читает e.reg под sysMu — присваиваем под тем же замком.
			e.sysMu.Lock()
			e.reg = reg
			e.sysMu.Unlock()
			e.reloadMu.Lock()
			e.noteRecovered(time.Now()) // файлы, исправленные пока движок стоял
			e.reloadMu.Unlock()
			restored := e.restoreRespState(open, time.Now())
			e.restoreKeys(ctx, time.Now())
			slog.Info("engine started", "rules", len(rs), "open_incidents", len(open), "respond_restored", restored, "next", maxN+1, "poll", poll)
			// Поиск прошлого запуска идёт по всему сроку хранения events: на первом
			// запуске это может быть долго — детект его не ждёт.
			go func(at time.Time) {
				actx, cancel := context.WithTimeout(ctx, 2*time.Minute)
				defer cancel()
				e.announceStart(actx, at)
			}(time.Now())
			break
		}
		slog.Warn("clickhouse недоступен, жду", "err", err)
		select {
		case <-time.After(5 * time.Second):
		case <-ctx.Done():
			return
		}
	}
	e.loop(ctx, poll)
	e.announceStop(time.Now())
	// ctx уже отменён: недоставленное из очереди и отложенные повторы не
	// выполнятся (отметок о них нет — после перезапуска они не повторятся),
	// ждём только выхода воркеров с текущей попыткой.
	if queued, retries := e.hooks.Pending(); queued+retries > 0 {
		slog.Warn("webhook: остановка, недоставленные события бросаются", "queued", queued, "retries", retries)
	}
	if !e.hooks.WaitTimeout(10 * time.Second) {
		slog.Warn("webhook: воркеры не вышли за 10s (текущая попытка доставки не завершилась), выхожу без них")
	}
}

func (e *engine) maxWindow() time.Duration {
	w := 15 * time.Minute
	for _, r := range e.current() {
		if rw := r.Window(); rw > w {
			w = rw
		}
	}
	return w
}

// defaultBufferMax — потолок буфера кандидатов (ENGINE_BUFFER_MAX). Кандидат с
// десятком attrs занимает около килобайта: миллион — порядка гигабайта. Сверх
// потолка выбрасываются самые старые: окно самых широких правил урезается, но
// движок не уходит в OOM-цикл и остальные правила продолжают работать.
const defaultBufferMax = 1_000_000

// defaultLookback — потолок глубины буфера и стартового курсора (ENGINE_LOOKBACK_MAX).
// Окно самого широкого правила может быть сутками (identity-device-churn: 24h), но
// вычитывать сутки событий после каждого рестарта — часы опроса и гигабайты памяти;
// такие правила оцениваются по доступной глубине и добирают состояние по ходу работы.
const defaultLookback = time.Hour

// retention — сколько буфер держит кандидатов: самое широкое окно правил (не глубже
// ENGINE_LOOKBACK_MAX) плюс два опроса на запас. Стартовый курсор после рестарта — на
// ту же глубину: окна восстанавливаются из базы, дубли гасит реестр открытых инцидентов.
func (e *engine) retention(poll time.Duration) time.Duration {
	w := e.maxWindow()
	if e.lookback > 0 && w > e.lookback {
		w = e.lookback
	}
	return w + 2*poll
}

// trimBuffer оставляет кандидатов не старше cut (по received_at; без времени
// приёма — оставляет) и не больше max штук (0 — без предела), выбрасывая самые
// давно принятые. Буфер пополняется в порядке приёма, а оценка правил его не
// переупорядочивает (eval.Evaluate сортирует копию); если порядок всё же нарушен,
// буфер сначала упорядочивается по received_at (без времени приёма — как самые
// свежие). Возвращает выброшенных сверх max.
func trimBuffer(buffer []*model.Event, cut time.Time, max int) ([]*model.Event, int) {
	kept := buffer[:0]
	for _, ev := range buffer {
		if ev.ReceivedAt.IsZero() || !ev.ReceivedAt.Before(cut) {
			kept = append(kept, ev)
		}
	}
	evicted := 0
	if max > 0 && len(kept) > max {
		olderReceipt := func(a, b *model.Event) bool {
			if a.ReceivedAt.IsZero() {
				return false
			}
			return b.ReceivedAt.IsZero() || a.ReceivedAt.Before(b.ReceivedAt)
		}
		if !sort.SliceIsSorted(kept, func(i, j int) bool { return olderReceipt(kept[i], kept[j]) }) {
			sort.SliceStable(kept, func(i, j int) bool { return olderReceipt(kept[i], kept[j]) })
		}
		evicted = len(kept) - max
		fresh := make([]*model.Event, max)
		copy(fresh, kept[evicted:])
		kept = fresh
	}
	return kept, evicted
}

// ingest — одна страница опроса: алиасы субъектов из сырого потока, последние
// события групп правил «молчание» (eval.AbsenceState — до любой чистки буфера,
// потолок буфера их не касается) и кандидаты в буфер. Возвращает буфер и сколько
// кандидатов выброшено сверх потолка внутри опроса.
func (e *engine) ingest(ctx context.Context, rs []*rules.Rule, events []*model.Event, buffer []*model.Event) ([]*model.Event, int) {
	// Алиасы субъектов — из сырого потока, до фильтра кандидатов:
	// событию identity.alias правило не нужно; не записанные из-за
	// хранилища повторяются на следующем цикле (observeIdentities).
	if e.identity != nil {
		e.observeIdentities(ctx, events)
	}
	// В буфере живут только кандидаты: события, которые проходят selection
	// (кроме правил молчания — им хватает последнего события группы),
	// close_on или reset хотя бы одного правила. При тысячах EPS это
	// уменьшает буфер на порядки — оценка остаётся дешёвой.
	for _, ev := range events {
		if e.absence != nil {
			e.absence.Observe(rs, ev)
		}
		if isCandidate(rs, ev) {
			buffer = append(buffer, ev)
		}
	}
	// Потолок держится и внутри опроса: хвост после рестарта (или шторм)
	// иначе целиком ложится в память до первой чистки.
	evicted := 0
	if e.bufferMax > 0 && len(buffer) > e.bufferMax+e.bufferMax/10 {
		buffer, evicted = trimBuffer(buffer, time.Time{}, e.bufferMax)
	}
	return buffer, evicted
}

func (e *engine) loop(ctx context.Context, poll time.Duration) {
	// Курсор — секунда received_at включительно с дедупликацией по хешу строки
	// (store.Cursor): вставки той же секунды после опроса и остаток секунды за
	// LIMIT не теряются.
	cursor := store.StartCursor(time.Now().Add(-e.retention(poll)))
	var buffer []*model.Event
	ticker := time.NewTicker(poll)
	defer ticker.Stop()
	for {
		// Спан на проход цикла (не на событие): опрос, правила, запись — его
		// дочерние; в атрибутах — только счётчики.
		cctx, span := telemetry.Span(ctx, "engine.cycle")
		e.maybeReload(false)
		e.maybeSyncIdentities(cctx, false)
		e.syncRespondMode(cctx)
		rs := e.current()
		// Страницы обрабатываются по одной: в памяти живёт одна страница плюс
		// буфер кандидатов, а не весь хвост с курсора. После рестарта на
		// стенде с NetFlow (≈800 тыс. событий в час) накопленный хвост целиком
		// не помещался в лимит контейнера и движок уходил в цикл OOM.
		polled, evicted := 0, 0
		pctx, pspan := telemetry.Span(cctx, "engine.poll")
		next, err := e.pollEvents(pctx, cursor, func(events []*model.Event) {
			polled += len(events)
			var n int
			buffer, n = e.ingest(pctx, rs, events, buffer)
			evicted += n
		})
		pspan.SetAttributes(attribute.Int("argus.events.polled", polled), attribute.Int("argus.buffer.evicted", evicted))
		telemetry.End(pspan, err)
		if err != nil {
			slog.Warn("events", "err", err)
			e.m.pollErrors.Add(1)
		} else {
			cursor = next
			e.m.eventsPolled.Add(int64(polled))
			var n int
			cut := time.Now().Add(-e.retention(poll))
			buffer, n = trimBuffer(buffer, cut, e.bufferMax)
			evicted += n
			e.absence.Prune(rs, cut)
			e.m.absenceGroups.Store(int64(e.absence.Len()))
			if evicted > 0 {
				e.m.bufferEvicted.Add(int64(evicted))
				slog.Warn("buffer: кандидатов больше ENGINE_BUFFER_MAX — самые старые выброшены, окно широких правил урезано", "evicted", evicted, "max", e.bufferMax, "polled", polled)
			}
			buffer = e.cycle(cctx, rs, buffer)
			e.m.bufferEvents.Store(int64(len(buffer)))
			e.m.lastRun.Store(time.Now().Unix())
		}
		e.checkDisks(cctx, time.Now())
		e.flushRulesEvents(cctx)
		e.flushDigests(cctx)
		span.SetAttributes(attribute.Int("argus.rules", len(rs)), attribute.Int("argus.events.polled", polled), attribute.Int("argus.buffer.events", len(buffer)))
		telemetry.End(span, err)
		go e.expireBlocks(context.WithoutCancel(ctx), time.Now())
		select {
		case <-ticker.C:
		case <-ctx.Done():
			return
		}
	}
}

// Страница выборки событий и потолок страниц за один опрос: при шторме
// дочитываем сразу (курсор помечает More), но не бесконечно — остаток
// подберёт следующий опрос.
const (
	pollPageSize = 50000
	pollMaxPages = 200
)

// pollEvents — события от курсора постранично: каждая страница отдаётся в
// handle и освобождается, страницы, упёршиеся в LIMIT, дочитываются в том же
// опросе, чтобы продолжение по хешу внутри секунды не растягивалось на тики;
// на следующем опросе секунда перечитывается целиком (store.Cursor).
func (e *engine) pollEvents(ctx context.Context, cursor store.Cursor, handle func([]*model.Event)) (store.Cursor, error) {
	for page := 0; page < pollMaxPages; page++ {
		events, next, err := e.ch.EventsSince(ctx, cursor, pollPageSize)
		if err != nil {
			if page > 0 {
				return cursor, nil // обработанное не теряем, остаток — следующим опросом
			}
			return cursor, err
		}
		handle(events)
		cursor = next
		if !next.More {
			break
		}
	}
	return cursor, nil
}

// cycle — один проход правил по буферу: сработки → инциденты → запись → реакции.
func (e *engine) cycle(ctx context.Context, rs []*rules.Rule, buffer []*model.Event) []*model.Event {
	exc, err := e.ch.Exceptions(ctx)
	if err != nil {
		slog.Warn("exceptions", "err", err)
	}
	exc = eval.SanitizeExceptions(exc, e.warnException)
	now := time.Now()
	_, espan := telemetry.Span(ctx, "engine.evaluate", attribute.Int("argus.rules", len(rs)), attribute.Int("argus.buffer.events", len(buffer)))
	dets, closers := eval.Evaluate(eval.Input{Rules: rs, Events: buffer, Now: now, Exceptions: exc, Absence: e.absence})
	created, updated, dropped := e.reg.Apply(dets, now)
	espan.SetAttributes(attribute.Int("argus.detections", len(dets)), attribute.Int("argus.closers", len(closers)),
		attribute.Int("argus.incidents.created", len(created)), attribute.Int("argus.incidents.updated", len(updated)),
		attribute.Int("argus.incidents.dropped", len(dropped)))
	espan.End()
	var toWrite []*incidents.Incident
	engineClosed := map[string]bool{}
	toWrite = append(toWrite, updated...)
	for _, c := range closers {
		note := "закрыт автоматикой: событие " + c.Event.Action + " по " + c.Key
		var closed []*incidents.Incident
		if len(c.Rule.CloseMatch) > 0 {
			// Ротация/отзыв того же секрета в том же проекте позже последней
			// утечки; закрывает только отзыв доказанно того же токена, иначе —
			// эскалация с пометкой «нужна проверка».
			var review []*incidents.Incident
			closed, review = e.reg.CloseMatched(c.Rule.ID, c.Event, c.Rule, note+" ("+strings.Join(c.Rule.CloseMatch, ", ")+" совпали)", now)
			for _, inc := range review {
				engineClosed[inc.IncidentID] = true // статус движка: Reconcile не откатит escalated на new
				toWrite = append(toWrite, inc)
				slog.Warn("incident: ротация не подтверждена, нужна проверка", "id", inc.IncidentID, "by", c.Event.Action, "token_id", c.Event.Attrs["token_id"])
			}
		} else if inc := e.reg.Close(c.Rule.ID, c.Key, note, c.Event.Time(), now); inc != nil {
			closed = append(closed, inc)
		}
		for _, inc := range closed {
			engineClosed[inc.IncidentID] = true
			toWrite = append(toWrite, inc)
			e.m.incidentsClosed.Add(1)
			slog.Info("incident auto-closed", "id", inc.IncidentID, "by", c.Event.Action)
		}
	}
	swept, escalated := e.reg.Sweep(func(id string) incidents.AutoClose {
		if r := e.ruleFor(id); r != nil {
			return incidents.AutoClose{After: r.AutoCloseAfter(), Escalate: r.AutoCloseEscalates()}
		}
		return incidents.AutoClose{}
	}, now)
	for _, inc := range swept {
		engineClosed[inc.IncidentID] = true
		toWrite = append(toWrite, inc)
		e.m.incidentsClosed.Add(1)
		slog.Info("incident auto-closed", "id", inc.IncidentID, "by", "auto_close")
	}
	for _, inc := range escalated {
		engineClosed[inc.IncidentID] = true // статус движка, как у закрытия: Reconcile не откатит его на new
		toWrite = append(toWrite, inc)
		slog.Warn("incident auto-escalated: тишина без отзыва секрета", "id", inc.IncidentID, "rule", inc.RuleID)
	}
	for _, inc := range created {
		r := e.ruleFor(inc.RuleID)
		if r != nil && len(r.Enrich) > 0 {
			inc.Enrichment = e.en.Run(ctx, inc, r.Enrich)
		}
		if sim, err := e.ch.SimilarIncidents(ctx, inc.RuleID, inc.ActorName, inc.Node, inc.IncidentID, 5); err == nil {
			inc.Similar = sim
		}
		toWrite = append(toWrite, inc)
	}
	toWrite = append(toWrite, e.stormIncidents(ctx, dropped, now)...)
	e.writeIncidents(ctx, toWrite, engineClosed, now)
	// Закрытые инциденты absence-правил остаются якорем дедупликации: их
	// «последнее событие» по определению старое, и без якоря молчание
	// заводило бы новый инцидент каждый цикл после чистки.
	e.reg.Prune(now, 24*time.Hour, func(ruleID string) bool {
		r := e.ruleFor(ruleID)
		return r != nil && r.IsAbsence()
	})
	if e.respCycles++; e.respCycles >= respPruneCycles {
		e.respCycles = 0
		e.pruneRespState(now, respStateTTL)
	}
	// Реагирование — вне главного цикла: исполнители ходят по сети, опрос
	// событий не ждёт. Горутина получает снимки: Apply следующего цикла
	// перезапишет Events/EventCount тех же инцидентов.
	go e.autoRespond(context.WithoutCancel(ctx), snapshotIncidents(append(append([]*incidents.Incident{}, created...), updated...)), now)
	for _, inc := range created {
		slog.Info("incident", "id", inc.IncidentID, "level", inc.Level, "rule", inc.RuleID, "actor", inc.ActorName, "events", inc.EventCount, "pii", inc.PII)
		e.m.incidentsCreated.Add(1)
		if ok, why := e.scheduleAnalyze(inc, e.ruleFor(inc.RuleID)); !ok {
			slog.Warn("analyst: разбор не запланирован", "incident", inc.IncidentID, "why", why)
		}
		e.notifyIncident(ctx, inc)
		e.hooks.Notify(webhook.EventCreated, inc)
	}
	return buffer
}

// writeIncidents сверяет снимки с текущим состоянием и пишет детекции.
// workflowMu исключает одновременный переход оператора на этом экземпляре engine.
func (e *engine) writeIncidents(ctx context.Context, toWrite []*incidents.Incident, engineClosed map[string]bool, now time.Time) {
	if len(toWrite) == 0 {
		return
	}
	e.workflowMu.Lock()
	defer e.workflowMu.Unlock()
	// Сверка с консолью: статус/владелец/заметка оператора важнее
	// копии в памяти движка (см. Registry.Reconcile).
	ids := make([]string, 0, len(toWrite))
	for _, inc := range toWrite {
		ids = append(ids, inc.IncidentID)
	}
	seen := map[string]incidents.Operator{}
	if ops, err := e.ch.OperatorStates(ctx, ids); err != nil {
		slog.Warn("operator states", "err", err)
	} else {
		for id, o := range ops {
			seen[id] = incidents.Operator{Status: o.Status, Owner: o.Owner, Note: o.Note, UpdatedAt: o.UpdatedAt}
		}
		toWrite = e.reg.Reconcile(toWrite, seen, engineClosed, now)
	}
	if len(toWrite) == 0 {
		return
	}
	if err := e.ch.InsertIncidents(ctx, toWrite); err != nil {
		slog.Warn("incidents insert", "err", err)
		return
	}
	e.reg.Persisted(toWrite)
	for _, inc := range toWrite {
		if engineClosed[inc.IncidentID] && (inc.Status == incidents.StatusClosed || inc.Status == incidents.StatusFalsePositive) {
			if _, err := e.ch.AppendIncidentState(ctx, inc.IncidentID, "argus-engine", "auto_close", inc.Status, inc.Owner, "Закрыто автоматикой по правилу "+inc.RuleID, store.ClosureLabel{}); err != nil {
				e.m.stateWriteErrors.Add(1)
				slog.Error("incident auto-close state", "id", inc.IncidentID, "err", err)
			}
		}
		if engineClosed[inc.IncidentID] && inc.Status == incidents.StatusEscalated {
			reason := "Эскалировано автоматикой по правилу " + inc.RuleID + ": тишина без отзыва или ротации секрета"
			if inc.Review != "" {
				reason = "Эскалировано автоматикой по правилу " + inc.RuleID + ": " + inc.Review
			}
			if _, err := e.ch.AppendIncidentState(ctx, inc.IncidentID, "argus-engine", "auto_escalate", inc.Status, inc.Owner, reason, store.ClosureLabel{}); err != nil {
				e.m.stateWriteErrors.Add(1)
				slog.Error("incident auto-escalate state", "id", inc.IncidentID, "err", err)
				continue
			}
			e.hooks.Notify(webhook.EventEscalated, inc)
		}
	}
}

// warnException — исключение по полю вне whitelist: один раз в лог, дальше молча.
func (e *engine) warnException(ruleID, field, value string) {
	e.excWarnMu.Lock()
	defer e.excWarnMu.Unlock()
	key := ruleID + "|" + field + "|" + value
	if e.excWarned[key] {
		return
	}
	if len(e.excWarned) > 1000 {
		e.excWarned = map[string]bool{}
	}
	e.excWarned[key] = true
	slog.Warn("rule exception: поле вне whitelist — игнорирую", "rule", ruleID, "field", field, "value", value, "allowed", strings.Join(eval.ExceptionFields(), ", "))
}

// configureWazuh — исполнитель active-response Wazuh существует только при
// включённом модуле (ARGUS_INTEGRATION_WAZUH=1). Без модуля секция
// wazuh_active_response из argus.analyst.yml отбрасывается и WAZUH_* не
// проверяются: установка без Wazuh (./scripts/argus init --without-wazuh) не
// должна требовать пароль менеджера, которого нет. С модулем — проверка
// заглушки change-me, как и раньше; непустой результат — причина отказа старта.
func configureWazuh(acfg *analyst.Config, integration, envURL, envPass string) string {
	if strings.TrimSpace(integration) != "1" {
		if acfg.Respond.WazuhAR != nil {
			slog.Info("respond: модуль Wazuh выключен (ARGUS_INTEGRATION_WAZUH≠1) — исполнитель active-response не настраивается")
		}
		acfg.Respond.WazuhAR = nil
		return ""
	}
	return wazuhPlaceholderPassword(acfg.Respond.WazuhAR, envURL, envPass)
}

// wazuhPlaceholderPassword — пароль API Wazuh остался заглушкой change-me* из
// argus init, а менеджер задан: движок не стартует (кроме стенда ARGUS_DEV=1),
// иначе исполнитель active-response молча получал бы 401 на каждую блокировку.
// Проверяются и переменные окружения, и то, что дошло до конфига исполнителя.
func wazuhPlaceholderPassword(w *respond.WazuhAR, envURL, envPass string) string {
	placeholder := func(p string) bool { return strings.HasPrefix(strings.TrimSpace(p), "change-me") }
	switch {
	case strings.TrimSpace(envURL) != "" && placeholder(envPass):
		return "WAZUH_API_PASSWORD — заглушка change-me при заданном WAZUH_API_URL: впишите пароль API менеджера Wazuh в .env (или ARGUS_DEV=1 для стенда)"
	case w != nil && strings.TrimSpace(w.APIURL) != "" && placeholder(w.Password):
		return "respond.wazuh_active_response.password — заглушка change-me при заданном api_url: впишите пароль API менеджера Wazuh (или ARGUS_DEV=1 для стенда)"
	}
	return ""
}

// isCandidate — событие нужно буферу: проходит selection правила (кроме правил
// молчания — для них последнее событие группы держит eval.AbsenceState), его
// close_on или reset.
func isCandidate(rs []*rules.Rule, ev *model.Event) bool {
	for _, r := range rs {
		if (!r.IsAbsence() && r.Match(ev)) || r.MatchClose(ev) || r.MatchReset(ev) {
			return true
		}
	}
	return false
}

func wantsNotify(levels []string, level string) bool {
	if len(levels) == 0 {
		levels = []string{"critical"}
	}
	for _, l := range levels {
		if strings.EqualFold(l, level) {
			return true
		}
	}
	return false
}

// notifyIncident — уведомление о новом инциденте через агрегатор: первые
// пять по правилу за минуту уходят отдельно, остальные — одной сводкой.
func (e *engine) notifyIncident(ctx context.Context, inc *incidents.Incident) {
	wantTG := e.tg != nil && wantsNotify(e.acfg.Notify.Telegram.Levels, inc.Level)
	wantMail := e.mail != nil && wantsNotify(e.acfg.Notify.Email.Levels, inc.Level)
	if !wantTG && !wantMail {
		return
	}
	if !e.agg.Add(inc.RuleID, inc.RuleTitle, inc.ActorName) {
		e.m.notifySuppressed.Add(1)
		return
	}
	if wantTG {
		e.sendTelegram(ctx, "⚠ "+inc.Summary())
	}
	if wantMail {
		e.sendMail(ctx, "[ARGUS] "+inc.IncidentID+" "+strings.ToUpper(inc.Level)+" · "+inc.RuleTitle, inc.Summary()+"\n\n"+strings.Join(inc.Chain, "\n"))
	}
}

// flushDigests — сводки закрывшихся окон агрегатора во все каналы.
func (e *engine) flushDigests(ctx context.Context) {
	for _, msg := range e.agg.Flush() {
		slog.Warn("notify: шторм инцидентов", "digest", msg)
		if e.tg != nil {
			e.sendTelegram(ctx, msg)
		}
		if e.mail != nil {
			e.sendMail(ctx, "[ARGUS] шторм инцидентов", msg)
		}
	}
}

func (e *engine) sendTelegram(ctx context.Context, text string) {
	go func() {
		if err := e.tg.Send(ctx, text); err != nil {
			if err == notify.ErrRateLimited {
				e.m.notifySuppressed.Add(1)
			}
			slog.Warn("telegram", "err", err)
		}
	}()
}

func (e *engine) sendMail(ctx context.Context, subject, body string) {
	go func() {
		if err := e.mail.Send(ctx, subject, body); err != nil {
			if err == notify.ErrRateLimited {
				e.m.notifySuppressed.Add(1)
			}
			slog.Warn("email", "err", err)
		}
	}()
}

// notifyAll — уведомления по инциденту во все настроенные каналы (без учёта уровней).
func (e *engine) notifyAll(ctx context.Context, inc *incidents.Incident) {
	e.hooks.Notify(webhook.EventCreated, inc) // у вебхуков свой порог уровня
	if e.tg != nil {
		e.sendTelegram(ctx, "⚠ "+inc.Summary())
	}
	if e.mail != nil {
		e.sendMail(ctx, "[ARGUS] "+inc.IncidentID+" "+strings.ToUpper(inc.Level)+" · "+inc.RuleTitle, inc.Summary()+"\n\n"+strings.Join(inc.Chain, "\n"))
	}
}
