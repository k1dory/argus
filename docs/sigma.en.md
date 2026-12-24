# Sigma rules

[Русская версия](sigma.md)

ARGUS runs [Sigma](https://sigmahq.io) rules as written. A file with
`logsource` in `rules.d/` loads alongside ARGUS rules. Both use the same
incidents, exclusions, notifications and webhooks.

```sh
./scripts/argus rules sigma          # core: high precision, few false positives
./scripts/argus rules sigma all      # full release, 3300+ rules
./scripts/argus rules list           # show loaded rules
```

ARGUS downloads the ruleset from GitHub and verifies the archive against its
checksum. The rules are distributed under
[DRL 1.1](https://github.com/SigmaHQ/Detection-Rule-License). The ARGUS repository
does not bundle them. To disable a noisy rule, add an exclusion from the
incident card or remove the rule file.

## Windows events

Send a `POST` to `:8089/ingest/winlog` with the `X-Argus-Token` header.
The body can be NDJSON or an array of events from Winlogbeat, Vector, NXLog
or an EVTX export. Field names such as `Image` and `CommandLine` are preserved
in `attrs`.

Example Vector configuration for a Windows host:

```yaml
sources:
  win:
    type: windows_event_log
    channels: [Security, System, Microsoft-Windows-Sysmon/Operational, Microsoft-Windows-PowerShell/Operational]
sinks:
  argus:
    type: http
    inputs: [win]
    uri: https://argus.example.org:8089/ingest/winlog
    encoding: { codec: json }
    framing: { method: newline_delimited }
    request: { headers: { X-Argus-Token: "<ARGUS_INGEST_TOKEN>" } }
    tls: { ca_file: 'C:\vector\argus-ca.crt' }
```

Most SigmaHQ rules cover process starts. Use Sysmon or enable event 4688
auditing with command-line logging.

## How logsource is matched

| logsource | ARGUS event |
|---|---|
| `product: windows` plus a category or service | `/ingest/winlog`: event log and event ID (Sysmon, 4688, 4103/4104) |
| `category: webserver` | Access logs and WAF events: `proxy.access`, `http.request`, `http.attack` |
| `category: proxy` | Squid |
| `category: firewall` | Sources in the `ngfw` class |
| `product: linux`, `service: sshd`, and similar | The event's `product` is the service name |
| Other products (`aws`, `azure`, `okta`, and others) | The source uses Sigma names for `product` and `attrs.category` or `attrs.service`. It keeps the original field names in `attrs`. |

A rule still loads if no events match its logsource. It stays inactive until
a matching event arrives.

A file with `logsource` that also uses ARGUS fields such as `src.ip`,
`attrs.*`, `outcome` or `threshold` is treated as an ARGUS rule. As before,
invalid YAML causes all user rules to be rejected together.

## Unsupported features

ARGUS rejects rules that use any of the following with a
`sigma_unsupported` reason. Other rules still run.

- `correlation`
- Multiple documents in one file
- `timeframe` or `| count()`. Use `detection.threshold` in an ARGUS rule for these cases.
- `expand` and time modifiers
- Regular expressions with lookaround or backreferences

## Verification against SigmaHQ recordings

```sh
git clone --depth 1 -b r2026-07-01 https://github.com/SigmaHQ/sigma /tmp/sigma
cd engine
ARGUS_SIGMA_REPO=/tmp/sigma go test ./internal/rules -run SigmaCorpus -v
ARGUS_SIGMA_REPO=/tmp/sigma go test ./internal/rules -run xxx -bench SigmaCorpus
```

For release r2026-07-01, ARGUS loaded all 3752 rules in the repository except
templates. The expected rule fired for all 197 attack recordings in
`regression_data`. With the full rule set, a single core on an Apple M-series
chip took about 1 µs per NetFlow event and 0.7 ms per process start.
