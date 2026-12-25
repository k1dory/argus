# ARGUS

[Русский](README.ru.md) · [Sigma rules](docs/sigma.en.md) · [Changelog](CHANGELOG.md)

**A SIEM that fits on a single VM.** It collects logs from servers, Windows, firewalls, Kubernetes
and CI into ClickHouse, detects attacks and outages with rules kept in git, and tracks each
incident until it is closed.

> The console follows your system language: English, or Russian on Russian systems. Override it with
> `ARGUS_LANG=en`. The full [manual](docs/manual.md) is in Russian only for now; translations are welcome.

![Demo: four alerts, System One escalation scores, Claude Code investigating over MCP, the attack path, and the report it wrote](docs/img/demo.gif)

[Full-size video, 43 s](https://github.com/k1dory/argus/releases/download/v1.0.0-rc47/argus-demo-v1.0.0-rc47.mp4). The attack is simulated and ships with the demo below. The alerts, scores, agent queries, and report come from a real run.
The path diagram is drawn from the agent's report; the console has no such screen yet. The scores need a separately run
System One model, which `quickstart` does not start.

## Try it

You need Docker with Compose, 8 GB of RAM, git, and python3. The command tells you if a port it needs is taken.

```sh
# Demo with the simulated attack from the video
curl -fsSL https://raw.githubusercontent.com/k1dory/argus/main/install.sh | bash -s -- --demo

# Empty ARGUS for your own logs
curl -fsSL https://raw.githubusercontent.com/k1dory/argus/main/install.sh | bash -s -- --host siem.example.org
```

The script downloads the latest release into `./argus`. It does not use sudo, install Docker, or touch another ARGUS on the same machine.
To start the demo by hand: `git clone https://github.com/k1dory/argus && cd argus && ./scripts/argus quickstart`.

The demo pulls prebuilt images (or builds them in a few minutes if there are none for this code or CPU), replays the simulated attack from the video, and prints the URL and password.
Incidents show up within a minute.

## What is different

- **3,300+ Sigma rules, no conversion.** Run `./scripts/argus rules sigma all` and the
  [SigmaHQ](https://github.com/SigmaHQ/sigma) set is live. All 197 attack recordings that ship with
  SigmaHQ trigger the rule they were recorded for.
- **One language for security and operations.** "20 failed SSH logins in 30 minutes" and "disk above
  90% three times in a row" are written the same way and land in the same queue. Rules have tests
  that run on recorded events.
- **Person timeline.** Everything one person did in a period, across all of their accounts.
- **Ready for AI agents.** Incident analysis by a local model with personal data redacted, an MCP
  server, and signed webhooks for your own agent. The [`argus-incident`](skills/argus-incident/SKILL.md)
  skill turns an incident into an HTML attack report and a Markdown postmortem.
- **Self-contained.** No telemetry and no required cloud. Images are signed with cosign, and a
  release with a HIGH or CRITICAL vulnerability does not ship.

![ARGUS overview](docs/img/overview.en.png)

## Let an AI agent investigate

The MCP server lets an agent read incidents, events, and person timelines, and attach its verdict to an incident. It cannot close incidents.
Start it next to the demo:

```sh
APP_VERSION=$(cat VERSION) docker compose -p argus-demo --profile mcp up -d mcp
export ARGUS_MCP_HTTP_TOKEN=$(sed -n 's/^ARGUS_MCP_HTTP_TOKEN=//p' .env)
claude mcp add --transport http argus http://127.0.0.1:18095/mcp \
  --header "Authorization: Bearer $ARGUS_MCP_HTTP_TOKEN"
```

Then ask: “Are the open incidents one attack? Trace the path and write a report.” Any MCP client works.
What the agent reads goes to its model provider. For real data, use a local model or the `triage`
profile, which redacts and pseudonymizes personal data.

![Incident page](docs/img/incident.en.png)

## Connect your sources

| Source | Endpoint |
|---|---|
| Windows: Sysmon, Security, PowerShell | Vector, Winlogbeat or NXLog → `:8089/ingest/winlog` |
| Linux, containers, applications | Vector, Fluent Bit → `:8089/ingest/events` |
| Firewalls and any syslog (RFC 5424/3164, CEF, LEEF) | `:5514`, TLS on `:6514` |
| NetFlow v9 / IPFIX | `:2055` |
| Kubernetes audit, GitLab, Harbor, Argo CD | webhooks on `:8089` |

A detection rule is a file in `rules.d/`:

```yaml
title: "Host: SSH brute force from one address"
id: my-ssh-001
level: high
detection:
  selection:
    action: auth.ssh
    outcome: failure
  threshold:
    count: 10
    window: 10m
    group_by: src.ip
  condition: selection and threshold
```

Test it against recorded events: `./scripts/argus rules test --replay events.ndjson`.

## Run it for real

Take the latest release, create `.env` with its own secrets, and install the release images. `make deploy`
checks their signatures first; you need [cosign](https://docs.sigstore.dev/cosign/system_config/installation/) and make.

```sh
git clone https://github.com/k1dory/argus && cd argus
git checkout "$(git describe --tags --abbrev=0)"
./scripts/argus init --no-up
printf '%s\n' ARGUS_IMAGE_PREFIX=ghcr.io/k1dory/argus COSIGN_PUBKEY=./cosign.pub "APP_VERSION=$(cat VERSION)" >>.env
# set CONSOLE_HOST in .env to the name you will open the console at
make deploy
```

`install.sh` uses the same images but does not check signatures. To upgrade either installation, make a backup and run
`./scripts/argus upgrade vX.Y.Z`; releases up to 1.0.0-rc48 need [one extra step](docs/manual.md#обновление).

This is a 1.0 release candidate. The [pre-deployment checklist](docs/manual.md#прод-чек-лист-перед-выкаткой)
and the [Ansible role](deploy/ansible/README.md) docs are in Russian.

The collector and engine are written in Go, the console in Next.js, storage is ClickHouse.
[Contributing](CONTRIBUTING.md). Issues and pull requests in English are welcome.
License: [AGPL-3.0](LICENSE). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).
