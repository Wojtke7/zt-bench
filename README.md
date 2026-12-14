# zt-bench

Experimental environment for measuring the performance cost of Zero Trust mechanisms – mutual TLS and JWT – in chains of microservice calls. Practical part of the article *"Analysis of the Impact of Zero Trust Security Mechanisms on the Performance of Microservice Systems"*.

A single Go binary serves every node of a linear chain `load generator → Edge → S1 → … → SN`. Four configurations are compared (baseline, mTLS, JWT, mTLS + JWT) for several chain lengths N. The variant is selected only by environment variables (`MTLS`, `JWT`), and the code of a mechanism is attached only when its flag is on, so the baseline path is the same in every configuration. Everything else is held constant: HTTP/1.1, an explicit connection pool, TLS 1.3 with X25519 and no resumption, ES256 tokens verified on every hop, CPU pinning with cpusets, and fixed work and response size on the last hop.

## Layout

```
cmd/hop             service binary (Edge and every hop)
cmd/pki             CA, service certificates, JWT keys and the client token, into pki/out/
internal/           request path (hop), mTLS, JWT, metrics, configuration
deploy/             docker-compose generator for N chain nodes, parameter files, host setup
load/               k6 script: constant arrival rate, warm-up and measurement window
orchestrator/       measurement sessions: randomized rounds, validity checks, export
analysis/           campaign analysis: overheads, per-hop cost, interaction, equivalence
bench/              Go microbenchmarks of the same code
campaign-1-results/ measured data
```

## Running locally

```bash
pip install -r requirements.txt   # orchestrator, compose generator, analysis
go run ./cmd/pki
MTLS=on JWT=on python3 deploy/gen_compose.py 4 && docker compose -f deploy/docker-compose.yml up --build -d
curl -X POST --data '{}' -H "Authorization: Bearer $(cat pki/out/client/external.jwt)" http://localhost:8080/hop
go test -race ./...
```

Each node serves `POST /hop` on its main listener and `/metrics`, `/healthz` on a separate plain-HTTP admin listener (`ADMIN_ADDR`, default `:9090`). Local runs are for development only.

## Measurement

On the measurement machine: `deploy/host-setup.sh --apply SYSTEM_CPUS` (interrupts away from the measured CPUs, performance governor, no swap), `docker build -q .`, then copy `deploy/params/single-host.example.env` to a `*.local.env` file with the image ID and the cpusets of that machine. Session parameters are in a `KEY=value` file (`orchestrator/session.example.env`; any value can be overridden with `--set KEY=VALUE`).

```bash
python3 -m orchestrator plan     session.local.env     # run order and expected duration
python3 -m orchestrator campaign session.local.env     # all rounds; --resume NAME continues one
python3 -m orchestrator export   results/<session>     # archive and checksum
python3 -m analysis report       results/<session> --json report.json
./bench/run.sh CPU                                     # microbenchmarks pinned to one CPU
```

Every round runs each cell (N × configuration) once, in an order drawn from `SEED`, on a freshly started stack. Per-request CPU is the difference of two cgroup readings inside the measurement window divided by the difference of request counters. A run is valid only if nothing but the measured mechanisms happened in the window: no errors, denials, throttling or new connections, and the target rate was reached. Invalid runs stay in the data and are repeated at the end of the round.

## Results

- `campaign-1-results/campaign-1-MAIN_FOR_ARTICLE/` – the campaign (GCP `c3-highcpu-22`, N ∈ {1, 3, 5}, 4 configurations, 17 rounds, 3500 RPS): session archive with checksum, analysis results (`report.json`), environment fingerprint and the parameter files used.
- `campaign-1-results/pre-campaign/confirm-3500/` – confirmation session run before the campaign; not part of the campaign data.
- `campaign-1-results/pre-campaign/microbenchmarks/` – cost of single operations (JWT, TLS, one hop boundary), measured in isolation on the campaign machine.
