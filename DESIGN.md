# cfgctl — Design (multi-tenant CDN config distribution over rqlite)

Status: **proposed, awaiting sign-off.** Fills the gaps the build spec left open
("the implementer must not invent"). The architectural calls here were **decided
by the implementer at the operator's explicit request** after the operator
described the real workload (per-domain CRUD on a CDN); they supersede the spec's
open "DECISION NEEDED" items and the earlier fixed-schema draft of this doc.

Grounded in the live infra (read in full): **`x6c-co/a5t`** (the Ansible repo;
`roles/caddy/templates/Caddyfile.j2` is today's config, `roles/rqlite` is the
cluster — its README names this project "Phase 2"), **`x6c-co/knit`** (the Go
analog cfgctl mirrors for tooling/idioms; owns **certs**), **`x6c-co/caddy`** (the
pinned custom binary: Souin cache-handler + `storages.cache.redis` + deSEC +
Coraza WAF, `CGO_ENABLED=0`, amd64).

---

## 0. Workload & the decisions it forces

cfgctl is a **multi-tenant CDN control plane**: it distributes a Caddy config
composed of fleet-wide platform settings **plus a dynamic, growing list of
per-domain reverse-proxy sites**, each with its own upstream, upstream-TLS
policy, per-path cache rules, and per-path WAF. The dominant operation is
**create / update / delete a domain.**

Two facts about the fleet drive the core design and are stated up front because
everything follows from them:

1. **The fleet is anycast.** A domain's traffic lands on whichever POP BGP routes
   the client to. Therefore **per-POP, on-demand ACME is unworkable**: a TLS-ALPN/
   HTTP-01 challenge for a name gets anycast-routed to a *random* POP, and DNS-01
   per-POP both leaks the provider token onto every POP and mints ~25 duplicate
   certs into rate limits. This is exactly why today's `lg`/`apex` certs are
   **issued once centrally by knit (DNS-01) and distributed** (see `Caddyfile.j2`
   comments). cfgctl follows that pattern for **all** names. The single-box per-POP
   name (`<airport>.lg.a5t.dev`) resolves to one box, but rather than self-issue it
   serves a knit-distributed `*.lg.a5t.dev` **wildcard** (`sites.pop.cert_path`) —
   so no POP runs ACME at all (no rate limits, no per-POP issuance); it falls back
   to automatic HTTPS only if that path is unset. (The box FQDN is no longer served
   — it was a redundant second name on the same box.) cfgctl never sets an ACME
   CA/EAB and never handles cert bytes (§4), so rqlite stays secret-free regardless.
2. **rqlite is shared cluster state, snapshotted by Raft and replicated to every
   POP.** So cfgctl keeps it **secret-free** (preserves the SOPS posture): no
   ACME EAB, no DNS tokens, no cert material ever enters rqlite.

### knit vs cfgctl (no overlap)

| | knit | cfgctl |
|---|---|---|
| Owns | TLS **certs** (issue centrally, distribute via Valkey) | Caddy **config** (distribute via rqlite) |
| Per-POP agent | `knit watch` → writes cert/key to disk | `cfgctl agent` → renders Caddyfile, POSTs `/load` |

The rendered config **references certs by path**; knit puts them there. cfgctl
never issues or handles cert bytes.

---

## 1. Data model (resolves spec §3 schema gaps)

Single rqlite DB (one SQLite file), tables prefixed `caddy_config_`. `*_data`
columns hold **canonical JSON** *intent* (§6), never rendered Caddy config.

```sql
-- Fleet-wide platform config (the fixed parts: anycast binds, metrics, cache
-- backend defaults, the platform sites lg/apex/per-POP, the wildcard cert path).
CREATE TABLE IF NOT EXISTS caddy_config_global (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    version     INTEGER NOT NULL,
    values_data TEXT NOT NULL
);

-- Per-POP identity/overrides (pop_airport, inventory_hostname, wg_mesh_v4, cache.backend?).
CREATE TABLE IF NOT EXISTS caddy_config_region (
    region         TEXT PRIMARY KEY,          -- = pop_airport, 1:1 with a POP
    version        INTEGER NOT NULL,
    overrides_data TEXT NOT NULL
);

-- ONE ROW PER PROXIED DOMAIN. This is the CDN tenant list; CRUD = single-row ops.
CREATE TABLE IF NOT EXISTS caddy_config_site (
    domain      TEXT PRIMARY KEY,             -- primary hostname; the site's id
    version     INTEGER NOT NULL,             -- meta version at which this row last changed
    enabled     INTEGER NOT NULL DEFAULT 1,   -- 0 = soft-disabled / operator-quarantined
    config_data TEXT NOT NULL                 -- canonical JSON site intent (§2)
);

-- Single-row fleet marker the agent polls. Bumped on ANY change (global, region,
-- or any site). id=1 guard added (spec's table had no PK).
CREATE TABLE IF NOT EXISTS caddy_config_meta (
    id      INTEGER PRIMARY KEY CHECK (id = 1),
    version INTEGER NOT NULL,
    hash    TEXT NOT NULL                     -- §6b fleet content hash
);
```

- **Platform vs tenants split:** the fixed, fleet-defining sites (per-POP `lg`,
  anycast `lg.a5t.dev`, apex `a5t.dev`) and global knobs live in
  `caddy_config_global`; **customer/tenant proxy domains are rows in
  `caddy_config_site`.** This matches the operator's mental model (platform vs
  tenant list) and keeps per-region rendering of the platform sites simple.
- **Single global version** in `caddy_config_meta`; the agent polls only it. Any
  change anywhere bumps it. The agent then fetches global + its region + **all
  enabled site rows**.

---

## 2. Per-domain site schema (`caddy_config_site.config_data`)

Operators describe **intent**, not raw Caddy. Canonical JSON, validated by a
typed Go struct (`render.Site` + `Validate()`):

```json
{
  "hostnames": ["api.a5t.dev"],
  "upstream": {
    "address": "10.0.0.5:8443",
    "scheme": "https",
    "verify_upstream_tls": false,
    "tls_server_name": ""
  },
  "tls": { "cert_ref": "wildcard" },
  "cache": {
    "enabled": true,
    "rules": [ { "path": "/static/*", "ttl": "300s" } ]
  },
  "waf": {
    "enabled": true,
    "mode": "detection",
    "exclude_paths": ["/stream/*", "/ws/*", "/upload/*"]
  }
}
```

| field | meaning |
|---|---|
| `hostnames` | the site's host matcher(s); defaults to `[domain]` |
| `upstream.address` | dial target (IP:port or host:port) for `reverse_proxy` |
| `upstream.scheme` | `http`/`https` |
| `upstream.verify_upstream_tls` | when `https`: verify the origin cert. **`false`** ⇒ `transport http { tls_insecure_skip_verify }` — the "client TLS verification off" case (proxying to a bare IP whose cert won't match) |
| `upstream.tls_server_name` | optional SNI/validation name if verifying a named origin behind an IP |
| `tls.cert_ref` | `wildcard` (default → the global `*.a5t.dev` cert) or a named per-domain cert (for external domains knit distributes); resolves to a `tls <cert> <key>` path. **No ACME.** |
| `cache.enabled` + `cache.rules[]` | per-path edge cache (Souin); a rule = path matcher + ttl. Empty/`enabled:false` ⇒ no `cache` directive |
| `waf.enabled` + `mode` + `exclude_paths[]` | per-site Coraza WAF; `mode` ∈ {`detection`(`DetectionOnly`), `on`}; `exclude_paths` matcher-excludes streaming/upload/WebSocket routes (the custom binary's WAF buffers bodies and breaks SSE/WS — see `x6c-co/caddy` README). Recommended rollout: `detection` → tune → `on` |

`Validate()` (site rows): `hostnames` non-empty; `upstream.address` parses as
host:port; `scheme` ∈ {http,https}; `cache.rules[].ttl` non-empty + parses as a
duration; `waf.mode` valid; `cert_ref` resolvable. **Global `values_data`
Validate** additionally enforces (review fold-in — empty values otherwise crash
the cache-handler adapter or render an invalid directive): when `cache.enabled`,
`cache.ttl`/`cache.name`/`cache.mode` non-empty (an empty `ttl`/`name`/`mode`
*panics* `caddy adapt` at configuration.go; `default_cache_control` may be empty);
`anycast_v6` non-empty (the mandatory `bind` anchor — `anycast_v4` stays optional
⇒ v6-only); `metrics_port` ∈ 1–65535. Validation runs at `push` (pre-commit) and
in the agent (pre-render).

**Input validation (robustness / defence-in-depth — not a trust boundary).**
Pushes are operator-only (no tenant self-service), so this is footgun-prevention,
not an external-attacker control: values are interpolated into a Caddyfile, so a
malformed value (a stray quote/brace, a newline, a typo'd host) would otherwise
produce an invalid or *surprising* config. `Validate()` rejects any field carrying
Caddyfile metacharacters it shouldn't: `hostnames` must match a strict DNS-name
(or leading-`*.` wildcard) regex; `upstream.address` must parse via
`net.SplitHostPort` with a numeric port; `cache.rules[].path`/`waf.exclude_paths`
must be plain URL paths (start `/`, no `{ } " \n \t`); all values reject newlines
and unbalanced braces/quotes. The agent applies the **same** `Validate()` before
render (a row that somehow bypassed `push` is dropped, not rendered), on top of
the `push` full-config `caddy adapt` gate (§3b).

> **Global (`values_data`)** keeps: `anycast_v6/v4`, `metrics_port`, `cache`
> backend defaults (`backend`,`name`,`mode`,`ttl`,`default_cache_control`,`redis_url`),
> the wildcard cert path (`wildcard_cert`/`wildcard_key`), and the platform sites
> `sites.{pop,lg,apex}` — minus all ACME fields. **`sites.pop` carries the
> distributed `*.<suffix>` wildcard cert path** (`cert_path`/`key_path`) so the
> single-box per-POP name serves a central wildcard instead of self-issuing (§4);
> empty falls back to automatic HTTPS. `sites.pop` is otherwise just `{suffix}`
> (the per-POP hostname comes from the region row). `sites.lg`/`sites.apex` keep
> their anycast static-cert paths (+ apex origin).
> **Region (`overrides_data`)**: `pop_airport`, `inventory_hostname`, `wg_mesh_v4`,
> optional `cache.backend` override (e.g. `otter` on a non-amd64 POP).

---

## 3. Apply mechanism & fault isolation (the operator's core concern)

**Decision: full `/load` + per-site rows + push-time full-config validation +
runtime quarantine.** (Granular `@id`-per-site apply was considered and rejected
for v1 — see §3d.)

### 3a. The blast-radius guarantee

With one shared config applied via `/load`:

1. **A bad change never disrupts a live domain.** Caddy validates and atomically
   swaps the whole config, or **rejects it and keeps serving the previous one**
   (spec + API confirmed). Existing tenants keep serving through a broken push.
2. The only real hazard: a site that **passes central validation but fails
   `/load` at runtime** on a POP. Left alone it would *poison the pipeline* —
   re-rendered into every config, blocking all future applies (so "turn off WAF
   on X" gets blocked by broken domain Y). **Two gates bound this to one domain:**

### 3b. Gate 1 — push-time validation of the FULL config (pre-commit)

`push`/`site set` renders the **entire** config that *would* result (all enabled
sites + the change) and runs it through the **real custom `caddy` binary**
(`caddy adapt`, §5). This catches syntax errors **and cross-site conflicts**
(duplicate host, bad matcher) *before* anything is written to rqlite — so a broken
change fails the push and never reaches the fleet. Render/validation failure
aborts before any write (spec §2).

### 3c. Gate 2 — runtime quarantine (the safety net for runtime-only failures)

The agent persists a **per-site applied hash** (the canonical `config_data`
intent hash for each domain last applied successfully). On a `/load` rejection it
isolates the genuine offender(s) by **greedy add-back** (not a coarse exclude-all,
which would drop a healthy edited/new site just because another is broken):

1. The full enabled set is tried first (attempt 0), so a previously-quarantined
   site that's now fixed comes back automatically (self-heal).
2. On rejection, **suspects** = sites changed/new since the last good apply, plus
   any still-enabled previously-quarantined site. Render with **all suspects
   excluded** and `/load` that base. If even the base is rejected, the breakage is
   platform-level (or an unchanged previously-good site) → keep the last-good
   config, record a hard failure, and do **not** re-attempt this version (a
   spin-guard: `lastRejectedVersion` skips it until the version bumps again).
3. Otherwise, add each suspect back one at a time and `/load`; **keep the ones
   that still load, quarantine only the ones that don't** (a failed trial leaves
   Caddy on the last good config). A healthy edited site is therefore re-included;
   only the true offender stays out.
4. Persist the quarantine set + per-site hashes for the applied subset; expose the
   count via `caddy_config_quarantined_sites`.

Self-healing: when the operator fixes/removes the offending domain, the next apply
re-includes it (or, if removed so the render reproduces the last-good bytes, the
rendered-hash skip path clears the quarantine). Net blast radius of a bad change =
that one domain; live domains are never dropped.

### 3d. Why not granular `@id` per-site apply

Caddy's `/config/<path>` + `/id/<id>` API gives true per-site runtime isolation
(a bad domain fails only its own `PUT`). Rejected for v1 because it: (a) needs the
base config to pre-exist, so a fresh/restarted Caddy still needs a full load
first; (b) turns the agent into a stateful reconciler (diff desired-vs-running,
`Etag`/`If-Match` concurrency, bootstrap) — losing whole-config atomicity and the
self-healing "converge from any state" property that matters across 25 anycast
POPs; (c) departs from the spec's "/load only." On this topology, with wildcard
TLS removing the dominant runtime-failure mode, quarantine delivers the needed
isolation far more simply. **Documented as a v2 lever** if per-site runtime
isolation ever proves insufficient.

### 3e. Caddy restart durability (`--resume`)

The API confirms Caddy **autosaves** API-loaded config and can `--resume` it. The
apt `caddy.service` starts from `/etc/caddy/Caddyfile`, so a Caddy restart would
otherwise silently revert to the baseline — and cfgctl would *not* re-push
(persisted `applied_version` still matches `meta.version`), leaving the running
config drifted. **Requirement:** run Caddy with `caddy run --resume` (the a5t
`caddy` role's `override.conf` sets `ExecStart`), so the last `/load`'d config is
durable across restarts; `/etc/caddy/Caddyfile` becomes only the seed for a
never-pushed POP. (Deployment detail, but cfgctl's correctness depends on it.)

---

## 4. TLS (decided; no ACME in cfgctl)

The rule follows the anycast / single-box split:

- **Anycast names need centrally-issued static certs** (per-POP ACME is broken on
  anycast, §0), carried as explicit `tls <cert> <key>`. These are the anycast
  `lg.a5t.dev` + apex `a5t.dev` (existing knit static certs) and **tenant
  `*.a5t.dev` domains**, covered by a single **`*.a5t.dev` wildcard** knit issues
  once (DNS-01) and distributes to every POP at a fixed path — `cert_ref:
  "wildcard"` (default) points the site's `tls` at it. Adding a single-label
  `*.a5t.dev` subdomain needs **no** cert work and has no cert-timing apply failure.
- **Single-box (non-anycast) names use automatic HTTPS — no `tls` directive, no
  static cert** (review fold-in; resolves the impossible "per-POP cert"). The
  per-POP `<airport>.lg.a5t.dev` and the box FQDN resolve to *one* box, so
  TLS-ALPN-01 works there. The per-POP site emits **no `tls` line** and Caddy gets
  its cert automatically via Let's Encrypt (**no EAB, no `acme_ca`**) — matching
  today's `Caddyfile.j2` (its per-POP block has no `tls`). So **no per-POP cert
  exists or is needed**; knit needs only the anycast wildcard, not a
  uniform-path/per-POP-content cert (which is structurally impossible under knit —
  knit writes one value to a fixed path, identical fleet-wide).
- **external customer domains:** issued centrally by knit (customer CNAMEs
  `_acme-challenge` to a5t's deSEC — standard CDN onboarding) and distributed; the
  site sets `cert_ref` to that named cert. Gate `enable` on the cert being present
  (else the POP `/load` fails for that name → quarantine catches it, but gating is
  cleaner).
- **cfgctl sets no explicit ACME** (`acme_ca`/`email`/EAB) and never handles cert
  bytes — automatic HTTPS for single-box names is Caddy's own LE path. **rqlite
  stays secret-free.**

---

## 5. Render & validation (Caddyfile, real binary as oracle)

The agent assembles **one Caddyfile**: global options block + platform sites
(per-POP/`lg`/`apex`) + every enabled tenant site block, from a `go:embed`ded Go
`text/template`. POSTs it to `/load` with `Content-Type: text/caddyfile`; Caddy
adapts + validates + atomically swaps or rejects.

**Why Caddyfile, not JSON or embedded Caddy libs:** the per-path `cache` and
`coraza_waf` directives are the **stable, documented interface** to the custom
modules (Souin/Coraza); their JSON shapes are unstable implementation details.
Hand-authoring that JSON, or importing Caddy's Go structs to emit it, both couple
cfgctl to module-internal schemas and pull the entire Caddy dependency tree
(measured: importing just the Caddyfile formatter = 22 MB / 192 modules; the full
adapter = 73 MB / 546 modules, and it can't even adapt the `cache` directive
without the custom modules compiled in). cfgctl stays lean (`text/template` +
rqlite HTTP + yaml + promhttp) and uses the **real custom binary as the
validation oracle**:

- **push dry-run:** pipe the rendered Caddyfile on stdin to the deployed custom
  `caddy` as **`caddy adapt --adapter caddyfile --config -`** — the `--config -`
  (stdin) is **required** (review fold-in, reproduced): a bare `caddy adapt`
  ignores stdin and either errors (no local Caddyfile) or silently adapts an
  unrelated adjacent Caddyfile. **`adapt`, not `validate`** (`validate` provisions
  the file-cert loader, which fails reading certs absent on the push host; `adapt`
  is syntax/adaptation only). Zero version drift — it *is* the deployed adapter. If
  no caddy on the push host, warn + skip (POP `/load` is authoritative).
- **CI:** render golden fixtures, `caddy adapt` them, and `POST /load` to a live
  local custom Caddy (§9).

Per-site rendering: each `Site` → a Caddyfile site block wrapped in `route` (so
WAF→cache→proxy order is explicit), with host matcher and `tls <cert> <key>`.
**Per-path is genuinely rendered** (code-review fold-in — both were validated as
dropped and re-implemented): cache rules become `@cacheN path <path>` + `cache
@cacheN { ttl <ttl> }`; WAF excludes become `@waf_protected not path <paths…>` +
`coraza_waf @waf_protected { … }` so the excluded streaming/upload/WS routes
bypass the body-buffering WAF (a bare `coraza_waf` when there are no excludes).
WAF adds the global `order coraza_waf first`. Then `reverse_proxy` with the
upstream + `transport http { … tls_insecure_skip_verify / tls_server_name }`.
(Per-path cache + matcher-on-directive forms were adapt-verified against the real
custom binary; the WAF matcher form is adapt-verified in CI against the
Coraza-enabled fleet binary.) The apex platform site keeps its
load-bearing `route` directive order (the `X-Request-Id` `defer` fix). The
**per-POP platform block emits no `tls`** (automatic HTTPS, §4); only the anycast
`lg`/`apex` blocks and tenant sites carry `tls <cert> <key>`. Modernize the
deprecated `servers { metrics }` to the top-level `metrics` global option (adapt
warns on the nested form in 2.11). **CI asserts the rendered output is
`caddy fmt`-clean** (trailing newline, canonical indentation) so no adapter
warning is ever emitted — see the `/load` 200-on-reject hazard in §8.

---

## 6. Merge & hashing

**Merge** (`internal/merge`): recursive deep-merge of `global_values` ← `region_overrides`
(objects merge, scalars/arrays replace, region wins, region-only keys add, type
mismatch = hard error). Used by `push` (dry-run) and `agent` (pre-render). Site
rows are independent and are **not** merged into global — they're rendered as
their own blocks.

**Hashes** (SHA-256 hex; `internal/hash`):
- **(a) per-POP rendered hash** — `sha256(rendered Caddyfile)`; persisted in
  state, drives apply-idempotency (skip `/load` when unchanged; `/load` no-ops
  identical configs anyway, so this is an optimization). Compared against
  *persisted* state, never `GET /config`.
- **(a2) per-site applied hashes** — `sha256` of each site's canonical
  `config_data` (the *intent*, not the rendered block); persisted per domain;
  powers quarantine offender-identification (§3c). Hashing intent (not the
  rendered block) is deliberate: a platform cert-path/`cert_dir` change must not
  flag every site as "changed" and quarantine the whole fleet.
- **(b) fleet content hash** — `caddy_config_meta.hash` = `sha256` over canonical
  JSON of the **entire intended CONTENT** (review fold-in — **no version integers**;
  folding versions in defeats no-op detection, since the version changes on every
  push): `canon(global.values_data) || 0x00 || for region ORDER BY region: region
  || 0x00 || canon(overrides_data) || 0x00 || for site ORDER BY domain: domain ||
  0x00 || enabled || 0x00 || canon(config_data)`. Written by `push`; used **only**
  for push no-op detection (skip the bump + write if `H` == stored — identical
  content ⇒ identical render ⇒ skipping is correct). First push (no meta row) has
  no stored hash ⇒ never a no-op; seed `version=1`. Not agent-verifiable (an agent
  fetches a slice). The **version integer alone drives the agent's re-fetch**, and
  lives solely on the write path (`N = meta.version + 1`), applied to rows only
  *after* the no-op check passes.

`canon` = decode JSON with `json.Decoder` + **`UseNumber()`** (review fold-in:
preserves arbitrary-precision integers — plain `map[string]any` rounds large int64s
through `float64` and corrupts them), then `json.Marshal` (deterministic recursive
key sort). `push` stores the canonical form in `*_data`.

---

## 7. CLI surface (urfave/cli v3)

```
# tenant CRUD — each is ONE rqlite transaction (upsert/delete row + bump meta)
cfgctl site set <domain> -f site.yaml          # create/update; also flag form:
cfgctl site set <domain> --upstream 10.0.0.5:8443 --scheme https --no-verify-upstream \
                         --cache /static/*=300s --waf detection --waf-exclude /stream/*
cfgctl site rm  <domain>                        # delete (or `site disable` to keep the row, enabled=0)
cfgctl site list

# platform/global config
cfgctl push --global values.json [--region <code> --overrides o.json]...

cfgctl agent [--config /etc/cfgctl/agent.yaml]  # daemon; alias cfgctld (argv[0])
cfgctl version
```

`site set/rm` and `push` each validate the resulting **full** config (§3b) and,
on success, write a single `/db/execute?transaction` request: the row upsert/
delete **plus** the `caddy_config_meta` bump (and the changed row's `version`),
so the agent never sees a new version over half-written data. `--dry-run` renders
+ adapts + prints, writes nothing. No `status` subcommand (Prometheus, spec §6).

---

## 8. Agent loop, config, state, metrics

**Loop** (mirrors knit's `runDaemon`, signal-graceful, errors logged-not-fatal):
poll `caddy_config_meta.version` every `poll_interval` (`level=none`, local node);
on a bump fetch global + own region + all enabled site rows; merge → validate →
render full Caddyfile; if `rendered_hash == persisted` skip; else `POST /load`
(`text/caddyfile`).

**Success is NOT just HTTP 2xx (review fold-in, HIGH).** On the pinned custom Caddy
(base v2.11.3) a *rejected* config returns **HTTP 200** whenever the adapter also
emitted a warning (caddy bug #7246; the body is a warnings array optionally
followed by a trailing `{"error":…}` object). So the agent **decodes the `/load`
response body**: a trailing `{"error":…}` ⇒ **hard failure** regardless of status;
otherwise (empty / warnings-only) ⇒ success. Defence: CI asserts the render is
`caddy fmt`-clean so no warning ever arms the bug; optionally bump the fleet base
Caddy ≥ v2.11.4 (carries the upstream fix — within reach via `x6c-co/caddy`).

On success: persist `{applied_version, rendered_hash, per-site hashes}` atomically
(temp+rename); set `apply_success=1`. On hard failure: run quarantine (§3c), bump
`load_failures_total`, set `apply_success=0`; never persist a hard-failed version;
don't spin-retry a rejected config (wait for the next bump). **On agent startup,
force one reconcile `/load` regardless of the persisted hash** (review fold-in):
Caddy may have restarted to its baseline Caddyfile (§3e), so the agent re-applies
once per process lifecycle to reconverge — `/load` no-ops if already identical, so
it's free when nothing drifted (honours the spec's "no needless reapply" intent
while closing the drift gap). State survives restarts. A missing region row
(fresh POP) = "nothing to apply", not a crash.

**Config** — YAML at `/etc/cfgctl/agent.yaml`, every field also flag + env
(urfave/cli sources; precedence flag > env > file > default). Defaults: 15s poll.

```yaml
region: ewr                            # selects the region row; == pop_airport
rqlite_url: http://127.0.0.1:4001      # local read-only node (localhost, plaintext); writes forward to leader over mTLS raft port
caddy_admin: http://localhost:2019     # POST /load
poll_interval: 15s
metrics_addr: 10.10.16.2:9619          # cfgctl's OWN exporter — PROD value (this POP's mesh IP)
state_path: /var/lib/cfgctl/state.json
log_level: info
```
> `metrics_addr` binary **default is `127.0.0.1:9619`** (secure dev/fallback bind).
> Production **must** template it to the host's mesh IP `<wg_mesh_v4>:9619` (per-POP,
> via Ansible — exactly as the fleet's node/redis/postgres/knot/bird exporters and
> Caddy's `:2020` listener bind the v4 mesh) so docker1's Prometheus scrapes the §7
> series; left on localhost the skew + apply-failure alerts are unscrapable.
> `rqlite_url`/`caddy_admin` legitimately stay on localhost. (review fold-in)

push config: `rqlite_url` (default `http://127.0.0.1:4001`), `caddy_bin`
(default `caddy` on PATH; warn+skip adapt if absent).

**rqlite access** — reads: `POST {rqlite_url}/db/query?level=none` with a
parameterized statements array (a trivial read may use `GET …?q=…&level=none`).
`level=none` = no leader check, serve the local replica → works during a partition;
torn-write-safe since the write below commits as one Raft entry. writes: one
`POST {rqlite_url}/db/execute?transaction` with a parameterized statements array
(server-side `BEGIN`/`COMMIT` — not interactive HTTP transactions).

**Lost-update guard — true atomic CAS (code-review fold-in).** `N = meta.version
+ 1` is read before the write, so two concurrent pushes could both read `v` and
write `v+1`, aliasing two states onto one version. The meta bump is therefore a
**compare-and-set that genuinely aborts the whole transaction on a stale version**
(a plain `UPDATE … WHERE version=?` is *not* enough — a 0-row `UPDATE` is not an
error, so rqlite would still commit the row write). Instead the CAS statement maps
a stale version to an `id` that violates the table's `CHECK(id=1)`, raising a real
SQL error so rqlite rolls back the **entire** statement array (rows included):

```sql
INSERT INTO caddy_config_meta(id, version, hash)
SELECT CASE WHEN version = ?expected THEN 1 ELSE 999 END, ?newV, ?newHash
FROM caddy_config_meta WHERE id = 1
ON CONFLICT(id) DO UPDATE SET version = excluded.version, hash = excluded.hash;
```

(verified against rqlite v10.2.0: matching version → bump; stale → `CHECK
constraint failed: id=1` → full rollback, the row write undone). The marker is
seeded once with `INSERT … VALUES(1,0,'') ON CONFLICT(id) DO NOTHING`. On a miss
nothing is committed (so there is **no "reported-failed but silently applied"**
outcome); `push` re-reads and **re-derives the hash + row statements from the
fresh state** before retrying (bounded), so a winning retry's `meta.hash` reflects
actual content, not a stale snapshot. Makes parallel pushes safe without an
unstated single-operator assumption.

**State file** (atomic temp+rename):
```json
{ "applied_version": 42, "rendered_hash": "…",
  "sites": { "api.a5t.dev": "…", "foo.a5t.dev": "…" },
  "quarantined": ["bad.a5t.dev"] }
```

**Metrics** (`promhttp` on `metrics_addr`) — the four spec'd series, exact names
(existing alerts key off them), **plus** a quarantine gauge:
- `caddy_config_applied_version` (gauge)
- `caddy_config_apply_success` (gauge 1/0)
- `caddy_config_last_apply_timestamp` (gauge)
- `caddy_config_load_failures_total` (counter)
- `caddy_config_quarantined_sites` (gauge) — count of sites excluded by quarantine
  on this POP (alert on `> 0`). Additive; doesn't rename the four.

---

## 9. Repo layout, tooling, test independence

```
cfgctl/
  main.go                 # urfave/cli v3; argv[0]=="cfgctld" ⇒ agent
  cmd_site.go cmd_push.go cmd_agent.go
  internal/config/        # YAML+flag+env (Agent, Push)
  internal/rqlite/        # query(level=none) + execute(transaction)
  internal/merge/         # deepMerge
  internal/render/        # Site/Global/Values types + Validate; go:embed *.tmpl; Render
  internal/caddy/         # /load client (text/caddyfile); adapt() shell-out (push dry-run)
  internal/hash/          # canon + sha256 (rendered, per-site, fleet)
  internal/quarantine/    # offender id + exclude
  internal/metrics/       # 5 series + promhttp
  internal/state/         # atomic load/store
  .github/workflows/{ci.yml,release.yml}  .github/dependabot.yml
  .golangci.yml  .goreleaser.yaml  go.mod  README.md
```

Mirror knit: `CGO_ENABLED=0` static build; `-trimpath`, `-X main.version/commit/date`
ldflags; goreleaser emits `cfgctl` + `cfgctld`; golangci-lint v2; dependabot
(gomod + actions, grouped). **Add `govulncheck ./...`** to CI (spec §9).

**Test independence** (spec §8): two external contracts only — the
`caddy_config_*` tables and Caddy `/load`. CI runs single-node **rqlite v10.2.0**
(the fleet pin) as a service + the **custom `x6c-co/caddy` binary** on
`localhost:2019` (so `cache`/`storages.cache.redis`/`coraza_waf` adapt+load).
Acceptance: (1) `site set` creates tables + one txn, bumps version; (2) no-op
push doesn't bump; (3) agent applies on a bump, persists version+hashes; (4)
re-poll unchanged → no `/load`; (5) a region-only change re-renders that POP; (6)
**a domain whose block is broken is caught at `push` dry-run and never commits;**
(7) **a runtime-only-broken site is quarantined — other domains keep converging,
`caddy_config_quarantined_sites` increments, live domains stay up;** (8) `site rm`
drops the domain on the next apply; (9) builds `CGO_ENABLED=0`.

---

## 10. Open items to confirm at sign-off

1. **knit issues the `*.a5t.dev` wildcard** (DNS-01) + distributes to a fixed path
   (the default `cert_ref`), and issues/distributes external-domain certs on
   onboarding. **The per-POP names need no knit cert** (review fold-in) — they use
   automatic HTTPS (§4), so the earlier "per-POP cert" dependency is dropped.
   Issuance of the anycast/external certs is knit's job.
2. **`caddy run --resume`** on every POP (§3e) so API-loaded config survives Caddy
   restarts — the a5t `caddy` role's `override.conf` must set this.
3. **"client TLS verification off"** is interpreted as **upstream** TLS verify-off
   (`tls_insecure_skip_verify` when proxying to a bare IP), not downstream client-
   cert mTLS. Confirm. (Downstream client mTLS can be added to the site schema later.)
4. **WAF rollout** is `detection` → tune → `on`, with `exclude_paths` for
   streaming/upload/WebSocket routes (custom binary buffers bodies). Confirm the
   default mode for a newly-WAF'd site is `detection`.
5. **`region` = `pop_airport`** (1:1 with a POP today); two POPs per airport would
   need the box FQDN as the key — out of scope for v1.
6. **Granular `@id` apply** stays a documented v2 lever, not built now.
7. **`/load` 200-on-reject (caddy #7246):** the agent body-parses for a trailing
   `{"error":…}` and CI asserts `caddy fmt`-clean renders (§8). Optionally bump the
   fleet base Caddy ≥ v2.11.4 (carries the upstream fix) via `x6c-co/caddy`.

---

## 11. Adversarial-review fold-in (provenance)

A 7-dimension adversarial review (each finding independently verified against the
real infra files + the pinned `x6c-co/caddy` binary, 25 agents) was run on an
earlier draft. **Confirmed findings folded in above:**

- **HIGH — `/load` 200-on-reject** (caddy #7246, reproduced on v2.11.3): success is
  decided by body-parsing for a trailing `{"error":…}`, not HTTP status; CI asserts
  `caddy fmt`-clean renders (§8, §5).
- **HIGH — per-POP "uniform path / per-POP content" cert is impossible under knit**
  (knit writes one value to a fixed path → identical fleet-wide): per-POP single-box
  names switched to automatic HTTPS, **no per-POP cert** (§0, §2, §4).
- **HIGH — fleet content-hash folded in version integers**, defeating no-op
  detection: hash is now content-only; version lives only on the write path (§6b).
- **MED — `caddy adapt` bare pipe ignores stdin**: use `--config -` (§5).
- **MED — version-bump lost-update race**: meta bump is now a CAS inside the txn (§8).
- **MED — Validate() gaps**: require `cache.ttl/name/mode` when cache enabled (empty
  *panics* the adapter) and `anycast_v6` non-empty (§2).
- **MED — `canon()` big-int corruption**: decode with `UseNumber()` (§6).
- **LOW — rendered-hash skip can strand Caddy after a restart**: force one reconcile
  `/load` on agent startup (§8); `--resume` keeps it durable (§3e).

**Reviewed and deliberately NOT changed** (verified as non-defects): the
Caddyfile-vs-JSON wire-format deviation (documented, functionally equivalent —
sign-off ratifies); input-validation framed as defence-in-depth rather than a trust
boundary (pushes are operator-only, §2); the daemon surfacing `/load` failures via
metrics/logs rather than a non-zero exit (long-running; spec allows "as appropriate
for how it's supervised"); anycast prefix treated as a global value.

Confirmed-sound dimensions (no change needed): rqlite v10 `?transaction` +
`level=none` semantics; merge semantics; the two-hash split; Caddyfile→`text/caddyfile`
`/load` atomic-swap-or-reject; full DECISION-NEEDED / §7 spec coverage.

---

## 12. Code-review fold-in (provenance)

A second adversarial review — this time over the **Go implementation** (5
dimensions, each finding independently verified against the code + a live rqlite
node and the real custom Caddy binary) — found and confirmed these, all now fixed
and covered by tests:

- **HIGH — quarantine over-quarantined healthy sites.** Excluding *all* changed
  sites dropped a healthy edited site whenever an unrelated site was broken.
  Replaced with **greedy add-back** isolation (§3c): only the genuine offender
  stays out; verified by the `TestE2EQuarantine` integration test (good site
  applied, bad site quarantined, never the reverse).
- **HIGH — CAS was not actually atomic.** A 0-row `UPDATE` is not an error, so a
  stale-version push still committed its row write ("reported-failed but silently
  applied"). Replaced with a `CHECK(id=1)`-violating CAS that forces a real SQL
  error → full rollback; retries re-derive the hash from fresh state (§8).
- **HIGH — WAF `exclude_paths` was validated/stored but never rendered** (a silent
  security gap — excluded streaming routes would still hit the body-buffering WAF).
  Now rendered via a `not path` matcher (§5).
- **HIGH — unquoted IP/host fields under-validated.** A space/`#` in an anycast IP
  or wg-mesh IP could silently corrupt `bind`/the metrics listener while still
  passing `caddy adapt`. Now validated with `net.ParseIP` / `reDNSName` (§2).
- **MED — per-path cache rules dropped** (collapsed to whole-site). Now rendered as
  `@cacheN path … / cache @cacheN { ttl … }`, adapt-verified (§5).
- **MED — spin-retry** of a non-isolatable rejection every poll → now gated by an
  in-memory `lastRejectedVersion` until the version bumps (§3c/§8).
- **MED — global-only push skipped semantic validation** (bootstrap path) → now
  runs `ValidateGlobalFields` even with no region rows (§2/§3b).
- **MED — quarantine gauge/list not cleared** when the offender is removed via the
  rendered-hash skip path → now cleared there (§3c).
- **LOW — `agent --once` always exited 0**, in-flight reconcile aborted on SIGTERM,
  metrics-bind no retry → `--once` propagates failure; reconcile runs on a
  non-cancelled context; metrics bind retries with backoff (§8).

Verified non-defects (left as-is): `res[len-1]` CAS indexing (provably safe);
first-push seed+CAS; multi-DDL-in-one-transaction. The per-site hash hashing
intent (not the rendered block) was a deliberate choice, documented in §6a2.

After fold-in: `golangci-lint` 0 issues, `go vet` clean, all unit tests, the
render adapt tests against the real custom binary, and both integration tests
(`TestE2E`, `TestE2EQuarantine`) against real rqlite v10.2.0 pass.
