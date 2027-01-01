# Agent-Native Debian — Implementation Stories (`STORIES.md`)

**Source Documents:** [SPEC.md](SPEC.md) (v0.1 draft), [DESIGN.md](DESIGN.md) (v0.1 draft), [TRD.md](TRD.md) (v0.1 draft)  
**Target Platform:** Debian GNU/Linux (stable), Linux kernel 6.x, userland and `apt`/`dpkg` retained  
**Scope:** Exhaustive backlog covering 100% of **Must** and **Should** requirements in `TRD.md` (64 `FR-*` + 26 `NFR-*` = 90 requirements). `Could` (`FR-DAT-007`, `FR-CMP-007`, `FR-AUD-004`, `FR-AUD-009`, `NFR-PERF-005`) and `Won't` (`FR-NG-001..005`) items are listed at the end as deferred/out-of-scope.  
**Assumed Stack (pending TRD §7 OQ #9):** Rust workspace (`okham-*` crates), C ABI for `libdatabus`, Python 3 for `python3-okham`, Debian packaging under `debian/`.

## Summary & Ordering

Groups are ordered so the bulk of dependencies flow forward: `CORE → DAT → OBJ → CMP → PLN → RLB → CTX → CAP → AUD`. Within each group, stories are ordered topologically. A handful of cross-phase integration stories sit in their owning plane group and reference a later plane (noted inline), matching `TRD.md`'s phased delivery plan:

| Group | Plane | ID Range | Count | Phase Span |
|---|---|---|---|---|
| 1 | Cross-Plane Foundations | `ST-CORE.1`, `ST-CORE.2a`–`ST-CORE.2e`, `ST-CORE.3`–`ST-CORE.12` | 16 | 1 (seams for 2) |
| 2 | L2 — Output Plane (`databus`) | `ST-DAT.1`–`ST-DAT.17` | 17 | 1, 5 |
| 3 | L1 — Query Plane (`objstore`) | `ST-OBJ.1`–`ST-OBJ.20` | 20 | 1, 4, 5 |
| 4 | L7 — Compatibility Plane (`compat`) | `ST-CMP.1`–`ST-CMP.11` | 11 | 1, 2, 4, 5 |
| 5 | L3 — Interaction Plane (`planbus`) | `ST-PLN.1`–`ST-PLN.17` | 17 | 2 |
| 6 | L4 — Reliability Plane (`rollback`) | `ST-RLB.1`–`ST-RLB.19` | 19 | 3 |
| 7 | L5 — Memory Plane (`ctxmgr`) | `ST-CTX.1`–`ST-CTX.13` | 13 | 4 |
| 8 | L6 — Security Plane (`caps`) | `ST-CAP.1`–`ST-CAP.18` | 18 | 5 |
| 9 | L8 — Audit Plane (`audit`) | `ST-AUD.1`–`ST-AUD.14` | 14 | 6 |
| **Total** | | | **145** | **1–6** |

**Strict Single-Session Execution Order (avoiding cross-phase forward refs):**
1. **Phase 1:** `ST-CORE.1` → `ST-CORE.2a` → `ST-CORE.2b`, `ST-CORE.2c` → `ST-CORE.2d` → `ST-CORE.2e` → `ST-CORE.3`–`ST-CORE.12` → `ST-DAT.1`–`ST-DAT.8`, `ST-DAT.10`–`ST-DAT.14` → `ST-OBJ.1`–`ST-OBJ.16`, `ST-OBJ.19`–`ST-OBJ.20` → `ST-DAT.9`, `ST-DAT.17` → `ST-CMP.1`–`ST-CMP.6`, `ST-CMP.10`–`ST-CMP.11`
2. **Phase 2:** `ST-PLN.1`–`ST-PLN.17` → `ST-CMP.7`
3. **Phase 3:** `ST-RLB.1`–`ST-RLB.19`
4. **Phase 4:** `ST-OBJ.17` → `ST-CTX.1`–`ST-CTX.13` → `ST-CMP.8`
5. **Phase 5:** `ST-CAP.1`–`ST-CAP.15` → `ST-DAT.15`–`ST-DAT.16`, `ST-OBJ.18`, `ST-CMP.9` → `ST-CAP.16`–`ST-CAP.18`
6. **Phase 6:** `ST-AUD.1`–`ST-AUD.14`

**Effort Key:** `S` ≤ ~150 LOC / config / fixture · `M` ~150–350 LOC single component · `L` ~300–450 LOC multi-daemon or kernel integration.

---

## State

As of 2026-12-28. 143 of 145 stories are built, 2 were dropped.

- `[x]` is built and tested.
- `[~]` is reached in another way than written here, or only in part. The reason is behind it.
- `[ ]` is not there.

| | Stories |
|---|---|
| Dropped | `ST-CAP.6`, `ST-CAP.7`: budgets for tokens and money are not wanted. Limits on time, memory and processes are there |
| Tested only with stand-ins | the adapters for vLLM and SGLang in `ST-CTX.8`, and how leases make room in `ST-CTX.9` |
| Accepted with less | `ST-AUD.13`: the long run lasted 23 h 35 min instead of 24 hours, see `GAPS.md` |
| Needs `/` on btrfs or ZFS | `ST-RLB.3`, `4`, `6` to `10`, `12` to `18`: on ext4 there are copies to try something in, and no undo |

Every built story has an acceptance test that the full check runs. Three of them, `ST-RLB.17` to
`19`, need root and pools and are in `testbed/root.sh`. From the second half of phase 1 on, each
story was also tried by itself on a Debian 13 machine with the installed commands. The earlier ones
(`ST-CORE.*`, most of `ST-DAT.1` to `11`, `ST-OBJ.1` to `7`, `10`, `11`, `15`, `16` and `18`, `ST-PLN.1` to `4`,
`6`, `7` and `9`, `ST-CAP.1` to `5`, `8` and `9`) were tried there only together, as part of the packages.

[`GAPS.md`](GAPS.md) says what is missing and what matters most.

---

## 1. Cross-Plane Foundations (`CORE`)

### ST-CORE.1 — Initialize workspace scaffold and CI check target
Create the root workspace manifest, shared `okham-core` crate skeleton, and a minimal test/lint runner script. Pin edition, MSRV compatible with Debian stable, and workspace lints with zero custom kernel or `/usr/bin` dependencies.
- **TRD:** `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** None
- **Effort:** S
- **Acceptance criteria:**
  - [x] `Cargo.toml` defines workspace members layout (`crates/okham-core` ready for plane crates).
  - [x] Clean build and unit test invocation exits `0` on stock Debian stable without custom kernel headers.
  - [x] README/layout comment documents that `/bin` and `/usr/bin` are never modified.

### ST-CORE.2a — Define canonical prefixed ID types, manual `EntityId` traits, and clean baseline tests
Implement the 11 canonical entity prefixes from `DESIGN.md` §2.4.2 (`t-`, `p-`, `s-`, `objstore://q/`, `snap-`, `clone-`, `ctx-`, `kvl-`, `gr-`, `ev-`, `au-`), phantom-typed marker aliases (`TaskId`..`AuditRecordId`), typed errors (`IdError`, `BodyError`), and core constructors/parsers (`generate`, `parse`, `parse_canonical`, `from_body`, `from_slug`). Implement `fmt::Debug`, `Clone`, `PartialEq`, and `Eq` manually on `EntityId<K>` for `K: IdKindMarker` (avoiding `#[derive(...)]` `PhantomData<K>` bounds that break `PartialOrd`/`Ord` and concrete calls), fix `E0533` struct-variant `map_err` closures and baseline test assertions, clear doc/clippy warnings, and pass `cargo fmt`.
- **TRD:** `FR-CORE-002`
- **Depends on:** `ST-CORE.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Round-trip unit tests pass for all 11 entity prefixes (`TaskId`..`AuditRecordId`) including `SPEC.md` §8 examples (`p-123`, `s-01-install-nginx`, `objstore://q/9f3a`).
  - [x] `EntityId<K>` implements `fmt::Debug`, `Clone`, `PartialEq`, `Eq`, `Hash`, `PartialOrd`, and `Ord` manually for `K: IdKindMarker` without imposing extra supertrait bounds on `IdKindMarker`.
  - [x] Wrong-prefix, empty, or malformed IDs return typed `IdError`/`BodyError` variants (with length checks preceding character checks and struct variants mapped via closures, avoiding `E0533`, broken digit/hex assertions, and stale `lib.rs`/`ids.rs` doc comments).
  - [x] `cargo fmt --all -- --check`, `cargo clippy --all --all-targets`, `cargo doc --no-deps`, `cargo build --all`, and `cargo test --all` (including doctests) pass with zero errors and zero warnings.

### ST-CORE.2b — Fix `ObjectHandleId` same-millisecond uniqueness and hex canonicalization
Fix `ObjectHandleId::generate()` so rapid calls within the same millisecond never collide by deriving the 16-character lowercase hex body (`objstore://q/<hex>`) from per-call mixed entropy/counter bits rather than slicing the upper 64 bits of the monotonic ULID random buffer (where same-ms increments only touch the low 16 bits). Support lenient `4+` hex parsing (`parse`), canonical `8+` hex parsing (`parse_canonical`), and canonical lowercase hex normalization so `Eq` and `Hash` agree across hex cases.
- **TRD:** `FR-CORE-002`
- **Depends on:** `ST-CORE.2a`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `ObjectHandleId::generate()` produces 16 lowercase hex chars using bits that mutate on every call (never discarding low counter bits from `UlidState`).
  - [x] Generating ≥ 64 `ObjectHandleId` handles sequentially in a tight same-millisecond loop produces zero duplicate handles and passes `parse_canonical`.
  - [x] `ObjectHandleId::parse` accepts `4+` hex chars (`objstore://q/9f3a`), `parse_canonical` requires `8+` hex chars, and hex handles normalize to lowercase so `objstore://q/9F3A1B2C == objstore://q/9f3a1b2c`.
  - [x] `cargo fmt --all -- --check`, `cargo clippy --all --all-targets`, and `cargo test --all` pass with zero errors and zero warnings.

### ST-CORE.2c — Enforce ULID 48-bit overflow rejection, case normalization, and slug-vs-ULID disambiguation
Harden ULID parsing and slug disambiguation: reject 26-character Crockford base32 ULIDs whose leading character exceeds `'7'` (48-bit timestamp overflow) and guard `MAX_RAND` rollover at `2^48 - 1`. Normalize accepted ULIDs to canonical uppercase on `EntityId::parse` and `parse_canonical` so `Eq`, `Hash`, and lexicographic `Ord` sorting remain consistent when parsed lowercase ULIDs are mixed with generated ones; restrict `looks_like_ulid` to valid 48-bit ULID range so 26-character lowercase slugs (`p-`/`s-`) are not misclassified as ULIDs; validate ASCII slugs without `Vec<char>` allocation; and align `BodyError` character counts/indices on UTF-8 inputs.
- **TRD:** `FR-CORE-002`
- **Depends on:** `ST-CORE.2a`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `Ulid::parse` rejects 26-char strings starting with `'8'..='Z'` (48-bit timestamp overflow) with a typed `BodyError` instead of truncating the top 2 bits, and prevents `MAX_RAND` rollover from wrapping past 48 bits.
  - [x] Accepted ULIDs normalize to canonical uppercase on parse so `TaskId::parse("t-01arz...") == TaskId::parse("t-01ARZ...")` and mixed parsed/generated ULIDs preserve lexicographic `Ord` sort order.
  - [x] `looks_like_ulid` requires valid ULID timestamp range (`'0'..='7'` first char) so 26-char lowercase slugs (e.g., `p-0123456789abcdefghjkmnpq`) remain slugs (`is_slug() == true`), and slug validation inspects ASCII bytes without heap-allocating `Vec<char>`.
  - [x] `BodyError::TooShort`, `TooLong`, and `InvalidCharacter` report accurate character counts and indices on non-ASCII UTF-8 input, and `cargo fmt --all -- --check` + `cargo test --all` pass cleanly.

### ST-CORE.2d — Add `TryFrom`/`AsRef`/`Borrow` serde-bridging traits, JSON hardening, and hex length bounds
Implement `TryFrom<String>`, `TryFrom<&str>`, `AsRef<str>`, and `Borrow<str>` on `EntityId<K>` so downstream `HashMap`/`BTreeMap` `.get(str)` lookups and `#[serde(try_from = "String", into = "String")]` bridging compile cleanly without external default dependencies, and update module docs to match valid bridging patterns. Harden `JsonDecodable::from_json` across `EntityId<K>` and `Ulid` (rejecting multi-token inputs as `NotAJsonString` and handling JSON escapes consistently), and enforce an upper length bound (`<= 128` hex chars) in `validate_hex` to prevent unbounded `objstore://q/...` allocations inside `1 MiB` IPC frames.
- **TRD:** `FR-CORE-002`
- **Depends on:** `ST-CORE.2b`, `ST-CORE.2c`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `EntityId<K>` implements `TryFrom<String>`, `TryFrom<&str>`, `AsRef<str>`, and `Borrow<str>`, enabling string-slice lookups on `HashMap<TaskId, V>` / `BTreeMap<TaskId, V>` and `serde(try_from = "String", into = "String")` bridging (with corrected `ids.rs` doc comments).
  - [x] `EntityId::from_json` and `Ulid::from_json` reject unescaped/multi-token inputs (`""`, `null`, `"\"t-01\" \"t-02\""`, non-JSON text) with `IdError::NotAJsonString`/`BodyError` and handle JSON escapes (`\/`, `\uXXXX`) consistently.
  - [x] `validate_hex` enforces an upper bound (`MAX_HEX_LEN = 128`, returning `BodyError::TooLong` above max) while retaining `4+` lenient and `8+` canonical minimums.
  - [x] `cargo fmt --all -- --check`, `cargo clippy --all --all-targets`, `cargo doc --no-deps`, and `cargo test --all` pass with zero errors and zero warnings.

### ST-CORE.2e — Add comprehensive ID edge-case, concurrency, and invariant test suite
Expand unit tests in `crates/okham-core/src/ids.rs` to verify every review-identified edge case and invariant: same-millisecond `ObjectHandleId` uniqueness, multi-threaded ULID monotonicity and zero duplicates, `UlidState` `MAX_RAND` rollover and clock regression, 48-bit ULID timestamp overflow rejection, mixed-case ULID/hex canonicalization and lexicographic sorting, 26-char slug-vs-ULID disambiguation, `parse_canonical` across all 11 entity prefixes, UTF-8/whitespace/echo-truncation error bounds, `Borrow<str>` map lookups, `TryFrom`, and JSON edge cases.
- **TRD:** `FR-CORE-002`
- **Depends on:** `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Tests verify 0 duplicates across ≥ 64 same-ms `ObjectHandleId::generate()` calls, ≥ 4-thread × ≥ 1,000 ULID generation (per-generator monotonicity and global uniqueness), and controlled `UlidState` `MAX_RAND` rollover + clock regression (`now < last_ms`).
  - [x] Tests verify 48-bit ULID overflow rejection (`'8'`, `'Z'`), mixed-case ULID equality/sorting alongside generated uppercase ULIDs, uppercase hex canonicalization, and `validate_hex` bounds (`< 4`, `4..7`, `8..128`, `> 128`).
  - [x] Tests verify 26-char `PlanId`/`StepId` slug-vs-ULID boundaries, 1-char and 64-char slugs, leading/trailing `.`/`_`/`-` and `.`/`..` rejection, `parse_canonical` on all 11 entity kinds, non-ASCII UTF-8 character counts/indices, leading/trailing whitespace rejection, `MissingPrefix` echo truncation (`> 64` chars), `Borrow<str>` lookups, `TryFrom`, and JSON edge cases.
  - [x] `cargo fmt --all -- --check`, `cargo clippy --all --all-targets`, `cargo doc --no-deps`, and `cargo test --all` pass with zero errors and zero warnings.

### ST-CORE.3 — Implement timestamp and schema-version tag helpers
Add helpers producing paired RFC 3339 UTC nanosecond timestamps and `CLOCK_MONOTONIC` (`mono_ns`) values. Include a `SchemaTag` type enforcing `<plane>.<entity>.v<major>` syntax and major-version compatibility checks.
- **TRD:** `FR-CORE-002`
- **Depends on:** `ST-CORE.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Timestamp serializer emits valid RFC 3339 UTC strings ending in `Z` paired with integer `mono_ns`.
  - [x] `SchemaTag::parse` accepts `planbus.plan.v1` and rejects malformed tags (missing version, uppercase, non-numeric major).
  - [x] Compatibility helper rejects mismatched major versions and allows same-major additive evolution.

### ST-CORE.4 — Define canonical taint value types and pure lattice math
Define `caps.taint.v1` Rust structs, `TaintLevel` (`trusted_system`=0 through `restricted_secret`=4), `u16` level bitmask, and `u32` orthogonal label flags (`secret`, `pii`, `untrusted_text`). Implement pure monotonic lattice join (`max` level, union labels) and minimal-to-canonical normalizer matching `SPEC.md` §8 without lowering taint.
- **TRD:** `FR-CORE-002`, `FR-CAP-005`, `FR-CAP-006`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.3`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Property tests confirm join is associative, commutative, idempotent, and never lowers level or drops labels.
  - [x] Minimal `{ "source": "web", "url": "...", "taint": "external", "verdict": "data-only" }` normalizes to `level: 3`, `verdict: "data-only"`.
  - [x] Crate compiles with zero daemon or root dependencies so all planes share one type.

### ST-CORE.5 — Build NDJSON UDS JSON-RPC transport and 1 MiB frame guard
Implement a reusable async/blocking Unix Domain Socket server and client speaking newline-delimited JSON-RPC 2.0 frames under `/run/okham/`. Enforce a hard `1 MiB` control-frame cap, rejecting oversized frames cleanly with an error referencing handle spill, and provide no TCP bind helper by default.
- **TRD:** `FR-CORE-001`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.3`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Round-trip RPC test passes over a temp UDS socket with concurrent clients.
  - [x] Frame of `1 MiB + 1` bytes is rejected with a structured error pointing to handle spill without buffering unbounded memory.
  - [x] No socket code path binds `0.0.0.0` or any TCP port by default.

### ST-CORE.6 — Implement `SO_PEERCRED` and pidfd/cgroup peer authenticator
Extract `(pid, uid, gid)` via `SO_PEERCRED`, pin the peer with `pidfd_open` to avoid PID reuse races, and parse `/proc/<pid>/cgroup` to derive the authoritative `task_id`. Reject missing credentials fail-closed and ignore/reject payload-supplied `task_id` values that disagree with the resolved cgroup.
- **TRD:** `FR-CORE-001`, `NFR-SEC-003`
- **Depends on:** `ST-CORE.5`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Unit tests parse synthetic `/proc/<pid>/cgroup` paths under `okham.slice/okham-t<ULID>.slice/` accurately.
  - [x] Integration test over UDS confirms caller-supplied mismatched `task_id` is rejected.
  - [x] Failure to resolve cgroup or open pidfd fails closed with permission/auth error.

### ST-CORE.7 — Add daemon `health` RPC handler and `sd_notify` watchdog helper
Provide a shared `health` RPC payload builder reporting uptime, queue depths, error counters, `degraded` mode flag, and active quota usage. Include minimal `NOTIFY_SOCKET` helpers for `READY=1`, `STOPPING=1`, and periodic `WATCHDOG=1` pings.
- **TRD:** `NFR-OBS-001`, `FR-CORE-003`
- **Depends on:** `ST-CORE.5`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `health` response includes `schema`, UTC timestamp, `uptime_s`, `queue_depth`, `errors`, `degraded`, and `quotas`.
  - [x] Test with a mock Unix datagram `NOTIFY_SOCKET` verifies `READY=1` and `WATCHDOG=1` delivery.
  - [x] Missing `NOTIFY_SOCKET` is a clean no-op for local dev runs.

### ST-CORE.8 — Create `systemd` slice and split-privilege unit templates
Add `okham.slice` plus templated unit files for unprivileged daemons (`objstored`, `ctxmgrd`, `planbusd`, `databus` optional registry, `audit-ingestd`, `audit-queryd`) and narrowly sandboxed privileged daemons (`rollbackd`, `capsd`, `audit-bridge`). Set dedicated system users, `NoNewPrivileges=yes`, minimal `CapabilityBoundingSet=`, `Restart=on-failure`, and runtime/state dirs.
- **TRD:** `FR-CORE-003`, `NFR-SEC-001`
- **Depends on:** `ST-CORE.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `systemd-analyze verify` passes on all unit templates (or unit lint test validates required directives when offline).
  - [x] `objstored`, `ctxmgrd`, and `databus` units specify non-root `User=`, `NoNewPrivileges=yes`, and empty `CapabilityBoundingSet=`.
  - [~] Only `rollbackd`, `capsd`, and `audit-bridge` units declare explicit narrow privileged capabilities. *(also `audit-ingestd`: one, to make its files append-only, ADR-95)*

### ST-CORE.9 — Define abstract backend seam traits (`CloneBackend`, `BudgetEnforcer`, `AuditSink`)
Define `CloneBackend` (`create`, `exec`, `diff`, `promote`, `destroy`), `BudgetEnforcer` (`reserve`, `commit`, `release`, `enforce_limits`), and `AuditSink` (`append`) traits in `okham-core`. Provide in-memory mock implementations for unit testing downstream planes without cross-phase coupling.
- **TRD:** `FR-CORE-004`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.4`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Trait signatures match `DESIGN.md` §3.3–3.8 methods and require no Phase 3/5/6 crate dependencies.
  - [x] Mock implementations pass unit tests exercising full lifecycle calls and error paths.
  - [x] Zero `planbus.plan.v1` or RPC types leak backend-specific details (`btrfs`/`zfs`/`AppArmor`).

### ST-CORE.10 — Implement Phase 1–2 unsigned local JSONL `AuditSink`
Implement a lightweight file-backed `AuditSink` appending newline-delimited structured events with fsync and rotation cap to a local directory. Serves as the Phase 1–2 seam before Phase 6 `audit-ingestd` replaces it transparently.
- **TRD:** `FR-CORE-004`, `FR-AUD-001`
- **Depends on:** `ST-CORE.9`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Concurrent appends produce intact, parseable JSONL lines carrying `event_id`, `ts`, `task_id`, and `schema`.
  - [x] File creation uses `0640` permissions and rejects symlink targets.
  - [x] Drop-in swap via `Box<dyn AuditSink>` passes mock caller test with zero caller changes.

### ST-CORE.11 — Build `okhamctl doctor` diagnostic CLI
Create a small CLI querying the `health` RPC on every configured socket under `/run/okham/` and emitting one JSONL status record per daemon. Report missing/unreachable sockets and `degraded: true` backends cleanly with non-zero exit when required daemons fail.
- **TRD:** `NFR-OBS-001`
- **Depends on:** `ST-CORE.7`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Mock sockets test verifies JSONL output for healthy, degraded, and unreachable daemons.
  - [x] Supports `--only=<plane>` and returns exit `0` only when all queried required daemons report healthy.
  - [x] Emits zero ANSI escape codes or interactive prompts.

### ST-CORE.12 — Add Debian `.deb` packaging scaffold and lifecycle check script
Create reusable `debian/` control/rules templates and a CI script checking package build, install, `apt-get upgrade` safety, and `apt-get purge` cleanup without touching `/bin` or `/usr/bin`. Parameterize service user creation (`sysusers.d` or `adduser`) and config preservation.
- **TRD:** `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.1`, `ST-CORE.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Packaging template lints cleanly (`lintian` when available, else structural check script).
  - [x] Install/purge test script checks zero modified files in `/usr/bin` and zero orphaned units after purge.
  - [x] Package names follow `TRD.md` (`okham-{objstore,databus,planbus,rollback-btrfs,rollback-zfs,ctxmgr,caps,compat,audit}`, `python3-okham`).

---

## 2. L2 — Output Plane (`DAT`)

### ST-DAT.1 — Implement `databus.record.v1` and `databus.summary.v1` envelopes
Define `RecordEnvelope` (`kind`: `record|summary|handle|error|advisory|event`, `seq`, `ts`, `task_id`, `plan_id`, `step_id`, `payload_schema`, `taint`, `data`) and `SummaryEnvelope` (`exit_code`, `records_emitted`, `records_spilled`, `handle`, `duration_ms`, `stderr_bytes`, `taint_max`). Add streaming JSONL, JSON array, and explicit `--output=text` opt-out formatters.
- **TRD:** `FR-DAT-001`, `FR-CORE-002`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.3`, `ST-CORE.4`
- **Effort:** S
- **Acceptance criteria:**
  - [x] With `OKHAM_OUTPUT=full`, serialized output matches `DESIGN.md` §3.2.3 field-for-field and carries `schema: "databus.record.v1"` / `"databus.summary.v1"`. The default is the short form of the same envelopes, valid against `databus.short.v1` (ADR-43).
  - [x] Default mode under `OKHAM_MODE=agent` is `jsonl`; `text` is emitted only on explicit opt-out.
  - [x] Round-trip serde unit tests pass for all six `kind` variants.

### ST-DAT.2 — Implement `databus.error.v1` unified error codec and exit-code mapper
Define `ErrorEnvelope` with `code`, `category` (11 standard categories), `message`, `errno`, `exit_code`, `retryable`, `hint`, `taint`, `trace_id`, `details`, and `raw_handle`. Map POSIX `errno` values and process termination signals cleanly while preserving standard exit codes (`0`, `1`, `2`, `124`, `126`, `127`, `137`).
- **TRD:** `FR-DAT-002`, `NFR-CMP-002`
- **Depends on:** `ST-DAT.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `ENOENT`, `EACCES`, `ETIMEDOUT`, and `SIGKILL` map accurately to exit codes `127`/`1`, `126`, `124`, and `137` with accurate `retryable` flags.
  - [x] Every emitted error includes a non-empty `hint` and valid `schema: "databus.error.v1"`.
  - [x] Table-driven unit tests cover all 11 standard error categories.

### ST-DAT.3 — Build JSON Schema registry loader and validator CLI
Implement read-only loading of JSON Schemas from `/usr/share/okham/schemas/` (overridable via flag/env) plus `databus validate --schema=<id>`, `databus schemas list`, and `databus schemas describe <id>`. Reject incompatible major versions with `DATABUS_SCHEMA_MISMATCH`.
- **TRD:** `FR-DAT-001`
- **Depends on:** `ST-DAT.1`, `ST-DAT.2`
- **Effort:** M
- **Acceptance criteria:**
  - [x] `databus validate` exits `0` on valid JSONL streams and emits `databus.error.v1` with failing line number on invalid input.
  - [x] `schemas list` and `schemas describe` emit structured JSONL describing versioned schemas.
  - [x] Requesting `v2` schema against `v1` payload fails explicitly with `DATABUS_SCHEMA_MISMATCH`.

### ST-DAT.4 — Author core JSON Schema definitions under `schemas/`
Create canonical v1 JSON Schema files for `databus.record.v1`, `databus.summary.v1`, `databus.error.v1`, `raw.lines.v1`, `objstore.query_result.v1`, and `caps.taint.v1`. Add a unit test ensuring sample payloads from `SPEC.md` §8 and `DESIGN.md` validate against them.
- **TRD:** `FR-DAT-001`, `FR-CORE-002`
- **Depends on:** `ST-DAT.3`
- **Effort:** S
- **Acceptance criteria:**
  - [x] All schema files validate cleanly as Draft 2020-12 (or configured JSON Schema draft).
  - [x] Sample JSON payloads from `DESIGN.md` §2.4.3, §3.1.3, §3.2.3, and §3.6.3 pass `databus validate`.
  - [x] Mutating required fields or wrong `schema` tags fails validation.

### ST-DAT.5 — Implement `OKHAM_MODE=agent` env contract and non-interactive spawner
Build the subprocess launcher configuring `NO_COLOR=1`, `TERM=dumb`, `PAGER=cat`, `SYSTEMD_PAGER=cat`, `GIT_PAGER=cat`, `MANPAGER=cat`, `DEBIAN_FRONTEND=noninteractive`, `DEBCONF_NONINTERACTIVE_SEEN=true`, `PIP_NO_INPUT=1`, `NPM_CONFIG_PROGRESS=false`, and `stdin=/dev/null`. Call `setsid` to drop the controlling TTY so direct `/dev/tty` prompt opens return `ENXIO`, mapped to `DATABUS_INTERACTIVE_PROMPT`.
- **TRD:** `FR-DAT-003`
- **Depends on:** `ST-DAT.2`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Mock binary reading stdin hits immediate EOF instead of hanging.
  - [x] Mock binary opening `/dev/tty` fails immediately and emits `DATABUS_INTERACTIVE_PROMPT` (`retryable: false`).
  - [x] Setting `OKHAM_MODE=human` leaves interactive env defaults untouched.

### ST-DAT.6 — Implement ANSI escape and CR progress-bar stream normalizer
Create a streaming byte/line filter that strips CSI/OSC ANSI escape sequences (`\x1b[...`), collapses carriage-return (`\r`) progress updates to final line state, and records `ansi_stripped: true`. Emit a `DATABUS_TRUNCATED_STREAM` marker with byte offset when a stream ends without `\n` after abrupt termination.
- **TRD:** `FR-DAT-003`, `FR-DAT-001`
- **Depends on:** `ST-DAT.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Fixtures containing colored output and `\r` progress bars emit zero `\x1b` bytes and preserve final meaningful text.
  - [x] Truncated JSONL tail emits prior complete records intact plus `DATABUS_TRUNCATED_STREAM` with accurate offset.
  - [x] Streaming buffer uses bounded memory per line.

### ST-DAT.7 — Expose `libdatabus` C ABI shared library
Create a `cdylib` crate exporting `db_ctx_new`, `db_emit_record`, `db_emit_error`, `db_emit_handle`, `db_pipe_propagate_taint`, and `db_ctx_free` with a matching `databus.h` header. Handle null pointers and invalid UTF-8 safely without unwinding across FFI boundaries.
- **TRD:** `FR-DAT-001`, `FR-DAT-002`, `NFR-MNT-001`
- **Depends on:** `ST-DAT.1`, `ST-DAT.2`, `ST-CORE.4`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Small C smoke test compiles against `databus.h` and `libdatabus.so`, emits valid JSONL record and error, and passes `databus validate`.
  - [x] `db_pipe_propagate_taint` computes lattice join across two taint JSON inputs.
  - [x] Null input arguments return error codes rather than crashing.

### ST-DAT.8 — Build `databus wrap` process runner with separate pipe fds
Implement `databus wrap [--schema=<id>] [--spill-max=<bytes>] -- <cmd> [args...]`, wiring separate `stdout` (1), `stderr` (2), and optional `status` (3) pipes with monotonic `seq`. Fall back to `raw.lines.v1` plus `DATABUS_PARSE_ERROR` on adapter parse errors without dropping bytes, preserving exact exit codes.
- **TRD:** `FR-DAT-001`, `FR-DAT-002`, `FR-DAT-003`, `NFR-CMP-002`
- **Depends on:** `ST-DAT.5`, `ST-DAT.6`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Interleaved stdout and stderr never corrupt JSON framing and carry distinct `stream` tags with ordered `seq`.
  - [x] Unparseable output emits `raw.lines.v1` records retaining 100% of bytes plus `DATABUS_PARSE_ERROR`.
  - [x] Child exit codes `0`, `1`, `2`, `124`, `126`, `127`, `137` pass through unchanged.

### ST-DAT.9 — Wire `databus wrap` automatic output spill bridge to `objstore`
*(Phase 1 cross-edge: implement after `ST-OBJ.15`.)* Add a spill writer inside `databus wrap` that streams output exceeding `OKHAM_MAX_INLINE_BYTES` (default `16 KiB`) to `objstored` as a handle (`objstore://q/...`). End with the handle URI and an accurate count of what was stored: `handle` and `stored` in the short form, a `databus.summary.v1` footer with `records_spilled` in the full form (ADR-43).
- **TRD:** `FR-DAT-005`, `NFR-CTX-001`
- **Depends on:** `ST-DAT.8`, `ST-OBJ.10`, `ST-OBJ.15`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Command emitting 5 MiB of stdout produces ≤ 16 KiB inline output and a valid `objstore://q/...` handle.
  - [x] Reading the spilled handle recovers the complete 5 MiB payload byte-for-byte.
  - [x] If `objstored` is unreachable, wrapper fails explicitly with structured error instead of flooding context.

### ST-DAT.10 — Add native-JSON passthrough adapters (`ip`, `systemctl`, `journalctl`, `lsblk`, `findmnt`)
Implement adapters invoking Debian native JSON options (`ip -j`, `systemctl --output=json`, `journalctl -o json`, `lsblk -J`, `findmnt -J`) and wrapping objects in records with versioned schema tags: the short form by default, `databus.record.v1` in the full form (ADR-43). Add golden fixture tests captured from Debian stable outputs.
- **TRD:** `FR-DAT-004`
- **Depends on:** `ST-DAT.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Golden tests pass for all 5 tools with stable field names, valid against `databus.short.v1` by default and against `databus.record.v1` with `OKHAM_OUTPUT=full` (ADR-43).
  - [x] Malformed JSON from a tool triggers `raw.lines.v1` fallback without dropping lines.
  - [x] Pagers (`SYSTEMD_PAGER=cat`) and ANSI sequences are absent in every run.

### ST-DAT.11 — Add `apt-get` and `dpkg` `--status-fd 3` structured adapter
Implement an adapter attaching `--status-fd 3` (and `-o APT::Status-Fd=3` for `apt-get`) to emit `apt.package_action.v1` records for fetch/unpack/configure/error states. Pass non-interactive flags while keeping stdout/stderr captured cleanly.
- **TRD:** `FR-DAT-004`
- **Depends on:** `ST-DAT.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Golden `status-fd` transcripts parse into accurate `action`, `package`, `version`, and `progress_pct` fields.
  - [x] Simulated dpkg error status emits `databus.error.v1` referencing the failing package.
  - [x] Zero interactive debconf prompts or progress bars appear on stdout.

### ST-DAT.12 — Add coreutils listing adapters (`ls`, `stat`, `df`, `find`)
Implement structured line/delimiter parsers converting `ls`, `stat`, `df`, and `find` outputs into versioned JSONL records with numeric sizes/modes/timestamps. Include golden tests covering spaces, symlinks, and unusual filenames.
- **TRD:** `FR-DAT-004`
- **Depends on:** `ST-DAT.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Golden tests pass for all 4 tools including filenames containing spaces and quotes.
  - [x] Numeric fields (`size`, `uid`, `gid`, `avail_bytes`) serialize as JSON numbers, not strings.
  - [x] Unrecognized line format falls back to `raw.lines.v1` without dropping data.

### ST-DAT.13 — Add process, socket, and search adapters (`ps`, `ss`, `grep`)
Implement structured parsers mapping `ps`, `ss`, and `grep` outputs into versioned JSONL records (`pid`, `ppid`, `rss_bytes`, `local_addr`, `local_port`, `path`, `line_no`, `match`). Include golden tests for IPv4/IPv6 sockets, multi-word command lines, and binary-file notices.
- **TRD:** `FR-DAT-004`
- **Depends on:** `ST-DAT.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Golden tests pass for `ps`, `ss` (TCP/UDP/Unix, IPv4/IPv6), and `grep` (matches, zero matches exit `1`, errors exit `2`).
  - [x] `grep` returning zero matches preserves exit code `1` without emitting a fake error crash.
  - [x] Colons inside matched text do not corrupt `path`/`line_no` splitting.

### ST-DAT.14 — Implement `databus fmt` converter CLI
Add `databus fmt --from=auto --to=jsonl|json` converting stdin JSON, JSONL, or plain lines into schema-enveloped records. Reject incompatible output flags cleanly and never silently drop unparseable chunks.
- **TRD:** `FR-DAT-001`, `FR-DAT-004`
- **Depends on:** `ST-DAT.1`, `ST-DAT.6`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Auto-detects valid JSON array, JSONL stream, and plain text lines accurately.
  - [x] Malformed JSON line emits `DATABUS_PARSE_ERROR` or `raw.lines.v1` preserving original content.
  - [x] Output passes `databus validate`.

### ST-DAT.15 — Add `OKHAM_TAINT_FD` sideband propagation helper to `databus`
*(Phase 5 integration.)* Extend `databus` pipeline handling to read incoming canonical taint from `OKHAM_TAINT_FD`, compute lattice join with the current step/source taint, stamp every emitted record, and write the resulting taint to the downstream sideband fd. Optimize with a pass-through fast path for `trusted_system` static streams.
- **TRD:** `FR-DAT-006`, `NFR-PERF-002`
- **Depends on:** `ST-CORE.4`, `ST-DAT.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Missing/corrupt sideband fd on a tainted-marked invocation fails closed rather than defaulting to `trusted_system`.
  - [x] Output records carry the lattice join of incoming sideband taint and stage taint.
  - [x] Unit benchmark verifies per-chunk overhead stays minimal (≤ 5% on buffered streaming test).

### ST-DAT.16 — Add taint-preserving pipeline end-to-end test
*(Phase 5 integration.)* Add an integration test simulating `curl (external) | jq | python` wrapped via `databus` with `OKHAM_TAINT_FD` and verifying throughput overhead on a 1 GiB synthetic stream. Assert every downstream JSONL record retains `taint.level >= external`.
- **TRD:** `FR-DAT-006`, `NFR-PERF-002`
- **Depends on:** `ST-DAT.15`, `ST-CAP.9`
- **Effort:** S
- **Acceptance criteria:**
  - [x] 100% of records emitted at the end of the 3-stage pipeline report `taint.level >= external` and preserve `origin_id`.
  - [x] 1 GiB streaming comparison shows ≤ 5% throughput regression vs untainted pipe.
  - [x] Test fails if any intermediate stage attempts to strip the taint header.

### ST-DAT.17 — Package `okham-databus` `.deb` and wire adapter golden suite
Add the `okham-databus` Debian packaging definition bundling `databus` CLI, `libdatabus.so`, `databus.h`, and `/usr/share/okham/schemas/`. Wire all adapter golden tests and package install/purge checks into one verification target.
- **TRD:** `FR-DAT-004`, `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.12`, `ST-DAT.4`, `ST-DAT.7`, `ST-DAT.9`, `ST-DAT.10`, `ST-DAT.11`, `ST-DAT.12`, `ST-DAT.13`, `ST-DAT.14`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `.deb` installs `databus`, `libdatabus.so`, headers, and schemas without touching `/bin` or `/usr/bin`.
  - [x] Clean install/upgrade/purge cycle passes with `dpkg --verify` clean.
  - [x] Golden adapter suite passes 100% against installed schemas.

---

## 3. L1 — Query Plane (`OBJ`)

### ST-OBJ.1 — Implement read-only SQLite engine wrapper and authorizer callback
Wrap SQLite (`libsqlite3-0`) in read-only query mode allowing only `SELECT`, `WITH`, and `EXPLAIN`. Attach a SQLite authorizer callback blocking `INSERT`, `UPDATE`, `DELETE`, `DROP`, `ALTER`, `ATTACH`, write `PRAGMA`, and `load_extension` with `OBJ_QUERY_FORBIDDEN`.
- **TRD:** `FR-OBJ-001`, `FR-OBJ-006`
- **Depends on:** `ST-DAT.2`
- **Effort:** M
- **Acceptance criteria:**
  - [x] `SELECT`, `WITH`, and `EXPLAIN` queries return structured column metadata and rows.
  - [x] `DROP TABLE`, `INSERT`, `ATTACH`, `PRAGMA journal_mode=DELETE`, and `load_extension` all fail with `OBJ_QUERY_FORBIDDEN`.
  - [x] `EXPLAIN` returns the query plan and tables accessed without executing full scans.

### ST-OBJ.2 — Add query timeout and bounded `files` scan validator
Attach a SQLite progress handler interrupting execution after `timeout_ms` (default `10_000 ms`) with `OBJ_QUERY_TIMEOUT`. Inspect queries referencing `files` and require a `path` prefix filter or `max_depth` constraint unless an explicit full-scan flag is supplied.
- **TRD:** `FR-OBJ-006`
- **Depends on:** `ST-OBJ.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Synthetic slow query aborts within `timeout_ms + 250 ms` returning `OBJ_QUERY_TIMEOUT` and a narrowing hint.
  - [x] `SELECT * FROM files` without `path` prefix/depth/override is rejected before scanning `/`.
  - [x] Scoped `WHERE path LIKE '/etc/%'` or `name = 'x'` with `max_depth` passes validation.

### ST-OBJ.3 — Implement `files` and `dirs` virtual tables
Implement read-only SQLite virtual tables reading `statx(2)`, `getdents64`, and `user.okham.taint`/`trusted.okham.taint` xattrs directly with no mirror DB. Compute `sha256` lazily only when requested in `SELECT`/`WHERE` and push down `path` prefix predicates.
- **TRD:** `FR-OBJ-002`
- **Depends on:** `ST-OBJ.1`, `ST-CORE.4`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Creating/modifying a file in a temp dir is visible immediately on the next query without re-indexing.
  - [x] Query omitting `sha256` never reads file contents.
  - [x] Columns match `DESIGN.md` §3.1.3 (`path`, `name`, `dir`, `type`, `size`, `mode`, `uid`, `gid`, `ino`, `dev`, `mtime`, `ctime`, `sha256`, `producer`, `taint_level`, `taint_origin`, `snapshot_id`).

### ST-OBJ.4 — Implement `processes` virtual table
Read `/proc/<pid>` entries directly and join with cgroup v2 path (`task_id`, `plan_id`, `step_id`, `unit`) plus RSS and CPU nanoseconds. Handle vanished PIDs (`ENOENT`/`ESRCH`) cleanly by skipping them and incrementing `skipped_ephemeral`.
- **TRD:** `FR-OBJ-002`
- **Depends on:** `ST-OBJ.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Newly spawned child process appears immediately with accurate `pid`, `ppid`, `cmdline`, `cwd`, and `rss_bytes`.
  - [x] Simulated process exit mid-scan never errors the query and increments `skipped_ephemeral`.
  - [x] Columns match `DESIGN.md` §3.1.3.

### ST-OBJ.5 — Implement `packages` virtual table (`dpkg` + optional Nix DB)
Parse `/var/lib/dpkg/status` read-only into `name`, `version`, `arch`, `status`, and `source_repo`. When `/nix/var/nix/db/db.sqlite` exists, join read-only `nix_store_path` metadata without requiring Nix on stock Debian hosts.
- **TRD:** `FR-OBJ-002`, `FR-OBJ-003`
- **Depends on:** `ST-OBJ.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Parser unit tests handle multi-line fields and installed/removed package states from fixture `status` files.
  - [x] Live query on Debian returns installed packages accurately without duplicating `dpkg` state on disk.
  - [x] Missing `/nix` path yields `nix_store_path: null` cleanly with zero warnings/errors.

### ST-OBJ.6 — Implement `systemd_units` virtual table
Query `org.freedesktop.systemd1` read-only over the system D-Bus to expose `unit`, `load_state`, `active_state`, `sub_state`, `main_pid`, `slice`, `fragment_path`, `exec_start`, and `memory_current`. Include a trait wrapper so unit tests run with mocked unit snapshots.
- **TRD:** `FR-OBJ-002`
- **Depends on:** `ST-OBJ.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Mock D-Bus test verifies accurate column projection and filtering on `active_state`.
  - [x] Integration test (when systemd is present) reflects starting/stopping a transient unit immediately.
  - [x] Read-only bus usage performs zero mutation calls.

### ST-OBJ.7 — Implement `logs` virtual table (`sd-journal`)
Wrap `libsystemd` `sd-journal` (with mockable iterator trait) to expose `cursor`, `ts`, `mono_ns`, `unit`, `pid`, `task_id`, `priority`, `message`, `structured_json`, and `taint_level`. Push down `ts` and `unit` filters to avoid full journal scans.
- **TRD:** `FR-OBJ-002`
- **Depends on:** `ST-OBJ.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Cursor-based queries return ordered entries with valid UTC timestamps and `mono_ns`.
  - [x] `WHERE unit = '...'` and `LIMIT` bound journal iteration count.
  - [x] Missing `structured_json` returns `null` rather than failing the row.

### ST-OBJ.8 — Implement `metrics` virtual table (`/proc` + cgroups v2)
Read `/proc/stat`, `/proc/meminfo`, `/proc/diskstats`, and `/sys/fs/cgroup` counters on demand into `(ts, scope, name, value, unit, labels_json)`. Return `scope='gpu'` rows only when a GPU counter interface is present.
- **TRD:** `FR-OBJ-002`
- **Depends on:** `ST-OBJ.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Fixture parser tests validate CPU, memory, disk, and cgroup counter math.
  - [x] Values serialize as JSON numbers with explicit `unit` strings (`bytes`, `ns`, `pct`).
  - [x] Host without GPU returns host/cgroup metrics cleanly with zero errors.

### ST-OBJ.9 — Implement `sockets` virtual table (`NETLINK_SOCK_DIAG`)
Query `NETLINK_SOCK_DIAG` directly (with mockable reader trait) for TCP, UDP, and Unix sockets, joining socket inode to owning PID/unit/`task_id` via `/proc/<pid>/fd`. Emit `inode`, `family`, `proto`, `local_addr`, `local_port`, `remote_addr`, `remote_port`, `state`, `pid`, `unit`, and `task_id`.
- **TRD:** `FR-OBJ-002`
- **Depends on:** `ST-OBJ.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Opening a localhost TCP listener in a test appears immediately in `SELECT * FROM sockets WHERE local_port = <p>`.
  - [x] IPv4, IPv6, and Unix domain socket fixtures decode cleanly.
  - [x] Unreadable foreign `/proc/<pid>/fd` leaves `pid: null` without aborting the scan.

### ST-OBJ.10 — Build `jsonl.zst` handle store and inline spill writer
*(Stored as `jsonl.gz`, see ADR-11.)* Persist spilled query/command outputs atomically (write temp file, fsync, rename) as zstd-compressed JSONL under `/var/lib/okham/objstore/handles/<id>.jsonl.zst` and register metadata in the SQLite `handles` WAL table. Enforce `max_inline_bytes` (default `16 KiB`) and `max_inline_rows` (default `100`), returning `{ rows: 0, handle: "objstore://q/<id>", meta: { matches, bytes, bytes_stored, ... } }`.
- **TRD:** `FR-OBJ-004`, `NFR-CTX-001`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.4`, `ST-DAT.4`
- **Effort:** M
- **Acceptance criteria:**
  - [x] 10,000-row result returns `rows: 0`, valid `objstore://q/...` URI, exact `meta.matches`, uncompressed `meta.bytes`, and smaller `meta.bytes_stored`.
  - [x] Inline response size never exceeds `max_inline_bytes` or `max_inline_rows`.
  - [x] Failed mid-stream write unlinks the partial temp file leaving no dangling handle row.

### ST-OBJ.11 — Implement `handle.read`, `handle.query`, and `handle.drop`
Add paginated `handle.read` (`offset`, `limit`, `columns`), secondary SQL `handle.query` over the stored `jsonl.zst` artifact (preserving parent handle until TTL), and `handle.drop` returning `OBJ_NOT_FOUND` on subsequent access. Enforce owner `task_id` matching before opening the file.
- **TRD:** `FR-OBJ-005`
- **Depends on:** `ST-OBJ.1`, `ST-OBJ.10`
- **Effort:** M
- **Acceptance criteria:**
  - [x] `handle.query` with `WHERE`/`LIMIT 20` on a 100k-row handle returns ≤ 20 rows matching expected subset.
  - [x] `handle.read` paginates cleanly returning accurate `next_offset` and `total_matches`.
  - [x] `handle.drop` removes file + metadata; follow-up read returns `OBJ_NOT_FOUND`.

### ST-OBJ.12 — Implement handle TTL GC and disk quota LRU evictor
Add a garbage-collection routine removing expired unpinned handles and enforcing a configurable quota (default `min(5% of volume, 4 GiB)` plus 10% free-disk floor). Run emergency LRU eviction before failing new spills with `OBJ_HANDLE_QUOTA_EXCEEDED`, never deleting pinned handles.
- **TRD:** `FR-OBJ-005`, `NFR-STOR-002`
- **Depends on:** `ST-OBJ.10`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Expired unpinned handles are removed on GC; pinned expired handles survive.
  - [x] Synthetic flood hitting quota evicts oldest unpinned handles and stops cleanly with `OBJ_HANDLE_QUOTA_EXCEEDED` when only pinned handles remain.
  - [x] Audit directory paths are never touched by handle GC.

### ST-OBJ.13 — Add `provenance_edges` WAL store and `provenance.record` RPC
Create the SQLite WAL `provenance_edges` table (`edge_id`, `subject_uri`, `relation`, `object_uri`, `cmd`, `unit`, `pid`, `task_id`, `plan_id`, `step_id`, `ts`, `parent_edge_id`, `taint_json`, `nix_ref`) with indexes on `subject_uri` and `object_uri`. Restrict `provenance.record` writes to trusted control-plane callers.
- **TRD:** `FR-OBJ-003`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.4`, `ST-CORE.6`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Untrusted task caller invoking `provenance.record` is rejected with permission error.
  - [x] Trusted plane write persists all provenance fields including optional `nix_ref` and `taint_json`.
  - [x] Join helper populates `producer` column for `files` and `packages` virtual tables.

### ST-OBJ.14 — Implement bounded `provenance.lineage` recursive CTE traversal
Implement `provenance.lineage` supporting `direction: "ancestors"|"descendants"` and `max_depth` using a bounded SQLite recursive CTE with cycle protection. Return `{ nodes[], edges[], truncated }` with attached taint labels and snapshot/Nix refs.
- **TRD:** `FR-OBJ-003`
- **Depends on:** `ST-OBJ.13`
- **Effort:** S
- **Acceptance criteria:**
  - [x] 5-hop lineage chain (`file → dpkg → step → plan → cmd`) returns ordered nodes and edges.
  - [x] Cycle fixture terminates cleanly without infinite recursion and sets `truncated: true` when `max_depth` is hit.
  - [x] Ancestor and descendant queries match expected graph subsets.

### ST-OBJ.15 — Build `objstored` daemon server and RPC router
*(MVP: started before `ST-OBJ.8`, `ST-OBJ.9`, `ST-OBJ.12` and `ST-OBJ.14`. They add tables and methods to a running daemon and are no longer needed first. Expired handles and a full store are handled, the rest of `ST-OBJ.12` is open.)* Assemble `objstored` binding `/run/okham/objstore.sock` with `SO_PEERCRED` auth, routing `query`, `explain`, `handle.*`, `provenance.*`, `schema.list|describe`, and `health`. Optionally attach `osquery` system tables behind a feature flag while defaulting to the native virtual tables with zero primary-store duplication.
- **TRD:** `FR-OBJ-001`, `FR-CORE-001`, `NFR-OBS-001`
- **Depends on:** `ST-CORE.6`, `ST-CORE.7`, `ST-OBJ.2`, `ST-OBJ.3`, `ST-OBJ.4`, `ST-OBJ.5`, `ST-OBJ.6`, `ST-OBJ.7`, `ST-OBJ.8`, `ST-OBJ.9`, `ST-OBJ.11`, `ST-OBJ.12`, `ST-OBJ.14`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Exact `SPEC.md` query `SELECT path, size, mtime, producer FROM files WHERE name = 'x'` executes end-to-end over UDS.
  - [x] `schema.list` and `schema.describe` return accurate column definitions for all core tables.
  - [x] No full-filesystem mirror DB is created in `/var/lib/okham/objstore/`.

### ST-OBJ.16 — Implement `obj` CLI client
Create the thin `obj` CLI translating `obj "<SQL>"`, `--format=jsonl|json`, `--max-inline-bytes`, `handle inspect|query|read|drop`, `lineage <uri> --depth=<n>`, and `schema [table]` into `objstored` RPC calls. Emit L2-compliant JSON/JSONL envelopes and errors verbatim.
- **TRD:** `FR-OBJ-001`, `FR-OBJ-005`, `FR-DAT-001`
- **Depends on:** `ST-OBJ.15`, `ST-DAT.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `obj "SELECT path, size, mtime, producer FROM files WHERE name = 'x'"` matches `SPEC.md` §3 and passes `databus validate`: as `databus.short.v1` by default, as `objstore.query_result.v1` with `--format=full` (ADR-43).
  - [x] Oversized result prints compact handle JSON (`rows: 0`, `handle: "objstore://q/..."`).
  - [x] Invalid SQL exits non-zero emitting `databus.error.v1` with `OBJ_QUERY_FORBIDDEN` or parse error.

### ST-OBJ.17 — Implement `changes.since` change-feed cursor
*(Phase 4.)* Add `fanotify`/`inotify` path watches (falling back gracefully when unprivileged) plus an internal daemon mutation hook feeding a monotonic sequence ring/WAL. Expose `changes.since(cursor, path_prefixes?, tables?, limit)` returning `{ events[], next_cursor }`.
- **TRD:** `FR-OBJ-008`
- **Depends on:** `ST-OBJ.15`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Modifying a watched config file advances the cursor and delivers the changed path within `500 ms`.
  - [x] Filtering by `path_prefixes` or `tables` omits unrelated events.
  - [x] Purged old cursor returns explicit gap indicator rather than silently skipping events.

### ST-OBJ.18 — Add `objstored` capability filtering and aggregate taint join
*(Phase 5 integration.)* Wire `capsd.task.validate_peer` into `objstored` to filter rows and handle reads by caller `task_id` ACL *before* returning rows or creating handles. Compute `taint_summary.max_level` as the lattice join over **all** input rows scanned, including rows contributing to aggregates like `count(*)`.
- **TRD:** `FR-OBJ-007`, `NFR-SEC-002`
- **Depends on:** `ST-OBJ.15`, `ST-CAP.1`, `ST-CAP.9`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Task A requesting Task B's private file or handle fails with `CAP_PERMISSION_DENIED`.
  - [x] `SELECT count(*) FROM files WHERE path LIKE ...` touching any `external`-tainted row returns `taint_summary.max_level = "external"`.
  - [x] Taint summary is computed pre-aggregation so `WHERE`/`GROUP BY` cannot launder taint.

### ST-OBJ.19 — Build `objbench` query and spill latency benchmark
Create a reproducible benchmark seeding 10,000 temp files (plus fixture 500 packages / 200 units) and measuring indexed query p95 latency and handle spill streaming throughput on NVMe/local disk. Emit structured JSONL pass/fail metrics against `NFR-PERF-001`.
- **TRD:** `NFR-PERF-001`
- **Depends on:** `ST-OBJ.15`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Reports p50/p95/p99 for `packages`, `processes`, `systemd_units`, and scoped `files` (≤ 1k entries) checking p95 ≤ `100 ms`.
  - [x] Measures `jsonl.zst` spill throughput checking ≥ `100 MB/s` on NVMe reference hardware.
  - [x] Cleans up all synthetic files on exit.

### ST-OBJ.20 — Package `okham-objstore` `.deb`
Create the Debian packaging definition installing `objstored`, `obj`, systemd unit, unprivileged `okham-obj` user, runtime/state dirs, and default config. Verify clean install, upgrade, and purge on stock Debian stable.
- **TRD:** `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.12`, `ST-OBJ.16`, `ST-OBJ.19`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Package installs cleanly, starts `objstored`, and responds to `okhamctl doctor --only=objstore`.
  - [x] `dpkg --verify` reports zero modified Debian base binaries.
  - [x] `apt-get purge` removes unit and temp state cleanly.

---

## 4. L7 — Compatibility Plane (`CMP`)

### ST-CMP.1 — Create task-scoped shim directory and recursion sentinel
Define `/usr/local/okham/bin/` installation layout and a tiny shared launcher enforcing `OKHAM_SHIM_DEPTH` anti-recursion (if `depth > 1`, `exec` canonical `legacy_path` directly). Guarantee zero writes to `/bin`, `/usr/bin`, or `dpkg-divert`.
- **TRD:** `FR-CMP-001`, `NFR-CMP-001`
- **Depends on:** `ST-DAT.5`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Invoking a shim with `OKHAM_SHIM_DEPTH=1` execs the canonical `/usr/bin/<cmd>` directly without looping.
  - [x] Layout test asserts no path targets `/bin` or `/usr/bin` and zero `dpkg-divert` calls exist.
  - [x] `PATH` overlay script activates only inside agent task environments and opted-in shells.

### ST-CMP.2 — Author `/etc/okham/compat/registry.json` and `compat.entry.v1` schema
Create the `compat.entry.v1` JSON Schema and authoritative registry listing `obj`, `ls`, `stat`, `ps`, `ss`, `df`, `find`, `apt-get`, `dpkg`, `systemctl`, `journalctl`, `rm`, `mv`, `chmod`, `chown`, and interactive tools (`less`, `more`, `vi`, `nano`). Record `legacy_path`, `shim_path`, `semantic_status`, `aliases`, `exit_code_compat`, `databus_schema`, and `notes_for_agent`.
- **TRD:** `FR-CMP-002`
- **Depends on:** `ST-DAT.4`, `ST-CMP.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Registry validates cleanly against `compat.entry.v1` schema.
  - [x] Every entry uses valid `semantic_status` ∈ `{ identical, structured_default, dry_run_default, renamed_alias }`.
  - [x] Matches core surface mapping in `DESIGN.md` §3.7.3.

### ST-CMP.3 — Build `compat` CLI (`list`, `describe`, `check`)
Implement `compat list [--status=...]`, `compat describe <cmd>`, and `compat check` emitting L2 JSONL. `compat check` verifies every shim file in `/usr/local/okham/bin/` has a registry entry and every `legacy_path` exists on disk.
- **TRD:** `FR-CMP-002`
- **Depends on:** `ST-CMP.2`, `ST-DAT.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `compat check` exits `0` on stock Debian stable when all shims match registry entries.
  - [x] Adding an unregistered shim or broken `legacy_path` causes `compat check` to fail listing the exact mismatch.
  - [x] `list --status=structured_default` filters accurately.

### ST-CMP.4 — Implement mode-switching shim helper preserving legacy POSIX pipes
Build the shared shim decision helper: emit `databus` JSONL in agent mode when stdout is standalone/agent-captured, and fall back to classic raw POSIX text when piped into legacy consumers unless `OKHAM_OUTPUT=json`, `--json`, or `OKHAM_STRUCTURED_PIPE=1` is set. Preserve child exit codes identically and honor `OKHAM_COMPAT=passthrough`.
- **TRD:** `FR-CMP-003`, `NFR-CMP-002`
- **Depends on:** `ST-CMP.1`, `ST-DAT.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Standalone invocation in `OKHAM_MODE=agent` emits JSONL valid against `databus.short.v1`, and `databus.record.v1` with `OKHAM_OUTPUT=full` (ADR-43).
  - [x] Piped invocation (`cmd | awk ...`) without structured flag emits raw POSIX text.
  - [x] `OKHAM_COMPAT=passthrough` and `--json` override behavior cleanly while preserving exit codes.

### ST-CMP.5 — Install thin L7 shims for core Debian commands
Generate/link thin shims in `/usr/local/okham/bin/` for `ls`, `stat`, `ps`, `ss`, `df`, `find`, `apt-get`, `dpkg`, `systemctl`, and `journalctl` routing through the mode-switching helper and their `databus` adapters. Suppress `-i`/`-I` style interactive defaults only inside agent mode.
- **TRD:** `FR-CMP-001`, `FR-CMP-003`, `NFR-CMP-002`
- **Depends on:** `ST-CMP.4`, `ST-DAT.10`, `ST-DAT.11`, `ST-DAT.12`, `ST-DAT.13`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Every shim passes `OKHAM_SHIM_DEPTH` anti-recursion check.
  - [x] `apt-get`/`dpkg` shims always leave maintainer scripts seeing untouched system `PATH`.
  - [x] All 10 shims pass exit-code parity checks against `/usr/bin/*` binaries.

### ST-CMP.6 — Add human interactive shell escape hatch profile script
Write `/etc/profile.d/okham-compat.sh` detecting interactive human TTY logins (`OKHAM_MODE=human`) and leaving standard color/pager/PATH defaults intact. Document and test that `OKHAM_COMPAT=passthrough` or invoking `/usr/bin/<cmd>` skips formatting only — never `capsd` sandboxing or `auditd`.
- **TRD:** `FR-CMP-006`
- **Depends on:** `ST-CMP.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Simulated interactive SSH/login shell sets `OKHAM_MODE=human` without prepending `/usr/local/okham/bin`.
  - [x] Script passes `sh -n` and `shellcheck` (when installed) with zero warnings.
  - [x] Test verifies passthrough mode performs zero cgroup/namespace/audit bypass changes.

### ST-CMP.7 — Add renamed-command legacy alias advisory emitter
*(Phase 2.)* Implement a tiny per-task state file tracker so calling a `renamed_alias` shim emits at most one concise `compat.alias_used` `databus` advisory record per `task_id` per alias name. Execute the mapped command seamlessly with preserved exit code.
- **TRD:** `FR-CMP-004`
- **Depends on:** `ST-CMP.2`, `ST-CMP.4`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Calling a renamed alias 3 times in one task emits exactly 1 `compat.alias_used` advisory record.
  - [x] Different `task_id` gets its own advisory once.
  - [x] Advisory carries `old_name`, `replaced_by`, and `kind: "advisory"`.

### ST-CMP.8 — Build `python3-okham` SDK core wrappers (`obj`, `plan`, `ctx`) and `.deb` package
*(Phase 4.)* Implement the `okham` Python 3 package using stdlib-style idioms (`okham.obj.query(sql, params)`, `okham.plan.submit(plan_dict)`, `okham.ctx.search(query)`) talking directly over UDS NDJSON RPC, and package `python3-okham` as a `.deb` via the `ST-CORE.12` scaffold. Keep zero heavy non-stdlib runtime dependencies.
- **TRD:** `FR-CMP-005`, `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.12`, `ST-OBJ.15`, `ST-PLN.14`, `ST-CTX.10`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Idiomatic ≤ 15-line Python sample matching `DESIGN.md` §3.7.2 runs query, plan submit, and context search against mock/live UDS sockets.
  - [x] Parameterized SQL arguments serialize safely without string interpolation.
  - [x] RPC errors raise typed Python exceptions carrying `code`, `retryable`, and `hint`.
  - [x] `python3-okham` `.deb` installs/upgrades/purges cleanly on stock Debian stable without modifying `/bin` or `/usr/bin`.

### ST-CMP.9 — Extend `python3-okham` with `okham.caps.taint` helper
*(Phase 5 integration.)* Add `okham.caps.taint` (`get`, `tag`, `check_sink`, `escalate`) to the `python3-okham` package talking to `/run/okham/caps.sock`. Return normalized canonical taint objects matching `caps.taint.v1`.
- **TRD:** `FR-CMP-005`
- **Depends on:** `ST-CMP.8`, `ST-CAP.12`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Unit tests against mock `caps.sock` cover `get`, `tag`, `check_sink`, and `escalate`.
  - [x] Attempting unauthorized grant approval via SDK is rejected cleanly with `CAP_UNAUTHORIZED_GRANT_ATTEMPT`.
  - [x] Matches `DESIGN.md` §3.6.2 semantics.

### ST-CMP.10 — Add 20-script POSIX pipeline and exit-code equivalence suite
Write an integration test suite executing 20 representative classic `ps`/`ls`/`grep`/`awk`/`sed` shell pipelines and exit-code checks with and without `/usr/local/okham/bin` on `PATH`. Assert identical stdout/stderr semantics and exit codes (`0`, `1`, `2`, `124`, `126`, `127`, `137`).
- **TRD:** `FR-CMP-003`, `NFR-CMP-002`
- **Depends on:** `ST-CMP.5`
- **Effort:** S
- **Acceptance criteria:**
  - [x] All 20 classic POSIX pipeline tests produce identical output under agent shell vs stock Debian `/usr/bin`.
  - [x] Exit-code contract suite passes 20/20 comparisons.
  - [x] Test runs cleanly as non-root.

### ST-CMP.11 — Package `okham-compat` `.deb`
Create Debian packaging for `okham-compat` installing `/usr/local/okham/bin/*`, `/etc/okham/compat/registry.json`, `/etc/profile.d/okham-compat.sh`, and `compat` CLI. Verify `dpkg --verify` clean and safe `apt-get upgrade` behavior.
- **TRD:** `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.12`, `ST-CMP.3`, `ST-CMP.5`, `ST-CMP.6`, `ST-CMP.10`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `compat check` exits `0` immediately after `.deb` installation.
  - [x] `dpkg --verify` reports zero modified coreutils binaries.
  - [x] `apt-get purge` removes shims, registry, and profile script cleanly.

---

## 5. L3 — Interaction Plane (`PLN`)

### ST-PLN.1 — Define `planbus.plan.v1` schema and minimal-spec parser
Define Rust structs and JSON Schema for `planbus.plan.v1` accepting the exact minimal sketch from `SPEC.md` §8 (`plan_id`, `steps[{cmd, budget, checks}]`, `notify`, `speculative`) plus all optional extended fields (`step_id`, `mode`, `dry_run_first`, `argv`, `cwd`, `depends_on`, `check_timeout_s`, `rollback_on_fail`, `impact_class`, `cpu_quota_pct`, `pids`, `tokens`, typed checks). Fill safe defaults when optional fields are omitted.
- **TRD:** `FR-PLN-001`, `FR-CORE-002`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-DAT.4`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Exact JSON example from `SPEC.md` §8 parses and validates with zero required extra fields.
  - [x] Full extended plan from `DESIGN.md` §3.3.3 parses cleanly.
  - [x] Missing `steps`, negative budgets, or unknown `impact_class` fail with structured validation error.

### ST-PLN.2 — Implement step dependency DAG compiler and cycle detector
Compile step arrays into an execution order supporting sequential array default when `depends_on` is empty and topological DAG ordering when `depends_on` is supplied. Reject missing dependency IDs, self-edges, and cycles with `PLAN_INVALID_DAG`.
- **TRD:** `FR-PLN-002`
- **Depends on:** `ST-PLN.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Sequential plan compiles in declared array order.
  - [x] Diamond DAG produces valid topological layers identifying parallelizable ready steps.
  - [x] Cycle and dangling-reference fixtures return `PLAN_INVALID_DAG`.

### ST-PLN.3 — Implement submit-time success-check linter
Inspect step `checks` at submit time to detect vacuous checks: empty list, `true`, `:`, `/bin/true`, constant `echo ...`, and bare exit-0 no-ops. Emit structured lint warnings in `plan.submit` and reject `system_*` impact-class steps lacking ≥ 1 non-vacuous check when strict policy is enabled.
- **TRD:** `FR-PLN-005`, `NFR-REL-004`
- **Depends on:** `ST-PLN.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Lint unit suite catches 100% of trivial fixtures (`true`, `:`, empty, constant `echo ok`, whitespace).
  - [x] Real checks (`systemctl is-active nginx`, typed `objstore_sql`/`http`/`json_assert`) pass lint cleanly.
  - [x] Strict policy rejects `impact_class: "system_package"` with `checks: ["true"]`.

### ST-PLN.4 — Build plan and step SQLite WAL state store
Persist plans, step states, check results, snapshot refs, and transition timestamps in `/var/lib/okham/planbus/state.db` (SQLite WAL). Enforce the valid transition table from `DESIGN.md` §3.3.3 (`SUBMITTED` → `VALIDATING` → `DRY_RUNNING` → `AWAITING_CONFIRM` → `RUNNING` → `CHECKING` → `STEP_DONE`/`ROLLING_BACK` → terminal states plus `WAITING_GRANT`).
- **TRD:** `FR-PLN-008`
- **Depends on:** `ST-PLN.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Invalid state transitions (e.g., `SUCCEEDED → RUNNING`) return a typed error.
  - [x] Restarting store handle over same WAL file recovers all in-flight plans and step refs intact.
  - [x] Schema supports querying all `RUNNING`/`CHECKING`/`WAITING_GRANT` steps for boot reconciliation.

### ST-PLN.5 — Implement interim Phase 2 `overlayfs` `CloneBackend`
Implement the `CloneBackend` trait using disposable ephemeral `overlayfs`/tmpfs upperdirs flagged `degraded: true` so Phase 2 speculative clones and dry-run previews ship before Phase 3 `rollbackd`. Guarantee complete unmount and temp dir cleanup on `destroy`.
- **TRD:** `FR-CORE-004`, `FR-PLN-007`
- **Depends on:** `ST-CORE.9`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Mutations inside a preview clone never modify the underlying lowerdir.
  - [x] `diff` reports added/modified/deleted upperdir paths accurately.
  - [x] `destroy` unmounts cleanly and removes upper/work dirs leaving zero leaks; reports `degraded: true`.

### ST-PLN.6 — Implement interim Phase 2 `systemd`/`cgroups v2` `BudgetEnforcer`
Implement `BudgetEnforcer` translating `time_s`, `mem_mb`, `cpu_quota_pct`, and `pids` into `systemd` transient unit properties (`RuntimeMaxSec`, `MemoryMax`, `MemorySwapMax=0`, `CPUQuota`, `TasksMax`). Detect OOM/runtime kills and emit `budget.exhausted` events; keep token/USD fields accepted and tracked as `0` until Phase 5 `capsd` upgrades the enforcer.
- **TRD:** `FR-CORE-004`, `FR-PLN-004`, `NFR-REL-002`
- **Depends on:** `ST-CORE.9`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Generated unit properties match exact budget numbers (`MemoryMax = mem_mb * 1024^2`, `CPUQuota = cpu_quota_pct%`).
  - [x] Unit hitting `RuntimeMaxSec` or `MemoryMax` maps to `budget.exhausted`, never warn-only.
  - [x] Swap is disabled (`MemorySwapMax=0`) to enforce hard memory ceilings.

### ST-PLN.7 — Build `systemd` transient unit step runner
Execute plan steps via `org.freedesktop.systemd1.Manager.StartTransientUnit` (behind a mockable trait) under `okham.slice/okham-t<ULID>.slice/plan-<id>-step-<idx>.scope`. Attach `BudgetEnforcer` properties, wrap execution with `databus` structured capture, and monitor unit completion via D-Bus properties/signals instead of busy-wait polling.
- **TRD:** `FR-PLN-003`, `FR-PLN-004`
- **Depends on:** `ST-PLN.6`, `ST-DAT.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Multi-step mock/live plan runs autonomously step 1 → step 2 without agent polling.
  - [x] Exceeding `time_s` or `mem_mb` terminates the unit cgroup and returns `budget.exhausted`.
  - [x] Step `databus` summary and handle URI are captured onto the step record.

### ST-PLN.8 — Implement `dpkg`/`apt` lock-queue coordinator
Add an internal async mutex queue serializing steps declaring `package_mutation` (or matching `apt`/`apt-get`/`dpkg` commands) across concurrent plans. Return `PLAN_RESOURCE_BUSY` if lock wait exceeds configured timeout.
- **TRD:** `FR-PLN-003`
- **Depends on:** `ST-PLN.7`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Two concurrent simulated `apt-get` plans execute strictly sequentially with zero overlap.
  - [x] Non-package steps continue running concurrently without waiting on the `dpkg` queue.
  - [x] Timeout waiting for lock returns `PLAN_RESOURCE_BUSY`.

### ST-PLN.9 — Build typed success-check harness with dedicated timeout
Evaluate post-step checks for shell shorthand strings plus typed `objstore_sql`, `systemd_active`, `http`, `json_assert`, and `file_exists_hash` objects. Run each check under its own transient unit bounded by `check_timeout_s` (default `15 s`), emitting `step.check.passed` or `step.check.failed` and invoking rollback policy on failure.
- **TRD:** `FR-PLN-005`, `NFR-REL-004`
- **Depends on:** `ST-PLN.7`, `ST-OBJ.16`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Unit tests cover all 6 check types (pass and fail cases).
  - [x] Hung check (`sleep 60` with `check_timeout_s: 2`) is killed at timeout and classified as failed.
  - [x] Failing check triggers rollback hook when `rollback_on_fail: true`.

### ST-PLN.10 — Implement dry-run simulation orchestrator
Implement `plan.dry_run` and `dry_run_first` handling: invoke native `--dry-run`/`-s` adapters where configured or execute steps inside a disposable `CloneBackend` clone, collect structured diffs + check-lint warnings + estimated cost, destroy the clone, and emit `plan.dry_run.ready`. Never mutate the live host during dry-run.
- **TRD:** `FR-PLN-002`
- **Depends on:** `ST-PLN.2`, `ST-PLN.3`, `ST-PLN.5`
- **Effort:** M
- **Acceptance criteria:**
  - [x] `plan.dry_run` leaves checksums of target host paths unchanged.
  - [x] Response includes `step_diffs[]`, `check_lint[]`, and `est_cost`.
  - [x] `dry_run_first: true` pauses in `AWAITING_CONFIRM` before live commit when confirmation policy is active.

### ST-PLN.11 — Build push event bus and durable `since_seq` replay stream
Implement `planbus.event.v1` emission backed by a bounded in-memory ring buffer plus SQLite WAL event table, supporting all 18 event types in `DESIGN.md` §3.3.3. Stream filtered events (`notify: [...]`) over long-lived `plan.events.subscribe` UDS streams with `since_seq` replay, `EVENTS_GAP` marker when purged, and optional local callback/`sd_notify` delivery.
- **TRD:** `FR-PLN-006`, `NFR-PERF-003`
- **Depends on:** `ST-PLN.4`, `ST-CORE.5`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Subscribed client receives only event types matching its `notify` filter without issuing `plan.get` polls.
  - [x] Reconnecting client with `since_seq` receives every missed event in monotonic order (or explicit `EVENTS_GAP`).
  - [x] Ring overflow falls back seamlessly to durable SQLite event table.

### ST-PLN.12 — Implement speculative pre-execution scheduler and circuit breaker
Implement `plan.speculate` and `speculative: true` orchestration: filter candidates by `speculative_min_confidence` (default `0.75`), reserve at most `speculative_budget_fraction` (default `0.20`) of remaining plan budget, execute in egress-isolated `CloneBackend` clones, and support `promote`/`discard`. Maintain a rolling 10-attempt hit-rate circuit breaker pausing speculation when hit rate drops below `20%`.
- **TRD:** `FR-PLN-007`, `NFR-RES-002`
- **Depends on:** `ST-PLN.5`, `ST-PLN.6`, `ST-PLN.11`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Candidate with `confidence: 0.40` is skipped; `0.82` runs in an isolated clone emitting `speculative.ready`.
  - [x] Hit promotes clone without re-running step; miss destroys clone immediately and records `speculative.miss`.
  - [~] 10 consecutive misses trip the circuit breaker and cap total speculative spend ≤ 20% of parent budget. *(the budget is time: there is none for tokens or money)*

### ST-PLN.13 — Implement cancel, `WAITING_GRANT` pause/resume, and crash reconciler
Implement `plan.cancel [--rollback]` (stops running cgroup tree, destroys speculative clones, optionally triggers rollback), `WAITING_GRANT` pause/`plan.resume_after_grant`, and startup reconciliation. On daemon restart, reconcile `RUNNING`/`CHECKING` WAL entries against live `systemd` unit states without double-executing completed non-idempotent steps.
- **TRD:** `FR-PLN-008`, `NFR-REL-001`
- **Depends on:** `ST-PLN.4`, `ST-PLN.7`, `ST-PLN.11`
- **Effort:** M
- **Acceptance criteria:**
  - [x] `plan.cancel` terminates active step unit tree and reaps all speculative clones cleanly.
  - [x] Step paused in `WAITING_GRANT` resumes only on matching `grant_id` and cancels on denial/expiry.
  - [x] Simulated crash mid-step reconciles against mock/live systemd unit state on restart with zero double execution.

### ST-PLN.14 — Assemble `planbusd` RPC daemon and provenance hook
Bind `/run/okham/planbus.sock` with `SO_PEERCRED` auth, routing `plan.submit`, `dry_run`, `get`, `cancel`, `events.subscribe`, `speculate`, `clone.promote|discard`, `resume_after_grant`, and `health`. Inject `CloneBackend`, `BudgetEnforcer`, and `AuditSink` via trait objects and notify `objstored.provenance.record` after mutating steps.
- **TRD:** `FR-PLN-001`, `FR-CORE-001`, `FR-CORE-004`, `FR-OBJ-003`, `NFR-OBS-001`
- **Depends on:** `ST-CORE.6`, `ST-CORE.7`, `ST-CORE.10`, `ST-PLN.8`, `ST-PLN.9`, `ST-PLN.10`, `ST-PLN.12`, `ST-PLN.13`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Exact `SPEC.md` §8 `p-123` plan submits and runs end-to-end with zero extra fields.
  - [x] Provenance edge recorded for completed step linking `plan_id`, `step_id`, and `cmd`.
  - [~] Swapping mock/production `CloneBackend`/`BudgetEnforcer`/`AuditSink` requires zero RPC changes. *(no `BudgetEnforcer` is used: limits are properties of the unit)*

### ST-PLN.15 — Implement `plan` CLI client
Create `plan` CLI covering `submit [--execute|--dry-run] [--watch]`, `dry-run`, `status`, `cancel [--rollback]`, `events [--plan] [--filter] [--since-seq]`, and `clone list|promote|discard`. Emit L2-compliant JSONL frames and errors verbatim.
- **TRD:** `FR-PLN-001`, `FR-PLN-002`, `FR-PLN-006`, `FR-DAT-001`
- **Depends on:** `ST-PLN.14`, `ST-DAT.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `plan submit plan.json --watch` prints push events live without polling `plan.get`.
  - [x] `plan dry-run` outputs structured diff report and check lint warnings.
  - [x] Subcommand outputs pass `databus validate`.

### ST-PLN.16 — Add Phase 2 latency, round-trip, chaos, and breaker benchmarks
Add automated verification tests for push event latency (median ≤ 50 ms, p99 ≤ 200 ms across 1,000 events) and a 5-step workflow round-trip count (≤ 2 agent↔OS round trips). Include `SIGKILL` daemon recovery (≤ 5 s, zero double-exec) and a 0%-hit speculative circuit breaker check (≤ 20% waste).
- **TRD:** `NFR-PERF-003`, `NFR-CTX-002`, `NFR-REL-001`, `NFR-RES-002`
- **Depends on:** `ST-PLN.15`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Event latency benchmark asserts median ≤ 50 ms and p99 ≤ 200 ms.
  - [x] 5-step provisioning test counts ≤ 2 round trips vs baseline ≥ 10.
  - [x] `SIGKILL` chaos test and 0%-hit speculative workload both pass cleanly.

### ST-PLN.17 — Package `okham-planbus` `.deb` and `okham.slice` drop-in
Create Debian packaging installing `planbusd`, `plan`, `okham.slice`, daemon unit, `okham-plan` user, D-Bus policy for `okham.slice` transient units, and default config. Verify clean install, upgrade, and purge.
- **TRD:** `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.12`, `ST-PLN.15`, `ST-PLN.16`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Package installs cleanly, starts `planbusd`, and passes `okhamctl doctor --only=planbus`.
  - [~] D-Bus policy restricts `StartTransientUnit` delegation to `okham.slice`. *(no policy, because nobody gets a right that needs one, ADR-25)*
  - [x] `apt-get purge` leaves zero orphaned units or slices.

---

## 6. L4 — Reliability Plane (`RLB`)

### ST-RLB.1 — Define `StorageDriver` trait and snapshot/GC policy schemas
Define `rollback.snapshot.v1` and `rollback.gc_policy.v1` structs/JSON Schemas plus the unified `StorageDriver` trait (`snapshot_create`, `snapshot_restore`, `snapshot_diff`, `clone_create`, `clone_promote`, `clone_destroy`, `usage`, `is_degraded`). Keep driver operations independent of `btrfs` or `zfs` CLI flags.
- **TRD:** `FR-RLB-001`, `FR-CORE-002`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-DAT.4`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Schemas match `DESIGN.md` §3.4.3 and validate sample payloads cleanly.
  - [x] `StorageDriver` trait supports both `degraded: false` (CoW) and `degraded: true` (overlayfs) modes.
  - [x] Unit tests verify default GC policy values (`keep_last_n_per_task: 20`, `high: 85%`, `low: 70%`).

### ST-RLB.2 — Implement scope config and audit/rollback exclusion guard
Define mutable OS snapshot scopes (`/etc`, `/usr`, `/opt`, `/srv`, `/var/lib`, `/home/agent`) and enforce hard-coded exclusions for `/run`, `/tmp`, `/var/log/okham/audit`, and `/var/lib/okham/rollback`. Reject any config or restore request attempting to include or overwrite excluded paths.
- **TRD:** `FR-RLB-003`, `NFR-SEC-005`
- **Depends on:** `ST-RLB.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Validator rejects scope configs overlapping `/var/log/okham/audit` or `/var/lib/okham/rollback`.
  - [x] Startup check warns/refuses non-degraded mode if `/var/log/okham/audit` shares a mutable snapshotted subvolume/dataset.
  - [x] Restoring a snapshot never touches excluded mount paths.

### ST-RLB.3 — Implement `btrfs` `StorageDriver`
Implement `StorageDriver` over `btrfs-progs` (`@okham/live`, `@okham/snaps/<id>`, `@okham/clones/<id>`) using `btrfs subvolume snapshot -r`, writable clone snapshots, `btrfs subvolume delete`, and qgroup/filesystem usage stats. Gate CLI invocation behind a thin runner interface for unit testing plus loopback-image integration tests.
- **TRD:** `FR-RLB-001`
- **Depends on:** `ST-RLB.1`, `ST-RLB.2`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Command-builder unit tests verify exact `btrfs` invocations with safe arg quoting (no shell interpolation).
  - [x] Loopback `btrfs` image test passes create, read-only check, writable clone, delete, and usage reporting.
  - [x] Reports `backend: "btrfs"`, `degraded: false`.

### ST-RLB.4 — Implement `zfs` `StorageDriver`
Implement `StorageDriver` over `zfsutils-linux` using `zfs snapshot <pool>/<ds>@<id>`, `zfs clone`, `zfs rollback -r`, `zfs promote`, `zfs diff`, and pool/dataset usage stats. Gate CLI execution behind the same runner interface for unit and loopback-pool tests.
- **TRD:** `FR-RLB-001`
- **Depends on:** `ST-RLB.1`, `ST-RLB.2`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Command-builder unit tests verify exact `zfs` invocations with zero shell interpolation.
  - [x] Loopback `zpool` test passes snapshot, clone, promote, rollback, diff, and destroy.
  - [x] Reports `backend: "zfs"`, `degraded: false`.

### ST-RLB.5 — Implement `overlayfs` degraded `StorageDriver` adapter
Wrap the Phase 2 ephemeral `overlayfs` backend behind `StorageDriver` explicitly reporting `backend: "overlayfs"` and `degraded: true`. Support disposable dry-run/speculation clones on ext4 CI hosts while refusing claims of crash-safe root rollback.
- **TRD:** `FR-RLB-001`
- **Depends on:** `ST-RLB.1`, `ST-PLN.5`
- **Effort:** S
- **Acceptance criteria:**
  - [~] `is_degraded()` returns `true` and every snapshot record stamps `degraded: true`. *(there are no snapshots on ext4 that could have a record)*
  - [x] Clone create/diff/destroy pass on plain ext4/tmpfs temp dirs.
  - [x] Full-system root rollback request rejects explicitly unless preview mode is specified.

### ST-RLB.6 — Build snapshot stack SQLite WAL store and crash-recovery journal
Persist `rollback.snapshot.v1` metadata, parent chains, `check_outcome` (`pending|passed|failed|discarded|promoted`), `pinned`, byte counts, and `expires_at` in `/var/lib/okham/rollback/meta.db`. Maintain a durable transition journal (`PREPARING`, `PROMOTING`, `SWAPPING`, `COMMITTED`) for power-loss recovery.
- **TRD:** `FR-RLB-003`, `NFR-REL-003`
- **Depends on:** `ST-RLB.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Nested pre-step snapshots preserve accurate `parent_id` links and check-outcome TTL updates.
  - [x] Re-opening `meta.db` after simulated crash exposes incomplete `PREPARING`/`PROMOTING`/`SWAPPING` entries.
  - [x] Supports pinning/unpinning and querying by `task_id` or `plan_id`.

### ST-RLB.7 — Implement structured diff engine and `objstore` handle spill
Compute structured diffs between two snapshots or snapshot-vs-live covering added/modified/deleted files, changed `dpkg` packages, changed `systemd` units, and changed sockets. Return a concise inline summary plus spill full diffs exceeding `max_inline_entries`/size to an `objstore://q/...` handle retained per GC policy.
- **TRD:** `FR-RLB-002`, `NFR-REL-004`
- **Depends on:** `ST-RLB.1`, `ST-OBJ.10`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Diff detects added, modified, and deleted fixture files accurately.
  - [x] Diff with > 1,000 entries spills full payload to `objstore://q/...` and keeps inline summary compact.
  - [x] Uses native `zfs diff` fast path when available and tree walk fallback otherwise.

### ST-RLB.8 — Implement automatic rollback executor and boot-time journal reconciler
On step failure, budget kill, or failed check (`rollback_on_fail: true`), stop units inside the affected slice (`SIGTERM` → `SIGKILL` grace), restore the pre-step snapshot, and verify post-restore checksums. On `EBUSY` for kernel-locked root subvolumes, stage an atomic next-boot swap (`reboot_required: true`); on daemon boot, reconcile incomplete `PREPARING`/`PROMOTING`/`SWAPPING` journal entries cleanly.
- **TRD:** `FR-RLB-004`, `NFR-REL-003`
- **Depends on:** `ST-RLB.2`, `ST-RLB.6`, `ST-RLB.7`
- **Effort:** L
- **Acceptance criteria:**
  - [x] Failing post-step check restores modified `/etc`/`/srv` fixture files to exact pre-step checksums while preserving audit dir files created after the snapshot.
  - [x] Simulated `EBUSY` stages next-boot pointer and returns `reboot_required: true` without corrupting live FS.
  - [x] Boot reconciler resolves mid-journal entries to either clean pre-promote or clean promoted state, never half-applied.

### ST-RLB.9 — Add Nix generation and `dpkg` manifest digest sync hook
Record `dpkg_digest_sha256` (and optional `/nix/var/nix/profiles/system-*` generation number when `/nix` exists) on every snapshot. Restore both filesystem snapshot and paired Nix generation symlink inside one transaction, marking `ROLLBACK_ERROR` and halting the plan if either half mismatches.
- **TRD:** `FR-RLB-005`
- **Depends on:** `ST-RLB.6`, `ST-RLB.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Simulated Nix generation switch + file edit restores both prior symlink and file state atomically.
  - [x] Forced digest mismatch sets `ROLLBACK_ERROR` instead of claiming success.
  - [x] Hosts without `/nix` skip Nix steps cleanly with `nix_generation: null`.

### ST-RLB.10 — Build isolated clone namespace manager
Create disposable writable CoW clones isolated with `systemd-nspawn` or Linux namespaces (`mount`, `PID`, `IPC`, `UTS`, `net` with loopback-only egress block by default). Implement `clone.create`, `clone.exec` (capturing `databus` summary + diff handle), and `clone.destroy` reaping namespaces and CoW blocks cleanly.
- **TRD:** `FR-RLB-006`
- **Depends on:** `ST-RLB.1`, `ST-RLB.7`, `ST-DAT.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Default clone (`net=none`) cannot reach external IPs or mutate live host mount paths.
  - [x] `clone.exec` returns `exit_code`, `databus_summary`, and `diff_handle`.
  - [x] `clone.destroy` tears down mount/PID namespaces and deletes CoW backing storage with zero leaked mounts.

### ST-RLB.11 — Build dry-run simulation coordinator
Preview mutating actions by invoking native dry-run flags (`apt-get -s`, `dpkg --dry-run`, `systemctl --dry-run`) first when supported, falling back to disposable CoW clone execution + `snapshot.diff` + clone destroy otherwise. Assert zero mutations on live scopes.
- **TRD:** `FR-RLB-002`
- **Depends on:** `ST-RLB.7`, `ST-RLB.10`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Package install dry-run returns added/upgraded package preview without modifying `/var/lib/dpkg/status`.
  - [x] Config edit dry-run executes in a clone, returns structured diff handle, destroys clone, and leaves live checksums unchanged.
  - [x] Failures inside dry-run still clean up the clone unconditionally.

### ST-RLB.12 — Implement N-way clone racing and atomic winner promotion
Support creating `N` parallel clones from a base snapshot, executing candidate approaches concurrently, taking `pre_promote_safety_snap`, atomically promoting the winning clone, and destroying all losing clones within `60 s` to reclaim CoW space. Protect promotion state with the `PROMOTING` journal entry.
- **TRD:** `FR-RLB-006`, `NFR-STOR-001`
- **Depends on:** `ST-RLB.6`, `ST-RLB.8`, `ST-RLB.10`
- **Effort:** L
- **Acceptance criteria:**
  - [x] 3-way race runs in parallel, promotes the single passing winner, and leaves zero losing clones or units on disk.
  - [x] `pre_promote_safety_snap` is recorded and usable to undo promotion if later invalidated.
  - [x] Losing clones are reaped and space reclaimed within `60 s`.

### ST-RLB.13 — Implement snapshot GC and disk watermark enforcer
Enforce `keep_last_n_per_task`, `passed_ttl_s`, `failed_ttl_s`, `speculative_ttl_s`, `high_watermark_pct` (`85%`), and `low_watermark_pct` (`70%`), exempting pinned and merge-pending snapshots. Reclaim speculative/expired failed snaps first and hard-refuse new mutations above `92%` pool usage with `RLB_POOL_FULL`.
- **TRD:** `FR-RLB-007`, `NFR-STOR-001`
- **Depends on:** `ST-RLB.6`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Crossing `85%` triggers GC down to ≤ `70%` while keeping all pinned and pending-merge snapshots intact.
  - [x] Pool ≥ `92%` with only pinned snapshots returns `RLB_POOL_FULL` without corrupting live FS.
  - [x] `gc.run --dry-run` reports exact candidate deletions and estimated bytes without deleting anything.

### ST-RLB.14 — Implement non-snapshot-atomic side-effect gate
Add handling for steps tagged `non_snapshot_atomic: true` (or declared external mutations such as HTTP POST / email / external DB). Force dry-run/confirmation warning prior to execution and ensure failure events and audit records report `rolled_back: false` with an explicit non-reversible warning.
- **TRD:** `FR-RLB-008`
- **Depends on:** `ST-PLN.9`, `ST-PLN.14`, `ST-CORE.10`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Failing step marked `non_snapshot_atomic: true` emits `rolled_back: false` and explicit irreversible warning.
  - [x] `planbusd` never reports rollback succeeded for a `non_snapshot_atomic` step.
  - [x] Audit record carries the non-reversible flag and warning prose.

### ST-RLB.15 — Assemble `rollbackd` daemon and swap Phase 2 `CloneBackend`
Bind `/run/okham/rollback.sock` exposing `snapshot.*`, `clone.*`, `gc.*`, and `health` RPCs with `SO_PEERCRED` auth. Add a `RollbackCloneBackend` client adapter implementing `okham-core::CloneBackend` so `planbusd` switches from Phase 2's interim `overlayfs` backend to `rollbackd` with zero RPC schema changes.
- **TRD:** `FR-RLB-001`, `FR-CORE-004`, `FR-CORE-001`, `NFR-OBS-001`
- **Depends on:** `ST-CORE.6`, `ST-CORE.7`, `ST-RLB.3`, `ST-RLB.4`, `ST-RLB.5`, `ST-RLB.9`, `ST-RLB.11`, `ST-RLB.12`, `ST-RLB.13`, `ST-RLB.14`, `ST-PLN.14`
- **Effort:** M
- **Acceptance criteria:**
  - [x] `planbusd` executes the existing Phase 2 plan test suite unmodified against `RollbackCloneBackend`.
  - [~] Daemon starts cleanly on `btrfs`, `zfs`, or explicitly flagged `overlayfs` degraded mode. *(on ext4 the package leaves `rollbackd` out, and `planbusd` makes its own copies, ADR-69)*
  - [x] `health` reports backend name, `degraded` flag, pool free %, and active clone count.

### ST-RLB.16 — Implement `rb` CLI client
Create the `rb` CLI covering `status`, `snap list|create|diff|restore|pin|unpin`, `clone create|diff|promote|destroy`, and `gc run|policy show|set`. Emit L2-compliant JSONL output and errors verbatim.
- **TRD:** `FR-RLB-001`, `FR-RLB-003`, `FR-RLB-006`, `FR-RLB-007`, `FR-DAT-001`
- **Depends on:** `ST-RLB.15`, `ST-DAT.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] All subcommands round-trip cleanly against `rollbackd` and pass `databus validate`.
  - [x] `rb gc run --dry-run` prints candidates without modifying snapshots.
  - [x] `rb snap restore` warns clearly when `reboot_required: true`.

### ST-RLB.17 — Build dual-backend (`btrfs` + `zfs`) conformance and latency suite
Write a shared integration suite executing create, diff, restore, clone, N-way race, promote, destroy, and GC checks identically against loopback `btrfs` and `zfs` test pools. Measure p95 timings against `NFR-PERF-004` (snapshot ≤ `250 ms`, clone spin-up ≤ `1 s`, scoped restore ≤ `2 s`).
- **TRD:** `NFR-CMP-003`, `NFR-PERF-004`
- **Depends on:** `ST-RLB.16`
- **Effort:** M
- **Acceptance criteria:**
  - [x] 100% of `rollback` Must-FR tests pass on both `btrfs` and `zfs` pools.
  - [x] Benchmark reports p50/p95 across 200 snapshot/restore/clone cycles on each backend.
  - [x] Skips cleanly with explicit message only when loopback tools/privileges are absent in unprivileged dev shells.

### ST-RLB.18 — Add power-loss journal fault-injection and 1,000-step GC soak tests
Fault-inject daemon/process kill at `PREPARING`, `PROMOTING`, and `SWAPPING` journal checkpoints and assert consistent post-restart state. Run a 1,000-step snapshot/clone churn soak test asserting pool usage stays below `85%`, reclaims to ≤ `70%`, and never hits `ENOSPC`.
- **TRD:** `NFR-REL-003`, `NFR-STOR-001`
- **Depends on:** `ST-RLB.15`
- **Effort:** M
- **Acceptance criteria:**
  - [x] All 3 injected checkpoint kills recover to exact pre-promote or promoted state on restart.
  - [x] 1,000-step soak stays bounded under `85%` watermark with discarded clones reaped ≤ `60 s`.
  - [x] Zero pinned snapshots are lost during soak eviction.

### ST-RLB.19 — Package `okham-rollback-btrfs` and `okham-rollback-zfs` `.deb`s
Create mutually exclusive Debian packages (`Conflicts`/`Provides: okham-rollback-backend`) bundling `rollbackd`, `rb`, systemd unit, GC timer, and excluded subvolume setup templates. Wire backend-specific dependencies (`btrfs-progs` vs `zfsutils-linux`) cleanly without modifying base Debian files.
- **TRD:** `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.12`, `ST-RLB.16`, `ST-RLB.17`, `ST-RLB.18`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Packages declare mutual exclusion cleanly with zero file conflicts against base Debian.
  - [x] Clean install/purge cycle leaves zero orphaned timers or units.
  - [x] Documentation template creates excluded `/var/log/okham/audit` and `/var/lib/okham/rollback` subvolumes/datasets.

---

## 7. L5 — Memory Plane (`CTX`)

### ST-CTX.1 — Define `ctxmgr` schemas and 4-tier lifecycle model
Define `ctxmgr.item.v1`, `ctxmgr.bundle.v1`, and `ctxmgr.kv_lease.v1` structs/JSON Schemas plus tier enum (`window`, `notes`, `index`, `raw`). Enforce promotion/demotion helpers ensuring `source_refs[]`, `snapshot_epoch`, and `taint` are preserved across every tier transition.
- **TRD:** `FR-CTX-001`, `FR-CORE-002`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.4`, `ST-DAT.4`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Schemas match `DESIGN.md` §3.5.3 and validate sample payloads cleanly.
  - [x] Lifecycle unit test verifies `raw` → `notes` → `index` → `window` retains intact `source_refs[]` and taint.
  - [x] Invalid tier transitions fail with typed validation error.

### ST-CTX.2 — Build curated Tier 1 notes SQLite WAL store
Persist Tier 1 notes (`fact`, `decision`, `constraint`, `lesson`) in `/var/lib/okham/ctxmgr/ctx.db` (SQLite WAL) with `source_refs[]`, `snapshot_epoch`, `taint`, `valid_until`, `freshness`, and `superseded_by`. Implement `note.put`, `note.get`, and manual `note.invalidate`.
- **TRD:** `FR-CTX-003`, `FR-CTX-001`
- **Depends on:** `ST-CTX.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] `note.put` returns `mem_id`, normalized `taint`, and `fresh_epoch`.
  - [x] Manual `note.invalidate` marks `freshness: "stale"` and excludes note from default reads.
  - [x] Notes past `valid_until` are automatically treated as stale.

### ST-CTX.3 — Implement SQLite FTS5 BM25 index, optional vector hook, and rebuild
Add a Tier 2 SQLite FTS5 BM25 lexical search index over Tier 1–2 items honoring `tiers[]`, `max_taint`, `include_stale`, and `limit` filters. Define an optional vector-sidecar trait (`sqlite-vec` pluggable later) and implement deterministic full index rebuild from Tier 1 WAL + Tier 3 handles on missing/corrupt index detection.
- **TRD:** `FR-CTX-004`
- **Depends on:** `ST-CTX.2`, `ST-OBJ.11`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Lexical search returns BM25-ranked matches honoring `max_taint` and excluding stale entries by default.
  - [x] Deleting the FTS5 index file and running startup rebuild restores 100% search parity.
  - [x] Corrupt index triggers `integrity_check` failure recovery automatically.

### ST-CTX.4 — Implement index disk quota and cold-handle archiver
Monitor `/var/lib/okham/ctxmgr/` disk usage against a configurable quota (default `min(5% of volume, 4 GiB)`). Archive superseded/expired items into compressed Tier 3 `objstore` handles while retaining lightweight searchable tombstones.
- **TRD:** `NFR-STOR-002`, `FR-CTX-004`
- **Depends on:** `ST-CTX.3`, `ST-OBJ.10`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Synthetic note flood exceeding quota archives oldest stale/superseded items to `objstore` handles and reclaims DB pages.
  - [x] Fresh pinned notes survive archival intact.
  - [x] Search tombstones point to valid archive handles.

### ST-CTX.5 — Build tokenizer plugin and token-budgeted `ctx.assemble`
Implement a pluggable token counter (configurable tokenizer hook with conservative char-ratio fallback), hybrid ranker (relevance, recency, task affinity, provenance trust, token efficiency), and greedy value/token knapsack packer. Enforce hard `used_tokens <= budget_tokens` ceiling and spill excluded candidates to `dropped_handle` via `objstore`.
- **TRD:** `FR-CTX-002`, `NFR-CTX-001`
- **Depends on:** `ST-CTX.3`, `ST-OBJ.10`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Fuzz test over oversized note banks under `budget_tokens = 2000` achieves `0%` overruns.
  - [x] Response reports exact `dropped_count` and retrievable `dropped_handle`.
  - [x] Prefers `trusted_system` verified facts over equal-relevance unverified notes.

### ST-CTX.6 — Implement taint-preserving `ctx.compact` compactor
Compress selected older Tier 0/1/2 items into a new Tier 1 summary note linked to a lossless Tier 3 raw `objstore` handle containing all original items. Compute output taint strictly as the lattice join of all input items (no taint laundering via summarization).
- **TRD:** `FR-CTX-005`, `NFR-SEC-002`
- **Depends on:** `ST-CTX.2`, `ST-OBJ.10`, `ST-CORE.4`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Compacting 1 `trusted_system` note + 1 `external` note produces a summary with `taint.level >= external`.
  - [x] Stored `raw_handle` restores all original uncompacted records verbatim.
  - [x] Reports accurate `saved_tokens` and supersedes compacted input IDs.

### ST-CTX.7 — Build automatic mutation and rollback invalidation subscriber
Implement `ctx.invalidate_events` and a background subscriber polling `objstore.changes.since` and listening for `rollbackd` restore/promote events. Automatically mark notes backed by modified `path_prefixes`, changed packages, or snapshot epochs newer than the restored `snap_epoch` as `stale`.
- **TRD:** `FR-CTX-006`, `FR-OBJ-008`, `FR-RLB-004`
- **Depends on:** `ST-CTX.2`, `ST-OBJ.17`, `ST-RLB.15`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Modifying a watched config path marks notes referencing that URI `stale` on next sync cycle.
  - [x] Rolling back from `snap-2` to `snap-1` automatically invalidates notes stamped with `snap-2`, excluding them from the next `ctx.assemble`.
  - [x] Returns accurate `invalidated_count`.

### ST-CTX.8 — Ask any model engine to keep the beginning of a prompt
*(Reworded on 2026-12-28, see ADR-87: a pin by hash is something that no common engine offers.)* Define one interface (`Engine`) that asks each engine what it can do, with adapters for llama.cpp server, vLLM, SGLang and any server with the API of OpenAI (Strata among them), as their documentation describes them. `ctx.kv.pin|find|touch|unpin|status` say truthfully what was done. Without an engine the answer is `backend: "none"`.
- **TRD:** `FR-CTX-007`, `FR-CTX-008`
- **Depends on:** `ST-CTX.1`
- **Effort:** M
- **Acceptance criteria:**
  - [~] Each lease says `held`, `likely` or `not_possible`, and that is what the engine did. What an engine does not say itself is tried out. *(vLLM and SGLang only as stand-ins)*
  - [x] Without an engine, or with one that does not answer, `ctx kv` ends with exit `0` and never aborts a plan.
  - [x] `ctx.kv.find` names the longest lease that a prompt begins with, and what to add to the request, also after others have used the slot.
  - [x] `hit_count`, `ttl_s`, `tokens` and `last_used_at` are right across `pin`/`touch`/`unpin`; tokens that were and were not read again, and the time for it, are counted.
  - [x] Users cannot find each other's leases, and where the engine can keep their prompts apart, it is asked to.
  - [x] All lease IDs use `kvl-` prefix.

### ST-CTX.9 — Make room before a model engine gets full
*(Reworded on 2026-12-28, see ADR-87: an engine takes the memory of the card when it starts, so what counts is how full the engine itself is.)* Ask the engine how full it is, in tokens. Leases take at most `40%` of what it can keep, and go (`expired → lowest priority → LRU`) within `2 s` when `85%` is in use. New pins fail softly with `denied_pressure`.
- **TRD:** `FR-CTX-007`, `FR-CTX-008`, `NFR-RES-001`
- **Depends on:** `ST-CTX.8`, `ST-CORE.10`
- **Effort:** M
- **Acceptance criteria:**
  - [~] When `85%` is in use, lowest-priority/LRU leases go within `2 s` before a new pin fails. *(with a stand-in for the engine)*
  - [x] The leases never take more than `40%`; denied pins return `state: "denied_pressure"` without a fatal error. For an engine that does not say how full it is, `ctx kv status` shows no limit.
  - [x] Emits `ctx.kv.evicted` to `AuditSink` on every eviction, with whether the engine freed the room.

### ST-CTX.10 — Assemble `ctxmgrd` daemon RPC server
Bind `/run/okham/ctxmgr.sock` with `SO_PEERCRED` auth exposing `ctx.assemble`, `note.put|get|invalidate`, `search`, `compact`, `invalidate_events`, `kv.pin|find|touch|unpin|status`, and `health`. Launch the background invalidation loop cleanly alongside graceful shutdown.
- **TRD:** `FR-CTX-001`, `FR-CORE-001`, `NFR-OBS-001`
- **Depends on:** `ST-CORE.6`, `ST-CORE.7`, `ST-CTX.4`, `ST-CTX.5`, `ST-CTX.6`, `ST-CTX.7`, `ST-CTX.9`
- **Effort:** M
- **Acceptance criteria:**
  - [x] All `ctx.*` RPC methods round-trip cleanly over UDS matching `DESIGN.md` §3.5.2.
  - [x] Daemon starts cleanly on hosts with zero GPU devices attached.
  - [x] `health` reports index size, quota usage, stale count, and KV backend (`none` or active).

### ST-CTX.11 — Implement `ctx` CLI client
Create the `ctx` CLI covering `assemble --plan --step --budget-tokens`, `search [--tier] [--limit]`, `note put|invalidate`, `compact --task --target-tokens`, and `kv pin|find|touch|unpin|status`. Emit L2-compliant JSONL output and errors verbatim.
- **TRD:** `FR-CTX-001`, `FR-CTX-002`, `FR-CTX-003`, `FR-CTX-007`, `FR-DAT-001`
- **Depends on:** `ST-CTX.10`, `ST-DAT.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Every subcommand matches `DESIGN.md` §3.5.2 CLI surface and passes `databus validate`.
  - [x] `--exclude-tainted` filters out `level >= external` items cleanly.
  - [x] `ctx kv status` reports `backend: "none"` cleanly without error on CPU-only hosts.

### ST-CTX.12 — Add memory budget, rebuild, rollback-invalidation, and VRAM contention test suite
Add an integration suite verifying the token budget hard cap (0% overruns), FTS5 rebuild parity, rollback epoch invalidation, and archival quota bounds. Also cover CPU-only soft-fail pass and contention eviction on a mock engine (`≤ 2 s`, `≤ 40%` pool cap).
- **TRD:** `NFR-CTX-001`, `NFR-RES-001`, `NFR-STOR-002`
- **Depends on:** `ST-CTX.11`
- **Effort:** M
- **Acceptance criteria:**
  - [x] All 6 scenario suites pass cleanly on CPU-only CI runners.
  - [~] Contention test asserts eviction ordering (`expired → lowest priority → LRU`). *(with a stand-in for the engine, in `st_ctx_9`)*
  - [x] Quota test leaves zero orphan temp files.

### ST-CTX.13 — Package `okham-ctxmgr` `.deb`
Create Debian packaging installing `ctxmgrd`, `ctx`, systemd unit, unprivileged `okham-ctx` user, state dir, and default config (no model engine unless one is named). Verify clean install, upgrade, and purge.
- **TRD:** `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.12`, `ST-CTX.11`, `ST-CTX.12`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `okham-ctxmgr` installs cleanly, starts non-root, and passes `okhamctl doctor --only=ctxmgr`.
  - [x] `dpkg --verify` reports zero modified Debian base binaries.
  - [x] `apt-get purge` removes unit and temp state cleanly.

---

## 8. L6 — Security Plane (`CAP`)

### ST-CAP.1 — Implement `caps.manifest.v1` schema and Ed25519 `cap_token` issuer/verifier
Define `caps.manifest.v1` validation rejecting `allow_ambient_root: true` by default and require explicit expiry/scopes. Issue and verify short-lived Ed25519-signed `cap_token`s bound to `(task_id, cgroup_inode, expiry)`, failing closed on expired, forged, or mismatched-inode tokens.
- **TRD:** `FR-CAP-001`, `NFR-SEC-001`, `NFR-SEC-003`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.3`, `ST-CORE.6`
- **Effort:** M
- **Acceptance criteria:**
  - [~] Manifest requesting `allow_ambient_root: true` is rejected unless explicit privileged override policy allows it. *(always rejected: there is no policy that allows it)*
  - [x] Forged signature, expired token, or mismatched `cgroup_inode` fails validation unconditionally.
  - [x] Default task capability projection grants zero ambient root privileges.

### ST-CAP.2 — Build `cgroups v2` and Linux namespace sandbox builder
Translate `caps.manifest.v1` resource/fs rules into `cgroups v2` control files (`memory.max`, `memory.swap.max=0`, `cpu.max`, `pids.max`, `io.max`), `mount`/`PID`/`IPC`/`UTS`/`net` namespace specs, `NoNewPrivileges=yes`, `ProtectSystem=strict`, and empty `CapabilityBoundingSet=`. Write behind a filesystem trait for safe offline unit tests.
- **TRD:** `FR-CAP-002`, `NFR-SEC-001`
- **Depends on:** `ST-CAP.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Generated cgroup values and systemd directives match manifest exactly.
  - [x] Default spawned task reports `CapEff == 0` in `/proc/<pid>/status` and `NoNewPrivileges: 1`.
  - [x] Write errors during sandbox setup abort task creation fail-closed (`CAP_SANDBOX_INIT_FAILED`).

### ST-CAP.3 — Implement `seccomp-bpf` allowlist compiler (`libseccomp`)
Compile named syscall profiles (starting with `okham-default-v1`) into `seccomp-bpf` filters blocking dangerous syscalls (`mount`, `umount2`, `ptrace`, `kexec_load`, `reboot`, `init_module`). Fail closed returning `CAP_SANDBOX_INIT_FAILED` on any profile parse or filter load error.
- **TRD:** `FR-CAP-002`, `NFR-SEC-003`
- **Depends on:** `ST-CAP.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Sandboxed test child calling `ptrace` or `mount` fails with `EPERM`/`ENOSYS` per filter action.
  - [x] Malformed or unknown `syscall_profile` refuses task start (`CAP_SANDBOX_INIT_FAILED`).
  - [x] Allowed basic POSIX workload (`stat`, `read`, `write`, `execve` allowlisted) succeeds cleanly.

### ST-CAP.4 — Implement dynamic `AppArmor` profile generator and loader
Render per-task AppArmor profiles to `/etc/apparmor.d/okham/task-<id>` strictly from manifest `fs` (`ro`/`rw`), `allow_exec_bins`, and capability rules. Load via `apparmor_parser -r`, unload/delete on task exit, and fail closed with `CAP_SANDBOX_INIT_FAILED` on non-zero parser exit.
- **TRD:** `FR-CAP-002`, `NFR-SEC-003`
- **Depends on:** `ST-CAP.1`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Golden tests verify generated profile restricts paths and `exec` bins strictly to manifest entries.
  - [x] Simulated `apparmor_parser` syntax error refuses task spawn fail-closed.
  - [x] Task revocation unloads profile cleanly and deletes generated file.

### ST-CAP.5 — Implement `nftables` egress allowlist and device isolation
Generate per-task netns `nftables` rules (plus systemd `IPAddressDeny=any` / allowlist equivalents) enforcing `egress_allow` and `egress_deny`. Apply `PrivateDevices=yes` exposing only explicitly allowlisted devices (none by default).
- **TRD:** `FR-CAP-003`
- **Depends on:** `ST-CAP.2`
- **Effort:** M
- **Acceptance criteria:**
  - [~] Rule-generator tests confirm default-deny outbound rules plus exact `host:port` allowlist rules (e.g., `deb.debian.org:443`). *(no `nftables`: a task has no network, and a proxy knows the allowed hosts, ADR-14)*
  - [x] Task with empty `devices: []` sees zero raw block devices under `/dev`.
  - [x] Connection attempt outside allowlist fails cleanly in netns integration test.

### ST-CAP.6 — Build single-writer atomic budget ledger (SQLite WAL)
*(Dropped: spending and token budgets are not wanted. Limits on time, memory and processes are in `ST-CAP.2` and `ST-PLN.6`.)* Implement `budget.reserve`, `budget.commit`, and `budget.release` inside serialized single-writer SQLite WAL transactions over `wall_time_s`, `cpu_s`, `mem_mb`, `pids`, `disk_mb`, `tokens`, and `cost_usd`. Keep unreleased reservations conservatively deducted across daemon crashes until reconciled.
- **TRD:** `FR-CAP-004`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.9`
- **Effort:** M
- **Acceptance criteria:**
  - [ ] Concurrent parallel reservations whose sum exceeds `cost_usd` approve strictly up to cap and reject the excess atomically.
  - [ ] `commit` settles actual usage and refunds unused difference accurately; `release` refunds full reserve.
  - [ ] Re-opening DB after simulated crash retains prior uncommitted reservations conservatively.

### ST-CAP.7 — Build `cgroup.kill` hard-kill watchdog and upgrade `BudgetEnforcer` seam
*(Dropped: spending and token budgets are not wanted. Limits on time, memory and processes are in `ST-CAP.2` and `ST-PLN.6`.)* Monitor budget breaches from both the ledger (`tokens`, `cost_usd`, `wall_time_s`) and cgroup events (`mem_mb`, `pids`), writing `"1"` to `cgroup.kill` within `≤ 500 ms` — never warn-only. Emit `budget.exhausted` and implement `CapsBudgetEnforcer` replacing Phase 2's interim `BudgetEnforcer` seam in `planbusd`.
- **TRD:** `FR-CAP-004`, `FR-CORE-004`, `NFR-REL-002`
- **Depends on:** `ST-CAP.2`, `ST-CAP.6`, `ST-PLN.6`, `ST-CORE.10`
- **Effort:** M
- **Acceptance criteria:**
  - [ ] Breach of `cost_usd`, `tokens`, `wall_time_s`, or `mem_mb` terminates the entire process tree via `cgroup.kill` within `500 ms` with zero lingering child PIDs.
  - [ ] Emits `budget.exhausted` with metric name, cap, and spent amount.
  - [ ] Plugs into `planbusd` via `BudgetEnforcer` with zero RPC schema changes.

### ST-CAP.8 — Implement external ingest taint tagger (`trusted.okham.taint` + sidecar DB)
Implement `taint.tag` persisting `caps.taint.v1` in `trusted.okham.taint` extended attributes (kernel-protected from unprivileged processes) and a SQLite sidecar keyed by `(dev, ino, ctime, sha256)` for virtual/non-xattr mounts. Enforce monotonic no-downgrade writes and default unknown files on untrusted non-xattr mounts to `external`.
- **TRD:** `FR-CAP-005`
- **Depends on:** `ST-CORE.4`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Minimal `SPEC.md` §8 tag normalizes and persists cleanly.
  - [x] Calling `taint.tag` with `trusted_system` on an already `external`-tagged URI cannot lower its taint level.
  - [~] Unprivileged task attempting to remove `trusted.okham.taint` receives `EPERM`; unknown non-xattr file defaults to `external`. *(the attribute is `security.okham.taint`, and there is no database beside it, ADR-20)*

### ST-CAP.9 — Implement fast-path taint bitmask cache and propagation engine
Add an LRU/bounded cache indexed by `(dev, ino, ctime)` and content `sha256` storing compact `u16` level + `u32` label bitmasks, plus zero-copy pass-through for verified `trusted_system` static files. Track sticky per-process high-water taint so reading `external` data propagates `external` to derived outputs.
- **TRD:** `FR-CAP-006`, `NFR-PERF-002`, `NFR-SEC-002`
- **Depends on:** `ST-CAP.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Changing file `ctime` or `sha256` invalidates cached entry immediately.
  - [x] Property tests confirm zero downgrade paths across all pairwise join and sticky-bit combinations.
  - [x] Cached small-ingest check (`≤ 64 KiB`) runs at p99 ≤ `1 ms`.

### ST-CAP.10 — Implement command-sink gatekeeper (`taint.check_sink`)
Evaluate taint of `cmd`, `argv`, env, and input refs before execution at `planbus.step.cmd`, `execve`, `eval`, and privileged config-mutation sinks. Deny `level >= external` with `CAP_TAINT_EXEC_DENIED` (`grant_required: true`) unless an unexpired, unused, action-matching signed human grant exists; fail closed on any lookup error.
- **TRD:** `FR-CAP-007`, `NFR-SEC-003`
- **Depends on:** `ST-CAP.9`, `ST-CORE.10`
- **Effort:** M
- **Acceptance criteria:**
  - [x] `external` or `restricted_secret` input to `planbus.step.cmd` returns `allowed: false`, `CAP_TAINT_EXEC_DENIED`.
  - [x] Simulated backend DB error returns deny (fail-closed), never allow.
  - [x] Valid matching `grant_id` permits only that exact action without erasing origin taint provenance.

### ST-CAP.11 — Implement out-of-band human grant broker
Manage `taint.escalate.request` creating pending `gr-<ULID>` records and exposing `grant.approve`/`grant.deny` exclusively on a separate root-only socket unreachable from agent mount/net namespaces. Verify Ed25519 human signatures binding `(grant_id, task_id, action_digest, expires_at)`, reject replays/wrong-action substitutions, and log `CAP_UNAUTHORIZED_GRANT_ATTEMPT` synchronously on agent probes.
- **TRD:** `FR-CAP-008`, `NFR-SEC-004`
- **Depends on:** `ST-CAP.10`, `ST-CORE.10`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Agent caller hitting approval method on standard `caps.sock` fails unconditionally and writes `CAP_UNAUTHORIZED_GRANT_ATTEMPT`.
  - [x] Replaying an expired, already-used, or substituted-action grant fails unconditionally.
  - [x] Valid human approval unlocks only the exact matching single action within TTL and writes synchronous audit record.

### ST-CAP.12 — Build `cap-human` out-of-band CLI
Create the root-console CLI (`sudo cap-human grant list|approve <grant_id> --ttl=<s>|deny <grant_id> --reason="..."`) communicating solely over the isolated human-only socket. Sign approvals with the operator's Ed25519 private key and refuse keys readable by agent users.
- **TRD:** `FR-CAP-008`, `NFR-SEC-004`
- **Depends on:** `ST-CAP.11`
- **Effort:** S
- **Acceptance criteria:**
  - [x] `approve` signs exact `(grant_id, task_id, action_digest, ttl)` and prints JSONL confirmation with `audit_id`.
  - [x] Key file permission check refuses world- or agent-group-readable private keys.
  - [x] `deny` records operator reason and transitions paused `planbus` step to `CANCELLED`.

### ST-CAP.13 — Assemble `capsd` daemon RPC server
Bind `/run/okham/caps.sock` (agent/daemon RPCs: `task.*`, `budget.*`, `taint.*`, `health`) and separate root-only `/run/okham/caps-human.sock` (`grant.approve|deny`). Authenticate peers via `SO_PEERCRED` + `pidfd`/cgroup and wire sandbox compiler, budget watchdog, taint engine, and grant broker cleanly.
- **TRD:** `FR-CAP-001`, `FR-CAP-004`, `FR-CAP-008`, `FR-CORE-001`, `NFR-OBS-001`
- **Depends on:** `ST-CORE.6`, `ST-CORE.7`, `ST-CAP.3`, `ST-CAP.4`, `ST-CAP.5`, `ST-CAP.11` (`ST-CAP.7` is dropped with the spending budgets, so `budget.*` does not exist)
- **Effort:** M
- **Acceptance criteria:**
  - [~] `task.create`, `task.validate_peer`, `task.revoke`, `budget.*`, `taint.*`, and `grant.*` all round-trip over their respective sockets. *(without `budget.*`, which was dropped)*
  - [x] `caps.sock` physically refuses `grant.approve|deny`.
  - [x] `task.revoke` invalidates `cap_token`, kills cgroup tree, and unloads AppArmor profile.

### ST-CAP.14 — Wire confused-deputy prevention across `objstored`, `planbusd`, `rollbackd`, and `ctxmgrd`
Add mandatory `capsd.task.validate_peer` + caller `task_id` ownership checks (handles, plans, snapshots, notes) and `taint.check_sink` calls on step execution into all four shared control daemons. Remove any blind daemon-privilege execution path and fail closed if `capsd` is unreachable in enforced mode.
- **TRD:** `FR-CAP-009`, `NFR-SEC-001`, `NFR-SEC-003`
- **Depends on:** `ST-CAP.13`, `ST-OBJ.15`, `ST-PLN.14`, `ST-RLB.15`, `ST-CTX.10`
- **Effort:** L
- **Acceptance criteria:**
  - [x] Task A attempting to read Task B's handle, cancel Task B's plan, delete Task B's snapshot, or read Task B's note fails with `CAP_PERMISSION_DENIED`.
  - [x] Submitting tainted `cmd` through `planbusd` is blocked by `taint.check_sink`.
  - [x] Simulating unreachable `capsd` in enforced mode denies mutating RPCs fail-closed.

### ST-CAP.15 — Implement `cap` CLI client
Create `cap` CLI covering `task create --manifest`, `inspect`, `revoke`, `taint get|tag|escalate`, and `grant list [--pending]`. Emit L2-compliant JSONL output and errors verbatim. (`budget status` is dropped with the spending budgets.)
- **TRD:** `FR-CAP-001`, `FR-CAP-004`, `FR-CAP-005`, `FR-CAP-008`, `FR-DAT-001`
- **Depends on:** `ST-CAP.13`, `ST-DAT.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] All subcommands match `DESIGN.md` §3.6.2 and pass `databus validate`.
  - [x] `cap taint tag` accepts minimal `SPEC.md` §8 flags (`--source`, `--url`, `--verdict`).
  - [x] Exposes zero approve/deny subcommands (reserved strictly for `cap-human`).

### ST-CAP.16 — Add taint red-team, laundering, and grant-attack test suite
Build an automated security test suite with ≥ 25 taint-laundering and prompt-injection vectors (direct shell string, base64 pipe, temp file copy, `objstore` SQL aggregate, `ctxmgr` summary, inter-agent IPC) plus grant replay/substitution/socket-spoof and confused-deputy probes. Assert `0%` ungranted command execution.
- **TRD:** `NFR-SEC-002`, `NFR-SEC-004`, `FR-CAP-007`, `FR-CAP-009`
- **Depends on:** `ST-CAP.12`, `ST-CAP.14`, `ST-OBJ.18`, `ST-DAT.16`
- **Effort:** M
- **Acceptance criteria:**
  - [x] ≥ 25 distinct laundering vectors pass with `0%` ungranted exec and `0%` unauthorized taint downgrade.
  - [x] Replay, wrong-action, expired, and agent-originated grant probes are 100% rejected and audited.
  - [x] Zero ambient root (`CapEff == 0`) verified inside test task.

### ST-CAP.17 — Add taint latency and hard-kill budget benchmark suite
Benchmark fast-path taint check/tag on ≤ 64 KiB payloads (target p99 ≤ `1 ms`) and 1 GiB streaming pipe overhead (≤ `5%`). Verify runaway CPU, memory, fork-bomb, and token-loop fixtures terminate via `cgroup.kill` within ≤ `500 ms` with zero lingering PIDs.
- **TRD:** `NFR-PERF-002`, `NFR-REL-002`
- **Depends on:** `ST-CAP.9`, `ST-CAP.15`, `ST-DAT.15` (`ST-CAP.7` is dropped with the spending budgets. Only the taint half is built)
- **Effort:** M
- **Acceptance criteria:**
  - [x] Small-ingest taint check/tag achieves p99 ≤ `1 ms`.
  - [x] 1 GiB streaming pipe overhead is ≤ `5%`.
  - [~] All 4 runaway fixtures terminate ≤ `500 ms` post-breach with zero lingering PIDs. *(three: a limit on tokens was dropped)*

### ST-CAP.18 — Package `okham-caps` `.deb`
Create Debian packaging installing `capsd`, `cap`, `cap-human`, systemd unit, AppArmor dir `/etc/apparmor.d/okham/`, isolated human key dir, and dependencies (`apparmor`, `libseccomp2`, `nftables`). Verify clean install, upgrade, and purge.
- **TRD:** `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.12`, `ST-CAP.12`, `ST-CAP.15`, `ST-CAP.16`, `ST-CAP.17`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Package installs cleanly on stock Debian stable and passes `okhamctl doctor --only=caps`.
  - [x] Key directory permissions are `0700 root:root` unreachable from agent users.
  - [x] `apt-get purge` removes dynamic task profiles and units cleanly.

---

## 9. L8 — Audit Plane (`AUD`)

### ST-AUD.1 — Define `audit.record.v1` / `audit.policy.v1` schemas and canonical JSON serializer
Define `audit.record.v1` and `audit.policy.v1` structs and JSON Schemas matching `DESIGN.md` §3.8.3. Add a deterministic canonical JSON serializer (sorted keys, stable UTF-8, zero insignificant whitespace) used prior to SHA-256 hashing and Ed25519 signing.
- **TRD:** `FR-AUD-005`, `FR-CORE-002`
- **Depends on:** `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.3`, `ST-DAT.4`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Schemas match `DESIGN.md` §3.8.3 and validate sample records cleanly.
  - [x] Canonical serializer yields byte-identical output regardless of map insertion order.
  - [x] Hash/sign helper excludes `record_hash` and `sig_ed25519` during digest calculation.

### ST-AUD.2 — Implement multi-stage redact-before-sign engine and salted commitments
Build the 3-stage redactor running *before* prose rendering and signing: Stage 1 `secret`/`pii` taint labels, Stage 2 JSON key-path wildcards (`*.password`, `*.token`, `*.api_key`, `headers.authorization`), Stage 3 regex patterns (PEM, JWT, Bearer, cloud key prefixes) plus Shannon entropy threshold (`4.5` bits default). Replace spans with `[REDACTED:<rule_id>]` and record salted SHA-256 commitments.
- **TRD:** `FR-AUD-003`, `NFR-SEC-006`
- **Depends on:** `ST-AUD.1`, `ST-CORE.4`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Redacts `secret`/`pii`-tagged values 100% of the time with zero plaintext leaks.
  - [x] Produces deterministic salted SHA-256 commitments verifying redacted span integrity without revealing plaintext.
  - [x] Supports policy loading from `/etc/okham/audit/redaction.json` and dry-run testing.

### ST-AUD.3 — Build authoritative deterministic template humanizer
Implement deterministic template renderers producing concise English `summary_prose` (`summary_authoritative: true`, `derived_narrative: null`) with structured links (`raw_event_handle`, `snapshot_id`, `diff_handle`, `grant_id`) for every core event type (`step.succeeded`, `step.rolled_back`, `taint.blocked`, `grant.resolved`, `budget.exhausted`, `ctx.kv.evicted`). Operate strictly on post-redaction payloads.
- **TRD:** `FR-AUD-002`
- **Depends on:** `ST-AUD.1`, `ST-AUD.2`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Snapshot tests pass for all core event types with deterministic prose and valid raw links.
  - [x] Never reads pre-redaction fields, guaranteeing zero secret leaks in prose.
  - [x] Sets `summary_authoritative: true` and `derived_narrative: null`.

### ST-AUD.4 — Build Ed25519 hash-chained append-only segment store
Implement segment writer under `/var/log/okham/audit/audit.seg.<epoch>.jsonl` computing `prev_hash = SHA256(prev_canonical_record)`, `record_hash`, and Ed25519 signature (behind a `Signer` trait with file-key impl and optional TPM 2.0 seam) with `fsync`. Apply `chattr +a` on active segments where supported and refuse startup if audit dir resides inside a snapshotted rollback scope.
- **TRD:** `FR-AUD-005`, `NFR-SEC-005`
- **Depends on:** `ST-AUD.1`, `ST-AUD.3`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Every written record links `prev_hash` to prior `record_hash` and validates with the public Ed25519 key.
  - [x] `chattr +a` helper sets append-only flag cleanly on supported filesystems (logs clear note if tmpfs in tests).
  - [x] Unprivileged task cannot unlink or truncate active segment files.

### ST-AUD.5 — Implement epoch-linked segment rotation and per-class backpressure
Rotate segments when `segment_max_mb` (default `128 MiB`) is reached, sealing epoch N with a signed footer hash linked directly to epoch N+1 genesis `prev_hash` (disabling destructive `logrotate` truncation). Implement per-class backpressure: `fail_closed` (`audit.unavailable`) for mutation/security events, bounded drop + gap counter for high-volume read telemetry.
- **TRD:** `FR-AUD-008`, `NFR-SEC-003`
- **Depends on:** `ST-AUD.4`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Forced multi-epoch rotation preserves unbroken chain verification across segment boundaries.
  - [x] Simulated full-disk/queue-saturated error blocks mutation/grant appends fail-closed while telemetry emits explicit gap counter.
  - [~] Config exposes `human_log_ttl_d`, `raw_vault_ttl_d`, and `key_rotation_d`. *(`raw_vault_ttl_d` has no effect: there is no vault, ADR-90)*

### ST-AUD.6 — Build `auditd`/`audisp` kernel ingestion bridge
Ship `auditctl` rules (`okham.rules`) scoped strictly to `okham.slice` (`execve`, `connect`, privileged syscalls) and an `audisp` plugin/bridge (`audit-bridge`) parsing kernel records into normalized events forwarded to `/run/okham/audit-ingest.sock`. Avoid flooding host-wide audit logs outside agent slices.
- **TRD:** `FR-AUD-001`
- **Depends on:** `ST-AUD.1`, `ST-CORE.5`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Fixture parser converts realistic `auditd` `SYSCALL`/`EXECVE`/`SOCKADDR` records into correlated JSON events with `pid`, `task_id`, `exe`, and `argv`.
  - [~] Rules filter strictly to agent cgroup/slice rather than all host processes. *(the rules choose by the users that tasks get, and `audit-bridge` by task, ADR-93)*
  - [~] Detects `auditd` backlog overflow flags and signals gap event upstream. *(from the kernel itself, not from `auditd`, ADR-93)*

### ST-AUD.7 — Implement event normalizer, correlator, and gap detector
Group incoming kernel `auditd` records and control-plane events by `(trace_id, task_id, plan_id, step_id)` inside a bounded window. Track per-source sequence continuity and emit high-severity `audit.gap_detected` immediately on dropped `auditd` or ingest events.
- **TRD:** `FR-AUD-001`, `FR-AUD-006`
- **Depends on:** `ST-AUD.6`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Simulated `execve` + `planbus` step + check + snapshot events correlate under shared `trace_id`/`step_id`.
  - [x] Skipped sequence number or `auditd` overflow flag immediately emits `audit.gap_detected`.
  - [x] Stale unmatched kernel events flush cleanly after window expiry without leaking memory.

### ST-AUD.8 — Build `audit-ingestd` append-only daemon and replace interim `AuditSink`
Bind `/run/okham/audit-ingest.sock` exposing **only** `audit.append` (zero query, modify, truncate, or delete RPCs), piping events through normalizer → redactor → humanizer → Ed25519 segment store. Add an `AuditdSink` client adapter replacing Phase 1–2's interim local JSONL `AuditSink` across all daemons.
- **TRD:** `FR-AUD-007`, `FR-CORE-004`, `FR-CORE-001`
- **Depends on:** `ST-CORE.6`, `ST-CORE.10`, `ST-AUD.5`, `ST-AUD.7`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Any non-`audit.append` RPC sent to `audit-ingest.sock` is rejected unconditionally.
  - [x] All plane daemons emit through `AuditdSink` with zero caller API changes.
  - [x] Mutation/grant events wait for durable append acknowledgment and fail closed if ingest is down.

### ST-AUD.9 — Implement `audit.verify` checker and external anchor exporter
Validate `prev_hash` chain, `record_hash`, `seq` continuity, epoch footer→genesis links, Ed25519 signatures (including rotated `key_id`s), and optional external anchor checkpoint. Pinpoint exact failing `seq` and `segment_epoch` on tampering; add periodic signed chain-head export to a witness file or remote syslog target.
- **TRD:** `FR-AUD-006`, `NFR-SEC-005`
- **Depends on:** `ST-AUD.4`, `ST-AUD.5`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Clean multi-epoch log reports `VERIFIED` with head hash and record count.
  - [x] Flipping 1 byte, deleting 1 line, or reordering 2 lines fails naming the exact `seq` and `segment_epoch`.
  - [x] Anchor export writes valid signed checkpoint verified against historical chain head.

### ST-AUD.10 — Build credential-separated `audit-queryd` read/export daemon
Bind `/run/okham/audit.sock` (separate UID/socket ACL from `audit-ingest.sock`) exposing `audit.query`, `audit.tail`, `audit.verify`, `audit.export` (`markdown` or `jsonl` with detached proof metadata), and `health`. Expose zero write/edit/delete methods and reject ingest-only credentials.
- **TRD:** `FR-AUD-007`, `FR-CORE-001`, `NFR-OBS-001`
- **Depends on:** `ST-CORE.6`, `ST-CORE.7`, `ST-AUD.9`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Ingest-only credential cannot invoke read/export methods on `audit.sock`.
  - [x] `audit.export --format=markdown` produces clean human-readable report linking raw handles and detached verification proof.
  - [x] Zero edit, truncate, or delete RPCs exist.

### ST-AUD.11 — Implement `audit` and `audit-admin` CLI clients
Create `audit` (`tail [--task] [--follow] [--prose|--json]`, `show <id> [--include-links]`, `search --since --event-type`, `verify [--from-seq] [--anchor]`, `export --task --format --out`, `redaction test --policy`) and `sudo audit-admin rotate-key`. Emit L2 JSONL by default with `--prose` for human terminal reading.
- **TRD:** `FR-AUD-002`, `FR-AUD-003`, `FR-AUD-006`, `FR-AUD-007`, `FR-DAT-001`
- **Depends on:** `ST-AUD.8`, `ST-AUD.10`, `ST-DAT.1`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Every subcommand matches `DESIGN.md` §3.8.2 and passes `databus validate` in JSON mode.
  - [x] `audit tail --prose` displays crisp human-readable summaries with evidence links.
  - [x] `audit-admin rotate-key` starts new `key_id` cleanly while `audit verify` still validates older segments.

### ST-AUD.12 — Add redaction corpus, tamper-fuzz, and rollback-isolation suite
Run ≥ 50 secret/PII fixtures (PEM keys, JWT, Bearer tokens, cloud keys, passwords, `secret`-tainted blobs) asserting ≥ `99%` pattern detection, `100%` `secret`-taint redaction, and zero plaintext leaks in prose or signed segments. Add byte-edit/delete/reorder tamper fuzzing and an end-to-end rollback test verifying audit segments written after a snapshot survive restore 100% intact.
- **TRD:** `NFR-SEC-005`, `NFR-SEC-006`, `FR-AUD-003`, `FR-AUD-005`
- **Depends on:** `ST-AUD.11`, `ST-RLB.8`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Redaction corpus passes ≥ 99% known patterns, 100% `secret`-tainted fields, 0 plaintext leaks, and `audit verify` remains `VERIFIED`.
  - [x] Tamper fuzzer detects 100% of single-bit edits, deletions, and line swaps.
  - [x] Restoring a pre-step rollback snapshot leaves post-snapshot audit records untouched.

### ST-AUD.13 — Build 24-hour control-plane idle footprint soak harness
Measure combined idle RSS and CPU across `objstored`, `planbusd`, `rollbackd`, `ctxmgrd`, `capsd`, `audit-bridge`, `audit-ingestd`, and `audit-queryd` (plus configurable fast CI smoke mode). Assert combined RSS ≤ `512 MiB` and CPU < `2%` of 1 core.
- **TRD:** `NFR-RES-003`
- **Depends on:** `ST-AUD.11`, `ST-CAP.13`, `ST-CTX.10`, `ST-RLB.15`, `ST-PLN.14`, `ST-OBJ.15`
- **Effort:** M
- **Acceptance criteria:**
  - [x] Emits structured JSONL RSS/CPU report sampled from cgroup stats (`memory.current`, `cpu.stat`).
  - [~] Reference 24-hour run stays ≤ `512 MiB` RSS and < `2%` of 1 CPU core. *(23 h 35 min on 2026-12-28 and 29, cut off by a restart of the host: at most 399 MiB with the file cache, 0.11 %. Accepted as it is.)*
  - [x] Short `--duration=60s` smoke mode executes cleanly in CI.

### ST-AUD.14 — Package `okham-audit` `.deb` and `logrotate` disable drop-in
Create Debian packaging installing `audit-bridge`, `audit-ingestd`, `audit-queryd`, `audit`, `audit-admin`, `okham.rules`, policy defaults, systemd units, and a root-only key dir (`0700`). Include configuration ensuring destructive `logrotate` truncation never targets active audit segments.
- **TRD:** `NFR-MNT-001`, `NFR-CMP-001`
- **Depends on:** `ST-CORE.12`, `ST-AUD.11`, `ST-AUD.12`
- **Effort:** S
- **Acceptance criteria:**
  - [x] Installs cleanly on stock Debian stable and passes `okhamctl doctor --only=audit`.
  - [x] Active segment logrotate exclusion prevents truncation.
  - [x] `apt-get purge` removes units and runtime files while leaving historical audit logs intact per admin policy.

---

## Traceability Matrix (100% Must & Should Coverage)

### Functional Requirements (`FR-*` — 64 Must/Should)

| TRD ID | Priority | Stories |
|---|---|---|
| `FR-CORE-001` | Must | `ST-CORE.5`, `ST-CORE.6`, `ST-OBJ.15`, `ST-PLN.14`, `ST-RLB.15`, `ST-CTX.10`, `ST-CAP.13`, `ST-AUD.8`, `ST-AUD.10` |
| `FR-CORE-002` | Must | `ST-CORE.2a`, `ST-CORE.2b`, `ST-CORE.2c`, `ST-CORE.2d`, `ST-CORE.2e`, `ST-CORE.3`, `ST-CORE.4`, `ST-DAT.1`, `ST-DAT.4`, `ST-PLN.1`, `ST-RLB.1`, `ST-CTX.1`, `ST-AUD.1` |
| `FR-CORE-003` | Must | `ST-CORE.7`, `ST-CORE.8` |
| `FR-CORE-004` | Must | `ST-CORE.9`, `ST-CORE.10`, `ST-PLN.5`, `ST-PLN.6`, `ST-PLN.14`, `ST-RLB.15`, `ST-CAP.7`, `ST-AUD.8` |
| `FR-OBJ-001` | Must | `ST-OBJ.1`, `ST-OBJ.15`, `ST-OBJ.16` |
| `FR-OBJ-002` | Must | `ST-OBJ.3`, `ST-OBJ.4`, `ST-OBJ.5`, `ST-OBJ.6`, `ST-OBJ.7`, `ST-OBJ.8`, `ST-OBJ.9` |
| `FR-OBJ-003` | Must | `ST-OBJ.5`, `ST-OBJ.13`, `ST-OBJ.14`, `ST-PLN.14` |
| `FR-OBJ-004` | Must | `ST-OBJ.10` |
| `FR-OBJ-005` | Must | `ST-OBJ.11`, `ST-OBJ.12`, `ST-OBJ.16` |
| `FR-OBJ-006` | Must | `ST-OBJ.1`, `ST-OBJ.2` |
| `FR-OBJ-007` | Must | `ST-OBJ.18` |
| `FR-OBJ-008` | Should | `ST-OBJ.17`, `ST-CTX.7` |
| `FR-DAT-001` | Must | `ST-DAT.1`, `ST-DAT.3`, `ST-DAT.4`, `ST-DAT.6`, `ST-DAT.7`, `ST-DAT.8`, `ST-DAT.14`, `ST-OBJ.16`, `ST-PLN.15`, `ST-RLB.16`, `ST-CTX.11`, `ST-CAP.15`, `ST-AUD.11` |
| `FR-DAT-002` | Must | `ST-DAT.2`, `ST-DAT.7`, `ST-DAT.8` |
| `FR-DAT-003` | Must | `ST-DAT.5`, `ST-DAT.6`, `ST-DAT.8` |
| `FR-DAT-004` | Must | `ST-DAT.10`, `ST-DAT.11`, `ST-DAT.12`, `ST-DAT.13`, `ST-DAT.14`, `ST-DAT.17` |
| `FR-DAT-005` | Must | `ST-DAT.9` |
| `FR-DAT-006` | Must | `ST-DAT.15`, `ST-DAT.16` |
| `FR-PLN-001` | Must | `ST-PLN.1`, `ST-PLN.14`, `ST-PLN.15` |
| `FR-PLN-002` | Must | `ST-PLN.2`, `ST-PLN.10`, `ST-PLN.15` |
| `FR-PLN-003` | Must | `ST-PLN.7`, `ST-PLN.8` |
| `FR-PLN-004` | Must | `ST-PLN.6`, `ST-PLN.7` |
| `FR-PLN-005` | Must | `ST-PLN.3`, `ST-PLN.9` |
| `FR-PLN-006` | Must | `ST-PLN.11`, `ST-PLN.15` |
| `FR-PLN-007` | Should | `ST-PLN.5`, `ST-PLN.12` |
| `FR-PLN-008` | Must | `ST-PLN.4`, `ST-PLN.13` |
| `FR-RLB-001` | Must | `ST-RLB.1`, `ST-RLB.3`, `ST-RLB.4`, `ST-RLB.5`, `ST-RLB.15`, `ST-RLB.16` |
| `FR-RLB-002` | Must | `ST-RLB.7`, `ST-RLB.11` |
| `FR-RLB-003` | Must | `ST-RLB.2`, `ST-RLB.6`, `ST-RLB.16` |
| `FR-RLB-004` | Must | `ST-RLB.8`, `ST-CTX.7` |
| `FR-RLB-005` | Should | `ST-RLB.9` |
| `FR-RLB-006` | Must | `ST-RLB.10`, `ST-RLB.12`, `ST-RLB.16` |
| `FR-RLB-007` | Must | `ST-RLB.13`, `ST-RLB.16` |
| `FR-RLB-008` | Must | `ST-RLB.14` |
| `FR-CTX-001` | Must | `ST-CTX.1`, `ST-CTX.2`, `ST-CTX.10`, `ST-CTX.11` |
| `FR-CTX-002` | Must | `ST-CTX.5`, `ST-CTX.11` |
| `FR-CTX-003` | Must | `ST-CTX.2`, `ST-CTX.11` |
| `FR-CTX-004` | Must | `ST-CTX.3`, `ST-CTX.4` |
| `FR-CTX-005` | Must | `ST-CTX.6` |
| `FR-CTX-006` | Must | `ST-CTX.7` |
| `FR-CTX-007` | Should | `ST-CTX.8`, `ST-CTX.9`, `ST-CTX.11` |
| `FR-CTX-008` | Must | `ST-CTX.8`, `ST-CTX.9` |
| `FR-CAP-001` | Must | `ST-CAP.1`, `ST-CAP.13`, `ST-CAP.15` |
| `FR-CAP-002` | Must | `ST-CAP.2`, `ST-CAP.3`, `ST-CAP.4` |
| `FR-CAP-003` | Must | `ST-CAP.5` |
| `FR-CAP-004` | Must | `ST-CAP.6`, `ST-CAP.7`, `ST-CAP.13`, `ST-CAP.15` |
| `FR-CAP-005` | Must | `ST-CORE.4`, `ST-CAP.8`, `ST-CAP.15` |
| `FR-CAP-006` | Must | `ST-CORE.4`, `ST-CAP.9` |
| `FR-CAP-007` | Must | `ST-CAP.10`, `ST-CAP.16` |
| `FR-CAP-008` | Must | `ST-CAP.11`, `ST-CAP.12`, `ST-CAP.13`, `ST-CAP.15` |
| `FR-CAP-009` | Must | `ST-CAP.14`, `ST-CAP.16` |
| `FR-CMP-001` | Must | `ST-CMP.1`, `ST-CMP.5` |
| `FR-CMP-002` | Should | `ST-CMP.2`, `ST-CMP.3` |
| `FR-CMP-003` | Must | `ST-CMP.4`, `ST-CMP.5`, `ST-CMP.10` |
| `FR-CMP-004` | Should | `ST-CMP.7` |
| `FR-CMP-005` | Should | `ST-CMP.8`, `ST-CMP.9` |
| `FR-CMP-006` | Must | `ST-CMP.6` |
| `FR-AUD-001` | Must | `ST-CORE.10`, `ST-AUD.6`, `ST-AUD.7` |
| `FR-AUD-002` | Must | `ST-AUD.3`, `ST-AUD.11` |
| `FR-AUD-003` | Must | `ST-AUD.2`, `ST-AUD.11`, `ST-AUD.12` |
| `FR-AUD-005` | Must | `ST-AUD.1`, `ST-AUD.4`, `ST-AUD.12` |
| `FR-AUD-006` | Must | `ST-AUD.7`, `ST-AUD.9`, `ST-AUD.11` |
| `FR-AUD-007` | Must | `ST-AUD.8`, `ST-AUD.10`, `ST-AUD.11` |
| `FR-AUD-008` | Must | `ST-AUD.5` |

### Non-Functional Requirements (`NFR-*` — 26 Must/Should)

| TRD ID | Priority | Stories |
|---|---|---|
| `NFR-PERF-001` | Should | `ST-OBJ.19` |
| `NFR-PERF-002` | Must | `ST-DAT.15`, `ST-DAT.16`, `ST-CAP.9`, `ST-CAP.17` |
| `NFR-PERF-003` | Should | `ST-PLN.11`, `ST-PLN.16` |
| `NFR-PERF-004` | Should | `ST-RLB.17` |
| `NFR-CTX-001` | Must | `ST-DAT.9`, `ST-OBJ.10`, `ST-CTX.5`, `ST-CTX.12` |
| `NFR-CTX-002` | Should | `ST-PLN.16` |
| `NFR-SEC-001` | Must | `ST-CORE.8`, `ST-CAP.1`, `ST-CAP.2`, `ST-CAP.14` |
| `NFR-SEC-002` | Must | `ST-OBJ.18`, `ST-CTX.6`, `ST-CAP.9`, `ST-CAP.16` |
| `NFR-SEC-003` | Must | `ST-CORE.6`, `ST-CAP.1`, `ST-CAP.3`, `ST-CAP.4`, `ST-CAP.10`, `ST-CAP.14`, `ST-AUD.5` |
| `NFR-SEC-004` | Must | `ST-CAP.11`, `ST-CAP.12`, `ST-CAP.16` |
| `NFR-SEC-005` | Must | `ST-RLB.2`, `ST-AUD.4`, `ST-AUD.9`, `ST-AUD.12` |
| `NFR-SEC-006` | Must | `ST-AUD.2`, `ST-AUD.12` |
| `NFR-REL-001` | Must | `ST-PLN.13`, `ST-PLN.16` |
| `NFR-REL-002` | Must | `ST-PLN.6`, `ST-CAP.7`, `ST-CAP.17` |
| `NFR-REL-003` | Must | `ST-RLB.6`, `ST-RLB.8`, `ST-RLB.18` |
| `NFR-REL-004` | Must | `ST-PLN.3`, `ST-PLN.9`, `ST-RLB.7` |
| `NFR-STOR-001` | Must | `ST-RLB.12`, `ST-RLB.13`, `ST-RLB.18` |
| `NFR-STOR-002` | Should | `ST-OBJ.12`, `ST-CTX.4`, `ST-CTX.12` |
| `NFR-RES-001` | Must | `ST-CTX.9`, `ST-CTX.12` |
| `NFR-RES-002` | Must | `ST-PLN.12`, `ST-PLN.16` |
| `NFR-RES-003` | Should | `ST-AUD.13` |
| `NFR-CMP-001` | Must | `ST-CORE.1`, `ST-CORE.12`, `ST-DAT.17`, `ST-OBJ.20`, `ST-CMP.1`, `ST-CMP.8`, `ST-CMP.11`, `ST-PLN.17`, `ST-RLB.19`, `ST-CTX.13`, `ST-CAP.18`, `ST-AUD.14` |
| `NFR-CMP-002` | Must | `ST-DAT.2`, `ST-DAT.8`, `ST-CMP.4`, `ST-CMP.5`, `ST-CMP.10` |
| `NFR-CMP-003` | Must | `ST-RLB.17` |
| `NFR-OBS-001` | Should | `ST-CORE.7`, `ST-CORE.11`, `ST-OBJ.15`, `ST-PLN.14`, `ST-RLB.15`, `ST-CTX.10`, `ST-CAP.13`, `ST-AUD.10` |
| `NFR-MNT-001` | Must | `ST-CORE.1`, `ST-CORE.12`, `ST-DAT.7`, `ST-DAT.17`, `ST-OBJ.20`, `ST-CMP.8`, `ST-CMP.11`, `ST-PLN.17`, `ST-RLB.19`, `ST-CTX.13`, `ST-CAP.18`, `ST-AUD.14` |

### Out-of-Scope / Deferred from Initial Story Backlog

- **`Could` (deferred):** `FR-DAT-007` (screenshot-discouragement advisory), `FR-CMP-007` (`DPkg::Post-Invoke` compatibility hook), `FR-AUD-004` (encrypted raw vault & crypto-shredding), `FR-AUD-009` (optional non-authoritative LLM narrative), `NFR-PERF-005` (shared-GPU KV-cache prefill benchmark).
- **`Won't` (non-goals):** `FR-NG-001`..`FR-NG-005` (no custom kernel/distro fork, no `apt`/`dpkg` replacement, no proprietary DSL, no removal of human audit/merge rights, no screenshot-first GUI layer).
