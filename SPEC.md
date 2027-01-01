# Agent-Native Debian — Redesign Spec

**Version:** 0.1 (draft) · **Date:** 2026-12-19
**Base:** Debian GNU/Linux (stable), userland and kernel retained. This spec redesigns the *interface and control layers*, not the distribution itself.

> This is the plan from before the first line of code. What was built is in [STORIES.md](STORIES.md), and what
> came of the hope to save tokens and time is in [GAPS.md](GAPS.md): no saving was shown.

---

## 1. Vision

An operating system designed around its primary user being an AI agent. The agent's scarce
resources are not CPU, RAM, disk or GPU — they are **context**, **round trips**, and
**certainty**. Every subsystem is therefore judged by one question:

> Does this save the agent context, round trips, or certainty?

Two things are deliberately kept: familiar Unix/SQL/Python-style names and commands (the
agent's training distribution), and a human-readable log of everything that happens.

## 2. Design principles

| # | Principle | Consequence |
|---|-----------|-------------|
| P1 | **Query, don't browse** | Files, processes, logs, metrics exposed as one queryable object store with provenance |
| P2 | **Data, not presentation** | Structured output and errors; no progress bars, pagers, y/n prompts, or GUIs by default |
| P3 | **Fewer, bigger round trips** | Whole plans with budgets and success checks; push notifications; speculative pre-execution |
| P4 | **Every change undoable** | Dry-run default; copy-on-write snapshot per action; auto-rollback on failed checks |
| P5 | **Memory built around context** | Context window → notes → searchable index → raw storage; OS's job is loading the right facts |
| P6 | **Limited permissions and budgets, not root** | Per-task capabilities and hard limits; provenance tags so external text can't become commands |
| P7 | **Familiar names** | Same commands, different behaviour underneath |
| P8 | **A log people can read** | Human convenience dropped, human *verifiability* kept |

## 3. Architecture layers

### L1 — Query plane (`objstore`)
A single object database over everything observable: files, directories, processes, packages,
systemd units, logs, metrics, network sockets (osquery-style tables, Nix-style provenance).
Every object records **what produced it** (command, unit, PID, timestamp, parent).
Large result sets stay on the machine and are returned as **handles** (URIs + metadata the
agent can dig into later), never streamed into context.

- Interface: SQL-like `obj "SELECT path, size, mtime, producer FROM files WHERE name = 'x'"`
- Backing: existing kernel interfaces read through one schema; no new source of truth.

### L2 — Output plane (`databus`)
All tools and daemons emit **structured data** (JSON/JSONL) including errors (machine-readable
codes + human prose fields). TTY theatre is off by default: no progress bars, no pagers, no
interactive prompts, no color. Meaning survives via good, stable names.

- Coreutils remain, but agent-defaults: no paging, no ANSI, structured mode available per call.
- Screenshots explicitly discouraged: the most expensive way to read a machine.

### L3 — Interaction plane (`planbus`)
The agent submits **whole plans**: an ordered set of steps with budgets (wall time, memory,
tokens, monetary cost) and **success checks** per step. The system executes autonomously and
**notifies** on events instead of the agent polling. Likely next steps may be **speculatively
pre-executed** in disposable copies while the agent thinks.

- Plan schema: `{ steps: [{cmd, budget, checks: [...]}], notify: [events], speculative: bool }`
- Budgets are enforced, not advisory (see L6).

### L4 — Reliability plane (`rollback`)
- **Dry-run by default:** every action can be simulated and diffed before execution.
- **Copy-on-write snapshot per action** (btrfs subvolume / ZFS snapshot; Nix generations for
  package/config state).
- **Auto-rollback** when a step's success checks fail.
- **Whole-machine clones are cheap:** run N approaches in N clones, keep the winner, destroy
  the rest.

### L5 — Memory plane (`ctxmgr`)
Memory layers, in order of fidelity: context window → notes → searchable index → raw storage.
The OS's main job is **loading the right facts into the agent's context** (retrieval,
summarization, invalidation). When the agent shares a GPU with inference workloads, the
runtime should **keep the KV cache resident between steps** so multi-step plans don't re-pay
prefill cost.

### L6 — Security plane (`caps`)
Users and groups were built to keep *people* apart; this system must keep *tasks* apart.
- Per-task **capabilities**: least-privilege mounts, net, files, devices — never ambient root.
- **Hard budgets**: cgroups v2 limits on time, memory, plus cost/token ceilings per task.
- **Provenance taint labels**: anything from outside (web pages, mail, foreign files, other
  agents) is tagged at ingest. Taint propagates through pipelines. **Tainted text cannot
  silently become a command**; escalation requires an explicit, logged, human-visible grant.

### L7 — Compatibility plane
Familiar names and commands (Unix, SQL, Python idioms) preserved at the surface. The agent's
competence comes from training data; a novel interface would make it worse. Renames only
where semantics genuinely change, with aliases for the old name.

### L8 — Audit plane
Every agent action produces a **human-readable summary** (prose + links to raw structured
data). People can check what the agent did without reading its wire format. Retention and
privacy configurable; log is append-only and signed.

## 4. Manifesto → Debian mechanism mapping

| Manifesto idea | Debian mechanism | New component |
|----------------|------------------|---------------|
| One database of everything | osquery tables, /proc, journal | `objstore` daemon |
| Provenance per object | Nix store references, unit metadata | `objstore` provenance columns |
| Handles for big results | machine-local artifacts + URIs | `objstore` handle API |
| Structured output | JSON wrappers, `--json` defaults | `databus` |
| Whole plans + budgets | systemd units + cgroups v2 limits | `planbus` |
| Push instead of poll | systemd/journal event bus, notify sockets | `planbus` events |
| Speculative pre-execution | disposable btrfs/ZFS clones | `rollback` clones |
| Dry-run default | `--dry-run` everywhere, simulation mode | `planbus` executor |
| CoW snapshots | btrfs subvols / ZFS snapshots / Nix generations | `rollback` |
| Auto-rollback on failed checks | success-check harness + snapshot stack | `rollback` |
| Context loading | retrieval over notes/index/raw | `ctxmgr` |
| KV cache residency | inference runtime prefix-cache pinning | `ctxmgr` + GPU runtime hook |
| Task separation | cgroups v2, seccomp, AppArmor | `caps` |
| Cost limits | budget accounting per task | `caps` + `planbus` |
| External text can't command | ingest taint labels + propagation rules | `caps` taint layer |
| Familiar commands | coreutils/POSIX surface retained | L7 aliases |
| Human-readable log | auditd + humanizer service | audit plane |

## 5. Non-goals

- Not a new kernel, not a new distro fork, not a replacement for Debian's package base.
- Not an anti-human system: humans keep the audit log and the final merge rights.
- Not a new programming language or DSL: SQL and POSIX idioms remain the interface languages.

## 6. Risks and open questions

1. **Taint propagation cost** — label checking on every ingest must stay below round-trip budget.
2. **KV cache memory pressure** — pinning caches across steps competes with other workloads; needs eviction policy.
3. **Snapshot storage growth** — CoW per action needs GC policy (keep last N per task, expire by check outcome).
4. **Speculative execution waste** — pre-running wrong steps burns budgets; needs confidence thresholds.
5. **Check ambiguity** — auto-rollback is only as good as its success checks; bad checks = silent regressions.
6. **Human log privacy** — readable logs may contain secrets; redaction policy needed.
7. **Budget enforcement vs runaway loops** — cost ceilings must kill, not warn.

## 7. Roadmap

- **Phase 1 (query/output):** `objstore` (osquery-backed) + `databus` JSON defaults on today's Debian. Provable value with zero kernel changes.
- **Phase 2 (interaction):** `planbus` plans, budgets, push events, speculative clones.
- **Phase 3 (reliability):** btrfs/ZFS snapshot stack + dry-run default + auto-rollback.
- **Phase 4 (memory):** `ctxmgr` retrieval + KV-cache residency hooks.
- **Phase 5 (security):** `caps` task capabilities + taint labels + hard budgets.
- **Phase 6 (audit):** humanizer service over auditd; signed append-only log.

## 8. Interface sketches

```jsonc
// planbus submit
{ "plan_id": "p-123",
  "steps": [
    { "cmd": "apt-get install nginx", "budget": { "time_s": 120, "mem_mb": 512, "cost_usd": 0 },
      "checks": [ "systemctl is-active nginx" ] } ],
  "notify": [ "step.failed", "plan.done" ],
  "speculative": false }

// objstore query → handle
{ "rows": 0, "handle": "objstore://q/9f3a", "meta": { "matches": 1284, "bytes": 4.2e9 } }

// taint tag
{ "source": "web", "url": "...", "taint": "external", "verdict": "data-only" }
```

---

*One-line summary: an OS that treats the agent's context as the scarce resource, its
round trips as latency to eliminate, and certainty as a service it provides — while keeping
familiar names and a log people can read.*