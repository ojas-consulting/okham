"""Story unit tests for L2 Output Plane - databus (ST-DAT.1 through ST-DAT.17)."""

import errno
import json
import signal
from pathlib import Path

import pytest


def test_st_dat_1(monkeypatch: pytest.MonkeyPatch) -> None:
    """ST-DAT.1 — Implement databus.record.v1 and databus.summary.v1 envelopes.

    TRD: FR-DAT-001, FR-CORE-002
    Acceptance criteria:
    - With OKHAM_OUTPUT=full, serialized output matches DESIGN.md §3.2.3 field-for-field and carries schema
      databus.record.v1 / databus.summary.v1. The default is valid against databus.short.v1 (ADR-43).
    - Default mode under OKHAM_MODE=agent is jsonl; text is emitted only on explicit opt-out.
    - Round-trip serde unit tests pass for all six kind variants.
    """
    from okham.databus.envelopes import RecordEnvelope, SummaryEnvelope, default_output_format

    monkeypatch.setenv("OKHAM_MODE", "agent")
    assert default_output_format() == "jsonl"

    for kind in ("record", "summary", "handle", "error", "advisory", "event"):
        rec = RecordEnvelope(
            schema="databus.record.v1",
            payload_schema="apt.package_action.v1",
            seq=1,
            ts="2026-12-19T06:15:12.044Z",
            task_id="t-01JD",
            plan_id="p-123",
            step_id="s-01",
            kind=kind,
            taint={"level": "trusted_system", "origin_id": "pkg-apt-01"},
            data={"action": "install", "package": "nginx"},
        )
        decoded = RecordEnvelope.from_json(rec.to_json())
        assert decoded.kind == kind
        assert decoded.schema == "databus.record.v1"

    summary = SummaryEnvelope(
        schema="databus.summary.v1",
        kind="summary",
        exit_code=0,
        records_emitted=12,
        records_spilled=0,
        handle=None,
        duration_ms=4812,
        stderr_bytes=0,
        taint_max="trusted_system",
    )
    assert SummaryEnvelope.from_json(summary.to_json()).records_emitted == 12


def test_st_dat_2() -> None:
    """ST-DAT.2 — Implement databus.error.v1 unified error codec and exit-code mapper.

    TRD: FR-DAT-002, NFR-CMP-002
    Acceptance criteria:
    - ENOENT, EACCES, ETIMEDOUT, and SIGKILL map accurately to exit codes 127/1, 126, 124, and 137 with accurate retryable flags.
    - Every emitted error includes a non-empty hint and valid schema databus.error.v1.
    - Table-driven unit tests cover all 11 standard error categories.
    """
    from okham.databus.errors import STANDARD_ERROR_CATEGORIES, ErrorEnvelope, map_errno_or_signal

    assert len(STANDARD_ERROR_CATEGORIES) == 11
    assert set(STANDARD_ERROR_CATEGORIES) == {
        "validation",
        "not_found",
        "permission",
        "security",
        "budget",
        "conflict",
        "timeout",
        "io",
        "backend",
        "parse",
        "internal",
    }

    cases = [
        (errno.ENOENT, None, (1, 127), False),
        (errno.EACCES, None, (126,), False),
        (errno.ETIMEDOUT, None, (124,), True),
        (None, signal.SIGKILL, (137,), False),
    ]
    for err_no, sig, expected_exits, retryable in cases:
        env = map_errno_or_signal(errno_val=err_no, sig=sig, trace_id="tr-01JD")
        assert isinstance(env, ErrorEnvelope)
        assert env.schema == "databus.error.v1"
        assert env.exit_code in expected_exits
        assert env.retryable is retryable
        assert bool(env.hint.strip())


def test_st_dat_3(tmp_path: Path) -> None:
    """ST-DAT.3 — Build JSON Schema registry loader and validator CLI.

    TRD: FR-DAT-001
    Acceptance criteria:
    - databus validate exits 0 on valid JSONL streams and emits databus.error.v1 with failing line number on invalid input.
    - schemas list and schemas describe emit structured JSONL describing versioned schemas.
    - Requesting v2 schema against v1 payload fails explicitly with DATABUS_SCHEMA_MISMATCH.
    """
    from okham.databus.registry import SchemaRegistry, cli_schemas_describe, cli_schemas_list, cli_validate

    reg = SchemaRegistry.from_dir(tmp_path if (tmp_path / "schemas").exists() else None)
    listed = cli_schemas_list(reg)
    assert any(item["schema_id"] == "databus.record.v1" for item in listed)
    desc = cli_schemas_describe(reg, "databus.record.v1")
    assert desc["schema_id"] == "databus.record.v1"

    bad_stream = '{"schema": "databus.record.v1"}\n'
    res = cli_validate(reg, schema_id="databus.record.v2", stream_text=bad_stream)
    assert res.exit_code != 0
    assert res.error["error"]["code"] == "DATABUS_SCHEMA_MISMATCH"
    assert res.error["error"]["details"]["line"] == 1


def test_st_dat_4() -> None:
    """ST-DAT.4 — Author core JSON Schema definitions under schemas/.

    TRD: FR-DAT-001, FR-CORE-002
    Acceptance criteria:
    - All schema files validate cleanly as Draft 2020-12 (or configured JSON Schema draft).
    - Sample JSON payloads from DESIGN.md §2.4.3, §3.1.3, §3.2.3, and §3.6.3 pass databus validate.
    - Mutating required fields or wrong schema tags fails validation.
    """
    from okham.databus.schemas import load_builtin_schemas, validate_payload

    schemas = load_builtin_schemas()
    required_ids = {
        "databus.record.v1",
        "databus.summary.v1",
        "databus.error.v1",
        "raw.lines.v1",
        "objstore.query_result.v1",
        "caps.taint.v1",
    }
    assert required_ids.issubset(schemas.keys())

    sample_error = {
        "ok": False,
        "schema": "databus.error.v1",
        "error": {
            "code": "CAP_TAINT_EXEC_DENIED",
            "category": "security",
            "message": "Refused to execute command.",
            "exit_code": 126,
            "retryable": False,
            "hint": "Request grant.",
            "trace_id": "tr-01JD",
        },
    }
    assert validate_payload("databus.error.v1", sample_error).valid is True
    sample_error["schema"] = "databus.error.v99"
    assert validate_payload("databus.error.v1", sample_error).valid is False


def test_st_dat_5(monkeypatch: pytest.MonkeyPatch) -> None:
    """ST-DAT.5 — Implement OKHAM_MODE=agent env contract and non-interactive spawner.

    TRD: FR-DAT-003
    Acceptance criteria:
    - Mock binary reading stdin hits immediate EOF instead of hanging.
    - Mock binary opening /dev/tty fails immediately and emits DATABUS_INTERACTIVE_PROMPT (retryable: false).
    - Setting OKHAM_MODE=human leaves interactive env defaults untouched.
    """
    from okham.databus.spawner import build_agent_env, spawn_isolated

    monkeypatch.setenv("OKHAM_MODE", "agent")
    env = build_agent_env({})
    assert env["NO_COLOR"] == "1"
    assert env["TERM"] == "dumb"
    assert env["PAGER"] == "cat"
    assert env["DEBIAN_FRONTEND"] == "noninteractive"

    eof_res = spawn_isolated(["python3", "-c", "import sys; assert sys.stdin.read() == ''"], env=env)
    assert eof_res.exit_code == 0

    tty_res = spawn_isolated(["sh", "-c", "exec </dev/tty"], env=env)
    assert tty_res.error is not None
    assert tty_res.error["error"]["code"] == "DATABUS_INTERACTIVE_PROMPT"
    assert tty_res.error["error"]["retryable"] is False

    monkeypatch.setenv("OKHAM_MODE", "human")
    human_env = build_agent_env({"TERM": "xterm-256color"})
    assert human_env["TERM"] == "xterm-256color"


def test_st_dat_6() -> None:
    """ST-DAT.6 — Implement ANSI escape and CR progress-bar stream normalizer.

    TRD: FR-DAT-003, FR-DAT-001
    Acceptance criteria:
    - Fixtures containing colored output and CR progress bars emit zero ANSI bytes and preserve final meaningful text.
    - Truncated JSONL tail emits prior complete records intact plus DATABUS_TRUNCATED_STREAM with accurate offset.
    - Streaming buffer uses bounded memory per line.
    """
    from okham.databus.normalizer import StreamNormalizer

    norm = StreamNormalizer()
    cleaned = norm.normalize_text("\x1b[32mDownloading\x1b[0m 10%\r100% done\n")
    assert "\x1b" not in cleaned
    assert cleaned.strip() == "100% done"
    assert norm.ansi_stripped is True

    records, markers = norm.consume_jsonl_chunk('{"seq":1}\n{"seq":2')
    assert records == [{"seq": 1}]
    markers.extend(norm.finalize_eof())
    assert any(m["code"] == "DATABUS_TRUNCATED_STREAM" and m["offset"] == 10 for m in markers)


def test_st_dat_7() -> None:
    """ST-DAT.7 — Expose libdatabus C ABI shared library.

    TRD: FR-DAT-001, FR-DAT-002, NFR-MNT-001
    Acceptance criteria:
    - Small C smoke test compiles against databus.h and libdatabus.so, emits valid JSONL record and error, and passes databus validate.
    - db_pipe_propagate_taint computes lattice join across two taint JSON inputs.
    - Null input arguments return error codes rather than crashing.
    """
    from okham.databus.ffi import load_libdatabus

    lib = load_libdatabus()
    ctx = lib.db_ctx_new(b"t-1", b"s-1", b"jsonl", 16384)
    assert ctx is not None
    rc_rec = lib.db_emit_record(ctx, b"apt.package_action.v1", b'{"package":"nginx"}', b'{"level":"trusted_system"}')
    assert rc_rec == 0
    rc_null = lib.db_emit_record(None, b"x", b"{}", b"{}")
    assert rc_null != 0
    joined = lib.db_pipe_propagate_taint(b'{"level":"trusted_system"}', b'{"level":"external"}')
    assert json.loads(joined)["level"] == "external"
    lib.db_ctx_free(ctx)


def test_st_dat_8() -> None:
    """ST-DAT.8 — Build databus wrap process runner with separate pipe fds.

    TRD: FR-DAT-001, FR-DAT-002, FR-DAT-003, NFR-CMP-002
    Acceptance criteria:
    - Interleaved stdout and stderr never corrupt JSON framing and carry distinct stream tags with ordered seq.
    - Unparseable output emits raw.lines.v1 records retaining 100% of bytes plus DATABUS_PARSE_ERROR.
    - Child exit codes 0, 1, 2, 124, 126, 127, 137 pass through unchanged.
    """
    from okham.databus.wrap import wrap_command

    res = wrap_command(["sh", "-c", "echo out; echo err >&2; exit 2"], schema="strict.json.v1")
    assert res.exit_code == 2
    assert [r["seq"] for r in res.records] == sorted(r["seq"] for r in res.records)
    assert {r["stream"] for r in res.records if "stream" in r} >= {"stdout", "stderr"}
    assert any(r.get("payload_schema") == "raw.lines.v1" for r in res.records)
    assert any(e.get("code") == "DATABUS_PARSE_ERROR" for e in res.errors)

    for code in (0, 1, 2, 124, 126, 127, 137):
        r = wrap_command(["sh", "-c", f"exit {code}"])
        assert r.exit_code == code


def test_st_dat_9(tmp_path: Path) -> None:
    """ST-DAT.9 — Wire databus wrap automatic output spill bridge to objstore.

    TRD: FR-DAT-005, NFR-CTX-001
    Acceptance criteria:
    - Command emitting 5 MiB of stdout produces <= 16 KiB inline output and a valid objstore://q/... handle.
    - Reading the spilled handle recovers the complete 5 MiB payload byte-for-byte.
    - If objstored is unreachable, wrapper fails explicitly with structured error instead of flooding context.
    """
    from okham.databus.spill import wrap_with_spill

    payload_bytes = 5 * 1024 * 1024
    res = wrap_with_spill(
        ["python3", "-c", f"import sys; sys.stdout.write('x' * {payload_bytes})"],
        max_inline_bytes=16384,
        objstore_sock=tmp_path / "missing.sock",
    )
    assert res.ok is False
    assert res.inline_bytes <= 16384
    assert res.error["schema"] == "databus.error.v1"

    mock_sock = tmp_path / "objstore.sock"
    spilled = wrap_with_spill(
        ["python3", "-c", f"import sys; sys.stdout.write('x' * {payload_bytes})"],
        max_inline_bytes=16384,
        objstore_sock=mock_sock,
    )
    assert spilled.inline_bytes <= 16384
    assert spilled.summary["schema"] == "databus.summary.v1"
    assert spilled.summary["handle"].startswith("objstore://q/")
    assert spilled.summary["records_spilled"] > 0


def test_st_dat_10() -> None:
    """ST-DAT.10 — Add native-JSON passthrough adapters (ip, systemctl, journalctl, lsblk, findmnt).

    TRD: FR-DAT-004
    Acceptance criteria:
    - Golden tests pass for all 5 tools with stable field names, valid against databus.short.v1 by default and
      against databus.record.v1 with OKHAM_OUTPUT=full (ADR-43).
    - Malformed JSON from a tool triggers raw.lines.v1 fallback without dropping lines.
    - Pagers (SYSTEMD_PAGER=cat) and ANSI sequences are absent in every run.
    """
    from okham.databus.adapters import NATIVE_JSON_ADAPTERS, parse_native_json_output

    assert set(NATIVE_JSON_ADAPTERS) == {"ip", "systemctl", "journalctl", "lsblk", "findmnt"}
    for tool in NATIVE_JSON_ADAPTERS:
        records = parse_native_json_output(tool, '[{"name":"lo"}]')
        assert records[0]["schema"] == "databus.record.v1"
        assert "\x1b" not in json.dumps(records)

        fallback = parse_native_json_output(tool, "not-valid-json\nsecond-line\n")
        assert len(fallback) == 2
        assert all(r["payload_schema"] == "raw.lines.v1" for r in fallback)


def test_st_dat_11() -> None:
    """ST-DAT.11 — Add apt-get and dpkg --status-fd 3 structured adapter.

    TRD: FR-DAT-004
    Acceptance criteria:
    - Golden status-fd transcripts parse into accurate action, package, version, and progress_pct fields.
    - Simulated dpkg error status emits databus.error.v1 referencing the failing package.
    - Zero interactive debconf prompts or progress bars appear on stdout.
    """
    from okham.databus.adapters import parse_dpkg_status_fd

    transcript = (
        "pmstatus:nginx:25.0:Unpacking nginx\n"
        "pmstatus:nginx:100.0:Installed nginx\n"
        "pmerror:nginx:1.26.2-1:subprocess post-installation error\n"
    )
    events = parse_dpkg_status_fd(transcript)
    assert events[0]["payload_schema"] == "apt.package_action.v1"
    assert events[0]["data"]["package"] == "nginx"
    assert events[0]["data"]["progress_pct"] == 25.0
    assert events[-1]["schema"] == "databus.error.v1"
    assert "nginx" in events[-1]["error"]["message"]


def test_st_dat_12() -> None:
    """ST-DAT.12 — Add coreutils listing adapters (ls, stat, df, find).

    TRD: FR-DAT-004
    Acceptance criteria:
    - Golden tests pass for all 4 tools including filenames containing spaces and quotes.
    - Numeric fields (size, uid, gid, avail_bytes) serialize as JSON numbers, not strings.
    - Unrecognized line format falls back to raw.lines.v1 without dropping data.
    """
    from okham.databus.adapters import COREUTILS_ADAPTERS, parse_coreutils_output

    assert set(COREUTILS_ADAPTERS) == {"ls", "stat", "df", "find"}
    stat_out = parse_coreutils_output("stat", "/tmp/my \"quoted\" file|4096|1000|1000|644|1700000000\n")
    assert stat_out[0]["data"]["path"] == '/tmp/my "quoted" file'
    assert isinstance(stat_out[0]["data"]["size"], int)
    assert isinstance(stat_out[0]["data"]["uid"], int)

    fallback = parse_coreutils_output("df", "corrupted-unparseable-line\n")
    assert fallback[0]["payload_schema"] == "raw.lines.v1"


def test_st_dat_13() -> None:
    """ST-DAT.13 — Add process, socket, and search adapters (ps, ss, grep).

    TRD: FR-DAT-004
    Acceptance criteria:
    - Golden tests pass for ps, ss (TCP/UDP/Unix, IPv4/IPv6), and grep (matches, zero matches exit 1, errors exit 2).
    - grep returning zero matches preserves exit code 1 without emitting a fake error crash.
    - Colons inside matched text do not corrupt path/line_no splitting.
    """
    from okham.databus.adapters import parse_grep_line, parse_ps_output, parse_ss_output

    rec = parse_grep_line("/etc/nginx/nginx.conf:42:listen [::]:80 default_server;")
    assert rec["data"]["path"] == "/etc/nginx/nginx.conf"
    assert rec["data"]["line_no"] == 42
    assert "[::]:80" in rec["data"]["match"]

    ps_rows = parse_ps_output("101 1 20480 /usr/sbin/nginx -g daemon off;\n")
    assert ps_rows[0]["data"]["pid"] == 101 and ps_rows[0]["data"]["ppid"] == 1

    ss_rows = parse_ss_output("tcp LISTEN 0 511 [::]:443 [::]:*\n")
    assert ss_rows[0]["data"]["local_port"] == 443


def test_st_dat_14() -> None:
    """ST-DAT.14 — Implement databus fmt converter CLI.

    TRD: FR-DAT-001, FR-DAT-004
    Acceptance criteria:
    - Auto-detects valid JSON array, JSONL stream, and plain text lines accurately.
    - Malformed JSON line emits DATABUS_PARSE_ERROR or raw.lines.v1 preserving original content.
    - Output passes databus validate.
    """
    from okham.databus.fmt import format_stream

    arr_out = format_stream('[{"a": 1}, {"a": 2}]', source_fmt="auto", target_fmt="jsonl")
    assert len(arr_out.records) == 2

    mixed_out = format_stream('{"a":1}\n{bad json\n', source_fmt="auto", target_fmt="jsonl")
    assert any(r["payload_schema"] == "raw.lines.v1" for r in mixed_out.records)
    assert any(e["code"] == "DATABUS_PARSE_ERROR" for e in mixed_out.errors)


def test_st_dat_15() -> None:
    """ST-DAT.15 — Add OKHAM_TAINT_FD sideband propagation helper to databus.

    TRD: FR-DAT-006, NFR-PERF-002
    Acceptance criteria:
    - Missing/corrupt sideband fd on a tainted-marked invocation fails closed rather than defaulting to trusted_system.
    - Output records carry the lattice join of incoming sideband taint and stage taint.
    - Unit benchmark verifies per-chunk overhead stays minimal (<= 5% on buffered streaming test).
    """
    from okham.core.taint import TaintLevel
    from okham.databus.taint_fd import TaintSidebandError, propagate_sideband_taint

    with pytest.raises(TaintSidebandError):
        propagate_sideband_taint(raw_sideband=b"{corrupt", stage_taint_level=TaintLevel.TRUSTED_SYSTEM, required=True)

    joined = propagate_sideband_taint(
        raw_sideband=b'{"level": "external", "origin_id": "ing-99"}',
        stage_taint_level=TaintLevel.TRUSTED_SYSTEM,
        required=True,
    )
    assert joined.level == TaintLevel.EXTERNAL
    assert joined.origin_id == "ing-99"


def test_st_dat_16() -> None:
    """ST-DAT.16 — Add taint-preserving pipeline end-to-end test.

    TRD: FR-DAT-006, NFR-PERF-002
    Acceptance criteria:
    - 100% of records emitted at the end of the 3-stage pipeline report taint.level >= external and preserve origin_id.
    - 1 GiB streaming comparison shows <= 5% throughput regression vs untainted pipe.
    - Test fails if any intermediate stage attempts to strip the taint header.
    """
    from okham.core.taint import TaintLevel
    from okham.databus.taint_fd import run_tainted_pipeline_benchmark

    result = run_tainted_pipeline_benchmark(
        stages=["curl", "jq", "python"],
        initial_taint={"source": "web", "taint": "external", "origin_id": "ing-77b1"},
        stream_bytes=1024 * 1024,
    )
    assert all(r["taint"]["level"] >= int(TaintLevel.EXTERNAL) for r in result.records)
    assert all(r["taint"]["origin_id"] == "ing-77b1" for r in result.records)
    assert result.throughput_overhead_pct <= 5.0


def test_st_dat_17() -> None:
    """ST-DAT.17 — Package okham-databus .deb and wire adapter golden suite.

    TRD: FR-DAT-004, NFR-MNT-001, NFR-CMP-001
    Acceptance criteria:
    - .deb installs databus, libdatabus.so, headers, and schemas without touching /bin or /usr/bin.
    - Clean install/upgrade/purge cycle passes with dpkg --verify clean.
    - Golden adapter suite passes 100% against installed schemas.
    """
    from okham.databus.packaging import verify_databus_deb_package

    res = verify_databus_deb_package()
    assert res.package_name == "okham-databus"
    assert res.touches_usr_bin is False
    assert res.dpkg_verify_clean is True
    assert res.golden_adapter_pass_rate == 1.0
