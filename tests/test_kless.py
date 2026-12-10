from pathlib import Path

from kless import cli as kless

HERE = Path(__file__).parent
kless.COLOR = False


def run(capsys, *argv):
    kless.main(["--no-pager", "--color", "never", *argv, str(HERE / "samples" / "mixed.log")])
    kless.COLOR = False
    return capsys.readouterr().out.splitlines()


def test_json_line():
    r = kless.parse_body('{"time":"2026-12-09T10:00:00Z","level":"warning","msg":"hi","k":1}')
    assert r.level == 3 and r.msg == "hi" and r.fields == {"k": 1}
    assert r.ts.isoformat() == "2026-12-09T10:00:00+00:00"


def test_airflow_line():
    r = kless.parse_body("[2026-12-09T23:09:15.074+0000] {configuration.py:1077} WARNING - section not found")
    assert (r.level, r.logger, r.msg) == (3, "configuration.py:1077", "section not found")


def test_uvicorn_access_5xx_is_error():
    r = kless.parse_body('INFO:     1.2.3.4:0 - "GET /x HTTP/1.1" 500 Internal Server Error')
    assert r.level == 4 and r.access["status"] == "500"


def test_klog():
    r = kless.parse_body("E1209 10:03:30.000001       1 controller.go:200] failed to sync")
    assert r.level == 4 and r.logger == "controller.go:200"


def test_logfmt():
    r = kless.parse_body('level=warn msg="slow request" duration=1.52s')
    assert r.level == 3 and r.msg == "slow request" and r.fields == {"duration": "1.52s"}


def test_offset_timestamp_normalized_to_utc():
    assert kless.parse_ts("2026-12-09T12:00:00+0200").isoformat() == "2026-12-09T10:00:00+00:00"
    assert kless.parse_ts("2026-12-09T10:00:00.123456789Z").microsecond == 123456


def test_k8s_event():
    r = kless.from_json(
        {
            "reason": "BackOff",
            "type": "Warning",
            "message": "Back-off",
            "involvedObject": {"kind": "Pod", "name": "p", "namespace": "ns"},
            "lastTimestamp": "2026-12-09T10:00:00Z",
            "count": 3,
        }
    )
    assert r.level == 3 and r.logger == "BackOff" and r.msg == "Pod/p: Back-off" and r.source == "ns"


def test_splunk_row_unwraps_raw():
    r = kless.from_json(
        {
            "preview": False,
            "result": {
                "_raw": '{"level":"error","msg":"x"}',
                "_time": "2026-12-09T10:00:00.000+0000",
                "k8s.pod.name": "pod-a",
            },
        }
    )
    assert r.level == 4 and r.msg == "x" and r.source == "pod-a" and r.ts is not None


def test_end_to_end(capsys):
    out = run(capsys)
    text = "\n".join(out)
    assert "── 2026-12-09" in text
    assert "10:00:00.123 INFO  [web-7d4b9c8f6d-x2k9p/app] server listening" in text
    assert "+3m27s" in text  # gap marker between 10:00:02.5 and 10:03:30
    assert "ERROR [web-7d4b9c8f6d-x2k9p/sidecar] controller.go:200 failed to sync" in text
    assert "ZeroDivisionError: division by zero" in text
    assert any("main.go:42" in line and "┆" in line for line in out)  # go frame as continuation


def test_level_filter(capsys):
    out = run(capsys, "-l", "error")
    text = "\n".join(out)
    assert "server listening" not in text and "slow request" not in text
    assert "failed to sync" in text and "Task failed" in text


def test_grep_and_exclude(capsys):
    out = run(capsys, "-g", "sync|Task", "-v", "started")
    text = "\n".join(out)
    assert "failed to sync" in text and "Task failed" in text and "Task started" not in text


def test_structlog_console_not_mistaken_for_kubectl_timestamp(capsys):
    out = run(capsys)
    assert any("ERROR airflow.task.runner Task failed" in line for line in out)


def test_go_panic_starts_its_own_record(capsys):
    out = run(capsys)
    assert any(
        line.endswith("FATAL panic: runtime error: invalid memory address or nil pointer dereference") for line in out
    )


# ---- kubectl output (tables, describe, -o yaml, -o json) -------------------

KDIR = HERE / "samples" / "kubectl"


def run_file(capsys, name, *argv, color="never"):
    kless.main(["--no-pager", "--color", color, *argv, str(KDIR / name)])
    kless.COLOR = False
    return capsys.readouterr().out.splitlines()


def test_detect_mode():
    assert kless.detect_mode("NAME   READY   STATUS   RESTARTS   AGE") == "table"
    assert kless.detect_mode("LAST SEEN   TYPE      REASON   OBJECT   MESSAGE") == "table"
    assert kless.detect_mode("NAME   CPU(cores)   CPU%   MEMORY(bytes)   MEMORY%") == "table"
    assert kless.detect_mode("Name:             some-pod") == "describe"
    assert kless.detect_mode("apiVersion: v1") == "yaml"
    assert kless.detect_mode("INFO:     Uvicorn running on http://0.0.0.0:9091") == "log"
    assert kless.detect_mode("WARNING  DEPRECATED") == "log"  # 2 columns, no known header word


def test_table_rows_are_not_reformatted(capsys):
    out = run_file(capsys, "pods-wide.txt")
    assert out == (KDIR / "pods-wide.txt").read_text().splitlines()


def test_table_level_filter_keeps_header_and_problem_rows(capsys):
    out = run_file(capsys, "pods-wide.txt", "-l", "warn")
    names = [line.split()[1] for line in out[1:]]
    assert out[0].startswith("NAMESPACE")
    assert not any("scheduler" in n or "db-migrations" in n for n in names)  # Running 2/2, Completed 0/1
    for frag in ("triggerer-0", "Terminating", "Pending", "Init:CrashLoopBackOff", "OOMKilled"):
        assert any(frag in line for line in out), frag
    assert any("apiserver" in n for n in names)  # Running but 1/2 ready


def test_table_error_filter(capsys):
    out = run_file(capsys, "pods-wide.txt", "-l", "error")
    statuses = [line.split()[3] for line in out[1:]]
    assert statuses == ["CrashLoopBackOff", "Init:CrashLoopBackOff", "OOMKilled"]


def test_table_cell_colors():
    t = kless.Table("NAME   READY   STATUS             RESTARTS      AGE")
    kless.COLOR = True
    try:
        row, level = t.render_row("pod-a  0/1     CrashLoopBackOff   37 (2m ago)   41d")
        assert level == 4
        assert "\x1b[1;38;5;203mCrashLoopBackOff\x1b[0m" in row
        row, level = t.render_row("pod-b  0/1     Completed          0             2d")
        assert level is None and "\x1b[38;5;244m0/1\x1b[0m" in row  # READY dimmed for Completed
    finally:
        kless.COLOR = False


def test_unaligned_rows_fall_back_to_splitting():
    t = kless.Table("NAME   READY   STATUS    RESTARTS   AGE")
    spans = t.spans("a-much-longer-pod-name-than-the-header   1/1   Running   0   5s")
    assert [name for _, _, name in spans] == ["NAME", "READY", "STATUS", "RESTARTS", "AGE"]


def test_node_conditions_invert_pressure():
    assert kless.Table("  Type   Status").render_row("  MemoryPressure   False")[1] is None
    assert kless.Table("  Type   Status").render_row("  DiskPressure     True")[1] == 4
    assert kless.Table("  Type   Status").render_row("  Ready            False")[1] == 4


def test_multiple_tables(capsys):
    out = run_file(capsys, "get-all.txt", "-l", "warn")
    text = "\n".join(out)
    assert "redis-0" not in text and "triggerer-0" in text
    assert "<pending>" in text  # LoadBalancer still waiting for an IP
    assert "pgbouncer" in text and "deployment.apps/example-namespace-1234-scheduler" not in text


def test_events_table(capsys):
    out = run_file(capsys, "events.txt", "-l", "warn")
    assert len(out) == 3 and all("Warning" in line for line in out[1:])


def test_describe_preserves_text_and_finds_tables(capsys):
    out = run_file(capsys, "describe-pod.txt")
    assert out == (KDIR / "describe-pod.txt").read_text().splitlines()
    colored = "\n".join(run_file(capsys, "describe-pod.txt", color="always"))
    assert "\x1b[1;38;5;252m  Type     Reason   Age" in colored  # events sub-table header
    assert "\x1b[1;38;5;203mOOMKilled\x1b[0m" in colored
    assert "\x1b[1;38;5;203m137\x1b[0m" in colored  # non-zero exit code


def test_yaml(capsys):
    out = run_file(capsys, "pod.yaml")
    assert out == (KDIR / "pod.yaml").read_text().splitlines()
    colored = "\n".join(run_file(capsys, "pod.yaml", color="always"))
    assert "\x1b[1;38;5;203mCrashLoopBackOff\x1b[0m" in colored
    assert "\x1b[38;5;71mRunning\x1b[0m" in colored
    # block scalar bodies are not parsed as keys
    assert "exec airflow triggerer" in colored


def test_pretty_json_document(capsys):
    out = run_file(capsys, "pod.json")
    import json

    assert json.loads("\n".join(out))["metadata"]["name"] == "example-namespace-1234-triggerer-0"


def test_event_list_json_renders_as_sorted_log(capsys):
    out = run_file(capsys, "events.json")
    recs = [line for line in out if line[:2].isdigit()]
    assert recs[0].startswith("23:40:00.000 INFO") and "Pulled" in recs[0]
    assert recs[1].startswith("23:50:00.000 WARN") and "BackOff" in recs[1]


def test_lone_brace_that_is_not_json_is_not_swallowed(tmp_path, capsys):
    p = tmp_path / "x.log"
    p.write_text("{\n  'python': 'dict'\n}\nINFO: after\n")
    kless.main(["--no-pager", "--color", "never", str(p)])
    out = capsys.readouterr().out
    assert "'python': 'dict'" in out and "after" in out


def test_mode_resets_between_files(capsys):
    kless.main(["--no-pager", "--color", "never", str(KDIR / "sts.txt"), str(HERE / "samples" / "mixed.log")])
    out = capsys.readouterr().out
    assert "NAME" in out and "10:00:00.123 INFO" in out
