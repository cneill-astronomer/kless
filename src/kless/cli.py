"""kless: a pretty-printer and pager for Kubernetes logs.

Reads kubectl logs (with or without --timestamps / --prefix), CRI log files,
Splunk JSON exports, and Kubernetes event-exporter JSON. Also colors other
kubectl output: `get` tables (by column), `describe`, `-o yaml`, and `-o json`. Understands JSON
(structlog, zap, logrus), logfmt, klog, Airflow, uvicorn, and Python logging
lines, plus Python / Go / Java stack traces. Output is colored and piped
through `less -R`, like `git log`.

Stdlib only. Python 3.9+.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
from datetime import datetime, timedelta, timezone

from kless import __version__

# --------------------------------------------------------------------------
# Color
# --------------------------------------------------------------------------

COLOR = True

STYLE = {
    "time": "38;5;245",
    "date_sep": "1;38;5;189",
    "gap": "38;5;240",
    "gutter": "38;5;238",
    "logger": "38;5;110",
    "key": "38;5;75",
    "eq": "38;5;240",
    "str": "38;5;150",
    "num": "38;5;180",
    "const": "38;5;176",
    "punct": "38;5;244",
    "url": "4;38;5;111",
    "ip": "38;5;176",
    "method": "1;38;5;81",
    "path": "38;5;253",
    "quoted": "38;5;150",
    "dur": "38;5;180",
    "bad": "1;38;5;203",
    "warnword": "38;5;214",
    "good": "38;5;71",
    "tb_head": "1;38;5;203",
    "tb_file_app": "1;38;5;117",
    "tb_file_lib": "38;5;67",
    "tb_line": "38;5;180",
    "tb_func": "38;5;222",
    "tb_code": "38;5;250",
    "tb_caret": "38;5;203",
    "tb_exc": "1;38;5;203",
    "tb_exc_msg": "38;5;210",
    "tb_chain": "3;38;5;214",
    "tb_pipe": "38;5;240",
    "thead": "1;38;5;252",
    "done": "38;5;108",
    "comment": "3;38;5;244",
    "key_top": "1;38;5;75",
}

# Level number -> (label, label style, message base style)
LEVELS = {
    0: ("TRACE", "38;5;240", "38;5;244"),
    1: ("DEBUG", "38;5;244", "38;5;246"),
    2: ("INFO ", "38;5;71", ""),
    3: ("WARN ", "1;38;5;214", "38;5;222"),
    4: ("ERROR", "1;38;5;203", "38;5;210"),
    5: ("FATAL", "1;97;41", "1;38;5;210"),
}
LEVEL_NAMES = {
    "trace": 0,
    "t": 0,
    "debug": 1,
    "dbug": 1,
    "d": 1,
    "verbose": 1,
    "info": 2,
    "information": 2,
    "notice": 2,
    "i": 2,
    "normal": 2,
    "warn": 3,
    "warning": 3,
    "w": 3,
    "error": 4,
    "err": 4,
    "eror": 4,
    "e": 4,
    "exception": 4,
    "critical": 5,
    "crit": 5,
    "fatal": 5,
    "panic": 5,
    "alert": 5,
    "emerg": 5,
    "emergency": 5,
    "f": 5,
    "dpanic": 5,
}

# Hash palette for IDs, pods, and sources: distinguishable 256-color codes.
HASH_PALETTE = [
    "38;5;81",
    "38;5;114",
    "38;5;209",
    "38;5;219",
    "38;5;216",
    "38;5;117",
    "38;5;156",
    "38;5;211",
    "38;5;223",
    "38;5;141",
    "38;5;109",
    "38;5;215",
    "38;5;158",
    "38;5;183",
    "38;5;43",
    "38;5;174",
]


def paint(text: str, style: str) -> str:
    if not COLOR or not style or not text:
        return text
    return f"\x1b[{style}m{text}\x1b[0m"


def hashed(text: str, key: str | None = None) -> str:
    digest = hashlib.md5((key or text).encode()).digest()
    return paint(text, HASH_PALETTE[digest[0] % len(HASH_PALETTE)])


def parse_level(value) -> int | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        # bunyan/pino numeric levels
        n = int(value)
        for threshold, lvl in ((60, 5), (50, 4), (40, 3), (30, 2), (20, 1), (10, 0)):
            if n >= threshold:
                return lvl
        return None
    return LEVEL_NAMES.get(str(value).strip().lower())


# --------------------------------------------------------------------------
# Timestamps
# --------------------------------------------------------------------------

_TS_RE = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})[T ,]+(\d{2}):(\d{2}):(\d{2})(?:[.,](\d+))?"
    r"\s*(Z|UTC|[+-]\d{2}:?\d{2})?$"
)


def parse_ts(value) -> datetime | None:
    """Parse an ISO-ish timestamp or epoch number into an aware UTC datetime."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, (int, float)):
        v = float(value)
        if v > 1e17:
            v /= 1e9  # ns
        elif v > 1e14:
            v /= 1e6  # us
        elif v > 1e11:
            v /= 1e3  # ms
        try:
            return datetime.fromtimestamp(v, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return None
    s = str(value).strip()
    if s.replace(".", "", 1).isdigit():
        return parse_ts(float(s))
    m = _TS_RE.match(s)
    if not m:
        return None
    y, mo, d, h, mi, se, frac, tz = m.groups()
    micro = int((frac or "0")[:6].ljust(6, "0"))
    try:
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(se), micro)
    except ValueError:
        return None
    if tz and tz not in ("Z", "UTC"):
        sign = 1 if tz[0] == "+" else -1
        digits = tz[1:].replace(":", "")
        offset = timedelta(hours=int(digits[:2]), minutes=int(digits[2:]))
        dt = dt - sign * offset
    return dt.replace(tzinfo=timezone.utc)


def fmt_duration(delta: timedelta) -> str:
    secs = int(delta.total_seconds())
    parts = []
    for unit, size in (("d", 86400), ("h", 3600), ("m", 60), ("s", 1)):
        if secs >= size or (unit == "s" and not parts):
            parts.append(f"{secs // size}{unit}")
            secs %= size
    return "".join(parts[:2])


# --------------------------------------------------------------------------
# Inline highlighting (the "vim syntax" for free text)
# --------------------------------------------------------------------------

_ID_RE = (
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b"  # uuid
    r"|\bc[a-z0-9]{24}\b"  # cuid (Astro ids)
    r"|\b[a-z][a-z0-9]*(?:-[a-z0-9]+)*-[a-z0-9]{8,10}-[a-z0-9]{5}\b"  # deployment pod
    r"|\b[a-z]+-[a-z]+-\d{4}(?:-[a-z0-9-]+)?\b"  # Astro release / namespace
    r"|\bip-\d+-\d+-\d+-\d+(?:\.[\w.-]+)?\b"  # AWS node names
)

INLINE_RE = re.compile(
    r"(?P<url>\b(?:https?|wss?|grpc|s3|gs|abfss?)://[^\s\"'<>)\]]+)"
    r"|(?P<ts>\b\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z\b|[+-]\d{2}:?\d{2})?"
    r"|\b(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun), \d{1,2} [A-Z][a-z]{2} \d{4} \d{2}:\d{2}:\d{2}(?: [+-]\d{4}| UTC| GMT)?)"
    r"|(?P<httpq>\"HTTP/[\d.]+ (?P<httpq_code>\d{3})[^\"]*\")"
    r"|(?P<method>\b(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b)(?P<msp>\s+)(?P<mpath>/[^\s\"]*)"
    r"|(?P<kv>\b[A-Za-z_][\w.\-]*)=(?P<kvval>\"(?:[^\"\\]|\\.)*\"|'[^']*'|[^\s,;)\]}]+)"
    r"|(?P<id>" + _ID_RE + r")"
    r"|(?P<ip>\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b)"
    r"|(?P<quoted>\"(?:[^\"\\]|\\.)*\"|'[^'\s][^']*')"
    r"|(?P<bad>(?i:\b(?:errors?|err|failed|failures?|fail(?:s|ing)?|fatal|panic(?:ked)?|exceptions?"
    r"|traceback|timeout|timed out|refused|denied|forbidden|unauthori[sz]ed|killed|oomkilled|oom"
    r"|crashloopbackoff|evicted|unhealthy|died|dead|unreachable|invalid|exceeded|aborted"
    r"|backoff|imagepullbackoff|errimagepull|sigkill|sigterm|preempted|terminated)\b))"
    r"|(?P<warnw>(?i:\b(?:warn(?:ing)?|deprecated|deprecation|retry(?:ing)?|retries|retried|slow"
    r"|throttl\w*|degraded|missing|not found|skipp(?:ed|ing)|pending|waiting|restart(?:ed|ing)?)\b))"
    r"|(?P<good>(?i:\b(?:success(?:ful(?:ly)?)?|succeeded|ok|ready|healthy|connected|started"
    r"|completed|done|running|scheduled|created|pulled)\b))"
    r"|(?P<dur>\b\d+(?:\.\d+)?(?:ns|us|µs|ms|s|m|h)\b)"
    r"|(?P<num>(?<![\w.])-?\d+(?:\.\d+)?(?![\w.]))"
)


def status_style(code: str) -> str:
    c = code[:1]
    return {"2": "good", "3": "const", "4": "warnword", "5": "bad"}.get(c, "num")


def highlight(text: str, base: str = "") -> str:
    """Color tokens in free text; plain stretches get the `base` style."""
    if not COLOR:
        return text
    out = []
    pos = 0
    for m in INLINE_RE.finditer(text):
        if m.start() > pos:
            out.append(paint(text[pos : m.start()], base))
        kind = m.lastgroup
        tok = m.group(0)
        if m.group("httpq"):
            out.append(paint(tok, STYLE[status_style(m.group("httpq_code"))]))
        elif m.group("method"):
            out.append(paint(m.group("method"), STYLE["method"]))
            out.append(m.group("msp"))
            out.append(paint(m.group("mpath"), STYLE["path"]))
        elif m.group("kv"):
            out.append(paint(m.group("kv"), STYLE["key"]))
            out.append(paint("=", STYLE["eq"]))
            out.append(color_scalar_text(m.group("kvval")))
        elif kind == "id":
            out.append(hashed(tok))
        elif kind == "ts":
            out.append(paint(tok, STYLE["time"]))
        elif kind == "dur":
            out.append(paint(tok, STYLE["dur"]))
        elif kind == "warnw":
            out.append(paint(tok, STYLE["warnword"]))
        else:
            out.append(paint(tok, STYLE.get(kind, base)))
        pos = m.end()
    if pos < len(text):
        out.append(paint(text[pos:], base))
    return "".join(out)


_NUM_FULL = re.compile(r"^-?\d+(?:\.\d+)?(?:e[+-]?\d+)?$", re.I)
_ID_FULL = re.compile(r"^(?:" + _ID_RE + r")$")


def color_scalar_text(s: str) -> str:
    """Color a raw value token (from logfmt or key=value text)."""
    if _NUM_FULL.match(s):
        return paint(s, STYLE["num"])
    if s in ("true", "false", "null", "nil", "None", "True", "False"):
        return paint(s, STYLE["const"])
    inner = s[1:-1] if len(s) >= 2 and s[0] == s[-1] and s[0] in "\"'" else s
    if _ID_FULL.match(inner):
        return hashed(s, inner)
    if re.match(r"^\w+://", inner):
        return paint(s, STYLE["url"])
    return paint(s, STYLE["str"])


def color_json(value, indent: int | None = None, level: int = 0, key: str | None = None) -> str:
    """jq-style colored JSON. Status-like keys (phase, reason, ready, ...) get status colors."""
    pad = " " * (indent * (level + 1)) if indent else ""
    end_pad = " " * (indent * level) if indent else ""
    nl = "\n" if indent else ""
    sep = ", " if not indent else ","
    if isinstance(value, dict):
        if not value:
            return paint("{}", STYLE["punct"])
        items = [
            f"{pad}{paint(json.dumps(k), STYLE['key'])}{paint(':', STYLE['punct'])} "
            f"{color_json(v, indent, level + 1, k)}"
            for k, v in value.items()
        ]
        return paint("{", STYLE["punct"]) + nl + (sep + nl).join(items) + nl + end_pad + paint("}", STYLE["punct"])
    if isinstance(value, list):
        if not value:
            return paint("[]", STYLE["punct"])
        items = [f"{pad}{color_json(v, indent, level + 1)}" for v in value]
        return paint("[", STYLE["punct"]) + nl + (sep + nl).join(items) + nl + end_pad + paint("]", STYLE["punct"])
    k = (key or "").lower()
    if k in SEM_KEYS and (isinstance(value, str) or (isinstance(value, bool) and k in ("ready", "started"))):
        kind = classify_status(str(value)) if isinstance(value, str) else ("good" if value else "bad")
        if kind and not (isinstance(value, str) and value.lower() in ("true", "false")):
            return paint(json.dumps(value), kind_style(kind))
    if k == "exitcode" and isinstance(value, int) and not isinstance(value, bool):
        return paint(json.dumps(value), STYLE["done"] if value == 0 else STYLE["bad"])
    if k == "restartcount" and isinstance(value, int) and not isinstance(value, bool):
        return paint(
            json.dumps(value), STYLE["punct"] if value == 0 else STYLE["warnword"] if value < 10 else STYLE["bad"]
        )
    if isinstance(value, bool) or value is None:
        return paint(json.dumps(value), STYLE["const"])
    if isinstance(value, (int, float)):
        return paint(json.dumps(value), STYLE["num"])
    s = str(value)
    if _ID_FULL.match(s):
        return hashed(json.dumps(s), s)
    return paint(json.dumps(s), STYLE["str"])


def field_value(v) -> str:
    if isinstance(v, (dict, list)):
        return color_json(v)
    if isinstance(v, bool) or v is None:
        return paint(json.dumps(v), STYLE["const"])
    if isinstance(v, (int, float)):
        return paint(str(v), STYLE["num"])
    s = str(v)
    shown = s if s and not re.search(r"[\s\"=]", s) else json.dumps(s)
    if _ID_FULL.match(s):
        return hashed(shown, s)
    if re.match(r"^\w+://", s):
        return paint(shown, STYLE["url"])
    return paint(shown, STYLE["str"])


# --------------------------------------------------------------------------
# Stack traces
# --------------------------------------------------------------------------

_TB_PIPE = re.compile(r"^(\s*(?:[|+]\s?)*\s*)(.*)$")
_PY_FILE = re.compile(r'^(File )"([^"]+)", line (\d+)(?:, in (.+))?$')
_PY_EXC = re.compile(
    r"^((?:[A-Za-z_][\w]*\.)*[A-Z]\w*(?:Error|Exception|Exit|Interrupt|Group|Warning|Timeout|Fault|Failure)\w*)(:.*)?$"
)
_GO_FRAME = re.compile(r"^(/\S+\.go):(\d+)(.*)$")
_JAVA_AT = re.compile(r"^(at )([\w$.<>]+)\(([^)]*)\)$")
_LIB_PATH = re.compile(r"site-packages|dist-packages|/lib/python\d|/usr/local/go/|/go/pkg/mod/|<frozen")

TB_START = re.compile(
    r"^\s*(?:[|+]\s*)*(?:Traceback \(most recent call last\):|Exception Group Traceback|"
    r"panic: |goroutine \d+ \[|Exception in thread |Caused by: |at [\w$.]+\()"
)


def is_trace_line(line: str) -> bool:
    body = _TB_PIPE.match(line).group(2)
    return bool(
        TB_START.match(line)
        or _PY_FILE.match(body)
        or _GO_FRAME.match(body)
        or _JAVA_AT.match(body)
        or re.match(r"^[\^~]+$", body)
        or re.match(r"^\+?-[-+]+(?: \d+ -+)?$", body.strip())
    )


def render_trace_line(line: str, base: str = "") -> str:
    m = _TB_PIPE.match(line)
    lead, body = m.group(1), m.group(2)
    lead_c = paint(lead, STYLE["tb_pipe"])
    if not COLOR:
        return line
    if re.match(r"^(?:Exception Group )?Traceback \(most recent call last\):", body):
        return lead_c + paint(body, STYLE["tb_head"])
    if re.match(r"^(During handling of the above exception|The above exception was the direct cause)", body):
        return lead_c + paint(body, STYLE["tb_chain"])
    fm = _PY_FILE.match(body)
    if fm:
        path_style = STYLE["tb_file_lib"] if _LIB_PATH.search(fm.group(2)) else STYLE["tb_file_app"]
        out = (
            paint("File ", STYLE["punct"])
            + paint(f'"{fm.group(2)}"', path_style)
            + paint(", line ", STYLE["punct"])
            + paint(fm.group(3), STYLE["tb_line"])
        )
        if fm.group(4):
            out += paint(", in ", STYLE["punct"]) + paint(fm.group(4), STYLE["tb_func"])
        return lead_c + out
    if re.match(r"^[\^~]+$", body):
        return lead_c + paint(body, STYLE["tb_caret"])
    if re.match(r"^\+?-[-+]+(?: \d+ -+)?$", body.strip()):
        return lead_c + paint(body, STYLE["tb_pipe"])
    em = _PY_EXC.match(body)
    if em:
        return lead_c + paint(em.group(1), STYLE["tb_exc"]) + highlight(em.group(2) or "", STYLE["tb_exc_msg"])
    if body.startswith("panic: ") or body.startswith("fatal error: "):
        return lead_c + paint(body, STYLE["tb_exc"])
    if re.match(r"^goroutine \d+ \[", body):
        return lead_c + paint(body, STYLE["tb_chain"])
    gm = _GO_FRAME.match(body)
    if gm:
        style = STYLE["tb_file_lib"] if _LIB_PATH.search(gm.group(1)) else STYLE["tb_file_app"]
        return (
            lead_c
            + paint(gm.group(1), style)
            + paint(":", STYLE["punct"])
            + paint(gm.group(2), STYLE["tb_line"])
            + paint(gm.group(3), STYLE["punct"])
        )
    jm = _JAVA_AT.match(body)
    if jm:
        return (
            lead_c
            + paint(jm.group(1), STYLE["punct"])
            + paint(jm.group(2), STYLE["tb_func"])
            + paint(f"({jm.group(3)})", STYLE["tb_file_lib"])
        )
    if body.startswith("Caused by: "):
        return lead_c + paint("Caused by: ", STYLE["tb_chain"]) + highlight(body[11:], STYLE["tb_exc_msg"])
    if lead.strip() or line.startswith("    "):
        # source line inside a frame
        return lead_c + paint(body, STYLE["tb_code"])
    return lead_c + highlight(body, base)


# --------------------------------------------------------------------------
# Parsing
# --------------------------------------------------------------------------

ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")

# kubectl logs --prefix:   [pod/name/container] ...
KUBECTL_PREFIX = re.compile(r"^\[(?:pod|po|deployment|deploy|sts|statefulset|job|ds)/([^/\]\s]+)/([^\]\s]+)\] ")
# kubectl logs --timestamps / CRI files:  2026-12-09T23:09:13.930123456Z [stdout F ]...
K8S_TS = re.compile(
    r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})) (?:(?:stdout|stderr) [FP] )?"
)

AIRFLOW = re.compile(r"^\[(?P<ts>[^\]]+)\] \{(?P<logger>[^}]+)\} (?P<lvl>[A-Z]+) - ?(?P<msg>.*)$")
UVICORN = re.compile(r"^(?P<lvl>TRACE|DEBUG|INFO|WARNING|ERROR|CRITICAL):\s+(?P<msg>.*)$")
ACCESS = re.compile(
    r'^(?P<client>\S+) - "(?P<method>[A-Z]+) (?P<path>\S+) (?P<proto>HTTP/[\d.]+)" (?P<status>\d{3})(?P<rest>.*)$'
)
KLOG = re.compile(
    r"^(?P<sev>[IWEF])(?P<mm>\d{2})(?P<dd>\d{2}) (?P<time>\d{2}:\d{2}:\d{2}\.\d+)\s+\d+ (?P<logger>[^\]]+)\] (?P<msg>.*)$"
)
STRUCTLOG_CONSOLE = re.compile(
    r"^\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?)\]?\s+"
    r"\[(?P<lvl>[a-zA-Z]+)\s*\]\s+(?P<msg>.*)$"
)
GENERIC = re.compile(
    r"^\[?(?P<ts>\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?\s*(?:Z|UTC|[+-]\d{2}:?\d{2})?)\]?"
    r"[\s|:\-]+\[?(?P<lvl>(?i:trace|debug|info|notice|warn|warning|error|err|critical|crit|fatal|panic))\]?"
    r"[\s|:\-]+(?P<msg>.*)$"
)
LOGFMT_PAIR = re.compile(r'([A-Za-z_][\w.\-/]*)=("(?:[^"\\]|\\.)*"|\S*)')
LOGFMT_LINE = re.compile(r'^(?:[A-Za-z_][\w.\-/]*=(?:"(?:[^"\\]|\\.)*"|\S*)\s*){2,}$')
BARE_LEVEL = re.compile(r"^(?P<lvl>TRACE|DEBUG|INFO|WARN|WARNING|ERROR|CRITICAL|FATAL|PANIC)\b[\s:\]\-]+(?P<msg>.*)$")

TS_KEYS = ("timestamp", "time", "ts", "@timestamp", "asctime", "datetime", "date", "t", "eventTime")
LEVEL_KEYS = ("level", "levelname", "severity", "lvl", "log.level", "loglevel", "log_level", "@level", "level_name")
MSG_KEYS = ("event", "msg", "message", "@message", "log", "text")
LOGGER_KEYS = ("logger", "logger_name", "name", "caller", "module", "component_name")
TRACE_KEYS = ("exception", "exc_info", "exc_text", "stack", "stacktrace", "stack_trace", "error.stack", "traceback")


class Record:
    __slots__ = ("ts", "level", "logger", "msg", "fields", "source", "extra_lines", "access")

    def __init__(self, ts=None, level=None, logger=None, msg="", fields=None, source=None):
        self.ts = ts
        self.level = level
        self.logger = logger
        self.msg = msg
        self.fields = fields or {}
        self.source = source
        self.extra_lines: list[str] = []
        self.access = None


def _pop_first(d: dict, keys) -> tuple:
    for k in keys:
        if k in d:
            return k, d.pop(k)
    return None, None


def from_json(obj: dict, source=None) -> Record:
    # Splunk export rows: {"preview":false,"result":{"_raw": ..., ...}}
    if isinstance(obj.get("result"), dict) and "_raw" in obj["result"]:
        obj = obj["result"]
    if "_raw" in obj and isinstance(obj["_raw"], str):
        pod = obj.get("k8s.pod.name")
        container = obj.get("k8s.container.name")
        src = source or ("/".join(x for x in (pod, container) if x) or None)
        rec = parse_body(obj["_raw"].rstrip("\n"), src)
        if rec is None:
            rec = Record(msg=obj["_raw"], source=src)
        if rec.ts is None:
            rec.ts = parse_ts(obj.get("_time"))
        return rec

    # Kubernetes Event (event-exporter, kubectl get events -o json)
    if "involvedObject" in obj and "reason" in obj:
        io = obj.get("involvedObject") or {}
        ts = None
        for k in ("lastTimestamp", "eventTime", "firstTimestamp"):
            ts = parse_ts(obj.get(k))
            if ts:
                break
        if ts is None:
            ts = parse_ts((obj.get("metadata") or {}).get("creationTimestamp"))
        level = 3 if obj.get("type") == "Warning" else 2
        message = str(obj.get("message") or "").rstrip("\n")
        first, *rest = message.split("\n") or [""]
        kind = io.get("kind", "")
        name = io.get("name", "")
        rec = Record(
            ts=ts,
            level=level,
            logger=obj.get("reason"),
            msg=f"{kind}/{name}: {first}" if kind or name else first,
            source=source or io.get("namespace"),
        )
        count = obj.get("count")
        if count and count != 1:
            rec.fields["count"] = count
        comp = (obj.get("source") or {}).get("component") or obj.get("reportingComponent")
        if comp:
            rec.fields["from"] = comp
        rec.extra_lines = rest
        return rec

    d = dict(obj)
    _, ts = _pop_first(d, TS_KEYS)
    _, lvl = _pop_first(d, LEVEL_KEYS)
    if isinstance(lvl, dict):  # e.g. {"level": {"name": "info"}}
        lvl = lvl.get("name")
    _, msg = _pop_first(d, MSG_KEYS)
    _, logger = _pop_first(d, LOGGER_KEYS)
    rec = Record(ts=parse_ts(ts), level=parse_level(lvl), logger=logger, source=source)
    if isinstance(msg, (dict, list)):
        d["message"] = msg
        msg = ""
    msg = "" if msg is None else str(msg)
    first, *rest = msg.split("\n")
    rec.msg = first
    rec.extra_lines = [x for x in rest if x.strip()]
    for k in TRACE_KEYS:
        v = d.get(k)
        if isinstance(v, str) and "\n" in v.strip():
            rec.extra_lines.extend(v.rstrip("\n").split("\n"))
            del d[k]
        elif isinstance(v, list) and v and all(isinstance(x, dict) for x in v) and k == "exception":
            # structlog dict_tracebacks
            for exc in v:
                rec.extra_lines.append(f"{exc.get('exc_type', 'Exception')}: {exc.get('exc_value', '')}")
                for fr in exc.get("frames", []) or []:
                    rec.extra_lines.append(
                        f'  File "{fr.get("filename")}", line {fr.get("lineno")}, in {fr.get("name")}'
                    )
            del d[k]
    rec.fields = d
    if rec.level is None and isinstance(d.get("error"), (str, dict)) and d.get("error"):
        rec.level = 4
    return rec


def from_logfmt(line: str, source=None) -> Record:
    d = {}
    for k, v in LOGFMT_PAIR.findall(line):
        if v.startswith('"'):
            try:
                v = json.loads(v)
            except ValueError:
                v = v[1:-1]
        d[k] = v
    return from_json(d, source)


def parse_body(body: str, source=None) -> Record | None:
    """Parse one log line body (k8s prefixes already removed)."""
    s = body.strip()
    if s.startswith("{") and s.endswith("}"):
        try:
            obj = json.loads(s)
            if isinstance(obj, dict):
                return from_json(obj, source)
        except ValueError:
            pass

    m = AIRFLOW.match(body)
    if m:
        return Record(parse_ts(m["ts"]), parse_level(m["lvl"]), m["logger"], m["msg"], source=source)

    m = UVICORN.match(body)
    if m:
        rec = Record(level=parse_level(m["lvl"]), msg=m["msg"], source=source)
        a = ACCESS.match(m["msg"])
        if a:
            rec.access = a.groupdict()
            code = int(a["status"])
            if code >= 500:
                rec.level = max(rec.level or 0, 4)
            elif code >= 400:
                rec.level = max(rec.level or 0, 3)
        return rec

    m = KLOG.match(body)
    if m:
        year = datetime.now(timezone.utc).year
        ts = parse_ts(f"{year}-{m['mm']}-{m['dd']}T{m['time']}Z")
        return Record(ts, parse_level(m["sev"].lower()), m["logger"], m["msg"], source=source)

    m = STRUCTLOG_CONSOLE.match(body)
    if m and parse_level(m["lvl"]) is not None:
        rec = Record(parse_ts(m["ts"]), parse_level(m["lvl"]), msg=m["msg"].rstrip(), source=source)
        # trailing "[logger.name]" from structlog console renderer
        lm = re.match(r"^(.*?)\s+\[([\w.]+)\]\s*(.*)$", rec.msg)
        if lm:
            rec.msg = (lm.group(1) + ("  " + lm.group(3) if lm.group(3) else "")).rstrip()
            rec.logger = lm.group(2)
        return rec

    m = GENERIC.match(body)
    if m:
        rec = Record(parse_ts(m["ts"]), parse_level(m["lvl"]), msg=m["msg"], source=source)
        lm = re.match(r"^\[([\w.\-]+)\]\s+(.*)$", rec.msg)  # "[logger.name] message"
        if lm:
            rec.logger, rec.msg = lm.group(1), lm.group(2)
        # zap console: msg\tlogger\tmessage\t{json}
        parts = rec.msg.split("\t")
        if len(parts) > 1:
            tail = parts[-1].strip()
            if tail.startswith("{") and tail.endswith("}"):
                try:
                    rec.fields = json.loads(tail)
                    parts = parts[:-1]
                except ValueError:
                    pass
            if len(parts) >= 3:
                rec.logger = parts[0]
                parts = parts[1:]
            rec.msg = "  ".join(p for p in parts if p)
        return rec

    if LOGFMT_LINE.match(s) and re.search(r"\b(?:level|lvl|msg|time|ts|severity)=", s):
        return from_logfmt(s, source)

    m = BARE_LEVEL.match(body)
    if m:
        return Record(level=parse_level(m["lvl"]), msg=m["msg"], source=source)

    return None


# --------------------------------------------------------------------------
# kubectl output: get tables, describe, -o yaml, -o json
# --------------------------------------------------------------------------

STATUS_GOOD = {
    "running",
    "ready",
    "active",
    "bound",
    "true",
    "available",
    "healthy",
    "deployed",
    "established",
    "synced",
    "ok",
    "up",
    "scheduled",
    "pulled",
    "created",
    "started",
    "successfulcreate",
    "successfuldelete",
    "scalingreplicaset",
    "sawcompletedjob",
    "successfulattachvolume",
    "success",
    "valid",
    "accepted",
    "programmed",
    "resolvedrefs",
}
STATUS_DONE = {"completed", "complete", "succeeded"}
STATUS_WARN = {
    "pending",
    "containercreating",
    "podinitializing",
    "terminating",
    "schedulingdisabled",
    "warning",
    "progressing",
    "suspended",
    "waiting",
    "pulling",
    "killing",
    "terminated",
    "released",
    "scaling",
    "updating",
    "preempting",
    "nominated",
    "cordoned",
    "degraded",
    "outofsync",
    "missing",
    "rebooted",
    "notscheduled",
    "draining",
    "provisioning",
}
STATUS_BAD = {
    "false",
    "error",
    "failed",
    "failure",
    "crashloopbackoff",
    "oomkilled",
    "evicted",
    "imagepullbackoff",
    "errimagepull",
    "errimageneverpull",
    "invalidimagename",
    "notready",
    "unhealthy",
    "backoff",
    "createcontainerconfigerror",
    "createcontainererror",
    "runcontainererror",
    "containercannotrun",
    "containerstatusunknown",
    "deadlineexceeded",
    "unschedulable",
    "nodenotready",
    "nodelost",
    "notfound",
    "lost",
    "down",
    "unknown",
    "evicting",
    "unexpectedadmissionerror",
    "systemoom",
    "preempted",
}
BAD_PREFIXES = (
    "failed",
    "err",
    "crashloop",
    "oom",
    "backoff",
    "invalid",
    "unhealthy",
    "notready",
    "nodenotready",
    "evict",
    "outof",
    "insufficient",
)
KIND_RANK = {"bad": 3, "warn": 2, "good": 1, "done": 1, "dim": 0}


def kind_style(kind: str) -> str:
    return {
        "bad": STYLE["bad"],
        "warn": STYLE["warnword"],
        "good": STYLE["good"],
        "done": STYLE["done"],
        "dim": STYLE["punct"],
    }[kind]


def worst(kinds) -> str | None:
    kinds = [k for k in kinds if k]
    return max(kinds, key=KIND_RANK.__getitem__) if kinds else None


def classify_status(word: str, invert: bool = False) -> str | None:
    w = word.strip().strip("\"'").lower()
    if invert and w in ("true", "false"):
        w = "false" if w == "true" else "true"
    if not w:
        return None
    if w == "normal":
        return "dim"
    if w in STATUS_DONE:
        return "done"
    if w in STATUS_GOOD:
        return "good"
    if w in STATUS_WARN:
        return "warn"
    if w in STATUS_BAD or w.startswith(BAD_PREFIXES):
        return "bad"
    m = re.fullmatch(r"(?:exitcode|signal):(-?\d+)", w)
    if m:
        return "done" if m.group(1) == "0" and w.startswith("exit") else "bad"
    return None


def color_status(v: str, invert: bool = False) -> tuple[str, str | None]:
    """Color a STATUS-like cell, e.g. 'Ready,SchedulingDisabled' or 'Init:CrashLoopBackOff'."""
    out, kinds = [], []
    for part in re.split(r"(,)", v):
        if part == ",":
            out.append(paint(part, STYLE["punct"]))
            continue
        prefix = ""
        if part.startswith("Init:"):
            prefix, part = "Init:", part[5:]
        if prefix and RATIO.match(part):
            kind = "warn"
        else:
            kind = classify_status(part, invert)
        kinds.append(kind)
        out.append(paint(prefix, STYLE["punct"]) + (paint(part, kind_style(kind)) if kind else highlight(part)))
    return "".join(out), worst(kinds)


RATIO = re.compile(r"^(\d+)/(\d+)$")
QTY = re.compile(r"^-?\d+(?:\.\d+)?(?:[numkKMGTPE]i?|e[+-]?\d+)?$")
NONE_VALS = {"<none>", "<unknown>", "<nil>", "<invalid>", "<unset>", "-", "*"}
NAME_COLS = {
    "NAME",
    "NAMESPACE",
    "NODE",
    "NOMINATED NODE",
    "OBJECT",
    "FROM",
    "CONTROLLER",
    "OWNER",
    "POD",
    "SERVICE",
    "DEPLOYMENT",
    "CLUSTER",
    "CONTEXT",
    "SOURCE",
}
TIME_COLS = {
    "AGE",
    "LAST SEEN",
    "FIRST SEEN",
    "DURATION",
    "SINCE",
    "LAST SCHEDULE",
    "CREATED",
    "CREATED AT",
    "LASTHEARTBEATTIME",
    "LASTTRANSITIONTIME",
    "LAST PROBE TIME",
}
STATUS_COLS = {
    "STATUS",
    "PHASE",
    "STATE",
    "REASON",
    "TYPE",
    "CONDITION",
    "CONDITIONS",
    "SYNCED",
    "HEALTH",
    "SYNC STATUS",
    "LAST STATE",
    "READY",
}
RATIO_COLS = {"READY", "COMPLETIONS", "CURRENT", "UP-TO-DATE", "AVAILABLE"}


def color_cell(col: str, v: str, invert: bool = False) -> tuple[str, str | None]:
    if not v:
        return v, None
    if v in NONE_VALS:
        return paint(v, STYLE["punct"]), None
    if v == "<pending>":
        return paint(v, STYLE["warnword"]), "warn"
    if col in NAME_COLS:
        return hashed(v), None
    if col in TIME_COLS:
        return paint(v, STYLE["time"]), None
    m = RATIO.match(v)
    if m and col in RATIO_COLS:
        x, y = int(m.group(1)), int(m.group(2))
        if x == y:
            return paint(v, STYLE["good"]), "good"
        return paint(v, STYLE["bad"] if x == 0 else STYLE["warnword"]), "warn"
    if col == "RESTARTS":
        m = re.match(r"^(\d+)(.*)$", v)
        if m:
            n = int(m.group(1))
            style = STYLE["punct"] if n == 0 else STYLE["warnword"] if n < 10 else STYLE["bad"]
            return paint(m.group(1), style) + paint(m.group(2), STYLE["time"]), None
    if col == "TYPE" and v not in ("Warning", "Normal"):
        return highlight(v), None  # condition / service types are names, not states
    if col in STATUS_COLS or col.endswith(" STATUS"):
        colored, kind = color_status(v, invert)
        return colored, kind
    m = re.fullmatch(r"(\d+(?:\.\d+)?)%", v)
    if m:
        pct = float(m.group(1))
        if pct >= 90:
            return paint(v, STYLE["bad"]), "warn"
        return paint(v, STYLE["warnword"] if pct >= 75 else STYLE["num"]), None
    if QTY.match(v):
        return paint(v, STYLE["num"]), None
    return highlight(v), None


_UCOL = r"[A-Z][A-Z0-9_%/.\-]*(?:\([A-Za-z]+\))?%?(?: [A-Z][A-Z0-9_%/.\-]*(?:\([A-Za-z]+\))?%?)*"
KUBECTL_HEADER = re.compile(r"^" + _UCOL + r"(?: {2,}" + _UCOL + r")+ *$")
_TCOL = r"[A-Z][A-Za-z0-9_()%/.\-]*(?: [A-Za-z][A-Za-z0-9_()%/.\-]*)*"
SUB_HEADER = re.compile(r"^ +" + _TCOL + r"(?: {2,}" + _TCOL + r")+ *$")
DASHES = re.compile(r"^ *-{2,}(?: +-{2,})* *$")
KNOWN_HEADER_COLS = {"NAME", "NAMESPACE", "LAST SEEN", "TYPE", "KIND", "CURRENT"}
# describe sub-tables that kubectl prints without a ---- underline
KNOWN_SUB_COLS = {
    "TYPE",
    "STATUS",
    "REASON",
    "MESSAGE",
    "LASTHEARTBEATTIME",
    "LASTTRANSITIONTIME",
    "LAST PROBE TIME",
    "LAST TRANSITION TIME",
}


def is_kubectl_header(line: str) -> bool:
    if not KUBECTL_HEADER.match(line):
        return False
    cols = re.findall(r"\S+(?: \S+)*", line)
    return len(cols) >= 3 or bool(KNOWN_HEADER_COLS.intersection(cols))


class Table:
    """Column-aware coloring for kubectl's tabwriter output."""

    def __init__(self, header: str):
        self.cols = [(m.start(), m.group(0).upper()) for m in re.finditer(r"\S+(?: \S+)*", header)]
        self.indent = self.cols[0][0]

    def spans(self, line: str):
        """Return [(start, end, column)] for each cell's text, or None."""
        n = len(self.cols)
        starts = [s for s, _ in self.cols]
        if (
            len(line) > starts[-1]
            and not line[: starts[0]].strip()
            and all(line[s - 1] == " " and line[s] != " " for s in starts[1:])
        ):
            res = []
            for i, (s, name) in enumerate(self.cols):
                seg = line[s : starts[i + 1] if i + 1 < n else len(line)]
                cs = s + len(seg) - len(seg.lstrip())
                res.append((cs, s + len(seg.rstrip()), name))
            return res
        # not aligned with the header (e.g. `kubectl get -w` rows): split on 2+ spaces
        toks = list(re.finditer(r"\S+(?: \S+)*", line))
        if len(toks) < n:
            return None
        res = [(t.start(), t.end(), name) for t, (_, name) in zip(toks[: n - 1], self.cols[: n - 1])]
        res.append((toks[n - 1].start(), len(line.rstrip()), self.cols[-1][1]))
        return res

    def render_row(self, line: str) -> tuple[str, int | None]:
        if DASHES.match(line):
            return paint(line, STYLE["punct"]), None
        spans = self.spans(line)
        if spans is None:
            return highlight(line), None
        vals = {name: line[s:e] for s, e, name in spans}
        # node conditions: MemoryPressure=False is the healthy state
        invert = bool(re.search(r"(?:Pressure|Unavailable)$", vals.get("TYPE", "")))
        done = classify_status(vals.get("STATUS", "")) == "done"
        out, kinds, pos = [], {}, 0
        for s, e, name in spans:
            out.append(line[pos:s])
            if done and name == "READY":
                colored, kind = paint(line[s:e], STYLE["punct"]), None  # a Completed pod is 0/1 by design
            else:
                colored, kind = color_cell(name, line[s:e], invert)
            out.append(colored)
            kinds[name] = kind
            pos = e
        out.append(line[pos:])
        k = worst(kinds.values())
        return "".join(out), {"bad": 4, "warn": 3}.get(k)


YAML_KEY = re.compile(
    r"^(?P<ind>\s*)(?P<dash>- )?(?P<key>\"[^\"]*\"|'[^']*'|[^\s#:\"'](?:[^#:\s]| (?! ))*?):(?=\s|$)(?P<sp>\s*)(?P<val>.*)$"
)
YAML_ITEM = re.compile(r"^(\s*)- (.*)$")
BLOCK_SCALAR = re.compile(r"^[|>][-+]?\d*$")
SEM_KEYS = {"status", "phase", "state", "laststate", "reason", "ready", "started", "health", "qosclass"}


def yaml_value(key: str | None, v: str) -> str:
    if not v:
        return ""
    k = (key or "").strip("\"'").lower().replace(" ", "")
    bare = v.strip("\"'")
    if BLOCK_SCALAR.match(v):
        return paint(v, STYLE["const"])
    if v in NONE_VALS:
        return paint(v, STYLE["punct"])
    if k == "exitcode" and bare.lstrip("-").isdigit():
        return paint(v, STYLE["done"] if bare == "0" else STYLE["bad"])
    if k in ("restartcount", "restarts") and bare.isdigit():
        n = int(bare)
        return paint(v, STYLE["punct"] if n == 0 else STYLE["warnword"] if n < 10 else STYLE["bad"])
    if k in SEM_KEYS and " " not in bare:
        # YAML conditions put `status` before `type`, so True/False can't be judged there.
        if bare.lower() not in ("true", "false") or k in ("ready", "started"):
            kind = classify_status(bare)
            if kind:
                return paint(v, kind_style(kind))
    if bare in ("true", "false", "null", "~", "True", "False"):
        return paint(v, STYLE["const"])
    if QTY.match(bare):
        return paint(v, STYLE["num"])
    if parse_ts(bare):
        return paint(v, STYLE["time"])
    if v[:1] in "\"'":
        return color_scalar_text(v)
    if _ID_FULL.match(v):
        return hashed(v)
    return highlight(v)


class KVDoc:
    """`kubectl describe` and `-o yaml` output, with describe's embedded tables."""

    def __init__(self):
        self.pending: str | None = None  # possible sub-table header, waiting for its ---- line
        self.table: Table | None = None
        self.block: int | None = None  # indent of an open YAML block scalar

    def feed(self, line: str) -> list[str]:
        out = []
        if self.pending is not None:
            prev, self.pending = self.pending, None
            if DASHES.match(line):
                self.table = Table(prev)
                return [paint(prev, STYLE["thead"]), paint(line, STYLE["punct"])]
            out += self.render(prev)
        if self.table is None and self.block is None and SUB_HEADER.match(line):
            t = Table(line)
            if {c for _, c in t.cols} <= KNOWN_SUB_COLS:
                self.table = t
                return out + [paint(line, STYLE["thead"])]
            self.pending = line
            return out
        return out + self.render(line)

    def finish(self) -> list[str]:
        out = self.render(self.pending) if self.pending is not None else []
        self.pending = None
        return out

    def render(self, line: str) -> list[str]:
        if self.table is not None:
            if line.strip() and len(line) - len(line.lstrip()) >= self.table.indent:
                return [self.table.render_row(line)[0]]
            self.table = None
        return [self.render_kv(line)]

    def render_kv(self, line: str) -> str:
        indent = len(line) - len(line.lstrip())
        if self.block is not None:
            if not line.strip() or indent > self.block:
                return highlight(line)
            self.block = None
        s = line.strip()
        if s in ("---", "..."):
            return paint(line, STYLE["punct"])
        if s.startswith("#"):
            return paint(line, STYLE["comment"])
        m = YAML_KEY.match(line)
        if m:
            key_style = STYLE["key_top"] if not m["ind"] and not m["dash"] else STYLE["key"]
            if BLOCK_SCALAR.match(m["val"]):
                self.block = len(m["ind"]) + (2 if m["dash"] else 0)
            return (
                m["ind"]
                + paint(m["dash"] or "", STYLE["punct"])
                + paint(m["key"], key_style)
                + paint(":", STYLE["punct"])
                + m["sp"]
                + yaml_value(m["key"], m["val"])
            )
        m = YAML_ITEM.match(line)
        if m:
            return m.group(1) + paint("- ", STYLE["punct"]) + yaml_value(None, m.group(2))
        return highlight(line)


def detect_mode(line: str) -> str:
    if is_kubectl_header(line):
        return "table"
    if re.match(r"^Name:\s+\S", line):
        return "describe"
    if re.match(r"^(?:---\s*$|# Source: |apiVersion: |kind: )", line):
        return "yaml"
    return "log"


def is_record_like(d) -> bool:
    if not isinstance(d, dict):
        return False
    if "involvedObject" in d and "reason" in d:
        return True
    if "_raw" in d or (isinstance(d.get("result"), dict) and "_raw" in d["result"]):
        return True
    return any(k in d for k in MSG_KEYS) and any(k in d for k in TS_KEYS + LEVEL_KEYS)


# --------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------


class Renderer:
    def __init__(self, args):
        self.args = args
        self.last_ts: datetime | None = None
        self.last_date = None
        self.first_ts: datetime | None = None
        self.cur_level: int | None = None
        self.in_trace = False
        self.show = True  # whether the current record passed filters
        self.min_level = parse_level(args.level) if args.level else None
        self.grep = [re.compile(p, re.I) for p in args.grep]
        self.exclude = [re.compile(p, re.I) for p in args.exclude]
        self.hide = set(args.hide)
        self.gap = parse_gap(args.gap)
        self.width = shutil.get_terminal_size((120, 40)).columns
        self.tz = None if not args.local else datetime.now().astimezone().tzinfo
        self.time_width = {"short": 12, "full": 23, "rel": 11, "none": 0}[args.time]
        self.reset_input()

    def reset_input(self):
        """Per-input state: output kind is detected from each input's first line."""
        self.mode: str | None = None  # log | table | describe | yaml
        self.table: Table | None = None
        self.kv: KVDoc | None = None
        self.jbuf: list[str] | None = None  # lines of a multi-line JSON document

    # ---- time column
    def fmt_time(self, ts: datetime | None) -> str:
        if self.args.time == "none":
            return ""
        if ts is None:
            return " " * self.time_width
        if self.args.time == "rel":
            delta = (ts - self.first_ts).total_seconds() if self.first_ts else 0.0
            return paint(f"+{delta:10.3f}"[:11].rjust(11), STYLE["time"])
        t = ts.astimezone(self.tz) if self.tz else ts
        if self.args.time == "full":
            return paint(t.strftime("%Y-%m-%d %H:%M:%S.") + f"{t.microsecond // 1000:03d}", STYLE["time"])
        return paint(t.strftime("%H:%M:%S.") + f"{t.microsecond // 1000:03d}", STYLE["time"])

    def separators(self, ts: datetime | None) -> list[str]:
        out = []
        if ts is None:
            return out
        if self.first_ts is None:
            self.first_ts = ts
        local = ts.astimezone(self.tz) if self.tz else ts
        date = local.date()
        if self.args.time == "short" and date != self.last_date:
            label = f" {local.strftime('%Y-%m-%d %a')} {'local' if self.tz else 'UTC'} "
            out.append(paint("──" + label + "─" * max(0, min(self.width, 100) - len(label) - 2), STYLE["date_sep"]))
            self.last_date = date
        if self.gap and self.last_ts is not None:
            delta = ts - self.last_ts
            if delta >= self.gap:
                label = f" +{fmt_duration(delta)} "
                out.append(paint("┄┄" + label + "┄" * max(0, 40 - len(label)), STYLE["gap"]))
        if self.last_ts is None or ts >= self.last_ts:
            self.last_ts = ts
        return out

    def gutter(self) -> str:
        lvl = self.cur_level
        style = LEVELS[lvl][1] if lvl is not None and lvl >= 3 else STYLE["gutter"]
        pad = " " * (self.time_width + 1) if self.time_width else ""
        return pad + paint("  ┆  ", style)

    # ---- filtering
    def passes(self, rec: Record, raw: str) -> bool:
        return self.passes_level(rec.level, raw)

    def passes_level(self, level: int | None, raw: str) -> bool:
        if self.min_level is not None:
            lvl = level if level is not None else 2
            if lvl < self.min_level:
                return False
        if self.grep and not all(g.search(raw) for g in self.grep):
            return False
        if self.exclude and any(x.search(raw) for x in self.exclude):
            return False
        return True

    # ---- record
    def render_record(self, rec: Record) -> list[str]:
        out = self.separators(rec.ts)
        parts = []
        tcol = self.fmt_time(rec.ts)
        if tcol:
            parts.append(tcol)
        if rec.level is not None:
            label, lstyle, base = LEVELS[rec.level]
        else:
            label, lstyle, base = "     ", "", ""
        parts.append(paint(label, lstyle))
        if rec.source and not self.args.no_source:
            parts.append(hashed(f"[{rec.source}]", rec.source))
        if rec.logger and not self.args.no_logger:
            parts.append(paint(str(rec.logger), STYLE["logger"]))
        if rec.access:
            a = rec.access
            code_style = STYLE[status_style(a["status"])]
            parts.append(
                paint(a["method"], STYLE["method"])
                + " "
                + paint(a["path"], STYLE["path"])
                + " "
                + paint(a["status"] + a["rest"], code_style)
                + "  "
                + paint(a["client"], STYLE["ip"])
            )
        elif rec.msg:
            if is_trace_line(rec.msg):
                parts.append(render_trace_line(rec.msg, base))
            else:
                parts.append(highlight(rec.msg, base))
        if rec.fields and not self.args.no_fields:
            fields = {k: v for k, v in rec.fields.items() if k not in self.hide}
            if fields and self.args.expand:
                out.append(" ".join(parts))
                pad = " " * (self.time_width + 1 if self.time_width else 0) + "      "
                for fl in color_json(fields, indent=2).split("\n"):
                    out.append(pad + fl)
                parts = None
            elif fields:
                kv = "  ".join(
                    paint(str(k), STYLE["key"]) + paint("=", STYLE["eq"]) + field_value(v) for k, v in fields.items()
                )
                parts.append(" " + kv)
        if parts is not None:
            out.append(" ".join(parts))
        self.cur_level = rec.level
        self.in_trace = bool(rec.msg) and bool(TB_START.match(rec.msg))
        for extra in rec.extra_lines:
            out.extend(self.render_continuation(extra))
        return out

    def render_continuation(self, line: str) -> list[str]:
        base = LEVELS[self.cur_level][2] if self.cur_level is not None else ""
        if TB_START.match(line):
            self.in_trace = True
        if self.in_trace or is_trace_line(line):
            body = render_trace_line(line, base)
        else:
            body = highlight(line, base)
        return [self.gutter() + body]

    # ---- main entry
    def feed(self, raw_line: str) -> list[str]:
        line = ANSI_RE.sub("", raw_line.rstrip("\r\n"))

        # multi-line JSON documents (kubectl -o json, jq .)
        if self.jbuf is not None:
            closer = line.rstrip().rstrip(",") in ("}", "]")
            if closer:
                self.jbuf.append(line)
                try:
                    obj = json.loads("\n".join(self.jbuf))
                except ValueError:
                    return self.abort_json()
                self.jbuf = None
                return self.render_json_doc(obj)
            if line[:1].isspace() or not line:
                self.jbuf.append(line)  # pretty-printed JSON bodies are always indented
                return []
            return self.abort_json() + self.feed(line)
        if line.rstrip() in ("{", "[") and self.mode not in ("yaml", "describe"):
            self.jbuf = [line]
            return []
        if line.startswith("[") and line.rstrip().endswith("]") and self.mode != "table":
            try:
                obj = json.loads(line)
                if isinstance(obj, list):
                    return self.render_json_doc(obj)
            except ValueError:
                pass

        if self.mode is None:
            if not line.strip():
                return [""]
            self.mode = detect_mode(line)
            if self.mode in ("describe", "yaml"):
                self.kv = KVDoc()
        if self.mode == "table":
            return self.feed_table(line)
        if self.kv is not None:
            return self.kv.feed(line)
        return self.feed_log(line)

    def abort_json(self) -> list[str]:
        """The buffered lines were not a JSON document: render them as ordinary lines."""
        buf, self.jbuf = self.jbuf, None
        out = []
        for x in buf:
            out += self.feed_log(x) if self.mode in (None, "log") else [highlight(x)]
        return out

    def finish(self) -> list[str]:
        """End of one input: flush buffered lines and reset per-input state."""
        out = self.abort_json() if self.jbuf is not None else []
        if self.kv is not None:
            out += self.kv.finish()
        self.reset_input()
        return out

    def feed_table(self, line: str) -> list[str]:
        if not line.strip():
            self.table = None  # `kubectl get all` prints one table per kind
            return [""]
        if self.table is None:
            if is_kubectl_header(line) or KUBECTL_HEADER.match(line):
                self.table = Table(line)
                return [paint(line, STYLE["thead"])]
            return [highlight(line)]
        row, level = self.table.render_row(line)
        return [row] if self.passes_level(level, line) else []

    def render_json_doc(self, obj) -> list[str]:
        items = None
        if isinstance(obj, list):
            items = obj
        elif isinstance(obj, dict) and str(obj.get("kind", "")).endswith("List") and isinstance(obj.get("items"), list):
            items = obj["items"]
        if items and all(is_record_like(i) for i in items):
            recs = [from_json(i) for i in items]
            if all("involvedObject" in i for i in items):  # events: oldest first
                recs.sort(key=lambda r: r.ts or datetime.min.replace(tzinfo=timezone.utc))
            out = []
            for rec in recs:
                out += self.emit(rec, rec.msg or "")
            return out
        if is_record_like(obj):
            rec = from_json(obj)
            return self.emit(rec, rec.msg or "")
        return color_json(obj, indent=2).split("\n")

    def emit(self, rec: Record, raw: str) -> list[str]:
        self.show = self.passes(rec, raw)
        if not self.show:
            self.cur_level = rec.level
            self.in_trace = bool(TB_START.match(rec.msg or ""))
            return []
        return self.render_record(rec)

    def feed_log(self, line: str) -> list[str]:
        if not line.strip():
            return [""] if self.show else []

        source = None
        kts = None
        unprefixed = None  # the line before a possible kubectl timestamp was stripped
        for _ in range(2):  # --prefix and --timestamps, in either order
            m = KUBECTL_PREFIX.match(line)
            if m and source is None:
                source = m.group(1) if self.args.short_source else f"{m.group(1)}/{m.group(2)}"
                line = line[m.end() :]
                continue
            m = K8S_TS.match(line)
            if m and kts is None:
                unprefixed = line
                kts = parse_ts(m.group(1))
                line = line[m.end() :]
                continue
            break

        rec = None
        if not (self.in_trace and is_trace_line(line)):
            rec = parse_body(line, source)
            if rec is None and unprefixed is not None and not TB_START.match(line):
                # The "kubectl timestamp" may have been the app's own timestamp,
                # e.g. structlog console output: "2026-...Z [error    ] msg".
                rec = parse_body(unprefixed, source)
                if rec is not None:
                    line = unprefixed

        if rec is None:
            starts_trace = bool(TRACE_HEADER.match(line))
            indented = line.startswith(("    ", "\t", "|", "+"))
            if not starts_trace and self.cur_level is not None and (indented or self.in_trace or is_trace_line(line)):
                return self.render_continuation(line) if self.show else []
            rec = Record(ts=kts, msg=line, source=source)
            if starts_trace:
                rec.level = 5 if line.startswith(("panic:", "fatal error:")) else 4
            elif BARE_EXC.match(line):
                rec.level = 4
        if rec.ts is None:
            rec.ts = kts
        return self.emit(rec, line)


TRACE_HEADER = re.compile(
    r"^(?:Traceback \(most recent call last\):|Exception Group Traceback|panic: |fatal error: |Exception in thread )"
)
BARE_EXC = re.compile(r"^(?:ERROR|Error|error)\b|^\w+(?:Error|Exception)\b")


def parse_gap(s: str | None) -> timedelta | None:
    if not s or s in ("0", "off", "none"):
        return None
    m = re.fullmatch(r"(\d+(?:\.\d+)?)(ms|s|m|h)?", s)
    if not m:
        raise SystemExit(f"kless: bad --gap value: {s!r} (try 30s, 5m, off)")
    n = float(m.group(1))
    unit = m.group(2) or "s"
    return timedelta(**{"ms": {"milliseconds": n}, "s": {"seconds": n}, "m": {"minutes": n}, "h": {"hours": n}}[unit])


# --------------------------------------------------------------------------
# I/O
# --------------------------------------------------------------------------


def iter_inputs(paths):
    """Yield lines from each input, then None to mark the end of that input."""
    for p in paths or ["-"]:
        if p == "-":
            sys.stdin.reconfigure(errors="replace")
            yield from iter(sys.stdin.readline, "")
        else:
            with open(p, encoding="utf-8", errors="replace") as fh:
                yield from fh
        yield None


def open_output(args):
    """Return (stream, pager_process)."""
    if args.follow or args.no_pager or not sys.stdout.isatty():
        return sys.stdout, None
    cmd = os.environ.get("KLESS_PAGER") or "less -R -F -i -M -S -#8"
    if args.wrap:
        cmd = cmd.replace(" -S", "")
    try:
        proc = subprocess.Popen(shlex.split(cmd), stdin=subprocess.PIPE, text=True, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return sys.stdout, None
    signal.signal(signal.SIGINT, signal.SIG_IGN)  # let the pager handle ^C
    return proc.stdin, proc


def main(argv=None) -> int:
    global COLOR
    p = argparse.ArgumentParser(
        prog="kless",
        description="Pretty-print and page Kubernetes logs and kubectl output (get, describe, -o yaml, -o json).",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  kubectl logs -n ns pod --timestamps | kless
  kubectl logs -n ns deploy/x --all-containers --prefix | kless -l warn
  kubectl logs -n ns pod -f | kless -f
  kless pod.log splunk-export.json
  kless -g 'task-instances' -v health pod.log
  kubectl get pods -A -o wide | kless -l warn     # only unhealthy pods
  kubectl describe pod x | kless
  kubectl get pod x -o yaml | kless
  kubectl get events -o json | kless             # events as a sorted log

in the pager (less):  /regex search   n/N next/prev   -S toggle wrap
                      F follow   g/G top/bottom   &regex filter""",
    )
    p.add_argument("files", nargs="*", help="log files (default: stdin)")
    p.add_argument("-f", "--follow", action="store_true", help="stream output, no pager (for kubectl logs -f)")
    p.add_argument(
        "-l",
        "--level",
        metavar="LVL",
        help="minimum level: trace|debug|info|warn|error|fatal (for kubectl get tables: rows whose status is warn/error)",
    )
    p.add_argument(
        "-g", "--grep", metavar="RE", action="append", default=[], help="keep records matching regex (repeatable, AND)"
    )
    p.add_argument(
        "-v", "--exclude", metavar="RE", action="append", default=[], help="drop records matching regex (repeatable)"
    )
    p.add_argument("-x", "--expand", action="store_true", help="expand structured fields as indented JSON (jq style)")
    p.add_argument(
        "-H", "--hide", metavar="KEY", action="append", default=[], help="hide a structured field (repeatable)"
    )
    p.add_argument(
        "-t",
        "--time",
        choices=["short", "full", "rel", "none"],
        default="short",
        help="time column: short=HH:MM:SS.mmm with date banners (default), full, rel=seconds since first line, none",
    )
    p.add_argument("--local", action="store_true", help="show times in local time instead of UTC")
    p.add_argument(
        "--gap", default="60s", metavar="DUR", help="mark silences longer than DUR (default 60s; 'off' to disable)"
    )
    p.add_argument("-w", "--wrap", action="store_true", help="wrap long lines in the pager instead of chopping")
    p.add_argument("--no-pager", action="store_true", help="print to stdout")
    p.add_argument("--no-fields", action="store_true", help="hide structured fields")
    p.add_argument("--no-logger", action="store_true", help="hide the logger column")
    p.add_argument("--no-source", action="store_true", help="hide the [pod/container] column")
    p.add_argument("--short-source", action="store_true", help="show only the pod name for --prefix lines")
    p.add_argument("--color", choices=["auto", "always", "never"], default="auto")
    p.add_argument("--version", action="version", version=f"kless {__version__}")
    args = p.parse_args(argv)

    if not args.files and sys.stdin.isatty():
        p.print_help()
        return 2

    COLOR = not (
        args.color == "never" or (args.color == "auto" and (os.environ.get("NO_COLOR") or not sys.stdout.isatty()))
    )

    renderer = Renderer(args)
    out, pager = open_output(args)
    broken = False
    try:
        for raw in iter_inputs(args.files):
            lines = renderer.finish() if raw is None else renderer.feed(raw)
            if lines:
                out.write("\n".join(lines) + "\n")
                if args.follow:
                    out.flush()
        out.flush()
    except BrokenPipeError:
        broken = True
    except KeyboardInterrupt:
        pass
    except FileNotFoundError as e:
        print(f"kless: {e}", file=sys.stderr)
        return 1
    finally:
        if pager:
            try:
                pager.stdin.close()
            except BrokenPipeError:
                pass
            pager.wait()
        else:
            try:
                sys.stdout.flush()
            except BrokenPipeError:
                broken = True
            if broken:
                # the reader went away (e.g. `| head`): silence the interpreter's flush-on-exit error
                try:
                    sys.stdout = open(os.devnull, "w")
                except OSError:
                    pass
    return 0


if __name__ == "__main__":
    sys.exit(main())
