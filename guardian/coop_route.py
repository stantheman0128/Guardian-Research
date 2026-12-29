"""Pure cooperative backpressure routing, heavy-command classifier, and auto-worker env helper.

No Win32 mutations, no SQLite writes, no secret leakage, and no PII.
"""
from __future__ import annotations

import json
import os
import re
import shlex
import sys
import urllib.request
from pathlib import Path
from typing import Any, Dict, Mapping, Optional, Tuple

from .client import home_dir

_ALREADY_ROUTED_RE = re.compile(r"(?i)(?:^|[\s/\\'\"])(?:srun\.py|gagent\.py|guardctl\.py)(?=\s|$|['\"])")

_MEM_HEAVY_RE = re.compile(
    r"(?i)(?:^|[;&|]\s*)(?:"
    r"docker(?:\.exe)?\s+(?:build|compose\s+build)\b|"
    r"(?:npx\s+)?(?:next|nuxt)\s+build\b|"
    r"(?:npx\s+)?webpack\b[^\r\n;&|]*--mode(?:=|\s+)production\b"
    r")"
)

_IO_HEAVY_RE = re.compile(
    r"(?i)(?:^|[;&|]\s*)(?:"
    r"(?:python3?|py)?(?:\s+-m)?\s*pip(?:3)?\s+install\b|"
    r"uv\s+(?:sync|pip\s+install)\b|"
    r"(?:npm|pnpm|yarn|bun)\s+(?:install|ci)\b|"
    r"git(?:\.exe)?\s+clone\b|"
    r"robocopy(?:\.exe)?\b|"
    r"7z(?:\.exe)?\s+(?:a|x|e)\b|"
    r"tar(?:\.exe)?\s+-[a-z]*[cx][a-z]*\b"
    r")"
)

_CPU_HEAVY_RE = re.compile(
    r"(?i)(?:^|[;&|]\s*)(?:"
    r"cargo\s+(?:build|test|check|clippy)\b|"
    r"cmake\s+--build\b|"
    r"ninja(?:\.exe)?\b|"
    r"msbuild(?:\.exe)?\b|"
    r"make(?:\.exe)?\b|"
    r"dotnet\s+(?:build|test|publish)\b|"
    r"go\s+(?:build|test)\b|"
    r"(?:npx\s+)?tsc(?:\.exe)?\b|"
    r"(?:npx\s+)?vite\s+build\b|"
    r"(?:npx\s+)?webpack(?:\.exe)?\b|"
    r"(?:npm|pnpm|yarn|bun)\s+run\s+(?:build|test)\b|"
    r"(?:(?:python3?|py)(?:\.exe)?\s+(?:-[a-zA-Z]+\s+)*-m\s+)?pytest\b|"
    r"(?:python3?|py)(?:\.exe)?\s+(?:-[a-zA-Z]+\s+)*-m\s+unittest\b|"
    r"ffmpeg(?:\.exe)?\b|"
    r"(?:rustc|clang(?:\+\+)?|gcc|g\+\+|cl)(?:\.exe)?\b"
    r")"
)

_UNSAFE_WRAP_RE = re.compile(r"(?i)(?:<<|(?:^|[;&|]\s*)(?:cd|export|source|exec)\s+)")

_WORKER_ENV_KEYS: Tuple[str, ...] = (
    "CARGO_BUILD_JOBS",
    "CMAKE_BUILD_PARALLEL_LEVEL",
    "RAYON_NUM_THREADS",
    "OMP_NUM_THREADS",
    "GOMAXPROCS",
    "UV_CONCURRENT_BUILDS",
)

_LIGHT_DEFAULT: Dict[str, Any] = {
    "heavy": False,
    "kind": "light",
    "rclass": "cpu_light",
    "est_gib": 0.2,
    "est_s": 5.0,
    "can_wrap": False,
    "already_routed": False,
}


def _quotes_balanced(cmd: str) -> bool:
    quote: Optional[str] = None
    escaped = False
    for ch in cmd:
        if escaped:
            escaped = False
            continue
        if ch == "\\" and quote != "'":
            escaped = True
            continue
        if quote is None:
            if ch in ("'", '"'):
                quote = ch
        elif ch == quote:
            quote = None
    return quote is None


def classify_command(cmd: str) -> Dict[str, Any]:
    """Classify a shell command string for Guardian routing and backpressure sizing."""
    if not isinstance(cmd, str):
        return dict(_LIGHT_DEFAULT)
    text = cmd.strip()
    if not text:
        return dict(_LIGHT_DEFAULT)
    if _ALREADY_ROUTED_RE.search(text):
        out = dict(_LIGHT_DEFAULT)
        out["kind"] = "routed"
        out["already_routed"] = True
        return out

    kind = "light"
    rclass = "cpu_light"
    est_gib = 0.2
    est_s = 5.0
    if _MEM_HEAVY_RE.search(text):
        kind, rclass, est_gib, est_s = "mem_heavy", "mem_heavy", 3.0, 60.0
    elif _IO_HEAVY_RE.search(text):
        kind, rclass, est_gib, est_s = "io_heavy", "io_heavy", 1.0, 30.0
    elif _CPU_HEAVY_RE.search(text):
        kind, rclass, est_gib, est_s = "cpu_heavy", "cpu_heavy", 1.5, 45.0

    heavy = kind != "light"
    can_wrap = (
        heavy
        and "\n" not in text
        and "\r" not in text
        and len(text) <= 2000
        and not _UNSAFE_WRAP_RE.search(text)
        and _quotes_balanced(text)
    )
    return {
        "heavy": heavy,
        "kind": kind,
        "rclass": rclass,
        "est_gib": est_gib,
        "est_s": est_s,
        "can_wrap": can_wrap,
        "already_routed": False,
    }


def compute_worker_env(
    backpressure: Optional[Mapping[str, Any]],
    *,
    cap_cores: Optional[float] = None,
    world_cpus: Optional[float] = None,
    existing_env: Optional[Mapping[str, str]] = None,
) -> Dict[str, str]:
    """Return ONLY new parallel-worker env overrides when Guardian is constraining resources."""
    if not isinstance(backpressure, Mapping):
        return {}
    existing = existing_env or {}
    channel = str(backpressure.get("pressure_channel") or "none")
    abs_active = bool(backpressure.get("abs_active", False))
    capped = (
        cap_cores is not None
        and world_cpus is not None
        and float(world_cpus) > 0
        and float(cap_cores) < 0.90 * float(world_cpus)
    )
    if channel == "none" and not abs_active and not capped:
        return {}

    rec_raw = backpressure.get("recommended_workers")
    try:
        rec = int(rec_raw) if rec_raw is not None and not isinstance(rec_raw, bool) else 1
    except (TypeError, ValueError):
        rec = 1
    workers = max(1, rec)
    if cap_cores is not None and rec >= 1:
        workers = max(1, min(workers, max(1, int(round(float(cap_cores))))))

    val = str(workers)
    out: Dict[str, str] = {}
    for key in _WORKER_ENV_KEYS:
        if key not in existing:
            out[key] = val
    if "GUARDIAN_RECOMMENDED_WORKERS" not in existing:
        out["GUARDIAN_RECOMMENDED_WORKERS"] = val
    return out


def fetch_live_backpressure(
    instance: str = "main",
    rclass: Optional[str] = None,
    timeout: float = 0.35,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]]]:
    """Fail-open read of live Guardian /api/state (token stays in memory, never logged)."""
    try:
        home = home_dir(instance)
        port = json.loads((home / "daemon.json").read_text(encoding="utf-8"))["port"]
        token = (home / "http-token").read_text(encoding="ascii").strip()
        req = urllib.request.Request(
            f"http://127.0.0.1:{int(port)}/api/state",
            headers={"X-Guardian-Token": token},
        )
        with urllib.request.urlopen(req, timeout=float(timeout)) as resp:
            st = json.loads(resp.read().decode("utf-8"))
        bp = st.get("backpressure") if isinstance(st.get("backpressure"), dict) else None
        if bp is None:
            return None, None
        meta = {
            "cap_cores": st.get("cap_cores"),
            "world_cpus": st.get("world_cpus"),
            "queue_order": st.get("queue_order"),
            "policy_version": st.get("policy_version"),
            "rclass": rclass,
        }
        return bp, meta
    except Exception:
        return None, None


def cooperative_worker_env(
    existing_env: Mapping[str, str],
    *,
    instance: str = "main",
    rclass: Optional[str] = None,
    timeout: float = 0.25,
) -> Dict[str, str]:
    """Fetch live backpressure and compute unset worker env caps; fail open to {}."""
    if existing_env.get("GUARDIAN_AUTO_WORKERS") == "0":
        return {}
    bp, meta = fetch_live_backpressure(instance=instance, rclass=rclass, timeout=timeout)
    if bp is None:
        return {}
    cap_cores = meta.get("cap_cores") if meta else None
    world_cpus = meta.get("world_cpus") if meta else None
    return compute_worker_env(bp, cap_cores=cap_cores, world_cpus=world_cpus, existing_env=existing_env)


def build_srun_command(
    cmd: str,
    *,
    provider: str,
    session: str,
    instance: str = "main",
    est_gib: Optional[float] = None,
    srun_path: Optional[Path] = None,
    python_exe: Optional[str] = None,
) -> str:
    """Build a POSIX-quoted srun.py --bash invocation for a shell command."""
    py = (Path(python_exe) if python_exe else Path(sys.executable)).as_posix()
    sp = (Path(srun_path) if srun_path else (Path(__file__).resolve().parents[1] / "scripts" / "srun.py")).as_posix()
    parts = [shlex.quote(py), "-I", shlex.quote(sp), "--provider", shlex.quote(provider), "--session", shlex.quote(session)]
    if instance and instance != "main":
        parts += ["--instance", shlex.quote(instance)]
    if est_gib is not None:
        parts += ["--est-gib", f"{float(est_gib):g}"]
    parts += ["--auto-workers", "--bash", shlex.quote(cmd.strip())]
    return " ".join(parts)


def route_pretool_bash(
    payload: Any,
    *,
    provider: str = "claude",
    instance: str = "main",
    mode: str = "advisory",
    bp: Optional[Dict[str, Any]] = None,
    meta: Optional[Dict[str, Any]] = None,
    srun_path: Optional[Path] = None,
    python_exe: Optional[str] = None,
) -> Optional[Dict[str, Any]]:
    """Evaluate a PreToolUse Bash payload and return advisory or command-rewrite hook output."""
    if not isinstance(payload, Mapping):
        return None
    tool_name = str(payload.get("tool_name") or payload.get("toolName") or "")
    if tool_name != "Bash":
        return None
    tool_input = payload.get("tool_input") or payload.get("toolInput")
    if not isinstance(tool_input, Mapping):
        return None
    cmd = tool_input.get("command")
    if not isinstance(cmd, str):
        return None

    info = classify_command(cmd)
    if not info["heavy"] or info["already_routed"]:
        return None

    if bp is None:
        bp, meta = fetch_live_backpressure(instance=instance, rclass=info["rclass"], timeout=0.35)
    if bp is None:
        return None

    sid_raw = str(payload.get("session_id") or payload.get("sessionId") or os.environ.get("GUARDIAN_SESSION") or "auto")
    session = "".join(ch for ch in sid_raw if ch.isalnum())[-8:] or "auto"
    wrapped = build_srun_command(
        cmd,
        provider=provider,
        session=session,
        instance=instance,
        est_gib=info["est_gib"],
        srun_path=srun_path,
        python_exe=python_exe,
    )

    ch = str(bp.get("pressure_channel") or "none")
    hr = bp.get("headroom")
    hr_txt = f"{float(hr):.2f}" if isinstance(hr, (int, float)) and not isinstance(hr, bool) else "?"
    rec = bp.get("recommended_workers")
    rec_txt = str(rec) if isinstance(rec, int) and not isinstance(rec, bool) else "?"
    bh = bp.get("backoff_hint") if isinstance(bp.get("backoff_hint"), Mapping) else {}
    strat = str(bh.get("strategy") or "none")
    wait_s = bh.get("wait_s")
    wait_txt = f" {wait_s:g}s" if isinstance(wait_s, (int, float)) and wait_s else ""
    ctx = (
        f"Guardian route [{info['rclass']}]: channel={ch}, headroom={hr_txt}, "
        f"recommended_workers={rec_txt}, backoff={strat}{wait_txt}."
    )

    if mode == "rewrite" and info["can_wrap"]:
        return {
            "hookSpecificOutput": {
                "hookEventName": "PreToolUse",
                "updatedInput": {"command": wrapped},
                "additionalContext": f"{ctx} Routed via srun --auto-workers.",
            }
        }
    return {
        "hookSpecificOutput": {
            "hookEventName": "PreToolUse",
            "additionalContext": f"{ctx} Consider queuing via: {wrapped}",
        }
    }
