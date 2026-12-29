"""Standalone, zero-invasive interactive ``exempt`` protection classifier.

Pure deterministic module:
  * ZERO Win32 API calls or mutations.
  * ZERO imports of ``Ledger``, ``sqlite3``, ``ctypes``, ``subprocess``, or ``winjob``.
  * Command-line, path, and environment strings are inspected **in memory only** and are
    NEVER copied into ``ExemptDecision.reason``, ``ForegroundSignal.reason``, logs, or
    serialized dicts (outputs carry only ``pid``, ``exe`` basename, ``category``, and fixed
    classification/reason codes).

Attribution:
  * Core interactive-foreground protection and wake-shield concepts belong to Stan.
  * This standalone classifier, image/marker lists, Chrome lineage rules, and foreground
    signal aggregator are an AI-implemented prototype pending Stan's review and opt-in.
"""
import math
import re
from dataclasses import asdict, dataclass
from typing import Any, Dict, Iterable, Mapping, Optional, Tuple

VERSION = "guardian-exempt/1"

EXEMPT_CATEGORIES: Tuple[str, ...] = (
    "voice_dictation",
    "ime",
    "screenshot",
    "chrome_desktop",
)

VOICE_DICTATION_IMAGES: Tuple[str, ...] = (
    "wispr flow.exe",
    "wispr flow helper.exe",
    "wisprflow.exe",
    "wispr.exe",
    "voiceaccess.exe",
    "talon.exe",
    "dragon.exe",
    "superwhisper.exe",
)

IME_IMAGES: Tuple[str, ...] = (
    "ctfmon.exe",
    "textinputhost.exe",
    "chxreadingime.exe",
    "chsime.exe",
    "imebroker.exe",
    "msime.exe",
    "imjpmig.exe",
    "rime.exe",
    "weaselserver.exe",
    "weaseldeployer.exe",
    "pime.exe",
    "gcin.exe",
    "boshiamy.exe",
)

SCREENSHOT_IMAGES: Tuple[str, ...] = (
    "snippingtool.exe",
    "screenclippinghost.exe",
    "screensketch.exe",
    "sharex.exe",
    "greenshot.exe",
    "snipaste.exe",
    "flameshot.exe",
    "lightshot.exe",
    "picpick.exe",
    "fsviewer.exe",
    "fscapture.exe",
)

CHROME_IMAGES: Tuple[str, ...] = (
    "chrome.exe",
    "chrome_proxy.exe",
)

AUTOMATION_CLI_FLAGS: Tuple[str, ...] = (
    "--headless",
    "--headless=new",
    "--headless=old",
    "--remote-debugging-port",
    "--remote-debugging-pipe",
    "--enable-automation",
    "--test-type=webdriver",
    "--use-mock-keychain",
)

AUTOMATION_DIR_MARKERS: Tuple[str, ...] = (
    "playwright",
    "puppeteer",
    "selenium",
    "webdriver",
    "chromedevtools",
    "scoped_dir",
    "\\appdata\\local\\temp\\",
    "/tmp/",
)

AUTOMATION_ENV_KEYS: Tuple[str, ...] = (
    "CURSOR_AGENT",
    "ANTIGRAVITY_AGENT",
    "CODEX_CI",
    "PLAYWRIGHT_BROWSERS_PATH",
    "PUPPETEER_EXECUTABLE_PATH",
    "GUARDIAN_CHROME_TEST",
)

_VOICE_SET = frozenset(VOICE_DICTATION_IMAGES)
_IME_SET = frozenset(IME_IMAGES)
_SCREENSHOT_SET = frozenset(SCREENSHOT_IMAGES)
_CHROME_SET = frozenset(CHROME_IMAGES)

_IME_PREFIX_DIRS = ("\\windows\\system32\\inputmethod\\", "\\windowsapps\\")
_STANDALONE_AUTOMATION_FLAGS = (
    "--headless",
    "--headless=new",
    "--headless=old",
    "--remote-debugging-port",
    "--remote-debugging-pipe",
    "--enable-automation",
    "--test-type=webdriver",
)
_PATH_TOOL_MARKERS = (
    "playwright",
    "puppeteer",
    "selenium",
    "webdriver",
    "chromedevtools",
)
_FLAG_ONE_ENV_KEYS = frozenset(("CURSOR_AGENT", "ANTIGRAVITY_AGENT", "CODEX_CI", "GUARDIAN_CHROME_TEST"))
_PRESENCE_ENV_KEYS = frozenset(("PLAYWRIGHT_BROWSERS_PATH", "PUPPETEER_EXECUTABLE_PATH"))

_CHROME_SUBPROC_RE = re.compile(r"(?:^|\s|[\"'])--type=", re.IGNORECASE)
_USER_DATA_DIR_RE = re.compile(
    r"(?:^|\s)--user-data-dir(?:=|\s+)(?:\"([^\"]*)\"|'([^']*)'|(\S+))",
    re.IGNORECASE,
)


def _exe_basename(value: Any) -> str:
    """Return only the executable basename (never directories or command arguments)."""
    if not isinstance(value, str):
        return ""
    s = value.strip().strip("\"'")
    if not s:
        return ""
    # Strip trailing path separators if any, then take basename across both Windows and POSIX slashes.
    s = s.rstrip("/\\")
    if not s:
        return ""
    base = s.replace("/", "\\").rsplit("\\", 1)[-1].strip()
    if len(base) > 128:
        base = base[:128]
    return base


def _finite_float(value: Any, default: float) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    f = float(value)
    return f if math.isfinite(f) else default


@dataclass(frozen=True)
class ProcessDescriptor:
    pid: int
    exe: str
    ppid: Optional[int] = None
    cmdline: str = ""
    path: str = ""
    env: Optional[Dict[str, str]] = None
    has_window: Optional[bool] = None
    audio_active: bool = False
    input_active: bool = False
    parent_category: Optional[str] = None


@dataclass(frozen=True)
class ExemptDecision:
    pid: int
    exe: str
    exempt: bool
    category: Optional[str]
    classification: str
    reason: str
    outside_all_agents: bool
    allow_child_breakaway: bool
    cpu_priority: Optional[str]
    io_priority: Optional[str]
    audio_priority: Optional[str]
    memory_priority: Optional[str]
    feed_fg_active: bool
    feed_wake_shield: bool

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class ForegroundSignal:
    t: float
    fg_active: bool
    wake_shield_triggered: bool
    wake_shield_until: float
    active_categories: Tuple[str, ...]
    exempt_pids: Tuple[int, ...]
    reason: str

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["active_categories"] = list(self.active_categories)
        d["exempt_pids"] = list(self.exempt_pids)
        return d


def _coerce_proc(proc: ProcessDescriptor | Mapping[str, Any]) -> ProcessDescriptor:
    if isinstance(proc, ProcessDescriptor):
        return proc
    if not isinstance(proc, Mapping):
        raise TypeError(f"Expected ProcessDescriptor or mapping, got {type(proc).__name__}")
    raw_pid = proc.get("pid")
    if isinstance(raw_pid, bool) or not isinstance(raw_pid, int):
        raise ValueError(f"ProcessDescriptor requires integer pid, got {raw_pid!r}")
    raw_ppid = proc.get("ppid")
    ppid = raw_ppid if isinstance(raw_ppid, int) and not isinstance(raw_ppid, bool) else None
    raw_env = proc.get("env")
    env_dict: Optional[Dict[str, str]]
    if isinstance(raw_env, Mapping):
        env_dict = {str(k): str(v) for k, v in raw_env.items() if v is not None}
    else:
        env_dict = None
    raw_hw = proc.get("has_window")
    has_window = bool(raw_hw) if isinstance(raw_hw, bool) else None
    pcat = proc.get("parent_category")
    parent_category = str(pcat) if isinstance(pcat, str) and pcat else None
    return ProcessDescriptor(
        pid=raw_pid,
        exe=str(proc.get("exe") or ""),
        ppid=ppid,
        cmdline=str(proc.get("cmdline") or ""),
        path=str(proc.get("path") or ""),
        env=env_dict,
        has_window=has_window,
        audio_active=bool(proc.get("audio_active", False)),
        input_active=bool(proc.get("input_active", False)),
        parent_category=parent_category,
    )


def _has_flag(cmd_lower: str, flag: str) -> bool:
    pattern = r"(?:^|\s|[\"'])" + re.escape(flag) + r"(?:=|\s|[\"']|$)"
    return bool(re.search(pattern, cmd_lower))


def _extract_user_data_dirs(cmdline: str) -> Tuple[str, ...]:
    out = []
    for m in _USER_DATA_DIR_RE.finditer(cmdline or ""):
        val = m.group(1) or m.group(2) or m.group(3) or ""
        if val:
            out.append(val)
    return tuple(out)


def _is_automation_dir(raw_dir: str) -> bool:
    s_lower = raw_dir.lower()
    s_bs = s_lower.replace("/", "\\")
    s_fs = s_lower.replace("\\", "/")
    for marker in AUTOMATION_DIR_MARKERS:
        if marker in s_lower or marker in s_bs or marker in s_fs:
            return True
    return False


def _has_automation_env(env: Optional[Mapping[str, str]]) -> bool:
    if not env:
        return False
    for key in _FLAG_ONE_ENV_KEYS:
        val = env.get(key)
        if val is not None and str(val).strip() == "1":
            return True
    for key in _PRESENCE_ENV_KEYS:
        val = env.get(key)
        if val is not None and str(val).strip() != "":
            return True
    return False


def _has_automation_markers(p: ProcessDescriptor) -> bool:
    """In-memory check for headless / WebDriver / Playwright / Puppeteer / agent markers."""
    cmd_lower = (p.cmdline or "").lower()
    for flag in _STANDALONE_AUTOMATION_FLAGS:
        if _has_flag(cmd_lower, flag):
            return True

    user_data_dirs = _extract_user_data_dirs(p.cmdline or "")
    has_auto_dir = any(_is_automation_dir(d) for d in user_data_dirs)
    if has_auto_dir:
        return True

    if _has_flag(cmd_lower, "--use-mock-keychain") and has_auto_dir:
        return True

    path_lower = (p.path or "").lower()
    if any(m in path_lower for m in _PATH_TOOL_MARKERS):
        return True

    if _has_automation_env(p.env):
        return True

    return False


def _is_chrome_subprocess(p: ProcessDescriptor) -> bool:
    if _CHROME_SUBPROC_RE.search(p.cmdline or ""):
        return True
    if p.has_window is False:
        return True
    return False


def _is_ime_process(exe_lower: str, path: str) -> bool:
    if exe_lower in _IME_SET:
        return True
    if exe_lower.startswith(("ime", "msime")):
        norm_path = (path or "").lower().replace("/", "\\")
        if any(d in norm_path for d in _IME_PREFIX_DIRS):
            return True
    return False


def _make_exempt(pid: int, exe_base: str, category: str, classification: str, reason: str) -> ExemptDecision:
    return ExemptDecision(
        pid=pid,
        exe=exe_base,
        exempt=True,
        category=category,
        classification=classification,
        reason=reason,
        outside_all_agents=True,
        allow_child_breakaway=True,
        cpu_priority="normal",
        io_priority="normal",
        audio_priority="normal",
        memory_priority="normal",
        feed_fg_active=True,
        feed_wake_shield=True,
    )


def _make_non_exempt(pid: int, exe_base: str, classification: str, reason: str) -> ExemptDecision:
    return ExemptDecision(
        pid=pid,
        exe=exe_base,
        exempt=False,
        category=None,
        classification=classification,
        reason=reason,
        outside_all_agents=False,
        allow_child_breakaway=False,
        cpu_priority=None,
        io_priority=None,
        audio_priority=None,
        memory_priority=None,
        feed_fg_active=False,
        feed_wake_shield=False,
    )


def _resolve_chrome_lineage(
    p: ProcessDescriptor,
    parent_map: Optional[Mapping[int, ProcessDescriptor | Mapping[str, Any]]],
) -> Optional[str]:
    """Determine effective parent category for a Chrome process with cyclic-ppid protection."""
    if p.parent_category == "automated_browser":
        return "automated_browser"
    if parent_map is None or p.ppid is None or p.ppid == p.pid:
        return p.parent_category

    # Walk ancestors safely to detect any automated_browser ancestor or verified chrome_desktop chain.
    seen = {p.pid}
    cur_pid: Optional[int] = p.ppid
    immediate_chrome_desktop = False
    depth = 0
    max_depth = 128

    while cur_pid is not None and cur_pid not in seen and depth < max_depth:
        seen.add(cur_pid)
        raw_anc = parent_map.get(cur_pid)
        if raw_anc is None:
            break
        anc = _coerce_proc(raw_anc)
        anc_exe = (_exe_basename(anc.exe) or _exe_basename(anc.path)).lower()

        if anc.parent_category == "automated_browser":
            return "automated_browser"
        if anc_exe in _CHROME_SET:
            if _has_automation_markers(anc):
                return "automated_browser"
            if depth == 0:
                if anc.parent_category == "chrome_desktop" or not _is_chrome_subprocess(anc):
                    immediate_chrome_desktop = True
            elif immediate_chrome_desktop and not _is_chrome_subprocess(anc):
                # Reached an unautomated Chrome root above a Chrome child chain.
                pass
        else:
            # Non-Chrome ancestor cannot verify a chrome_desktop child breakaway.
            if depth == 0 and p.parent_category != "chrome_desktop":
                immediate_chrome_desktop = False
        cur_pid = anc.ppid
        depth += 1

    if p.parent_category == "chrome_desktop":
        return "chrome_desktop"

    # If immediate parent was a Chrome subprocess, verify there is a clean Chrome root in its lineage.
    if immediate_chrome_desktop:
        return "chrome_desktop"

    # Walk immediate Chrome chain specifically for multi-hop Chrome subprocess -> Chrome subprocess -> root.
    seen_ch = {p.pid}
    cur_pid = p.ppid
    depth = 0
    while cur_pid is not None and cur_pid not in seen_ch and depth < max_depth:
        seen_ch.add(cur_pid)
        raw_anc = parent_map.get(cur_pid)
        if raw_anc is None:
            break
        anc = _coerce_proc(raw_anc)
        anc_exe = (_exe_basename(anc.exe) or _exe_basename(anc.path)).lower()
        if anc_exe not in _CHROME_SET:
            break
        if _has_automation_markers(anc) or anc.parent_category == "automated_browser":
            return "automated_browser"
        if anc.parent_category == "chrome_desktop" or not _is_chrome_subprocess(anc):
            return "chrome_desktop"
        cur_pid = anc.ppid
        depth += 1

    return p.parent_category


def classify_process(
    proc: ProcessDescriptor | Mapping[str, Any],
    *,
    parent_map: Optional[Mapping[int, ProcessDescriptor | Mapping[str, Any]]] = None,
) -> ExemptDecision:
    """Classify a single process deterministically without any OS mutation or raw string leakage."""
    p = _coerce_proc(proc)
    exe_base = _exe_basename(p.exe) or _exe_basename(p.path)
    exe_lower = exe_base.lower()

    if exe_lower in _VOICE_SET:
        return _make_exempt(p.pid, exe_base, "voice_dictation", "voice_dictation", "exempt:voice_dictation")

    if _is_ime_process(exe_lower, p.path):
        return _make_exempt(p.pid, exe_base, "ime", "ime", "exempt:ime")

    if exe_lower in _SCREENSHOT_SET:
        return _make_exempt(p.pid, exe_base, "screenshot", "screenshot", "exempt:screenshot")

    if exe_lower in _CHROME_SET:
        if _has_automation_markers(p):
            return _make_non_exempt(p.pid, exe_base, "automated_browser", "isolated:automated_browser_markers")

        eff_parent = _resolve_chrome_lineage(p, parent_map)
        if eff_parent == "automated_browser":
            return _make_non_exempt(p.pid, exe_base, "automated_browser", "isolated:automated_browser_lineage")

        if _is_chrome_subprocess(p):
            if eff_parent == "chrome_desktop":
                return _make_exempt(
                    p.pid,
                    exe_base,
                    "chrome_desktop",
                    "chrome_desktop_child",
                    "exempt:chrome_desktop_child",
                )
            return _make_non_exempt(
                p.pid,
                exe_base,
                "unverified_browser_child",
                "isolated:unverified_browser_child",
            )

        return _make_exempt(p.pid, exe_base, "chrome_desktop", "chrome_desktop", "exempt:chrome_desktop")

    return _make_non_exempt(p.pid, exe_base, "unclassified", "not_exempt:unclassified")


def classify_tree(procs: Iterable[ProcessDescriptor | Mapping[str, Any]]) -> Dict[int, ExemptDecision]:
    """Classify a process snapshot with downward ``automated_browser`` and ``chrome_desktop`` propagation.

    Handles arbitrary input order and cyclic ``ppid`` chains deterministically without infinite loops.
    """
    proc_list = [_coerce_proc(x) for x in procs]
    proc_map: Dict[int, ProcessDescriptor] = {p.pid: p for p in proc_list}
    decisions: Dict[int, ExemptDecision] = {}

    for p in proc_list:
        decisions[p.pid] = classify_process(p, parent_map=proc_map)

    return decisions


def compute_foreground_signal(
    decisions: Iterable[ExemptDecision] | Mapping[int, ExemptDecision],
    procs: Iterable[ProcessDescriptor | Mapping[str, Any]],
    *,
    t: float,
    prev_fg_active: Optional[bool] = None,
    wake_shield_s: float = 1.0,
    prev_wake_until: float = -math.inf,
) -> ForegroundSignal:
    """Aggregate interactive exempt activity into ``fg_active`` and edge-triggered ``wake_shield``."""
    t_val = _finite_float(t, 0.0)
    ws_s = _finite_float(wake_shield_s, 1.0)
    if ws_s < 0.0:
        ws_s = 0.0

    if isinstance(decisions, Mapping):
        decision_list = list(decisions.values())
    else:
        decision_list = list(decisions)

    proc_map: Dict[int, ProcessDescriptor] = {}
    for raw in procs:
        p = _coerce_proc(raw)
        proc_map[p.pid] = p

    exempt_pids = sorted({d.pid for d in decision_list if d.exempt})
    active_categories = set()
    fg_active = False
    any_wake_shield = False

    for d in decision_list:
        if not (d.exempt and d.feed_fg_active):
            continue
        p = proc_map.get(d.pid)
        if p is not None and (p.input_active or p.audio_active):
            fg_active = True
            if d.category:
                active_categories.add(d.category)
            if d.feed_wake_shield:
                any_wake_shield = True

    wake_shield_triggered = bool(
        fg_active and (prev_fg_active is False) and any_wake_shield and ws_s > 0.0
    )
    wake_shield_until = (
        max(prev_wake_until, t_val + ws_s) if wake_shield_triggered else prev_wake_until
    )

    if wake_shield_triggered:
        reason = "fg_active_rising_edge:wake_shield"
    elif fg_active:
        reason = "fg_active_sustained" if prev_fg_active is True else "fg_active_observed"
    else:
        reason = "fg_idle"

    return ForegroundSignal(
        t=t_val,
        fg_active=fg_active,
        wake_shield_triggered=wake_shield_triggered,
        wake_shield_until=wake_shield_until,
        active_categories=tuple(sorted(active_categories)),
        exempt_pids=tuple(exempt_pids),
        reason=reason,
    )
