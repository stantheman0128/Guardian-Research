"""Output policy for the local Windows Antigravity App and CLI's named PreToolUse hook.

The PowerShell template is sent as plain text. The command stays in the
original shell, job and sandbox, and is executed once by Antigravity itself.
"""
import json
import os
import re
import stat
import time
from pathlib import Path
from uuid import UUID, uuid4

ROOT = Path(__file__).resolve().parents[1]
TEMPLATE = ROOT / "hooks" / "guardian-agy-stream.ps1.in"
HOOK = ROOT / "hooks" / "guardian-agy-output.py"
NAME = "guardian-agy-output"
APPS = ("antigravity", "antigravity-cli", "antigravity-ide")
MARK = "# Guardian agy output v1\n"
END_MARK = "\n# End Guardian agy output v1"
# Leave margin for the host's own setup under CreateProcess's UTF-16 command limit.
MAX_UNITS = 26000
_ALLOW = {"decision": "allow"}
_REDIRECT = ("Guardian could not safely wrap this noisy command. Keep the original permissions and "
             "working directory. Redirect both streams to a new file, e.g. & { <original PowerShell> } "
             "*> .\\unique-run.log, and read a byte-limited excerpt. Do not repeat work that already ran.")

# These are output risk heuristics, not a shell parser or a permissions check.
# Consider slow foreground launches too. They may later be sent to the background.
_RISK = re.compile(
    r"(?ix)(?<![\w.-])(?:"
    r"rg|[ef]?grep|findstr|Select-String|sls|Get-WinEvent|"
    r"git(?:\.exe)?\s+(?:--no-pager\s+)?(?:grep|log|diff|show|clone|fetch)|"
    r"Get-Content|gc|cat|type|tail|ForEach-Object|"
    r"(?:Get-ChildItem|gci|dir|ls)\b[^;\n|]*\s-(?:Recurse|r)\b|"
    r"pytest|cargo|cmake|ninja|msbuild|make|ffmpeg|ffprobe|"
    r"python3?|py|node|go\s+(?:test|build|run)|dotnet\s+(?:test|build|run|publish)|"
    r"uv\s+run|npm|pnpm|yarn|bun|vite|webpack|nodemon|journalctl|"
    r"(?:docker|podman)\s+(?:logs|build|compose)|wsl|watch|powershell|pwsh|bash|cmd"
    r")(?:\.exe)?(?=\s|$|[;|])")
_FOLLOW = re.compile(r"(?i)(?:--watch\b|-Wait\b|\btail\s+-[a-z]*f\b|\b(?:docker|podman)\s+logs\s+-f\b|"
                     r"\brun\s+(?:dev|serve|start)\b|\b(?:while|for|foreach)\s*\(|\|\s*ssh(?:\.exe)?\s|"
                     r"\b(?:Start-Sleep|sleep)\b[^\r\n;]*[;\n]|\|\s*(?:%|foreach)\s*\{)")
_PROGRAM = re.compile(r"(?i)(?:&\s*(?:\$\w+|\S+\.(?:exe|ps1|cmd|bat))\b|"
                      r"(?:^|[;\n|{])\s*(?:\.\s+)?[^\s;|{}]+\.(?:exe|ps1|cmd|bat)(?=\s|$|[;|}]))")
_EXPANSION = re.compile(r"(?:(?<!\d)(?:\d{4,}\s*\.\.\s*\d+|\d+\s*\.\.\s*\d{4,})|\*\s*\d{4,})\b")
_SIMPLE_CHECK = re.compile(r"(?i)(?:[\w.-]+\s+(?:--version|-V|--help)|git(?:\.exe)?\s+status(?:\s+-\w+)*"
                           r"|Get-Date|Get-Location|pwd)")
_SINK = re.compile(r"(?i)\s(?:\*>>?\s*[^\s;|&<>]+|1?>>?\s*[^\s;|&<>]+\s+2>&1)$")
# Allow a simple object projection into a sink. Never assume this drains a
# native program's stderr or a script block which can run another command.
_REDUCED = re.compile(
    r"(?i)(?:\$ErrorActionPreference\s*=\s*\w+\s*;\s*)?"
    r"(?:Get-Process|Get-Service|Get-ChildItem|gci|Get-Content|gc|Select-String|sls)\b[^;|&(){}\r\n]*"
    r"(?:\|\s*(?:ForEach(?:-Object)?|%)\s*\{\s*\$_(?:\.\w+)*\s*\}\s*)?"
    r"\|\s*(?:Out-File|Out-Null|Add-Content|Set-Content|Measure-Object)\b[^;|&(){}\r\n]*")
_INTERACTIVE = re.compile(r"(?i)\b(?:Read-Host|Get-Credential|Enter-PSSession|Out-GridView)\b|"
                          r"^(?:python3?|py|node|pwsh|powershell|wsl|cmd|bash)(?:\.exe)?(?:\s+-i)?$")
_STATE = re.compile(r"(?i)\$\{?(?:\?|Error(?:ActionPreference)?\b|__ga)")
_SENSITIVE = re.compile(
    r"(?i)\b(?:trap|using|exit-pssession)\b|(?:^|\n)\s*param\s*\(|(?:\[console\]::|Out-Host\b)")


def _mask(cmd):
    """Hide literal text and comments, keeping separators and quoted program names."""
    parts = []
    i = 0
    while i < len(cmd):
        ch = cmd[i]
        if ch == "#" and (not i or cmd[i-1].isspace()):
            end = cmd.find("\n", i)
            i = len(cmd) if end < 0 else end
        elif ch == "`" and i + 1 < len(cmd):
            parts.append("_")
            i += 2
        elif ch in ("'", '"'):
            start = i
            i += 1
            while i < len(cmd):
                if ch == '"' and cmd[i] == "`":
                    i += 2
                elif cmd[i] == ch:
                    i += 1
                    if i >= len(cmd) or cmd[i] != ch:
                        break
                    i += 1
                else:
                    i += 1
            val = cmd[start+1:i-1]
            if ch == '"' and _STATE.search(val):
                parts.append("$?")
            elif (val.lower().endswith((".exe", ".py", ".ps1", ".cmd", ".bat"))
                  and cmd[:start].rstrip().endswith(("&", "."))):
                parts.append("Q" + Path(val).suffix.lower())
            else:
                parts.append("Q")
        else:
            parts.append(ch)
            i += 1
    return "".join(parts).strip()


def _redirected(masked):
    """Recognize an explicit final sink. A redirect in a different statement does not count."""
    sink = _SINK.search(masked)
    if sink:
        source = masked[:sink.start()].strip()
        if source.startswith("& {") and source.endswith("}"):
            depth = 0
            for i, ch in enumerate(source[2:], start=2):
                depth += (ch == "{") - (ch == "}")
                if depth <= 0 and i != len(source) - 1:
                    return False
            return depth == 0
        return not re.search(r"[;\n\r|&]", source.removeprefix("& "))
    return False


def _risk(masked, args):
    if not masked or _redirected(masked) or _SIMPLE_CHECK.fullmatch(masked):
        return False
    wait = args.get("WaitMsBeforeAsync")
    background = str(args.get("IsDaemon", "")).lower() == "true" or (
        wait is not None and int(wait) <= 2500)
    if background:
        return True
    if _REDUCED.fullmatch(masked):
        return False
    return bool(_FOLLOW.search(masked) or _RISK.search(masked) or _PROGRAM.search(masked)
                or _EXPANSION.search(masked) or "@Q" in masked)


def _log_path(payload):
    """Only the host's own local session scratch directory. Ignore arbitrary paths from input."""
    try:
        session = str(UUID(payload["conversationId"]))
        actual = Path(payload["artifactDirectoryPath"]).expanduser()
        for app in APPS:
            expected = Path.home() / ".gemini" / app / "brain" / session
            if actual == expected:
                path = expected / "scratch" / "guardian-output" / f"run-{uuid4().hex}.log"
                return "'" + path.as_posix().replace("'", "''") + "'"
    except (ValueError, TypeError, KeyError, AttributeError):
        pass
    return "([IO.Path]::Combine([IO.Path]::GetTempPath(),'guardian-agy-" + uuid4().hex + ".log'))"


def pre_tool(payload):
    """No auto-approval, additional permissions, external shell or replay."""
    if payload.get("hookEventName") != "PreToolUse":
        return _ALLOW
    tool = payload.get("toolCall") or {}
    if tool.get("name") != "run_command":
        return _ALLOW
    args = tool["args"]
    cmd = args["CommandLine"].strip()
    if cmd.startswith(MARK) and cmd.endswith(END_MARK):
        return _ALLOW
    if not cmd or "\0" in cmd or len(cmd) > MAX_UNITS:
        return {"decision": "deny", "reason": _REDIRECT}
    masked = _mask(cmd)
    if not _risk(masked, args) or _INTERACTIVE.search(masked):
        return _ALLOW
    # Redirection itself changes $? and NativeCommandError behavior in Windows
    # PowerShell. Do not change control flow in scripts that inspect that state.
    if _STATE.search(masked) or _SENSITIVE.search(masked) or cmd.lower().startswith("#requires"):
        return {"decision": "deny", "reason": "Guardian: automatic output capture could change this script's "
                "error handling or console behavior. Use the program's own log option, write the large output "
                "inside the producer, or split it into separate commands. Keep all original permission checks."}
    if os.name != "nt":
        return {"decision": "deny", "reason": _REDIRECT}
    template = TEMPLATE.read_text(encoding="utf-8")
    if (not template.startswith(MARK) or not template.rstrip().endswith(END_MARK)
            or template.count("@@COMMAND@@") != 1 or template.count("@@PATH@@") != 1):
        raise ValueError("Invalid stream template")
    wrapped = template.replace("@@PATH@@", _log_path(payload)).replace("@@COMMAND@@", cmd)
    if len(wrapped.encode("utf-16-le")) > 2 * MAX_UNITS:
        return {"decision": "deny", "reason": _REDIRECT}
    return {"decision": "allow", "overwrite": {"CommandLine": wrapped}}


def entry(python):
    def token(path):
        name = Path(path).as_posix()
        if any(c in name for c in '%!&|<>"\n\r'):
            raise ValueError("Hook location contains a cmd.exe metacharacter")
        return f'"{name}"' if ' ' in name else name

    command = f"{token(python)} -I -B {token(HOOK)} hook"
    return {"PreToolUse": [{"matcher": "run_command", "hooks": [
        {"type": "command", "command": command, "timeout": 10}]}]}


def _local_directory(path):
    """Skip directory links and junctions. A missing path is normal for a new session."""
    try:
        info = path.stat(follow_symlinks=False)
    except FileNotFoundError:
        return False
    return (stat.S_ISDIR(info.st_mode)
            and not getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT)


def audit(home, python):
    """Inspect names and metadata only. A recent mtime does not prove ongoing writes."""
    base = home / ".gemini"
    config = base / "config" / "hooks.json"
    try:
        cfg = json.loads(config.read_text(encoding="utf-8-sig")) if config.exists() else {}
        if not isinstance(cfg, dict):
            raise ValueError("Invalid named hook config")
        state = "absent" if NAME not in cfg else "different"
        if cfg.get(NAME) == entry(python):
            state = "configured" if HOOK.is_file() and TEMPLATE.is_file() else "missing_files"
    except (OSError, ValueError):
        state = "unreadable"
    now = time.time()
    report = {"hook": state, "logs": 0, "stream_bytes": 0, "recent_large": [], "errors": int(state == "unreadable")}
    for app in APPS:
        brain = base / app / "brain"
        try:
            if not (_local_directory(base / app) and _local_directory(brain)):
                continue
            folders = list(brain.iterdir())
        except OSError:
            report["errors"] += 1
            continue
        for folder in folders:
            try:
                if not _local_directory(folder):
                    continue
                for sub, pattern in (("scratch/guardian-output", "run-*.log"),
                                     (".system_generated/tasks", "task-*.log")):
                    directory = folder / sub
                    if not (_local_directory(directory.parent) and _local_directory(directory)):
                        continue
                    for f in directory.glob(pattern):
                        info = f.stat(follow_symlinks=False)
                        if not stat.S_ISREG(info.st_mode):
                            continue
                        if sub.startswith("scratch"):
                            report["logs"] += 1
                            report["stream_bytes"] += info.st_size
                        elif info.st_size >= 2 * 1024**2 and 0 <= now - info.st_mtime <= 180:
                            report["recent_large"].append({"path": str(f), "bytes": info.st_size})
            except OSError:
                report["errors"] += 1
    return report
