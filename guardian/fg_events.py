"""Win32 event-driven foreground window watcher using SetWinEventHook.

Installs narrow out-of-context hooks for ``EVENT_SYSTEM_FOREGROUND`` and
``EVENT_SYSTEM_MINIMIZEEND`` on a dedicated daemon message-pump thread so foreground
switches wake Guardian in milliseconds instead of waiting for a poll timer.
Falls back cleanly to ``"poll_fallback"`` mode if hook installation fails or on
non-Windows platforms. Only image basenames are ever exposed (never window titles
or full paths).
"""
import ctypes
import ctypes.wintypes as w
import os
import threading
import time

from . import winjob as wj

EVENT_SYSTEM_FOREGROUND = 0x0003
EVENT_SYSTEM_MINIMIZEEND = 0x0017
WINEVENT_OUTOFCONTEXT = 0x0000
WINEVENT_SKIPOWNPROCESS = 0x0002
OBJID_WINDOW = 0
WM_QUIT = 0x0012
PM_NOREMOVE = 0x0000

SHELL_UI_IMAGES = frozenset((
    "taskmgr.exe",
    "win11-taskmgr.exe",
    "explorer.exe",
    "shellexperiencehost.exe",
    "searchhost.exe",
    "startmenuexperiencehost.exe",
    "sndvol.exe",
))

_WINEVENTPROC = (
    ctypes.WINFUNCTYPE(None, ctypes.c_void_p, w.DWORD, w.HWND, w.LONG, w.LONG, w.DWORD, w.DWORD)
    if os.name == "nt" else None
)


def _default_resolve_hwnd(hwnd):
    """Resolve an HWND to {"pid", "exe"} without sending window messages."""
    if not hwnd or os.name != "nt":
        return None
    try:
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        get_wtpid = user32.GetWindowThreadProcessId
        get_wtpid.restype = w.DWORD
        get_wtpid.argtypes = [w.HWND, ctypes.POINTER(w.DWORD)]
        pid = w.DWORD()
        get_wtpid(hwnd, ctypes.byref(pid))
        if not pid.value:
            return None
        path = wj.image_path(pid.value)
        return {"pid": int(pid.value), "exe": os.path.basename(path)} if path else None
    except Exception:
        return None


class ForegroundEventWatcher:
    """Watches Windows foreground transitions via SetWinEventHook with poll fallback."""

    def __init__(
        self,
        on_event,
        *,
        install_hooks_fn=None,
        unhook_fn=None,
        resolve_hwnd_fn=None,
        dedup_window_s=0.05,
    ):
        self._on_event = on_event
        self._install_hooks_fn = install_hooks_fn
        self._unhook_fn = unhook_fn
        self._resolve_hwnd_fn = _default_resolve_hwnd if resolve_hwnd_fn is None else resolve_hwnd_fn
        self._dedup_window_s = float(dedup_window_s)

        self._lock = threading.Lock()
        self._ready = threading.Event()
        self._stopping = threading.Event()
        self._thread = None
        self._tid = None
        self._cb_ref = None
        self._hooks = []

        self._mode = "stopped"
        self._events_total = 0
        self._dedup_dropped = 0
        self._last_event_t = None
        self._last_exe = None
        self._last_pid = None
        self._error = None

    @property
    def mode(self):
        with self._lock:
            return self._mode

    def _set_state(self, mode, error=None):
        with self._lock:
            self._mode = mode
            if error is not None:
                self._error = str(error)

    def handle_hwnd(self, hwnd, now=None):
        """Resolve, deduplicate, record, and dispatch one foreground/minimize-end HWND."""
        if not hwnd or self._stopping.is_set():
            return False
        fg = self._resolve_hwnd_fn(hwnd)
        if not fg or not fg.get("pid"):
            return False
        pid = int(fg["pid"])
        exe = os.path.basename(str(fg.get("exe") or ""))
        if not exe:
            return False
        now_t = time.monotonic() if now is None else float(now)
        with self._lock:
            if (self._last_pid == pid and self._last_exe == exe
                    and self._last_event_t is not None
                    and now_t - self._last_event_t < self._dedup_window_s):
                self._dedup_dropped += 1
                return False
            self._last_pid = pid
            self._last_exe = exe
            self._last_event_t = now_t
            self._events_total += 1
        try:
            self._on_event({"pid": pid, "exe": exe})
        except Exception as exc:
            with self._lock:
                self._error = f"callback: {exc.__class__.__name__}"
        return True

    def _install_win32_hooks(self, cb):
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        set_hook = user32.SetWinEventHook
        set_hook.restype = ctypes.c_void_p
        set_hook.argtypes = [w.DWORD, w.DWORD, w.HMODULE, _WINEVENTPROC, w.DWORD, w.DWORD, w.DWORD]
        unhook = user32.UnhookWinEvent
        unhook.restype = w.BOOL
        unhook.argtypes = [ctypes.c_void_p]
        flags = WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS
        handles = []
        for ev in (EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_MINIMIZEEND):
            h = set_hook(ev, ev, None, cb, 0, 0, flags)
            if not h:
                err = ctypes.get_last_error()
                for prev in handles:
                    unhook(prev)
                raise OSError(f"SetWinEventHook({ev:#x}) failed (winerr={err})")
            handles.append(h)
        return handles, unhook

    def _run_injected(self):
        try:
            hooks = list(self._install_hooks_fn(self.handle_hwnd) or ())
            if not hooks:
                self._set_state("poll_fallback", "no hooks installed")
                return
            with self._lock:
                self._hooks = hooks
                self._mode = "event_hook"
                self._error = None
            self._ready.set()
            self._stopping.wait()
        except Exception as exc:
            self._set_state("poll_fallback", exc)
        finally:
            self._ready.set()
            with self._lock:
                hooks = list(self._hooks)
                self._hooks.clear()
            if self._unhook_fn is not None:
                for h in hooks:
                    try:
                        self._unhook_fn(h)
                    except Exception:
                        pass

    def _run_win32(self):
        if os.name != "nt" or _WINEVENTPROC is None:
            self._set_state("poll_fallback", "non-Windows platform")
            self._ready.set()
            return
        user32 = ctypes.WinDLL("user32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel32.GetCurrentThreadId.restype = w.DWORD
        kernel32.GetCurrentThreadId.argtypes = []
        peek_msg = user32.PeekMessageW
        peek_msg.restype = w.BOOL
        peek_msg.argtypes = [ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT, w.UINT]
        get_msg = user32.GetMessageW
        get_msg.restype = ctypes.c_int
        get_msg.argtypes = [ctypes.POINTER(w.MSG), w.HWND, w.UINT, w.UINT]
        translate_msg = user32.TranslateMessage
        translate_msg.restype = w.BOOL
        translate_msg.argtypes = [ctypes.POINTER(w.MSG)]
        dispatch_msg = user32.DispatchMessageW
        dispatch_msg.restype = ctypes.c_ssize_t
        dispatch_msg.argtypes = [ctypes.POINTER(w.MSG)]

        self._tid = int(kernel32.GetCurrentThreadId())
        msg = w.MSG()
        # Ensure this thread has a Win32 message queue before signaling ready.
        peek_msg(ctypes.byref(msg), None, 0, 0, PM_NOREMOVE)

        def _cb(_hook, _event, hwnd, id_object, _id_child, _thread_id, _time_ms):
            if hwnd and id_object == OBJID_WINDOW:
                self.handle_hwnd(hwnd)

        cb = _WINEVENTPROC(_cb)
        self._cb_ref = cb
        unhook_fn = None
        handles = []
        try:
            handles, unhook_fn = self._install_win32_hooks(cb)
            with self._lock:
                self._hooks = list(handles)
                self._mode = "event_hook"
                self._error = None
            self._ready.set()
            if self._stopping.is_set():
                return
            while get_msg(ctypes.byref(msg), None, 0, 0) > 0:
                translate_msg(ctypes.byref(msg))
                dispatch_msg(ctypes.byref(msg))
        except Exception as exc:
            self._set_state("poll_fallback", exc)
            self._ready.set()
        finally:
            if unhook_fn is not None:
                for h in handles:
                    try:
                        unhook_fn(h)
                    except Exception:
                        pass
            with self._lock:
                self._hooks.clear()
            self._cb_ref = None
            self._tid = None

    def start(self, timeout_s=2.0):
        """Start the hook thread and return True if event_hook mode is active."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return self._mode == "event_hook"
            self._stopping.clear()
            self._ready.clear()
            self._error = None
            target = self._run_injected if self._install_hooks_fn is not None else self._run_win32
            t = threading.Thread(target=target, name="guardian-fg-events", daemon=True)
            self._thread = t
        t.start()
        if not self._ready.wait(timeout_s):
            self._set_state("poll_fallback", "hook thread start timeout")
            return False
        return self.mode == "event_hook"

    def stop(self, timeout_s=1.0):
        """Stop the message loop and unhook all Win32 event hooks cleanly."""
        self._stopping.set()
        tid = self._tid
        t = self._thread
        if tid and os.name == "nt":
            try:
                user32 = ctypes.WinDLL("user32", use_last_error=True)
                post_thread = user32.PostThreadMessageW
                post_thread.restype = w.BOOL
                post_thread.argtypes = [w.DWORD, w.UINT, w.WPARAM, w.LPARAM]
                for _ in range(5):
                    if post_thread(tid, WM_QUIT, 0, 0):
                        break
                    time.sleep(0.02)
            except Exception:
                pass
        if t is not None:
            t.join(timeout_s)
        if t is None or not t.is_alive():
            with self._lock:
                self._mode = "stopped"
                self._thread = None

    def status(self, now=None):
        """Return safe diagnostic telemetry (no window titles or full paths)."""
        now_t = time.monotonic() if now is None else float(now)
        with self._lock:
            age = None if self._last_event_t is None else round(max(0.0, now_t - self._last_event_t), 2)
            return {
                "mode": self._mode,
                "events_total": self._events_total,
                "dedup_dropped": self._dedup_dropped,
                "last_event_age_s": age,
                "last_exe": self._last_exe,
                "error": self._error,
            }
