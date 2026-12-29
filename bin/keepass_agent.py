#!/usr/bin/python3 -I
"""Session agent for keepass-picker.

Holds one KeePass database unlocked by supervising an interactive
`keepassxc-cli open` child over a pty. Pinentry and the agent handle the
master password during unlock; it is never placed in argv or served to clients.

The agent listens on an AF_UNIX socket only (mode 0600, in a 0700 directory).
That is a local file, not a network socket: nothing here opens a port.

Contract with callers, and the reason the agent exists at all:

    THE AGENT NEVER RETURNS A SECRET OVER THE SOCKET.

Search returns metadata. Delivery defaults to separate approval and requires a verified
window. The socket does not isolate processes running under the same UID.
"""

import ctypes
import errno
import json
import os
import re
import resource
import secrets
import select
import signal
import socket
import stat
import struct
import subprocess
import sys
import termios
import time
import fcntl

import keepass_rank as rank
from keepass_lock import LockMonitor
from keepass_fingerprint import Session

APP = "keepass-picker"

# Strip ANSI CSI/OSC. keepassxc-cli's readline emits bracketed-paste toggles
# (\x1b[?2004h / \x1b[?2004l) around every command.
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[a-zA-Z]|\x1b\][^\x07]*\x07")

DEFAULTS = {
    "database": "",
    "idle_timeout": 300,
    "absolute_timeout": 1800,
    "confirm_delivery": True,
    "fingerprint_unlock": False,
    "clipboard_fallback": False,
    "pre_type_delay": 0.15,
    "paste_key": "shift+Insert",
    "max_results": 60,        # applied AFTER ranking, never before
    # Fields a caller may have fetched and typed. Notes are deliberately NOT
    # here: they hold PINs, PUKs, API keys and recovery codes, and nothing in
    # the picker's UI ever asks for them. Widen it only if you mean to.
    "allowed_fields": ["UserName", "Password"],
    "search_notes": False,
    "frecency": False,
    "fill_sequence": "{USERNAME}{TAB}{PASSWORD}",
    "fill_step_delay": 0.12,
    "pinentry": "",           # blank picks the best available; see ask_password
    "pinentry_icon_theme": "",   # blank prefers a monochrome set over the theme's
    "mask_character": "\u00b7",  # what stands in for each typed character
}


def config_path():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config")
    return os.path.join(base, APP, "config.json")


def load_config():
    cfg = dict(DEFAULTS)
    try:
        with open(config_path()) as fh:
            loaded = json.load(fh)
        if isinstance(loaded, dict):
            cfg.update(loaded)
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        log(f"config unreadable, using defaults: {exc}")
    return validate_config(cfg)


# The delays bound how long a secret sits on the clipboard waiting for the
# paste key, so they are clamped rather than trusted: "pre_type_delay": 1e9
# would otherwise hold the password in the clipboard forever.
MAX_DELAY = 2.0


def validate_config(cfg):
    def number(key, low, high):
        try:
            value = float(cfg.get(key, DEFAULTS[key]))
        except (TypeError, ValueError):
            value = float(DEFAULTS[key])
        if value != value or value < low or value > high:      # NaN, or out of range
            value = float(DEFAULTS[key])
        cfg[key] = value

    number("pre_type_delay", 0.0, MAX_DELAY)
    number("fill_step_delay", 0.0, MAX_DELAY)
    number("idle_timeout", 1.0, 86400.0 * 7)
    number("absolute_timeout", 1.0, 86400.0 * 7)
    for key in ("clipboard_fallback", "search_notes", "frecency", "fingerprint_unlock"):
        cfg[key] = cfg.get(key) is True
    number("max_results", 1, 1000)
    cfg["max_results"] = int(cfg["max_results"])
    for key in ("database", "paste_key", "fill_sequence", "pinentry",
                "pinentry_icon_theme", "mask_character", "search_paths"):
        if key in cfg and not isinstance(cfg[key], str):
            cfg[key] = DEFAULTS.get(key, "")
    if not isinstance(cfg.get("allowed_fields"), list):
        cfg["allowed_fields"] = list(DEFAULTS["allowed_fields"])
    return cfg


def runtime_dir():
    base = os.environ.get("XDG_RUNTIME_DIR") or f"/run/user/{os.getuid()}"
    path = os.path.join(base, APP)
    os.makedirs(path, mode=0o700, exist_ok=True)
    os.chmod(path, 0o700)
    return path


def socket_path():
    return os.path.join(runtime_dir(), "agent.sock")


def state_dir():
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    path = os.path.join(base, APP)
    os.makedirs(path, mode=0o700, exist_ok=True)
    return path


def usage_path():
    """Frecency. A plaintext record of which credentials are used, so 0600."""
    return os.path.join(state_dir(), "usage.json")


def status_path():
    """What the bar widget reads.

    Published here rather than answered over the socket so the bar can run a
    FileView and no process at all. A widget that spawns a helper every few
    seconds is what wedged the shell once already.
    """
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    path = os.path.join(base, "omarchy")
    os.makedirs(path, exist_ok=True)
    return os.path.join(path, "keepass-picker.status.json")


def write_private_text(path, text):
    """Atomic replace, 0600, never a partially written file for a reader.

    A fresh random name, created exclusively and never through a symlink, so
    a planted link at a predictable ".tmp" name cannot redirect the write. No
    path operation follows the rename.
    """
    tmp = f"{path}.{secrets.token_hex(6)}.tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def write_private_json(path, payload):
    write_private_text(path, json.dumps(payload))


def log(msg):
    # Never called with a secret. Keep it that way.
    print(f"[keepass-agent] {msg}", file=sys.stderr, flush=True)


class LockedError(Exception):
    """The vault is not open."""


class MissingEntry(LockedError):
    """An entry disappeared between search and delivery."""


class Vault:
    """A supervised `keepassxc-cli open` child."""

    def __init__(self, database):
        self.database = database
        self.proc = None
        self.master = None
        self.prompt = None
        self.opened_at = None

    @property
    def unlocked(self):
        return self.proc is not None and self.proc.poll() is None

    # -- pty plumbing ----------------------------------------------------

    def _read(self, timeout, quiet_for=0.35, cap=None):
        """Drain the pty until it goes quiet.

        Each chunk pushes the quiet deadline out, which is what makes this
        settle on a complete answer rather than half of one -- but it also
        means `timeout` alone bounds nothing while output keeps arriving.
        `cap` is the absolute ceiling for callers that need one.
        """
        out = b""
        deadline = time.monotonic() + timeout
        ceiling = None if cap is None else time.monotonic() + cap
        while time.monotonic() < deadline:
            if ceiling is not None and time.monotonic() >= ceiling:
                break
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if not ready:
                continue
            try:
                chunk = os.read(self.master, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk
            deadline = time.monotonic() + quiet_for
        return out.decode("utf-8", errors="replace")

    def _read_until_prompt(self, timeout=10.0):
        """Read one command's output up to the next prompt.

        Any failure LOCKS THE VAULT. The buffer read so far may hold the value
        of a `show -a Password`, so it never travels in an error -- and a
        timeout leaves unread bytes in the pty that the next command would
        otherwise receive as its own answer, so the session is not reusable.
        """
        out, deadline = "", time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                self._teardown()
                raise LockedError("keepassxc-cli exited; the vault is locked")
            ready, _, _ = select.select([self.master], [], [], 0.1)
            if not ready:
                continue
            try:
                chunk = os.read(self.master, 65536)
            except OSError:
                break
            if not chunk:
                break
            out += chunk.decode("utf-8", errors="replace")
            if clean(out).endswith(self.prompt):
                return out
        self._teardown()
        raise LockedError("keepassxc-cli did not answer; the vault is locked")

    # -- lifecycle -------------------------------------------------------

    def unlock(self, password, unlock_timeout=120.0):
        """Open the database. `password` is written straight to the pty."""
        if self.unlocked:
            return
        if not self.database or not os.path.isfile(self.database):
            raise LockedError("no database configured")
        cli = system_binary("keepassxc-cli")
        if cli is None:
            raise LockedError(f"keepassxc-cli is not installed in {SYSTEM_BIN}")

        # pty.openpty's legacy fallback hides the original Linux errno.
        try:
            master, slave = os.openpty()
        except OSError as exc:
            raise LockedError(
                f"Cannot open a terminal for KeePassXC ({exc.strerror}). "
                "Restart the picker agent from your desktop session."
            ) from exc
        # Disable echo before the child starts: never rely on prompt timing to
        # keep the password out of the output stream.
        attrs = termios.tcgetattr(slave)
        attrs[3] &= ~(termios.ECHO | termios.ECHONL)
        termios.tcsetattr(slave, termios.TCSANOW, attrs)
        # A wide pty keeps readline from redisplaying long input across lines.
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 50, 4096, 0, 0))
        self.proc = subprocess.Popen(
            [cli, "open", self.database],
            stdin=slave, stdout=slave, stderr=slave,
            close_fds=True, start_new_session=True,
        )
        os.close(slave)
        self.master = master

        self._read(3.0, quiet_for=0.2)            # the password prompt
        try:
            self._write_password(password)
        except Exception:
            self._teardown()
            raise
        finally:
            del password

        # Wait for the shell prompt, not for a fixed slice of time. A real vault
        # is an Argon2 KDF against a file that may live on a network mount, so
        # this can take many seconds; draining for a fixed 6s would return
        # before the prompt appeared and leave us parsing against a prompt we
        # never actually saw.
        reply, deadline = "", time.monotonic() + unlock_timeout
        opened = False
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                break
            if self.proc.poll() is not None:      # wrong password: the child dies
                reply += self._read(0.5)
                self._teardown()
                raise LockedError(first_error(reply) or "could not unlock database")
            # Bounded by what is left, so the deadline means the deadline
            # rather than "the deadline, plus one more full read".
            reply += self._read(min(1.0, remaining), quiet_for=0.3,
                                cap=remaining)
            tail = clean(reply).rstrip("\n").splitlines()
            if tail and tail[-1].endswith("> "):
                opened = True
                break
        if not opened:
            self._teardown()
            raise LockedError(
                f"keepassxc-cli did not open the database within {unlock_timeout}s")

        tail = clean(reply).rstrip("\n").splitlines()
        self.prompt = tail[-1] if tail else "> "
        self.opened_at = time.time()
        log(f"unlocked {os.path.basename(self.database)}")

    def _write_password(self, password):
        """Consume a mutable UTF-8 password; strings remain supported for callers.

        Python cannot promise secure allocation or erase caller-owned strings.
        The pinentry path avoids those strings and wipes its buffer immediately
        after the write, before waiting for the database KDF.
        """
        secret = password if isinstance(password, bytearray) else bytearray(password, "utf-8")
        try:
            if any(ch in secret for ch in (0, 10, 13)):
                raise LockedError("master password contains an unsupported line break or NUL")
            with memoryview(secret) as view:
                sent = 0
                while sent < len(view):
                    count = os.write(self.master, view[sent:])
                    if count <= 0:
                        raise LockedError("could not send master password")
                    sent += count
            os.write(self.master, b"\n")
        finally:
            for i in range(len(secret)):
                secret[i] = 0

    def lock(self):
        if self.proc is None:
            return
        try:
            os.write(self.master, b"exit\n")
            self.proc.wait(timeout=2)
        except (OSError, subprocess.TimeoutExpired):
            pass
        self._teardown()
        log("locked")

    def _teardown(self):
        if self.proc is not None and self.proc.poll() is None:
            try:
                os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
            except OSError:
                pass
            self.proc.wait()
        if self.master is not None:
            try:
                os.close(self.master)
            except OSError:
                pass
        self.proc = self.master = self.prompt = self.opened_at = None

    # -- commands --------------------------------------------------------

    def run(self, command):
        """Send one shell command, return its output lines."""
        if not self.unlocked:
            raise LockedError("vault is locked")
        os.write(self.master, command.encode() + b"\n")
        raw = clean(self._read_until_prompt())
        lines = raw.split("\n")
        # First line is the echoed command; last is the prompt we stopped on.
        return [ln.rstrip("\r") for ln in lines[1:-1]]

    def index(self):
        """Every entry path in the vault, once per unlock.

        Paths, never values. This is what lets the picker answer a keystroke
        without a round-trip through the cli, and what makes an empty query
        mean "your most-used" rather than "nothing".
        """
        out = self.run("ls -R -f")
        paths = []
        for line in out:
            line = line.strip()
            if not line or line.endswith("/"):
                continue          # groups, not entries
            paths.append(line if line.startswith("/") else "/" + line)
        return paths

    # `--` ends option parsing: the tokenizer strips our quotes before the Qt
    # option parser sees the argument, so an entry or term beginning with "-"
    # would otherwise be read as an option (verified: `show -a UserName "-x"`
    # answers nothing, `show -a UserName -- "-x"` answers).

    def search(self, term):
        out = self.run(f"search -- {kpquote(term)}")
        if any("No results for that search term" in ln for ln in out):
            return []
        return [ln for ln in out if ln.strip()]

    def meta(self, entry):
        """UserName and URL for one entry, for display.

        These two and no others. Notes are never fetched: they hold PINs, PUKs
        and recovery codes, and the picker has no business putting those anywhere.

        One attribute per round-trip: `show -a UserName -a URL` prints both as
        consecutive lines, so a username containing a line break would have
        been read as a username plus an attacker-chosen URL.
        """
        info = {}
        for key, attribute in (("username", "UserName"), ("url", "URL")):
            out = self.run(f"show -a {attribute} -- {kpquote(entry)}")
            if any("Could not find entry with path" in ln for ln in out):
                return {"username": "", "url": ""}
            value = "\n".join(out).strip("\n")
            # What the pane shows must be what a paste would type, and field()
            # refuses a value spanning lines -- so the pane says so too.
            info[key] = value.split("\n", 1)[0] + " ⏎…" if "\n" in value else value
        return info

    def totp(self, entry):
        """Ask KeePassXC for the current code, never the stored OTP seed."""
        code = "\n".join(self.run(f"show -t -- {kpquote(entry)}")).strip("\n")
        # The interactive CLI also writes diagnostics to the same stream.
        if not re.fullmatch(r"[0-9]{6,10}|[23456789BCDFGHJKMNPQRTVWXY]{5}", code):
            raise LockedError("no valid TOTP code")
        return code

    def field(self, entry, name):
        """Fetch one attribute."""
        out = self.run(f"show -a {kpquote(name)} -- {kpquote(entry)}")
        for ln in out:
            if "Could not find entry with path" in ln:
                raise MissingEntry(f"no such entry: {entry}")
            if ln.startswith(("Unknown command", "Unknown option", "ERROR:", "Usage:")):
                raise LockedError("keepassxc-cli rejected the request")
        value = "\n".join(out).strip("\n")
        if "\n" in value:
            # A line break pasted into a form submits it, and the pane could
            # only ever have shown the first line. Refuse rather than diverge.
            raise LockedError(f"{name} spans several lines; refusing to type it")
        return value


INJECTION_RE = re.compile(r"[\r\n\x00]")


def kpquote(value):
    """Quote one argument for keepassxc-cli's interactive shell.

    Its tokenizer is NOT POSIX: it understands double quotes with backslash
    escapes, and does not understand single quotes at all. Python's
    shlex.quote produces single-quoted strings, which this shell silently
    mis-parses -- it returns an *empty* result rather than an error, so every
    entry whose path contains a space would look like an entry with an empty
    password. Verified against entry names containing a space, a double quote,
    a single quote and a backslash.
    """
    if INJECTION_RE.search(value):
        # A newline would end this command and begin another one. Refuse rather
        # than guess: this shell has no escaping that survives it.
        raise LockedError("entry path contains a line break; refusing to run it")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def clean(text):
    return ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "")


def first_error(text):
    for line in clean(text).splitlines():
        line = line.strip()
        if line.startswith("Error"):
            return line
    return ""


ICON_DIRS = ("/usr/share/icons", os.path.expanduser("~/.local/share/icons"))

# Preferred for the prompt because they are monochrome line icons. The set an
# Omarchy theme names is usually a full-colour desktop set -- Yaru-red here --
# which puts a filled green tick and a filled red cross on a dialog whose whole
# register is flat and grey. Subdued wins on a password prompt.
MONOCHROME_ICON_SETS = ("breeze-dark", "breeze", "Adwaita")


def icon_set_installed(name):
    return bool(name) and any(os.path.isdir(os.path.join(d, name))
                              for d in ICON_DIRS)


def theme_icon_set():
    """The icon set the active Omarchy theme names, e.g. "Yaru-red"."""
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    path = os.path.join(base, "omarchy", "current", "theme", "icons.theme")
    try:
        with open(path) as fh:
            name = fh.read().strip().splitlines()[0].strip()
    except (OSError, IndexError):
        return ""
    # Only if it is actually installed: naming a missing set is worse than
    # naming none, because Qt then finds nothing at all rather than falling
    # back, and pinentry's reveal-password button renders as an empty box.
    return name if icon_set_installed(name) else ""


def pinentry_icon_set(preferred=""):
    """Monochrome if one is available, the theme's own set otherwise."""
    if preferred:
        return preferred if icon_set_installed(preferred) else ""
    for name in MONOCHROME_ICON_SETS:
        if icon_set_installed(name):
            return name
    return theme_icon_set()


def theme_colors():
    """The active Omarchy theme's palette, or {} if it cannot be read.

    `~/.local/state/omarchy/current/theme` is the symlink omarchy-theme-set
    maintains, so this follows a theme change with no work on our part.
    """
    base = os.environ.get("XDG_STATE_HOME") or os.path.expanduser("~/.local/state")
    path = os.path.join(base, "omarchy", "current", "theme", "colors.toml")
    try:
        import tomllib
        with open(path, "rb") as fh:
            data = tomllib.load(fh)
        return {k: v for k, v in data.items() if isinstance(v, str)}
    except Exception:
        return {}


COLOUR_RE = re.compile(r"#[0-9a-fA-F]{6}")

# Qt6 QPalette colour roles, in the order qt6ct writes them.
PALETTE_ROLES = (
    "WindowText", "Button", "Light", "Midlight", "Dark", "Mid", "Text",
    "BrightText", "ButtonText", "Base", "Window", "Shadow", "Highlight",
    "HighlightedText", "Link", "LinkVisited", "AlternateBase", "NoRole",
    "ToolTipBase", "ToolTipText", "PlaceholderText",
)


def wayland_env():
    """Make pinentry a Wayland client, whatever the agent inherited.

    MEASURED on a 2880x1800 monitor at scale 2, with Hyprland's
    `xwayland:force_zero_scaling = true`:

        QT_QPA_PLATFORM=xcb       294 x 61   xwayland: true
        QT_QPA_PLATFORM=wayland   588 x 122  xwayland: false

    Exactly half. The session exports QT_QPA_PLATFORM=xcb, so pinentry came up
    as an X11 client, and Hyprland does not upscale those -- it renders at 1x
    on a 2x display and the prompt is unreadably small.

    This is not a preference, it is a correctness fix, and it is pinned here
    rather than left to the environment because the agent can be started by
    anything: a client spawn from the shell, a login hook, a terminal. It had
    already drifted once that way.

    Falls back to whatever was inherited if there is no Wayland socket to talk
    to, so an X11 session still gets a prompt rather than none.
    """
    runtime = os.environ.get("XDG_RUNTIME_DIR")
    socket = os.environ.get("WAYLAND_DISPLAY") or "wayland-0"
    if not runtime:
        return {}
    if not os.path.exists(os.path.join(runtime, socket)):
        # Whatever the variable says, take a socket that is actually there.
        try:
            found = sorted(n for n in os.listdir(runtime)
                           if n.startswith("wayland-") and not n.endswith(".lock"))
        except OSError:
            found = []
        if not found:
            return {}
        socket = found[0]
    return {"QT_QPA_PLATFORM": "wayland", "WAYLAND_DISPLAY": socket}


def pinentry_theme_env(icon_preference=""):
    """Point pinentry at a qt6ct config built from the active Omarchy theme.

    pinentry rejects Qt's own `-stylesheet`, and QT_QPA_PLATFORMTHEME=gtk3 --
    the session default -- hands it Adwaita-dark, because Omarchy themes
    nothing in GTK. qt6ct is a platform theme that DOES take a custom palette,
    and both QT_QPA_PLATFORMTHEME and XDG_CONFIG_HOME are per-process, so this
    repaints pinentry alone and touches no other application.

    Returns {} when qt6ct is not installed or the theme cannot be read, and
    the prompt then looks exactly as it did before.
    """
    if not system_binary("qt6ct"):
        return {}
    c = theme_colors()
    if not c:
        return {}

    # Colours and nothing else reach the stylesheet: the theme file is
    # user-writable, and a value that is not "#rrggbb" is dropped, not quoted.
    c = {k: v for k, v in c.items() if COLOUR_RE.fullmatch(v)}
    bg = c.get("background", "#121212")
    field = c.get("lighter_background", c.get("dark_background", bg))
    fg = c.get("foreground", "#bebebe")
    dim = c.get("light_foreground", fg)
    accent = c.get("accent", "#e68e0d")
    muted = c.get("muted", "#333333")

    def argb(hex_colour):
        return "#ff" + str(hex_colour).lstrip("#")

    palette = {
        "WindowText": fg, "Button": field, "Light": muted, "Midlight": muted,
        "Dark": bg, "Mid": muted, "Text": fg, "BrightText": accent,
        "ButtonText": fg, "Base": field, "Window": bg, "Shadow": bg,
        "Highlight": accent, "HighlightedText": bg, "Link": accent,
        "LinkVisited": accent, "AlternateBase": bg, "NoRole": bg,
        "ToolTipBase": field, "ToolTipText": fg, "PlaceholderText": dim,
    }
    active = ", ".join(argb(palette[r]) for r in PALETTE_ROLES)
    disabled = ", ".join(argb(dim if r.endswith("Text") else palette[r])
                         for r in PALETTE_ROLES)

    try:
        home = os.path.join(runtime_dir(), "qtconfig")
        confdir = os.path.join(home, "qt6ct")
        os.makedirs(confdir, mode=0o700, exist_ok=True)

        scheme = os.path.join(confdir, "omarchy.conf")
        write_private_text(scheme,
                           "[ColorScheme]\n"
                           f"active_colors={active}\n"
                           f"inactive_colors={active}\n"
                           f"disabled_colors={disabled}\n")

        # An explicit background, because the palette alone did not give one:
        # under Fusion the dialog came out translucent and the desktop behind
        # it showed through, which is worse than the untheme it replaced.
        # qt6ct takes a stylesheet even though pinentry rejects Qt's own
        # -stylesheet argument, so this is the way in.
        sheet = os.path.join(confdir, "omarchy.qss")
        write_private_text(sheet,
                f"QWidget {{ background-color: {bg}; color: {fg}; }}\n"
                f"QDialog, QMessageBox {{ background-color: {bg}; }}\n"
                f"QLabel {{ background-color: transparent; color: {fg}; }}\n"
                f"QLineEdit {{ background-color: {field}; color: {fg};"
                f" border: 1px solid {muted}; border-radius: 6px; padding: 6px 8px; }}\n"
                f"QLineEdit:focus {{ border: 1px solid {accent}; }}\n"
                f"QPushButton {{ background-color: {field}; color: {fg};"
                f" border: 1px solid {muted}; border-radius: 6px; padding: 5px 14px; }}\n"
                f"QPushButton:hover, QPushButton:default {{ border: 1px solid {accent}; }}\n"
                f"QProgressBar {{ background-color: {field}; border: 1px solid {muted};"
                " border-radius: 4px; }\n"
                f"QProgressBar::chunk {{ background-color: {accent}; }}\n")

        icons = pinentry_icon_set(icon_preference)
        write_private_text(os.path.join(confdir, "qt6ct.conf"),
                           "[Appearance]\n"
                           "style=Fusion\n"
                           "custom_palette=true\n"
                           f"color_scheme_path={scheme}\n"
                           + (f"icon_theme={icons}\n" if icons else "")
                           + "standard_dialogs=default\n"
                           "\n[Fonts]\n"
                           'general="monospace,11,-1,5,50,0,0,0,0,0"\n'
                           'fixed="monospace,11,-1,5,50,0,0,0,0,0"\n'
                           "\n[Interface]\n"
                           # QSettings reads a plain path back as a one-element
                           # QStringList; the @Variant encoding qt6ct writes
                           # itself is binary and not worth reproducing by hand.
                           f"stylesheets={sheet}\n")
        return {"QT_QPA_PLATFORMTHEME": "qt6ct", "XDG_CONFIG_HOME": home}
    except OSError as exc:
        log(f"could not write the pinentry theme: {exc}")
        return {}


def ask_password(database, preferred=None, cfg=None):
    """Prompt via pinentry. The value never touches disk or argv."""
    # pinentry-qt FIRST, deliberately. pinentry-gtk is GTK2: it does not set
    # itself floating, so Hyprland tiles it into a full half-screen, and the
    # 2010-era toolkit looks nothing like the shell. pinentry-qt floats itself,
    # sizes to its content, and is Qt like omarchy-shell.
    #
    # All of them keep the passphrase in libgcrypt secure memory -- mlock'd,
    # never swapped, wiped on free. That is the reason this prompt is a
    # separate process at all rather than a field in the picker: QML strings
    # are immutable, garbage-collected and never zeroed, in a shell that lives
    # for the whole session and hosts other people's plugins.
    #
    # Real flavours only, never the bare `pinentry`: on Arch that is a wrapper
    # script that sources ~/.config/pinentry/preexec, a file anything running
    # as the user can write, before choosing a flavour. A configured preference
    # is held to the same rule, and like every flavour it must resolve in
    # /usr/bin -- see system_binary.
    cfg = cfg or {}
    order = ([preferred] if preferred else []) + [
        "pinentry-qt", "pinentry-gnome3", "pinentry-gtk"]
    binary = next((path for path in (system_binary(name) for name in order
                                     if name and name.startswith("pinentry-"))
                   if path), None)
    if binary is None:
        raise LockedError(f"no pinentry in {SYSTEM_BIN} to prompt for the password")

    # No stylesheet argument: pinentry parses its own options and rejects Qt's,
    # so `-stylesheet` gets "invalid option". The palette arrives through the
    # platform theme instead -- see pinentry_theme_env.
    # os.environ is already the allowlist scrub_environment() left; nothing
    # from the session that could load code into pinentry survives it.
    env = dict(os.environ)
    if binary.endswith("-qt"):
        env.update(pinentry_theme_env(cfg.get("pinentry_icon_theme", "")))
        # Half-size under XWayland on a scaled monitor. See wayland_env.
        env.update(wayland_env())
    proc = subprocess.Popen([binary], stdin=subprocess.PIPE,
                            stdout=subprocess.PIPE, bufsize=0, env=env,
                            start_new_session=True)
    # Assuan takes one line per command: the basename is escaped so a name
    # cannot smuggle a line break or a percent into the exchange.
    name = escape_assuan(os.path.basename(database) or "database")

    def read_reply():
        # Binary, unbuffered readinto avoids TextIOWrapper's immutable decoded
        # password and the immutable bytes returned by readline().
        # Assuan lines are bounded (normally 1000 bytes). Reserve generously
        # once rather than reallocating password-bearing storage as it grows.
        reply, one = bytearray(65536), bytearray(1)
        used = 0
        try:
            while proc.stdout.readinto(one):
                if one[0] == 10:
                    del reply[used:]
                    return reply
                if used == len(reply):
                    raise LockedError("pinentry response is too long")
                reply[used] = one[0]
                used += 1
            raise LockedError("pinentry closed unexpectedly")
        except Exception:
            for i in range(len(reply)):
                reply[i] = 0
            raise
        finally:
            one[0] = 0

    def send(line, secret=False):
        proc.stdin.write((line + "\n").encode("utf-8"))
        proc.stdin.flush()
        while True:
            reply = read_reply()
            if secret and reply.startswith(b"D "):
                return reply
            done = reply.startswith((b"OK", b"ERR"))
            failed = reply.startswith(b"ERR")
            for i in range(len(reply)):
                reply[i] = 0
            if done:
                if secret:
                    raise LockedError("unlock cancelled")
                return not failed

    try:
        greeting = read_reply()
        for i in range(len(greeting)):
            greeting[i] = 0
        # pinentry's layout is fixed -- a title, a description, a masked field
        # and two buttons -- so the wording is the only part of its look we
        # control. Make it read like the plugin rather than like gpg. It picks
        # up the desktop's dark theme on its own (QT_QPA_PLATFORMTHEME=gtk3).
        # A middot rather than the style's default bullet: at monospace 11
        # the bullets are chunky and run into one another. The middot is
        # also the separator the picker's own footer uses.
        send("OPTION invisible-char=" + (cfg.get("mask_character") or "\u00b7"))
        send("SETTITLE KeePass Picker")
        send(f"SETDESC Unlock {name}")
        send("SETPROMPT Master password")
        send("SETOK Unlock")
        send("SETCANCEL Cancel")
        # Do not sit on screen forever if the picker was summoned by accident
        # or the user walked away. The agent treats a timeout as a cancel.
        send("SETTIMEOUT 120")
        pin = send("GETPIN", secret=True)
        try:
            # Decode Assuan percent escapes in place, including multibyte UTF-8.
            # Never build a Python string or a second password-sized buffer.
            src, dst = 2, 0
            while src < len(pin):
                if pin[src] == 37:
                    if src + 2 >= len(pin):
                        raise LockedError("invalid pinentry response")
                    value = 0
                    for pos in (src + 1, src + 2):
                        ch = pin[pos]
                        if 48 <= ch <= 57:
                            digit = ch - 48
                        elif 97 <= (ch | 32) <= 102:
                            digit = (ch | 32) - 87
                        else:
                            raise LockedError("invalid pinentry response")
                        value = value * 16 + digit
                    pin[dst] = value
                    src += 3
                else:
                    pin[dst] = pin[src]
                    src += 1
                dst += 1
            for i in range(dst, len(pin)):
                pin[i] = 0
            del pin[dst:]
            # No BYE round trip while holding the password: closing stdin below
            # ends the Assuan session.
            return pin
        except Exception:
            for i in range(len(pin)):
                pin[i] = 0
            raise
    finally:
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
        reap(proc, 5)


def reap(proc, timeout):
    """Wait for a child; a child that will not go is killed with its group."""
    try:
        proc.wait(timeout=timeout)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
        except OSError:
            pass
        proc.wait()


def escape_assuan(value):
    return "".join(f"%{ord(ch):02X}" if ch in "%\r\n" else ch for ch in value)


# Every program this agent runs comes from here, by absolute path, and never
# from $PATH. pinentry is handed the master password and keepassxc-cli is
# handed the vault; a user-writable directory early in PATH -- ~/.local/bin, a
# version manager's shims -- could otherwise put a fake of either in front of
# the real one. That covers the helpers that only decide where a secret lands
# (hyprctl, wtype) too, and the interpreter: both shebangs name /usr/bin/python3.
SYSTEM_BIN = "/usr/bin"

# The environment every child gets, and nothing else. An absolute path stops
# PATH substitution but a dynamically linked child still honours LD_PRELOAD,
# Qt loads plugins from QT_PLUGIN_PATH, bash sources BASH_ENV before its first
# line and python imports sitecustomize from PYTHONPATH -- each a way to land
# code in a process that is handed the master password or a field. Only what
# the desktop needs to draw a prompt, own a clipboard and press a key survives.
KEEP_ENV = (
    "HOME", "USER", "LOGNAME", "LANG", "LANGUAGE", "TZ",
    "XDG_RUNTIME_DIR", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_DATA_HOME",
    "XDG_CACHE_HOME", "XDG_DATA_DIRS", "XDG_CONFIG_DIRS",
    "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP",
    "WAYLAND_DISPLAY", "DISPLAY", "XAUTHORITY", "DBUS_SESSION_BUS_ADDRESS",
    "HYPRLAND_INSTANCE_SIGNATURE", "XCURSOR_THEME", "XCURSOR_SIZE",
    # Qt reads these as values, never as a place to load code from.
    "QT_QPA_PLATFORM", "QT_QPA_PLATFORMTHEME", "QT_STYLE_OVERRIDE",
    "QT_SCALE_FACTOR", "QT_AUTO_SCREEN_SCALE_FACTOR", "QT_ENABLE_HIGHDPI_SCALING",
    "QT_WAYLAND_DISABLE_WINDOWDECORATION", "QT_FONT_DPI",
)
KEEP_ENV_PREFIXES = ("LC_",)


def scrub_environment():
    """Replace the inherited environment with the allowlist, PATH pinned."""
    kept = {k: v for k, v in os.environ.items()
            if k in KEEP_ENV or k.startswith(KEEP_ENV_PREFIXES)}
    kept["PATH"] = SYSTEM_BIN
    os.environ.clear()
    os.environ.update(kept)


def harden_process():
    """Not dumpable, no core file.

    The agent holds the master password for the instant between pinentry and
    the pty, and every field it pastes. Non-dumpable means no core dump, and
    /proc/<pid>/mem, environ and maps refused to every other process of this
    user -- the boundary keepassxc-cli sets for itself, applied to us too.
    """
    resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        PR_SET_DUMPABLE = 4
        if libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0) != 0:
            log("could not set PR_SET_DUMPABLE")
    except (OSError, AttributeError) as exc:
        log(f"could not harden the process: {exc}")


def _root_controlled(path):
    """True if root owns `path` and every directory above it, and none of them
    is writable by anyone else -- so only root can have put the file there."""
    while True:
        try:
            st = os.stat(path)
        except OSError:
            return False
        if st.st_uid != 0 or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            return False
        parent = os.path.dirname(path)
        if parent == path:
            return True
        path = parent


def system_binary(name):
    """The verified absolute path of `name` in /usr/bin, or None.

    Symlinks are followed and the target is checked as well as the link, so a
    link out of /usr/bin into somewhere writable is refused. The caller runs the
    returned path, not the name, so nothing is looked up a second time.
    """
    if not name or "/" in name or name in (".", ".."):
        return None
    link = os.path.join(SYSTEM_BIN, name)
    try:
        if os.lstat(link).st_uid != 0:
            return None
        real = os.path.realpath(link)
        mode = os.stat(real).st_mode
    except OSError:
        return None
    if not stat.S_ISREG(mode) or not os.access(real, os.X_OK):
        return None
    if not (_root_controlled(SYSTEM_BIN) and _root_controlled(real)):
        return None
    return real


SEQUENCE_RE = re.compile(r"\{([A-Z]+)\}")

FILL_KEYS = {"TAB": "Tab", "ENTER": "Return"}
FILL_FIELDS = {"USERNAME": "UserName", "PASSWORD": "Password"}


def parse_sequence(text):
    """`{USERNAME}{TAB}{PASSWORD}` -> [("field","UserName"),("key","Tab"),...].

    KeePassXC's syntax, because it is the one every neighbouring tool uses.
    Unknown tokens are refused rather than skipped: a sequence that silently
    drops a step would paste a password into the wrong field.
    """
    steps, position = [], 0
    for match in SEQUENCE_RE.finditer(str(text)):
        if match.start() != position:
            raise LockedError(f"fill_sequence has stray text: {text!r}")
        token = match.group(1)
        if token in FILL_FIELDS:
            steps.append(("field", FILL_FIELDS[token]))
        elif token in FILL_KEYS:
            steps.append(("key", FILL_KEYS[token]))
        else:
            raise LockedError(f"fill_sequence has an unknown token: {{{token}}}")
        position = match.end()
    if position != len(str(text)) or not steps:
        raise LockedError(f"fill_sequence is not valid: {text!r}")
    return steps


def focused_window():
    """Address, class and title of the window a paste would land in.

    {} when it cannot be read, which the focus guard treats as "moved".
    """
    hyprctl = system_binary("hyprctl")
    if hyprctl is None:
        return {}
    try:
        out = subprocess.run([hyprctl, "activewindow", "-j"],
                             capture_output=True, text=True, timeout=3)
        data = json.loads(out.stdout or "{}")
    except (OSError, ValueError, subprocess.SubprocessError):
        return {}
    if out.returncode != 0 or not isinstance(data, dict) or not data.get("address"):
        return {}
    return {"address": data.get("address"), "class": data.get("class") or "",
            "title": data.get("title") or ""}


def approve_delivery(entry, target, cfg, fields=()):
    """A separate trusted pinentry, never a caller-provided approval flag."""
    names = [cfg.get("pinentry"), "pinentry-qt", "pinentry-gnome3",
             "pinentry-gtk"]
    binary = next((path for name in names
                   if name and name.startswith("pinentry-")
                   for path in [system_binary(name)] if path), None)
    if binary is None:
        return False
    description = (f"Deliver entry: {entry}\n"
                   f"Fields: {', '.join(fields)}\n"
                   f"Target: {target.get('class', '')} — {target.get('title', '')}\n"
                   f"Window: {target['address']}")
    commands = ["SETTITLE KeePass Picker — approve delivery",
                "SETDESC " + escape_assuan(description),
                "SETOK Deliver", "SETCANCEL Cancel", "SETTIMEOUT 30", "CONFIRM"]
    try:
        result = subprocess.run(
            [binary], input="\n".join(commands) + "\n", text=True,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            env=dict(os.environ), timeout=35, start_new_session=True)
    except (OSError, subprocess.SubprocessError):
        return False
    replies = [line for line in result.stdout.splitlines()
               if line.startswith(("OK", "ERR"))]
    return (result.returncode == 0 and len(replies) == len(commands) + 1
            and all(line == "OK" or line.startswith("OK ") for line in replies))


def notify(title, body):
    for name in ("omarchy-notification-send", "notify-send"):
        binary = system_binary(name)
        if binary:
            try:
                subprocess.Popen([binary, title, body], stdout=subprocess.DEVNULL,
                                 stderr=subprocess.DEVNULL)
            except OSError:
                pass
            return


def press(key):
    """A bare keystroke. No secret, so argv is fine."""
    wtype = system_binary("wtype")
    if wtype is None:
        return False
    try:
        result = subprocess.run([wtype, "-k", key], timeout=5,
                                stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL)
        return result.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def paste(secret, cfg, expect_window="", on_process=None):
    """Hand the secret to the insert helper on stdin -- never in argv.

    The helper gets the expected window too, and checks it again right before
    the paste key: the delay it waits for the virtual keyboard is exactly when
    a focus change would otherwise go unnoticed.
    """
    # Always the helper beside this file, never one named by the environment:
    # whatever runs here is handed the secret. The test suite substitutes its
    # recorder by building a copy of bin/ with the recorder in this place.
    helper = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "keepass-picker-insert")
    env = dict(os.environ,
               KEEPASS_PICKER_PASTE_KEY=str(cfg["paste_key"]),
               KEEPASS_PICKER_PRE_TYPE_DELAY=str(cfg["pre_type_delay"]),
               KEEPASS_PICKER_EXPECT_WINDOW=str(expect_window or ""),
               KEEPASS_PICKER_CLIPBOARD_FALLBACK=(
                   "1" if cfg.get("clipboard_fallback") is True else "0"))
    if not expect_window:
        return False
    try:
        proc = subprocess.Popen([helper], stdin=subprocess.PIPE, env=env,
                                start_new_session=True)
    except OSError:
        return False
    try:
        if on_process:
            on_process(proc)
        # Bounded and cancellable by the agent's lock watchdog.
        proc.communicate(secret.encode(), timeout=MAX_DELAY * 2 + 10)
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        reap(proc, 0)
        return False
    finally:
        if on_process:
            on_process(None)


class Agent:
    def __init__(self):
        self.cfg = load_config()
        self.vault = Vault(self.cfg["database"])
        self.last_activity = time.monotonic()
        self.unlocked_since = None
        self.lock_monitor = LockMonitor()
        self.fingerprint = Session()
        self.monitor_generation = self.lock_monitor.generation
        self.lock_generation = 0
        self.expiring = False
        self.socket_id = None
        self.lock_fd = None
        self.config_stamp = None
        self.entry_index = None          # paths only, rebuilt on each unlock
        self.meta_cache = {}             # path -> username/url, for display
        self.usage = self.load_usage()
        self.published = None
        try:
            self.config_stamp = os.stat(config_path()).st_mtime_ns
        except OSError:
            pass

    def idle_remaining(self):
        now = time.monotonic()
        remaining = float(self.cfg["idle_timeout"]) - (now - self.last_activity)
        if self.unlocked_since is not None:
            remaining = min(remaining, float(self.cfg["absolute_timeout"])
                            - (now - self.unlocked_since))
        return max(0.0, remaining)

    def expire_if_idle(self):
        # SIGALRM also calls this while a request is blocked in the CLI or an
        # insert helper. Do not recursively enter teardown/status publication.
        if self.expiring:
            return
        self.expiring = True
        try:
            screen_locked = self.lock_monitor.poll()
            screen_changed = self.lock_monitor.generation != self.monitor_generation
            self.monitor_generation = self.lock_monitor.generation
            # Retain lock events even if unlock was queued in the same read.
            if screen_locked or screen_changed:
                self.lock_generation += 1
            expired = self.idle_remaining() <= 0
            if (screen_locked or screen_changed or expired) and self.vault.proc is not None:
                log("screen locked or unavailable" if screen_locked or screen_changed
                    else "vault timeout reached")
                self.lock_generation += 1
                self.cancel_delivery()
                self.vault.lock()
                self.unlocked_since = None
                self.entry_index = None
                self.meta_cache = {}
                self.publish()
        finally:
            self.expiring = False

    def handle(self, request):
        self.refresh_config()
        self.expire_if_idle()
        cmd = request.get("cmd")

        if cmd == "status":
            # unlocked_for tells the picker the vault is live before you type
            # a character. Seconds since the pty came up, or None while locked.
            opened = self.vault.opened_at
            return {
                "ok": True,
                "state": self.state(),
                "database": self.vault.database,
                "idle_remaining": self.idle_remaining(),
                "unlocked_for": (time.time() - opened) if opened else None,
            }

        if cmd in ("lock", "forget"):
            if cmd == "forget":
                self.fingerprint.forget()
            self.cancel_delivery()
            self.vault.lock()
            self.unlocked_since = None
            self.entry_index = None
            self.meta_cache = {}
            self.publish()
            return {"ok": True, "state": self.state()}

        if cmd == "reload":
            self.config_stamp = None      # force it, even if mtime is unchanged
            self.refresh_config()
            return {"ok": True, "state": self.state()}

        if cmd == "unlock":
            if self.vault.unlocked:
                return {"ok": True, "state": "unlocked"}
            if self.lock_monitor.poll():
                raise LockedError("screen is locked or lock monitoring is unavailable")
            generation = self.lock_generation
            enabled = self.cfg.get("fingerprint_unlock") is True
            password = None
            if enabled and self.fingerprint.channel is not None:
                password = self.fingerprint.retrieve()
            scanned = password is not None
            if not scanned:
                self.expire_if_idle()
                if generation != self.lock_generation or self.lock_monitor.poll():
                    raise LockedError("screen locked while unlocking")
                password = ask_password(self.vault.database,
                                        self.cfg.get("pinentry"), self.cfg)
            opened = False
            try:
                self.expire_if_idle()
                if generation != self.lock_generation or self.lock_monitor.poll():
                    raise LockedError("screen locked while unlocking")
                # Vault.unlock wipes its input before returning. Stage it privately
                # first and discard the helper on every unsuccessful unlock.
                if enabled and not scanned and not self.fingerprint.remember(password):
                    notify("KeePass Picker", "Fingerprint unlock unavailable. Using password only.")
                self.last_activity = self.unlocked_since = time.monotonic()
                self.vault.unlock(password)
                opened = True
            finally:
                if isinstance(password, bytearray):
                    for i in range(len(password)):
                        password[i] = 0
                del password
                if enabled and not opened:
                    self.fingerprint.forget()
            self.expire_if_idle()
            if generation != self.lock_generation:
                self.fingerprint.forget()
                self.vault.lock()
                raise LockedError("screen locked while unlocking")
            self.require_unlocked()
            self.build_index()
            self.require_unlocked()
            self.publish()
            return {"ok": True, "state": "unlocked"}

        if cmd == "search":
            self.require_unlocked()
            term = str(request.get("term", ""))
            window = request.get("window") or None
            rows, total = self.ranked(term, window)
            self.require_unlocked()
            return {"ok": True, "entries": rows, "total": total,
                    "shown": len(rows)}

        if cmd == "insert":
            self.require_unlocked()
            entry = str(request.get("entry", ""))
            name = str(request.get("field", "Password"))
            if not entry:
                return {"ok": False, "error": "no entry given"}
            if not self.field_allowed(name):
                # Least privilege: the agent's reach should be what the UI
                # actually uses, not whatever a caller thinks to ask for.
                return {"ok": False,
                        "error": f"{name} is not a field this agent will type"}
            return self.deliver(entry, [("field", name)], request)

        if cmd in ("fill", "totp"):
            self.require_unlocked()
            entry = str(request.get("entry", ""))
            if not entry:
                return {"ok": False, "error": "no entry given"}
            if cmd == "totp":
                if not self.field_allowed("Password"):
                    return {"ok": False, "error": "credential delivery disabled"}
                return self.deliver(entry, [("totp", "TOTP")], request)
            if "sequence" in request:
                return {"ok": False, "error": "fill sequence must come from configuration"}
            steps = parse_sequence(self.cfg["fill_sequence"])
            for kind, value in steps:
                if kind == "field" and not self.field_allowed(value):
                    return {"ok": False,
                            "error": f"{value} is not a field this agent will type"}
            return self.deliver(entry, steps, request)

        if cmd == "target":
            # The address only. It exists solely so the overlay can hand it
            # back with a delivery request and the focus guard can tell whether
            # the window changed in between. Nothing about the window steers
            # what any key does -- that guess is what made Enter unpredictable.
            # The address drives the focus guard. The title is DISPLAY ONLY --
            # the pane states where a paste will land so a wrong window is
            # caught before Enter, not after. It steers nothing: Enter still
            # means password in every window, which is the whole point of
            # having removed window-class behaviour.
            win = focused_window()
            return {"ok": True,
                    "window": {"address": win.get("address", ""),
                               "title": win.get("title", ""),
                               "app": win.get("class", "")}}

        return {"ok": False, "error": f"unknown command: {cmd}"}

    # -- ranking ---------------------------------------------------------

    def ranked(self, term, window):
        """Candidates, ordered, then capped. Never capped before ordering."""
        limit = int(self.cfg.get("max_results", 60))
        index = self.entry_index or []

        if not term:
            # Nothing typed: frecency and window context are all there is.
            rows, total = rank.rank(index, "", frecency=self.usage,
                                    window=window, now=time.time(), limit=limit)
            return self.decorate(rows, ""), total

        local = [p for p in index
                 if rank.match_tier(p, term)[0] > rank.MATCHED_ELSEWHERE]
        if self.cfg.get("search_notes", False):
            try:
                candidates = rank.merge(local, self.vault.search(term))
            except LockedError:
                candidates = local
        else:
            # Unrestricted native search also accepts notes:/password: syntax.
            # Never consult it in privacy mode, even to filter the results:
            # candidate counts and truncation would still be a notes oracle.
            # Search only indexed paths and the two permitted display fields,
            # before ranking or capping, so totals obey the same boundary.
            candidates = list(local)
            local_set = set(local)
            needle = term.casefold()
            for path in index:
                if path in local_set:
                    continue
                info = self.meta_cache.get(path)
                if info is None:
                    info = self.vault.meta(path)
                    self.meta_cache[path] = info
                if any(needle in info[key].casefold() for key in ("username", "url")):
                    candidates.append(path)

        rows, total = rank.rank(candidates, term, frecency=self.usage,
                                window=window, now=time.time(), limit=limit)
        rows = self.decorate(rows, term)
        return rows, total

    def field_allowed(self, name):
        allowed = self.cfg.get("allowed_fields") or ["UserName", "Password"]
        return any(str(name).lower() == str(a).lower() for a in allowed)

    # -- delivery --------------------------------------------------------

    def cancel_delivery(self):
        proc = getattr(self, "delivery_proc", None)
        if proc is not None:
            self.delivery_proc = None
            reap(proc, 0)

    def deliver(self, entry, steps, request):
        """Run a sequence into the focused window, guarding the target.

        The guard matters most between steps: a window that steals focus after
        the username would otherwise receive the password. Aborting half-filled
        is the right trade -- a stray username is recoverable, a stray password
        is not.
        """
        def failed(message):
            notify("KeePass Picker", message)
            return {"ok": False, "error": message}

        def track_process(proc):
            self.delivery_proc = proc
            if proc is not None and not self.vault.unlocked:
                self.cancel_delivery()

        expected = str(request.get("expect_window") or "")
        if not expected:
            return failed("delivery requires a target window")
        target = focused_window()

        def target_changed():
            return focused_window().get("address") != expected

        if target.get("address") != expected:
            return failed("focus moved before pasting")

        # Only a literal false in local config can waive approval, never IPC.
        if self.cfg.get("confirm_delivery") is not False:
            fields = [value if kind == "field" else f"[{value}]" for kind, value in steps]
            if not approve_delivery(entry, target, self.cfg, fields):
                return failed("delivery approval cancelled")
        self.expire_if_idle()
        if not self.vault.unlocked:
            return failed("vault locked")
        if target_changed():
            return failed("focus moved after approval")

        delivered_any = False
        for kind, value in steps:
            self.expire_if_idle()
            if not self.vault.unlocked:
                return failed("vault locked")
            if target_changed():
                return failed("focus moved during the sequence")
            if kind == "key":
                if not press(value):
                    return failed(f"could not press {value}")
                time.sleep(float(self.cfg.get("fill_step_delay", 0.12)))
                continue

            try:
                secret = (self.vault.totp(entry) if kind == "totp"
                          else self.vault.field(entry, value))
            except MissingEntry:
                return failed("no such entry; delivery stopped")
            except LockedError:
                if kind == "totp":
                    return failed("No 2FA code available. Check TOTP setup in KeePassXC.")
                return failed("could not read field; delivery stopped")
            self.expire_if_idle()
            if not self.vault.unlocked:
                del secret
                return failed("vault locked")
            if not secret:
                if not delivered_any:
                    return failed(f"{value} is empty for that entry")
                del secret
                continue

            if target_changed():
                del secret
                return failed("focus moved during the sequence")

            try:
                ok = paste(secret, self.cfg, expected, on_process=track_process)
            finally:
                del secret
            self.expire_if_idle()
            if not self.vault.unlocked:
                return failed("vault locked")
            if not ok:
                return failed("could not deliver field")
            delivered_any = True
            time.sleep(float(self.cfg.get("fill_step_delay", 0.12)))

        if delivered_any:
            self.touch()
            self.record_use(entry)
        return {"ok": True}

    def build_index(self):
        self.meta_cache = {}
        try:
            self.entry_index = self.vault.index()
            log(f"indexed {len(self.entry_index)} entries")
        except LockedError as exc:
            self.entry_index = []
            log(f"could not index the vault: {exc}")

    def decorate(self, rows, term):
        """Attach username and URL to the rows that will actually be shown.

        Lazy and cached rather than built at unlock: a full metadata sweep of
        a thousand-entry vault is a thousand round-trips, most of them for
        entries you will never look at in this session.
        """
        for row in rows:
            path = row["path"]
            info = self.meta_cache.get(path)
            if info is None:
                try:
                    info = self.vault.meta(path)
                except LockedError:
                    info = {"username": "", "url": ""}
                self.meta_cache[path] = info
            row["username"] = info["username"]
            row["url"] = info["url"]
            row["why"] = rank.explain(path, term, info["username"], info["url"])
            # When you last used it, so the pane can say "3 days ago" and settle
            # which of three identical titles is the live one. An epoch second,
            # never a secret, and absent for an entry you have not used.
            used = (self.usage or {}).get(path, {}).get("last_used")
            row["last_used"] = float(used) if used else None
        return rows

    def load_usage(self):
        if not self.cfg.get("frecency", False):
            return {}
        try:
            with open(usage_path()) as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def record_use(self, entry):
        """Remember one use, so the next empty query starts with it."""
        if not self.cfg.get("frecency", False):
            return
        now = time.time()
        self.usage = rank.prune(rank.touch(self.usage, entry, now), now)
        try:
            write_private_json(usage_path(), self.usage)
        except OSError as exc:
            log(f"could not record use: {exc}")

    # -- what the bar reads ----------------------------------------------

    def publish(self):
        """Write the status file the bar widget watches.

        The bar therefore runs one FileView and no process. Nothing here is a
        secret: a state word, the database's basename, and seconds remaining.
        """
        state = self.state()
        remaining = self.idle_remaining()
        # Coarse, and only while unlocked. A per-second countdown would rewrite
        # this file every loop and make the bar's FileView churn for nothing;
        # while locked there is no countdown worth showing at all.
        relocks_in = None
        if state == "unlocked" and remaining is not None:
            relocks_in = int(remaining // 30) * 30
        payload = {
            "state": state,
            "database": os.path.basename(self.vault.database or ""),
            "relocks_in": relocks_in,
        }
        if payload == self.published:
            return
        # `updated` is outside the comparison on purpose: it is how a reader
        # tells a live agent from a file left behind by a dead one, and it must
        # not itself be a reason to rewrite.
        payload = dict(payload, updated=int(time.time()))
        try:
            write_private_json(status_path(), payload)
            self.published = {k: v for k, v in payload.items() if k != "updated"}
        except OSError as exc:
            log(f"could not publish status: {exc}")

    def refresh_config(self):
        """Re-read the config when it changes on disk.

        A client starts the agent, so the agent routinely comes up BEFORE the
        user has chosen a database -- the bar widget polls from the moment the
        shell loads. Without this it would keep answering "no-database" for the
        life of the session, long after `configure` wrote the path.
        """
        try:
            stamp = os.stat(config_path()).st_mtime_ns
        except OSError:
            stamp = None
        if stamp == self.config_stamp:
            return
        self.config_stamp = stamp
        self.cfg = load_config()
        self.usage = self.load_usage()
        if not self.cfg["fingerprint_unlock"] or self.cfg["database"] != self.vault.database:
            self.fingerprint.forget()
        if self.cfg["database"] != self.vault.database:
            self.cancel_delivery()
            self.vault.lock()
            self.unlocked_since = None
            self.vault = Vault(self.cfg["database"])
            self.entry_index = None
            self.meta_cache = {}
            log("configuration changed; database reloaded")
        self.publish()

    def owns(self, path):
        try:
            live = os.stat(path)
        except OSError:
            return False
        return (live.st_dev, live.st_ino) == self.socket_id

    def state(self):
        if not self.vault.database:
            return "no-database"
        if not os.path.isfile(self.vault.database):
            return "missing-database"
        return "unlocked" if self.vault.unlocked else "locked"

    def require_unlocked(self):
        self.expire_if_idle()
        if not self.vault.unlocked:
            raise LockedError("vault is locked")

    def touch(self):
        self.last_activity = time.monotonic()

    # -- server ----------------------------------------------------------

    def serve(self):
        path = socket_path()

        # ONE agent per session. Every client auto-starts one if the socket is
        # missing, and the bar widget polls every few seconds, so without this
        # a burst of clients spawns a burst of agents that then fight over the
        # socket: each new one unlinks the live one's file and binds its own,
        # and the loser exits. Observed on the live desktop as dozens of
        # "listening" / "socket is gone" pairs and an "Address already in use".
        lock_path = os.path.join(runtime_dir(), "agent.lock")
        self.lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
        try:
            fcntl.flock(self.lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            log("another agent already holds the lock; exiting")
            return

        # Only now, holding the lock, is it safe to clear a stale socket --
        # nothing can be listening on it.
        try:
            os.unlink(path)
        except FileNotFoundError:
            pass

        server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            server.bind(path)
        except OSError as exc:
            if exc.errno == errno.ENAMETOOLONG or "too long" in str(exc):
                raise SystemExit(
                    f"XDG_RUNTIME_DIR is too long for an AF_UNIX socket "
                    f"({len(path)} bytes, limit is ~107): {path}")
            raise
        os.chmod(path, 0o600)
        server.listen(8)
        bound = os.stat(path)
        self.socket_id = (bound.st_dev, bound.st_ino)
        # Who we are, for the test suite and for anyone who wants to send a
        # signal: the agent is non-dumpable, so /proc/<pid>/environ is closed
        # to the user and a process cannot be found by it.
        write_private_text(os.path.join(runtime_dir(), "agent.pid"), f"{os.getpid()}\n")
        log(f"listening on {path}")

        self.publish()
        previous_alarm = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM, lambda *_: self.expire_if_idle())
        signal.setitimer(signal.ITIMER_REAL, 0.1, 0.1)
        try:
            while True:
                self.expire_if_idle()
                self.publish()
                if not self.lock_monitor.ready:
                    log("desktop lock monitor disconnected; ending session")
                    return
                if not self.owns(path):
                    # Our socket was removed or replaced -- the runtime dir was
                    # cleared, or another agent took over. Do not linger holding
                    # an unlocked vault that nothing can reach or re-lock.
                    log("socket is gone; exiting")
                    return
                ready, _, _ = select.select([server], [], [], 0.1)
                if not ready:
                    continue
                conn, _ = server.accept()
                try:
                    self.serve_one(conn)
                finally:
                    conn.close()
        finally:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, previous_alarm)
            self.lock_monitor.close()
            self.fingerprint.forget()
            server.close()
            self.cancel_delivery()
            self.vault.lock()
            self.entry_index = None
            self.published = None
            self.publish()          # so the bar does not keep showing "unlocked"
            try:
                os.unlink(path)
            except OSError:
                pass

    def serve_one(self, conn):
        if not same_user(conn):
            log("rejected a connection from another uid")
            return
        # The signal watchdog enforces lock deadlines even during request
        # reads; the request deadline also bounds this single-client slot.
        conn.settimeout(5)
        deadline = time.monotonic() + 5
        try:
            data = b""
            while not data.endswith(b"\n"):
                if time.monotonic() > deadline:
                    raise ValueError("request too slow")
                chunk = conn.recv(65536)
                if not chunk:
                    break
                data += chunk
                if len(data) > MAX_REQUEST:
                    raise ValueError("request too large")
            request = json.loads(data.decode() or "{}")
            if not isinstance(request, dict):
                raise ValueError("request is not an object")
        except (OSError, ValueError) as exc:
            reply({"ok": False, "error": f"bad request: {exc}"}, conn)
            return

        try:
            response = self.handle(request)
        except LockedError as exc:
            response = {"ok": False, "error": str(exc), "state": self.state()}
        except Exception as exc:                    # keep the agent alive
            log(f"unhandled error: {exc!r}")
            response = {"ok": False, "error": "internal error"}
        reply(response, conn)


MAX_REQUEST = 64 * 1024


def same_user(conn):
    creds = conn.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED,
                            struct.calcsize("3i"))
    _, uid, _ = struct.unpack("3i", creds)
    return uid == os.getuid()


def reply(payload, conn):
    try:
        conn.sendall((json.dumps(payload) + "\n").encode())
    except OSError:
        pass


def main():
    os.umask(0o077)
    scrub_environment()
    harden_process()
    agent = Agent()
    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, lambda *_: sys.exit(0))
    try:
        agent.serve()
    except SystemExit:
        agent.vault.lock()
        raise


if __name__ == "__main__":
    main()
