#!/usr/bin/env python3
"""
quakezero-steam-connect — Linux URI router bridging steam://connect,
steam://run/282440//+connect, quakelive://, and quakezero:// server joins
(such as ql.syncore.org Connect buttons) into Quake Zero while preserving
Steam Non-Steam Shortcut launch options, Steam Game Recording, and normal
Steam behavior for all other games and links.

License: GPL-3.0-or-later
"""

from __future__ import annotations

import argparse
import dataclasses
import fcntl
import json
import os
import re
import shlex
import shutil
import socket
import struct
import subprocess
import sys
import time
import urllib.parse
from pathlib import Path
from typing import Any

__version__ = "1.0.0"

QUAKE_LIVE_APPID = 282440
SHORTCUT_GAMEID_TYPE_BITS = 0x02000000
VALID_ADDR_RE = re.compile(r"^[0-9A-Za-z.:\-\[\]]+$")
DEFAULT_STEAM_FLAGS = ("-cef-disable-gpu", "-noverifyfiles")
QUAKEZERO_PROC_NAMES = {
    "quakezero-vulka",
    "quakezero.x86_6",
    "quakezero-vulkan.x86_64",
    "quakezero.x86_64",
}
SUBCOMMANDS = {"install", "uninstall", "status", "probe"}


@dataclasses.dataclass(frozen=True)
class ConnectRequest:
    raw_uri: str
    scheme: str
    addr: str
    host: str
    port: int
    password: str | None = None
    needs_probe: bool = True


@dataclasses.dataclass(frozen=True)
class ProbeResult:
    host: str
    port: int
    responded: bool
    protocol: str | None
    is_quake_live: bool | None
    route: str
    appid: int | None = None
    folder: str | None = None
    game: str | None = None
    server_name: str | None = None
    map_name: str | None = None
    latency_ms: float | None = None
    error: str | None = None


@dataclasses.dataclass(frozen=True)
class SteamShortcut:
    vdf_path: Path
    app_name: str
    appid: int
    game_id: str
    exe: str
    start_dir: str
    launch_options: str


@dataclasses.dataclass(frozen=True)
class QuakeZeroInstall:
    qz_dir: Path | None
    binary: Path | None
    shortcut: SteamShortcut | None
    steam_bin: str


def _parse_vdf_section(buf: bytes, pos: int = 0) -> tuple[list[tuple[int, str, Any]], int]:
    items: list[tuple[int, str, Any]] = []
    n = len(buf)
    while pos < n:
        field_type = buf[pos]
        pos += 1
        if field_type == 0x08:
            return items, pos
        key_end = buf.index(b"\x00", pos)
        key = buf[pos:key_end].decode("utf-8", errors="replace")
        pos = key_end + 1
        if field_type == 0x00:
            nested, pos = _parse_vdf_section(buf, pos)
            items.append((field_type, key, nested))
        elif field_type == 0x01:
            val_end = buf.index(b"\x00", pos)
            val = buf[pos:val_end].decode("utf-8", errors="replace")
            pos = val_end + 1
            items.append((field_type, key, val))
        elif field_type == 0x02:
            val = struct.unpack_from("<I", buf, pos)[0]
            pos += 4
            items.append((field_type, key, val))
        elif field_type == 0x03:
            val = struct.unpack_from("<f", buf, pos)[0]
            pos += 4
            items.append((field_type, key, val))
        elif field_type == 0x07:
            val = struct.unpack_from("<Q", buf, pos)[0]
            pos += 8
            items.append((field_type, key, val))
        else:
            raise ValueError(f"Unsupported binary VDF type 0x{field_type:02x} for key {key!r}")
    return items, pos


def shortcut_appid_to_game_id(appid: int) -> str:
    """Convert Steam's 32-bit Non-Steam shortcut appid into a 64-bit CGameID string."""
    u32 = appid & 0xFFFFFFFF
    return str((u32 << 32) | SHORTCUT_GAMEID_TYPE_BITS)


def parse_shortcuts_vdf(vdf_path: Path) -> list[SteamShortcut]:
    raw = vdf_path.read_bytes()
    parsed, _ = _parse_vdf_section(raw, 0)
    results: list[SteamShortcut] = []
    for ftype, key, val in parsed:
        if ftype != 0x00 or key.lower() != "shortcuts":
            continue
        for stype, _skey, sval in val:
            if stype != 0x00:
                continue
            fields: dict[str, Any] = {}
            for _ft, fk, fv in sval:
                fields[fk.lower()] = fv
            appid_raw = fields.get("appid")
            if not isinstance(appid_raw, int):
                continue
            app_name = str(fields.get("appname", ""))
            exe = str(fields.get("exe", ""))
            start_dir = str(fields.get("startdir", ""))
            launch_options = str(fields.get("launchoptions", ""))
            results.append(
                SteamShortcut(
                    vdf_path=vdf_path,
                    app_name=app_name,
                    appid=appid_raw & 0xFFFFFFFF,
                    game_id=shortcut_appid_to_game_id(appid_raw),
                    exe=exe,
                    start_dir=start_dir,
                    launch_options=launch_options,
                )
            )
    return results


def _strip_quotes(value: str) -> str:
    s = value.strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "'" and s[-1] == "'")):
        return s[1:-1]
    return s


def _candidate_steam_roots(steam_dir: Path | None = None) -> list[Path]:
    roots: list[Path] = []
    if steam_dir is not None:
        roots.append(steam_dir.expanduser())
    env_dir = os.environ.get("STEAM_DIR")
    if env_dir:
        roots.append(Path(env_dir).expanduser())
    home = Path.home()
    roots.extend(
        [
            home / ".local" / "share" / "Steam",
            home / ".steam" / "steam",
            home / ".steam" / "root",
            home / ".var" / "app" / "com.valvesoftware.Steam" / ".local" / "share" / "Steam",
        ]
    )
    seen: set[Path] = set()
    unique: list[Path] = []
    for root in roots:
        try:
            resolved = root.resolve()
        except OSError:
            resolved = root
        if resolved not in seen and root.is_dir():
            seen.add(resolved)
            unique.append(root)
    return unique


def find_quakezero_shortcut(steam_dir: Path | None = None) -> SteamShortcut | None:
    vdf_candidates: list[Path] = []
    for root in _candidate_steam_roots(steam_dir):
        userdata = root / "userdata"
        if not userdata.is_dir():
            continue
        for entry in userdata.glob("*/config/shortcuts.vdf"):
            if entry.is_file():
                vdf_candidates.append(entry)

    vdf_candidates.sort(key=lambda p: p.stat().st_mtime, reverse=True)
    for vdf_path in vdf_candidates:
        try:
            shortcuts = parse_shortcuts_vdf(vdf_path)
        except Exception:
            continue
        for sc in shortcuts:
            name_low = sc.app_name.strip().lower()
            exe_low = _strip_quotes(sc.exe).lower()
            if name_low in {"quake zero", "quakezero"} or "quakezero" in exe_low:
                return sc
    return None


def _qz_dir_from_desktop() -> Path | None:
    desktop = Path.home() / ".local" / "share" / "applications" / "quakezero.desktop"
    if not desktop.is_file():
        return None
    try:
        text = desktop.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return None
    path_val: str | None = None
    exec_val: str | None = None
    in_entry = False
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_entry = stripped == "[Desktop Entry]"
            continue
        if not in_entry:
            continue
        if stripped.startswith("Path="):
            path_val = stripped.split("=", 1)[1].strip()
        elif stripped.startswith("Exec="):
            exec_val = stripped.split("=", 1)[1].strip()
    if path_val:
        p = Path(path_val).expanduser()
        if p.is_dir():
            return p
    if exec_val:
        for tok in shlex.split(exec_val):
            if "quakezero" in tok.lower() and "/" in tok:
                p = Path(tok).expanduser()
                if p.parent.name == "bin":
                    return p.parent.parent
                return p.parent
    return None


def _pick_qz_binary(qz_dir: Path) -> Path | None:
    for rel in (
        Path("bin") / "quakezero-vulkan.x86_64",
        Path("bin") / "quakezero.x86_64",
        Path("quakezero-vulkan.x86_64"),
        Path("quakezero.x86_64"),
        Path("quakezero-launcher"),
    ):
        cand = qz_dir / rel
        if cand.is_file() and os.access(cand, os.X_OK):
            return cand
    return None


def discover_install(
    qz_dir: Path | None = None,
    steam_dir: Path | None = None,
    steam_bin: str | None = None,
) -> QuakeZeroInstall:
    resolved_steam_bin = (
        steam_bin
        or os.environ.get("STEAM_BIN")
        or shutil.which("steam")
        or "/usr/bin/steam"
    )
    shortcut = find_quakezero_shortcut(steam_dir=steam_dir)

    candidates: list[Path] = []
    if qz_dir is not None:
        candidates.append(qz_dir.expanduser())
    env_qz = os.environ.get("QUAKEZERO_DIR")
    if env_qz:
        candidates.append(Path(env_qz).expanduser())
    if shortcut is not None:
        sd = _strip_quotes(shortcut.start_dir)
        if sd:
            candidates.append(Path(sd).expanduser())
        exe = _strip_quotes(shortcut.exe)
        if exe:
            ep = Path(exe).expanduser()
            candidates.append(ep.parent.parent if ep.parent.name == "bin" else ep.parent)
    desktop_dir = _qz_dir_from_desktop()
    if desktop_dir is not None:
        candidates.append(desktop_dir)
    home = Path.home()
    candidates.extend(
        [
            home / "Games" / "quakezero",
            home / ".local" / "share" / "quakezero",
        ]
    )

    found_dir: Path | None = None
    found_bin: Path | None = None
    for cand in candidates:
        if not cand.is_dir():
            continue
        binary = _pick_qz_binary(cand)
        if binary is not None:
            found_dir = cand
            found_bin = binary
            break
    if found_dir is None:
        for cand in candidates:
            if cand.is_dir():
                found_dir = cand
                break

    return QuakeZeroInstall(
        qz_dir=found_dir,
        binary=found_bin,
        shortcut=shortcut,
        steam_bin=resolved_steam_bin,
    )


def split_host_port(addr: str, default_port: int = 27960) -> tuple[str, int]:
    cleaned = addr.strip()
    if not cleaned or not VALID_ADDR_RE.match(cleaned):
        raise ValueError(f"Invalid server address: {addr!r}")
    if cleaned.startswith("["):
        end_bracket = cleaned.find("]")
        if end_bracket == -1:
            raise ValueError(f"Malformed IPv6 address: {addr!r}")
        host = cleaned[1:end_bracket]
        rest = cleaned[end_bracket + 1 :]
        if not rest:
            return host, default_port
        if not rest.startswith(":") or not rest[1:].isdigit():
            raise ValueError(f"Invalid port in IPv6 address: {addr!r}")
        port = int(rest[1:])
    elif cleaned.count(":") == 1:
        host, port_s = cleaned.rsplit(":", 1)
        if not host or not port_s.isdigit():
            raise ValueError(f"Invalid host:port address: {addr!r}")
        port = int(port_s)
    elif ":" in cleaned:
        raise ValueError(f"Ambiguous address (bracket IPv6 literals): {addr!r}")
    else:
        host, port = cleaned, default_port

    if not (1 <= port <= 65535):
        raise ValueError(f"Port out of range: {port}")
    return host, port


def _extract_connect_from_args(arg_str: str) -> tuple[str, str | None] | None:
    try:
        tokens = shlex.split(arg_str)
    except ValueError:
        tokens = arg_str.split()
    addr: str | None = None
    password: str | None = None
    i = 0
    while i < len(tokens):
        tok = tokens[i].lower()
        if tok == "+connect" and i + 1 < len(tokens):
            addr = tokens[i + 1].strip()
            i += 2
            continue
        if tok == "+password" and i + 1 < len(tokens):
            password = tokens[i + 1]
            i += 2
            continue
        if tok in {"+set", "+seta", "+sets"} and i + 2 < len(tokens) and tokens[i + 1].lower() == "password":
            password = tokens[i + 2]
            i += 3
            continue
        i += 1
    if not addr:
        return None
    return addr, password


def parse_connect_uri(uri: str) -> ConnectRequest | None:
    """Parse a supported connect URI or return None if it should pass through to Steam."""
    raw = uri.strip()
    low = raw.lower()

    if low.startswith("steam://connect/"):
        rest = raw[len("steam://connect/") :]
        query_pw: str | None = None
        if "?" in rest:
            rest, q = rest.split("?", 1)
            qs = urllib.parse.parse_qs(q, keep_blank_values=False)
            if "password" in qs and qs["password"]:
                query_pw = qs["password"][0]
        parts = [p for p in rest.split("/") if p != ""]
        if not parts:
            return None
        addr = urllib.parse.unquote(parts[0]).strip()
        password = urllib.parse.unquote(parts[1]) if len(parts) >= 2 else query_pw
        try:
            host, port = split_host_port(addr)
        except ValueError:
            return None
        return ConnectRequest(
            raw_uri=raw,
            scheme="steam",
            addr=addr,
            host=host,
            port=port,
            password=password or None,
            needs_probe=True,
        )

    for prefix in (f"steam://run/{QUAKE_LIVE_APPID}//", f"steam://rungameid/{QUAKE_LIVE_APPID}//"):
        if low.startswith(prefix):
            encoded_args = raw[len(prefix) :]
            decoded_args = urllib.parse.unquote(encoded_args)
            extracted = _extract_connect_from_args(decoded_args)
            if extracted is None:
                return None
            addr, password = extracted
            try:
                host, port = split_host_port(addr)
            except ValueError:
                return None
            return ConnectRequest(
                raw_uri=raw,
                scheme="steam-ql-run",
                addr=addr,
                host=host,
                port=port,
                password=password or None,
                needs_probe=False,
            )

    for scheme in ("quakelive", "quakezero"):
        prefix = f"{scheme}://"
        if low.startswith(prefix):
            rest = raw[len(prefix) :]
            query_pw = None
            if "?" in rest:
                rest, q = rest.split("?", 1)
                qs = urllib.parse.parse_qs(q, keep_blank_values=False)
                if "password" in qs and qs["password"]:
                    query_pw = qs["password"][0]
            parts = [p for p in rest.split("/") if p != ""]
            if parts and parts[0].lower() == "connect":
                parts = parts[1:]
            if not parts:
                return None
            addr = urllib.parse.unquote(parts[0]).strip()
            password = urllib.parse.unquote(parts[1]) if len(parts) >= 2 else query_pw
            try:
                host, port = split_host_port(addr)
            except ValueError:
                return None
            return ConnectRequest(
                raw_uri=raw,
                scheme=scheme,
                addr=addr,
                host=host,
                port=port,
                password=password or None,
                needs_probe=False,
            )

    return None


def _read_cstr(data: bytes, offset: int) -> tuple[str, int]:
    end = data.find(b"\x00", offset)
    if end == -1:
        raise ValueError("Unterminated C string in A2S_INFO packet")
    return data[offset:end].decode("utf-8", errors="replace"), end + 1


def parse_a2s_info(packet: bytes) -> dict[str, Any] | None:
    if len(packet) < 6 or packet[:5] != b"\xff\xff\xff\xff\x49":
        return None
    pos = 5
    protocol = packet[pos]
    pos += 1
    try:
        server_name, pos = _read_cstr(packet, pos)
        map_name, pos = _read_cstr(packet, pos)
        folder, pos = _read_cstr(packet, pos)
        game, pos = _read_cstr(packet, pos)
        if pos + 2 > len(packet):
            return None
        appid_u16 = struct.unpack_from("<H", packet, pos)[0]
        pos += 2
        effective_appid: int | None = appid_u16 if appid_u16 != 0 else None

        # Players(1), MaxPlayers(1), Bots(1), ServerType(1), Env(1), Vis(1), VAC(1) = 7 bytes
        if pos + 7 <= len(packet):
            pos += 7
            if pos < len(packet):
                _version, pos = _read_cstr(packet, pos)
                if pos < len(packet):
                    edf = packet[pos]
                    pos += 1
                    if edf & 0x80 and pos + 2 <= len(packet):
                        pos += 2  # port
                    if edf & 0x10 and pos + 8 <= len(packet):
                        pos += 8  # steamid
                    if edf & 0x40 and pos + 2 <= len(packet):
                        pos += 2  # sourcetv port
                        _, pos = _read_cstr(packet, pos)
                    if edf & 0x20 and pos < len(packet):
                        _, pos = _read_cstr(packet, pos)  # keywords
                    if edf & 0x01 and pos + 8 <= len(packet):
                        game_id = struct.unpack_from("<Q", packet, pos)[0]
                        gid_appid = game_id & 0xFFFFFF
                        if gid_appid:
                            effective_appid = gid_appid
    except ValueError:
        return None

    return {
        "protocol": protocol,
        "server_name": server_name,
        "map_name": map_name,
        "folder": folder,
        "game": game,
        "appid": effective_appid,
    }


def parse_quake3_info(packet: bytes) -> dict[str, str] | None:
    if not (
        packet.startswith(b"\xff\xff\xff\xffinfoResponse")
        or packet.startswith(b"\xff\xff\xff\xffstatusResponse")
    ):
        return None
    nl = packet.find(b"\n")
    if nl == -1:
        return {}
    body = packet[nl + 1 :].split(b"\n", 1)[0].decode("utf-8", errors="replace")
    tokens = body.lstrip("\\").split("\\")
    kv: dict[str, str] = {}
    for i in range(0, len(tokens) - 1, 2):
        kv[tokens[i].lower()] = tokens[i + 1]
    return kv


def probe_server(
    host: str,
    port: int,
    timeout: float = 0.35,
    fallback: str = "quakezero",
) -> ProbeResult:
    """Fast dual Quake 3 + Source A2S_INFO UDP probe to distinguish QL from other Steam games."""
    start = time.monotonic()
    try:
        infos = socket.getaddrinfo(host, port, 0, socket.SOCK_DGRAM)
    except OSError as exc:
        return ProbeResult(
            host=host,
            port=port,
            responded=False,
            protocol=None,
            is_quake_live=None,
            route=fallback,
            error=f"DNS resolution failed: {exc}",
        )

    infos.sort(key=lambda item: 0 if item[0] == socket.AF_INET else 1)
    family, socktype, proto, _canon, sockaddr = infos[0]

    q3_query = b"\xff\xff\xff\xffgetinfo qz\n"
    a2s_query = b"\xff\xff\xff\xffTSource Engine Query\x00"
    challenge_sent = False

    try:
        with socket.socket(family, socktype, proto) as sock:
            sock.sendto(q3_query, sockaddr)
            sock.sendto(a2s_query, sockaddr)
            deadline = time.monotonic() + max(0.05, timeout)

            while True:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                sock.settimeout(remaining)
                try:
                    data, _addr = sock.recvfrom(4096)
                except socket.timeout:
                    break

                elapsed_ms = round((time.monotonic() - start) * 1000.0, 2)

                q3_info = parse_quake3_info(data)
                if q3_info is not None:
                    return ProbeResult(
                        host=host,
                        port=port,
                        responded=True,
                        protocol="quake3",
                        is_quake_live=True,
                        route="quakezero",
                        appid=QUAKE_LIVE_APPID,
                        folder=q3_info.get("game") or q3_info.get("gamename") or "baseq3",
                        game="Quake Live",
                        server_name=q3_info.get("hostname"),
                        map_name=q3_info.get("mapname"),
                        latency_ms=elapsed_ms,
                    )

                if len(data) >= 9 and data[:5] == b"\xff\xff\xff\xff\x41" and not challenge_sent:
                    challenge_sent = True
                    sock.sendto(a2s_query + data[5:9], sockaddr)
                    continue

                a2s = parse_a2s_info(data)
                if a2s is not None:
                    appid = a2s.get("appid")
                    folder = str(a2s.get("folder") or "")
                    game = str(a2s.get("game") or "")
                    is_ql = (
                        appid == QUAKE_LIVE_APPID
                        or folder.lower() in {"quakelive", "baseq3", "baseqz"}
                        or "quake live" in game.lower()
                        or "quake zero" in game.lower()
                    )
                    if not is_ql and isinstance(appid, int) and appid > 0:
                        return ProbeResult(
                            host=host,
                            port=port,
                            responded=True,
                            protocol="a2s_info",
                            is_quake_live=False,
                            route="steam",
                            appid=appid,
                            folder=folder or None,
                            game=game or None,
                            server_name=a2s.get("server_name"),
                            map_name=a2s.get("map_name"),
                            latency_ms=elapsed_ms,
                        )
                    return ProbeResult(
                        host=host,
                        port=port,
                        responded=True,
                        protocol="a2s_info",
                        is_quake_live=True if is_ql else None,
                        route="quakezero" if is_ql else fallback,
                        appid=appid,
                        folder=folder or None,
                        game=game or None,
                        server_name=a2s.get("server_name"),
                        map_name=a2s.get("map_name"),
                        latency_ms=elapsed_ms,
                    )
    except OSError as exc:
        return ProbeResult(
            host=host,
            port=port,
            responded=False,
            protocol=None,
            is_quake_live=None,
            route=fallback,
            error=str(exc),
        )

    return ProbeResult(
        host=host,
        port=port,
        responded=False,
        protocol=None,
        is_quake_live=None,
        route=fallback,
        latency_ms=round((time.monotonic() - start) * 1000.0, 2),
        error="UDP probe timed out",
    )


def _is_lockfile_held(lock_path: Path) -> bool:
    if not lock_path.is_file():
        return False
    fd: int | None = None
    try:
        fd = os.open(lock_path, os.O_RDONLY)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        fcntl.flock(fd, fcntl.LOCK_UN)
        return False
    except BlockingIOError:
        return True
    except OSError:
        return False
    finally:
        if fd is not None:
            try:
                os.close(fd)
            except OSError:
                pass


def is_quakezero_running() -> bool:
    """Detect whether a Quake Zero client process is currently running for this user."""
    uid = os.getuid()
    my_pid = os.getpid()

    xdg_rt = os.environ.get("XDG_RUNTIME_DIR")
    lock_candidates: list[Path] = []
    if xdg_rt:
        lock_candidates.append(Path(xdg_rt) / "quakezero-game.lock")
    tmp_dir = Path(os.environ.get("TMPDIR") or "/tmp")
    lock_candidates.append(tmp_dir / f"quakezero-game-{uid}.lock")
    lock_candidates.append(Path("/tmp/quakezero-game.lock"))
    for lp in lock_candidates:
        if _is_lockfile_held(lp):
            return True

    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return False
    for entry in os.scandir(proc_root):
        if not entry.name.isdigit():
            continue
        pid = int(entry.name)
        if pid == my_pid:
            continue
        try:
            st = os.stat(entry.path)
            if st.st_uid != uid:
                continue
            comm = (Path(entry.path) / "comm").read_text(encoding="utf-8", errors="ignore").strip()
            if comm in QUAKEZERO_PROC_NAMES:
                return True
            raw_cmd = (Path(entry.path) / "cmdline").read_bytes()
            if raw_cmd:
                argv0 = raw_cmd.split(b"\x00", 1)[0].decode("utf-8", errors="ignore")
                base = os.path.basename(argv0)
                if base in QUAKEZERO_PROC_NAMES:
                    return True
        except OSError:
            continue
    return False


def write_join_file(qz_dir: Path, addr: str) -> Path:
    """Atomically write Quake Zero's quakezero-join.txt consumed by CL_LauncherJoinFrame()."""
    if not VALID_ADDR_RE.match(addr):
        raise ValueError(f"Refusing to write invalid join address: {addr!r}")
    join_path = qz_dir / "quakezero-join.txt"
    tmp_path = qz_dir / f"quakezero-join.txt.tmp.{os.getpid()}"
    payload = addr.encode("ascii")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, payload)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(tmp_path, join_path)
    return join_path


def get_steam_flags(args: list[str]) -> list[str]:
    env_flags = os.environ.get("QUAKEZERO_STEAM_FLAGS")
    base = shlex.split(env_flags) if env_flags is not None else list(DEFAULT_STEAM_FLAGS)
    silent_prefixes = ("steam://connect/", "steam://rungame", "steam://run/")
    if any(a.lower().startswith(silent_prefixes) for a in args):
        if "-silent" not in base:
            base.append("-silent")
    return base


def build_steam_cmd(steam_bin: str, args: list[str]) -> list[str]:
    return [steam_bin, *get_steam_flags(args), *args]


def _encode_steam_connect_uri(addr: str, password: str | None) -> str:
    if password:
        return f"steam://connect/{addr}/{urllib.parse.quote(password, safe='')}"
    return f"steam://connect/{addr}"


def _wait_and_send_password_connect(
    steam_bin: str,
    qz_dir: Path,
    addr: str,
    password: str,
    launch_ts: float,
    timeout_s: float = 12.0,
) -> None:
    """Wait for Quake Zero to initialize Steam, then trigger Steam_CB_ServerChange with password."""
    deadline = time.monotonic() + timeout_s
    qconsole = qz_dir / "baseqz" / "qconsole.log"
    seen_running_at: float | None = None

    while time.monotonic() < deadline:
        running = is_quakezero_running()
        if running and seen_running_at is None:
            seen_running_at = time.monotonic()
        if running and qconsole.is_file():
            try:
                st = qconsole.stat()
                if st.st_mtime >= launch_ts - 1.0:
                    txt = qconsole.read_text(encoding="utf-8", errors="ignore")
                    if "Connected to Steam servers" in txt:
                        break
            except OSError:
                pass
        if seen_running_at is not None and (time.monotonic() - seen_running_at) >= 2.5:
            break
        time.sleep(0.25)

    uri = _encode_steam_connect_uri(addr, password)
    cmd = build_steam_cmd(steam_bin, [uri])
    subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)


def plan_and_execute_connect(
    req: ConnectRequest,
    install: QuakeZeroInstall,
    *,
    dry_run: bool = False,
    direct: bool = False,
    no_probe: bool = False,
    probe_timeout: float = 0.35,
    fallback: str = "quakezero",
) -> dict[str, Any]:
    probe_res: ProbeResult | None = None
    if req.needs_probe and not no_probe:
        probe_res = probe_server(req.host, req.port, timeout=probe_timeout, fallback=fallback)
        if probe_res.route == "steam":
            steam_cmd = build_steam_cmd(install.steam_bin, [req.raw_uri])
            plan = {
                "action": "steam_passthrough",
                "reason": "server_identified_as_other_steam_game",
                "uri": req.raw_uri,
                "probe": dataclasses.asdict(probe_res),
                "command": steam_cmd,
                "dry_run": dry_run,
            }
            if not dry_run:
                os.execv(steam_cmd[0], steam_cmd)
            return plan

    if install.qz_dir is None:
        steam_cmd = build_steam_cmd(install.steam_bin, [req.raw_uri])
        plan = {
            "action": "steam_passthrough",
            "reason": "quakezero_install_not_found",
            "uri": req.raw_uri,
            "probe": dataclasses.asdict(probe_res) if probe_res else None,
            "command": steam_cmd,
            "dry_run": dry_run,
        }
        if not dry_run:
            os.execv(steam_cmd[0], steam_cmd)
        return plan

    running = is_quakezero_running()
    use_steam_shortcut = (not direct) and (install.shortcut is not None)
    join_file = str(install.qz_dir / "quakezero-join.txt")

    if running and not req.password:
        plan = {
            "action": "quakezero",
            "mode": "join_running_file",
            "addr": req.addr,
            "password_present": False,
            "qz_running": True,
            "qz_dir": str(install.qz_dir),
            "join_file": join_file,
            "command": None,
            "probe": dataclasses.asdict(probe_res) if probe_res else None,
            "dry_run": dry_run,
        }
        if not dry_run:
            write_join_file(install.qz_dir, req.addr)
        return plan

    if running and req.password:
        if use_steam_shortcut:
            steam_uri = _encode_steam_connect_uri(req.addr, req.password)
            cmd = build_steam_cmd(install.steam_bin, [steam_uri])
            plan = {
                "action": "quakezero",
                "mode": "join_running_steam_callback",
                "addr": req.addr,
                "password_present": True,
                "qz_running": True,
                "qz_dir": str(install.qz_dir),
                "join_file": None,
                "command": cmd,
                "probe": dataclasses.asdict(probe_res) if probe_res else None,
                "dry_run": dry_run,
            }
            if not dry_run:
                os.execv(cmd[0], cmd)
            return plan
        plan = {
            "action": "quakezero",
            "mode": "join_running_file_no_password_ipc",
            "addr": req.addr,
            "password_present": True,
            "qz_running": True,
            "qz_dir": str(install.qz_dir),
            "join_file": join_file,
            "command": None,
            "probe": dataclasses.asdict(probe_res) if probe_res else None,
            "dry_run": dry_run,
        }
        if not dry_run:
            write_join_file(install.qz_dir, req.addr)
        return plan

    # Not currently running
    if use_steam_shortcut and install.shortcut is not None:
        rungame_uri = f"steam://rungameid/{install.shortcut.game_id}"
        cmd = build_steam_cmd(install.steam_bin, [rungame_uri])
        if not req.password:
            plan = {
                "action": "quakezero",
                "mode": "launch_steam_shortcut_join_file",
                "addr": req.addr,
                "password_present": False,
                "qz_running": False,
                "qz_dir": str(install.qz_dir),
                "join_file": join_file,
                "shortcut_appid": install.shortcut.appid,
                "shortcut_game_id": install.shortcut.game_id,
                "command": cmd,
                "probe": dataclasses.asdict(probe_res) if probe_res else None,
                "dry_run": dry_run,
            }
            if not dry_run:
                write_join_file(install.qz_dir, req.addr)
                os.execv(cmd[0], cmd)
            return plan
        else:
            plan = {
                "action": "quakezero",
                "mode": "launch_steam_shortcut_then_password_callback",
                "addr": req.addr,
                "password_present": True,
                "qz_running": False,
                "qz_dir": str(install.qz_dir),
                "join_file": None,
                "shortcut_appid": install.shortcut.appid,
                "shortcut_game_id": install.shortcut.game_id,
                "command": cmd,
                "followup_uri": _encode_steam_connect_uri(req.addr, req.password),
                "probe": dataclasses.asdict(probe_res) if probe_res else None,
                "dry_run": dry_run,
            }
            if not dry_run:
                launch_ts = time.time()
                subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
                _wait_and_send_password_connect(
                    install.steam_bin,
                    install.qz_dir,
                    req.addr,
                    req.password,
                    launch_ts,
                )
            return plan

    # Standalone direct binary fallback (no Steam shortcut or --direct)
    if install.binary is None:
        raise RuntimeError(f"Quake Zero executable not found inside {install.qz_dir}")
    direct_cmd = [str(install.binary)]
    if req.password:
        direct_cmd.extend(["+set", "password", req.password])
    direct_cmd.extend(["+connect", req.addr])
    env = os.environ.copy()
    if env.get("DISPLAY") and "SDL_VIDEO_DRIVER" not in env:
        env["SDL_VIDEO_DRIVER"] = "x11"
    env.setdefault("QUAKEZERO_LAUNCHER", "stay")
    plan = {
        "action": "quakezero",
        "mode": "launch_direct_binary",
        "addr": req.addr,
        "password_present": bool(req.password),
        "qz_running": False,
        "qz_dir": str(install.qz_dir),
        "join_file": None,
        "command": direct_cmd,
        "probe": dataclasses.asdict(probe_res) if probe_res else None,
        "dry_run": dry_run,
    }
    if not dry_run:
        subprocess.Popen(
            direct_cmd,
            cwd=str(install.qz_dir),
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    return plan


def _applications_dir(apps_dir: Path | None = None) -> Path:
    if apps_dir is not None:
        return apps_dir
    xdg_data = os.environ.get("XDG_DATA_HOME")
    base = Path(xdg_data).expanduser() if xdg_data else (Path.home() / ".local" / "share")
    return base / "applications"


def _rewrite_desktop_entry_exec(desktop_text: str, new_exec: str) -> str:
    lines = desktop_text.splitlines(keepends=True)
    out: list[str] = []
    in_main_section = False
    replaced = False
    for line in lines:
        stripped = line.strip()
        if stripped.startswith("["):
            in_main_section = stripped == "[Desktop Entry]"
            out.append(line)
            continue
        if in_main_section and not replaced and stripped.startswith("Exec="):
            ending = "\r\n" if line.endswith("\r\n") else ("\n" if line.endswith("\n") else "")
            out.append(f"Exec={new_exec}{ending}")
            replaced = True
            continue
        out.append(line)
    if not replaced:
        raise ValueError("No Exec= key found inside [Desktop Entry] section")
    return "".join(out)


def _read_desktop_entry_exec(desktop_path: Path) -> str | None:
    if not desktop_path.is_file():
        return None
    in_main = False
    for line in desktop_path.read_text(encoding="utf-8", errors="replace").splitlines():
        stripped = line.strip()
        if stripped.startswith("["):
            in_main = stripped == "[Desktop Entry]"
            continue
        if in_main and stripped.startswith("Exec="):
            return stripped.split("=", 1)[1].strip()
    return None


def install_desktop_handlers(
    bin_path: Path,
    apps_dir: Path | None = None,
    system_steam_desktop: Path = Path("/usr/share/applications/steam.desktop"),
    run_xdg_tools: bool = True,
) -> dict[str, Any]:
    target_apps = _applications_dir(apps_dir)
    target_apps.mkdir(parents=True, exist_ok=True)
    steam_desktop = target_apps / "steam.desktop"
    backup_desktop = target_apps / "steam.desktop.pre-qz-connect.bak"

    if not steam_desktop.is_file():
        if system_steam_desktop.is_file():
            shutil.copy2(system_steam_desktop, steam_desktop)
        else:
            steam_desktop.write_text(
                "[Desktop Entry]\n"
                "Name=Steam\n"
                "Comment=Application for managing and playing games on Steam\n"
                "Exec=/usr/bin/steam %U\n"
                "Icon=steam\n"
                "Terminal=false\n"
                "Type=Application\n"
                "Categories=Network;FileTransfer;Game;\n"
                "MimeType=x-scheme-handler/steam;x-scheme-handler/steamlink;\n",
                encoding="utf-8",
            )

    current_text = steam_desktop.read_text(encoding="utf-8", errors="replace")
    current_exec = _read_desktop_entry_exec(steam_desktop) or ""
    if not backup_desktop.is_file() and "quakezero-steam-connect" not in current_exec:
        shutil.copy2(steam_desktop, backup_desktop)

    new_exec = f"{bin_path} %U"
    updated_text = _rewrite_desktop_entry_exec(current_text, new_exec)
    tmp_steam = target_apps / f"steam.desktop.tmp.{os.getpid()}"
    tmp_steam.write_text(updated_text, encoding="utf-8")
    os.replace(tmp_steam, steam_desktop)

    qz_connect_desktop = target_apps / "quakezero-connect.desktop"
    qz_connect_desktop.write_text(
        "[Desktop Entry]\n"
        "Type=Application\n"
        "Name=Quake Zero Server Connect\n"
        "Comment=Route quakelive:// and quakezero:// server links to Quake Zero\n"
        f"Exec={bin_path} %U\n"
        "Icon=quakezero\n"
        "Terminal=false\n"
        "NoDisplay=true\n"
        "Categories=Game;\n"
        "MimeType=x-scheme-handler/quakelive;x-scheme-handler/quakezero;\n",
        encoding="utf-8",
    )

    xdg_results: list[str] = []
    if run_xdg_tools:
        if shutil.which("update-desktop-database"):
            subprocess.run(["update-desktop-database", str(target_apps)], check=False)
            xdg_results.append("update-desktop-database")
        if shutil.which("xdg-mime"):
            for handler, mime in (
                ("steam.desktop", "x-scheme-handler/steam"),
                ("quakezero-connect.desktop", "x-scheme-handler/quakelive"),
                ("quakezero-connect.desktop", "x-scheme-handler/quakezero"),
            ):
                subprocess.run(["xdg-mime", "default", handler, mime], check=False)
            xdg_results.append("xdg-mime")

    return {
        "steam_desktop": str(steam_desktop),
        "steam_desktop_backup": str(backup_desktop) if backup_desktop.is_file() else None,
        "steam_desktop_exec": new_exec,
        "quakezero_connect_desktop": str(qz_connect_desktop),
        "xdg_tools": xdg_results,
    }


def uninstall_desktop_handlers(
    apps_dir: Path | None = None,
    run_xdg_tools: bool = True,
) -> dict[str, Any]:
    target_apps = _applications_dir(apps_dir)
    steam_desktop = target_apps / "steam.desktop"
    backup_desktop = target_apps / "steam.desktop.pre-qz-connect.bak"
    qz_connect_desktop = target_apps / "quakezero-connect.desktop"

    restored_from: str | None = None
    if backup_desktop.is_file():
        shutil.copy2(backup_desktop, steam_desktop)
        backup_desktop.unlink()
        restored_from = "backup"
    elif steam_desktop.is_file():
        txt = steam_desktop.read_text(encoding="utf-8", errors="replace")
        cur_exec = _read_desktop_entry_exec(steam_desktop) or ""
        if "quakezero-steam-connect" in cur_exec:
            updated = _rewrite_desktop_entry_exec(txt, "/usr/bin/steam %U")
            steam_desktop.write_text(updated, encoding="utf-8")
            restored_from = "default_exec"

    removed_qz_desktop = False
    if qz_connect_desktop.is_file():
        qz_connect_desktop.unlink()
        removed_qz_desktop = True

    if run_xdg_tools and shutil.which("update-desktop-database") and target_apps.is_dir():
        subprocess.run(["update-desktop-database", str(target_apps)], check=False)

    return {
        "steam_desktop": str(steam_desktop),
        "restored_from": restored_from,
        "removed_quakezero_connect_desktop": removed_qz_desktop,
    }


def build_status(install: QuakeZeroInstall, apps_dir: Path | None = None) -> dict[str, Any]:
    target_apps = _applications_dir(apps_dir)
    steam_desktop = target_apps / "steam.desktop"
    qz_connect_desktop = target_apps / "quakezero-connect.desktop"
    steam_exec = _read_desktop_entry_exec(steam_desktop)

    def _xdg_default(mime: str) -> str | None:
        if not shutil.which("xdg-mime"):
            return None
        try:
            proc = subprocess.run(
                ["xdg-mime", "query", "default", mime],
                capture_output=True,
                text=True,
                check=False,
            )
            return proc.stdout.strip() or None
        except OSError:
            return None

    return {
        "version": __version__,
        "qz_dir": str(install.qz_dir) if install.qz_dir else None,
        "qz_binary": str(install.binary) if install.binary else None,
        "qz_running": is_quakezero_running(),
        "steam_bin": install.steam_bin,
        "shortcut_vdf": str(install.shortcut.vdf_path) if install.shortcut else None,
        "shortcut_name": install.shortcut.app_name if install.shortcut else None,
        "shortcut_appid": install.shortcut.appid if install.shortcut else None,
        "shortcut_game_id": install.shortcut.game_id if install.shortcut else None,
        "shortcut_rungame_uri": (
            f"steam://rungameid/{install.shortcut.game_id}" if install.shortcut else None
        ),
        "steam_desktop": str(steam_desktop),
        "steam_desktop_exec": steam_exec,
        "steam_desktop_installed": bool(steam_exec and "quakezero-steam-connect" in steam_exec),
        "quakezero_connect_desktop_installed": qz_connect_desktop.is_file(),
        "xdg_default_steam": _xdg_default("x-scheme-handler/steam"),
        "xdg_default_quakelive": _xdg_default("x-scheme-handler/quakelive"),
        "xdg_default_quakezero": _xdg_default("x-scheme-handler/quakezero"),
    }


def _resolve_installed_bin_path() -> Path:
    argv0 = Path(sys.argv[0]).expanduser()
    if argv0.name == "quakezero-steam-connect" and argv0.is_file():
        return argv0.absolute()
    local_bin = Path.home() / ".local" / "bin" / "quakezero-steam-connect"
    if local_bin.exists():
        return local_bin
    return Path(__file__).resolve()


def main(argv: list[str] | None = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)

    parser = argparse.ArgumentParser(
        prog="quakezero-steam-connect",
        add_help=False,
        description="Route steam://connect, quakelive://, and quakezero:// joins to Quake Zero.",
    )
    parser.add_argument("-h", "--help", action="store_true")
    parser.add_argument("-V", "--version", action="store_true")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--json", dest="as_json", action="store_true")
    parser.add_argument("--direct", action="store_true")
    parser.add_argument("--no-probe", action="store_true")
    parser.add_argument("--probe-timeout", type=float, default=0.35)
    parser.add_argument("--fallback", choices=("quakezero", "steam"), default="quakezero")
    parser.add_argument("--qz-dir", type=Path, default=None)
    parser.add_argument("--steam-dir", type=Path, default=None)
    parser.add_argument("--steam-bin", type=str, default=None)
    parser.add_argument("--bin-path", type=Path, default=None)

    # Extract only our own flags before deciding whether this is a subcommand or Steam passthrough.
    known_flags_with_val = {
        "--probe-timeout",
        "--fallback",
        "--qz-dir",
        "--steam-dir",
        "--steam-bin",
        "--bin-path",
    }
    known_bool_flags = {"-h", "--help", "-V", "--version", "--dry-run", "--json", "--direct", "--no-probe"}
    our_args: list[str] = []
    rest_args: list[str] = []
    i = 0
    while i < len(raw_argv):
        tok = raw_argv[i]
        if tok == "--":
            rest_args.extend(raw_argv[i + 1 :])
            break
        if tok in known_bool_flags:
            our_args.append(tok)
            i += 1
            continue
        if tok in known_flags_with_val and i + 1 < len(raw_argv):
            our_args.extend([tok, raw_argv[i + 1]])
            i += 2
            continue
        if any(tok.startswith(f"{flag}=") for flag in known_flags_with_val):
            our_args.append(tok)
            i += 1
            continue
        rest_args.append(tok)
        i += 1

    opts = parser.parse_args(our_args)

    if opts.version:
        print(f"quakezero-steam-connect {__version__}")
        return 0

    if opts.help:
        print(
            "Usage:\n"
            "  quakezero-steam-connect [options] [steam://... | quakelive://... | steam_args...]\n"
            "  quakezero-steam-connect install [--bin-path PATH]\n"
            "  quakezero-steam-connect uninstall\n"
            "  quakezero-steam-connect status [--json]\n"
            "  quakezero-steam-connect probe <host[:port]> [--json] [--probe-timeout SEC]\n\n"
            "Options:\n"
            "  --dry-run             Show planned routing action as JSON without executing\n"
            "  --direct              Launch Quake Zero binary directly instead of Steam shortcut\n"
            "  --no-probe            Skip UDP Quake3/A2S_INFO check on steam://connect links\n"
            "  --probe-timeout SEC   UDP probe timeout in seconds (default: 0.35)\n"
            "  --fallback TARGET     Fallback when UDP probe times out: quakezero|steam\n"
            "  --qz-dir DIR          Override Quake Zero install directory\n"
            "  --steam-dir DIR       Override Steam root directory\n"
            "  --steam-bin PATH      Override Steam binary path\n"
            "  --json                Output machine-readable JSON\n"
            "  -V, --version         Show version\n"
        )
        return 0

    install = discover_install(
        qz_dir=opts.qz_dir,
        steam_dir=opts.steam_dir,
        steam_bin=opts.steam_bin,
    )

    if rest_args and rest_args[0] in SUBCOMMANDS:
        sub = rest_args[0]
        sub_rest = rest_args[1:]

        if sub == "install":
            bin_path = opts.bin_path or _resolve_installed_bin_path()
            res = install_desktop_handlers(bin_path=bin_path)
            if opts.as_json:
                print(json.dumps(res, indent=2))
            else:
                print(f"Installed handler into {res['steam_desktop']} (Exec={res['steam_desktop_exec']})")
                print(f"Registered quakelive:// and quakezero:// via {res['quakezero_connect_desktop']}")
            return 0

        if sub == "uninstall":
            res = uninstall_desktop_handlers()
            if opts.as_json:
                print(json.dumps(res, indent=2))
            else:
                print(f"Restored {res['steam_desktop']} (source: {res['restored_from']})")
            return 0

        if sub == "status":
            st = build_status(install)
            if opts.as_json:
                print(json.dumps(st, indent=2))
            else:
                print(f"quakezero-steam-connect v{st['version']}")
                print(f"  Quake Zero dir:     {st['qz_dir'] or 'NOT FOUND'}")
                print(f"  Quake Zero binary:  {st['qz_binary'] or 'NOT FOUND'}")
                print(f"  Quake Zero running: {st['qz_running']}")
                print(f"  Steam shortcut:     {st['shortcut_name'] or 'NONE'} (appid={st['shortcut_appid']}, rungameid={st['shortcut_game_id']})")
                print(f"  steam.desktop:      {'INSTALLED' if st['steam_desktop_installed'] else 'NOT INSTALLED'} ({st['steam_desktop_exec']})")
                print(f"  xdg steam default:  {st['xdg_default_steam']}")
                print(f"  xdg quakelive def:  {st['xdg_default_quakelive']}")
            return 0

        if sub == "probe":
            if not sub_rest:
                print("Usage: quakezero-steam-connect probe <host[:port]>", file=sys.stderr)
                return 2
            try:
                host, port = split_host_port(sub_rest[0])
            except ValueError as exc:
                print(f"Error: {exc}", file=sys.stderr)
                return 2
            res = probe_server(host, port, timeout=opts.probe_timeout, fallback=opts.fallback)
            if opts.as_json:
                print(json.dumps(dataclasses.asdict(res), indent=2))
            else:
                print(
                    f"{res.host}:{res.port} -> route={res.route} "
                    f"(responded={res.responded}, protocol={res.protocol}, "
                    f"appid={res.appid}, game={res.game!r}, map={res.map_name!r}, "
                    f"latency={res.latency_ms}ms)"
                )
            return 0

    # URI / Steam passthrough mode (including 0 args when clicking the Steam app icon)
    connect_req: ConnectRequest | None = None
    for arg in rest_args:
        parsed = parse_connect_uri(arg)
        if parsed is not None:
            connect_req = parsed
            break

    if connect_req is not None:
        plan = plan_and_execute_connect(
            connect_req,
            install,
            dry_run=opts.dry_run,
            direct=opts.direct,
            no_probe=opts.no_probe,
            probe_timeout=opts.probe_timeout,
            fallback=opts.fallback,
        )
        if opts.dry_run or opts.as_json:
            print(json.dumps(plan, indent=2))
        return 0

    steam_cmd = build_steam_cmd(install.steam_bin, rest_args)
    if opts.dry_run:
        print(
            json.dumps(
                {
                    "action": "steam_passthrough",
                    "reason": "non_connect_steam_invocation",
                    "args": rest_args,
                    "command": steam_cmd,
                    "dry_run": True,
                },
                indent=2,
            )
        )
        return 0

    os.execv(steam_cmd[0], steam_cmd)
    return 0


if __name__ == "__main__":
    sys.exit(main())
