#!/usr/bin/env python3
import io
import json
import os
import socket
import struct
import sys
import tempfile
import threading
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import quakezero_steam_connect as qsc


def _build_shortcuts_vdf(entries: list[dict]) -> bytes:
    def _ser_dict(pairs: list[tuple[int, str, object]]) -> bytes:
        chunks = []
        for ftype, key, val in pairs:
            chunks.append(bytes([ftype]) + key.encode("utf-8") + b"\x00")
            if ftype == 0x00:
                chunks.append(_ser_dict(val) + b"\x08")
            elif ftype == 0x01:
                chunks.append(str(val).encode("utf-8") + b"\x00")
            elif ftype == 0x02:
                chunks.append(struct.pack("<I", int(val) & 0xFFFFFFFF))
        return b"".join(chunks)

    shortcut_items = []
    for idx, entry in enumerate(entries):
        fields = [
            (0x02, "appid", entry["appid"]),
            (0x01, "AppName", entry["AppName"]),
            (0x01, "Exe", entry["Exe"]),
            (0x01, "StartDir", entry["StartDir"]),
            (0x01, "LaunchOptions", entry.get("LaunchOptions", "")),
        ]
        shortcut_items.append((0x00, str(idx), fields))
    return _ser_dict([(0x00, "shortcuts", shortcut_items)]) + b"\x08"


def _build_a2s_info_packet(
    *,
    name: str,
    map_name: str,
    folder: str,
    game: str,
    appid_u16: int,
    game_id_u64: int | None = None,
) -> bytes:
    pkt = bytearray(b"\xff\xff\xff\xff\x49\x11")
    for s in (name, map_name, folder, game):
        pkt.extend(s.encode("utf-8") + b"\x00")
    pkt.extend(struct.pack("<H", appid_u16))
    pkt.extend(bytes([8, 16, 0, ord("d"), ord("l"), 0, 1]))
    pkt.extend(b"1.0.0.0\x00")
    if game_id_u64 is not None:
        pkt.append(0x01)  # EDF: GameID
        pkt.extend(struct.pack("<Q", game_id_u64))
    return bytes(pkt)


class _UdpMockServer:
    def __init__(self, handler):
        self._handler = handler
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.settimeout(0.05)
        self.port = self._sock.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def _serve(self):
        while not self._stop.is_set():
            try:
                data, addr = self._sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            reply = self._handler(data)
            if reply is not None:
                self._sock.sendto(reply, addr)

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *_exc):
        self._stop.set()
        self._sock.close()
        self._thread.join(timeout=1.0)


class TestUriParsing(unittest.TestCase):
    def test_steam_connect_basic(self):
        req = qsc.parse_connect_uri("steam://connect/192.223.24.156:27961")
        self.assertIsNotNone(req)
        self.assertEqual(req.addr, "192.223.24.156:27961")
        self.assertEqual(req.host, "192.223.24.156")
        self.assertEqual(req.port, 27961)
        self.assertIsNone(req.password)
        self.assertTrue(req.needs_probe)

    def test_steam_connect_with_password_and_query(self):
        req1 = qsc.parse_connect_uri("steam://connect/10.0.0.5:27960/my%20pass")
        self.assertEqual(req1.password, "my pass")

        req2 = qsc.parse_connect_uri("steam://connect/10.0.0.5:27960?password=abc")
        self.assertEqual(req2.password, "abc")

    def test_steam_connect_ipv6(self):
        req = qsc.parse_connect_uri("steam://connect/[::1]:27962")
        self.assertIsNotNone(req)
        self.assertEqual(req.host, "::1")
        self.assertEqual(req.port, 27962)

    def test_steam_run_282440_with_connect(self):
        req = qsc.parse_connect_uri("steam://run/282440//+connect%20192.223.24.156:27961")
        self.assertIsNotNone(req)
        self.assertEqual(req.addr, "192.223.24.156:27961")
        self.assertFalse(req.needs_probe)

        req_pw = qsc.parse_connect_uri(
            "steam://rungameid/282440//+set%20password%20s3cr3t%20+connect%20ql.example.com:27965"
        )
        self.assertIsNotNone(req_pw)
        self.assertEqual(req_pw.host, "ql.example.com")
        self.assertEqual(req_pw.port, 27965)
        self.assertEqual(req_pw.password, "s3cr3t")

    def test_bare_282440_and_other_steam_uris_passthrough(self):
        self.assertIsNone(qsc.parse_connect_uri("steam://rungameid/282440"))
        self.assertIsNone(qsc.parse_connect_uri("steam://run/282440"))
        self.assertIsNone(qsc.parse_connect_uri("steam://open/games"))
        self.assertIsNone(qsc.parse_connect_uri("steam://rungameid/1046930"))

    def test_quakelive_and_quakezero_schemes(self):
        req1 = qsc.parse_connect_uri("quakelive://192.223.24.156:27961")
        self.assertEqual(req1.addr, "192.223.24.156:27961")
        self.assertFalse(req1.needs_probe)

        req2 = qsc.parse_connect_uri("quakezero://connect/192.223.24.156:27961/pass123")
        self.assertEqual(req2.addr, "192.223.24.156:27961")
        self.assertEqual(req2.password, "pass123")

    def test_rejects_malformed_injection_addr(self):
        self.assertIsNone(qsc.parse_connect_uri("steam://connect/1.2.3.4:27960;quit"))
        self.assertIsNone(qsc.parse_connect_uri("steam://connect/"))


class TestShortcutsVdf(unittest.TestCase):
    def test_shortcut_game_id_math_and_vdf_parse(self):
        self.assertEqual(qsc.shortcut_appid_to_game_id(2517784596), "10813802498226126848")
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            vdf_path = root / "userdata" / "12345" / "config" / "shortcuts.vdf"
            vdf_path.parent.mkdir(parents=True)
            vdf_path.write_bytes(
                _build_shortcuts_vdf(
                    [
                        {
                            "appid": 2517784596,
                            "AppName": "Quake Zero",
                            "Exe": f'"{root}/quakezero/bin/quakezero-vulkan.x86_64"',
                            "StartDir": f'"{root}/quakezero/"',
                            "LaunchOptions": "SDL_VIDEO_DRIVER=x11 %command%",
                        }
                    ]
                )
            )
            found = qsc.find_quakezero_shortcut(steam_dir=root)
            self.assertIsNotNone(found)
            self.assertEqual(found.appid, 2517784596)
            self.assertEqual(found.game_id, "10813802498226126848")


class TestUdpProbe(unittest.TestCase):
    def test_probe_quake3_info_response(self):
        def handler(data: bytes):
            if data.startswith(b"\xff\xff\xff\xffgetinfo"):
                return b"\xff\xff\xff\xffinfoResponse\n\\hostname\\QL CA Server\\mapname\\campgrounds\\game\\baseq3\\"
            return None

        with _UdpMockServer(handler) as srv:
            res = qsc.probe_server("127.0.0.1", srv.port, timeout=0.4)
        self.assertTrue(res.responded)
        self.assertEqual(res.protocol, "quake3")
        self.assertTrue(res.is_quake_live)
        self.assertEqual(res.route, "quakezero")
        self.assertEqual(res.map_name, "campgrounds")

    def test_probe_a2s_challenge_and_282440_edf(self):
        challenge = b"\x11\x22\x33\x44"
        info_pkt = _build_a2s_info_packet(
            name="QL Duel",
            map_name="bloodrun",
            folder="baseq3",
            game="Quake Live",
            appid_u16=0,
            game_id_u64=282440,
        )

        def handler(data: bytes):
            if data == b"\xff\xff\xff\xffTSource Engine Query\x00":
                return b"\xff\xff\xff\xff\x41" + challenge
            if data == b"\xff\xff\xff\xffTSource Engine Query\x00" + challenge:
                return info_pkt
            return None

        with _UdpMockServer(handler) as srv:
            res = qsc.probe_server("127.0.0.1", srv.port, timeout=0.4)
        self.assertTrue(res.responded)
        self.assertEqual(res.protocol, "a2s_info")
        self.assertEqual(res.appid, 282440)
        self.assertTrue(res.is_quake_live)
        self.assertEqual(res.route, "quakezero")

    def test_probe_a2s_other_steam_game_routes_to_steam(self):
        cs2_pkt = _build_a2s_info_packet(
            name="CS2 Community",
            map_name="de_mirage",
            folder="csgo",
            game="Counter-Strike 2",
            appid_u16=730,
        )

        def handler(data: bytes):
            if data.startswith(b"\xff\xff\xff\xffTSource Engine Query"):
                return cs2_pkt
            return None

        with _UdpMockServer(handler) as srv:
            res = qsc.probe_server("127.0.0.1", srv.port, timeout=0.4)
        self.assertTrue(res.responded)
        self.assertEqual(res.appid, 730)
        self.assertFalse(res.is_quake_live)
        self.assertEqual(res.route, "steam")

    def test_probe_timeout_respects_fallback(self):
        with _UdpMockServer(lambda _data: None) as srv:
            res_qz = qsc.probe_server("127.0.0.1", srv.port, timeout=0.08, fallback="quakezero")
            res_st = qsc.probe_server("127.0.0.1", srv.port, timeout=0.08, fallback="steam")
        self.assertFalse(res_qz.responded)
        self.assertEqual(res_qz.route, "quakezero")
        self.assertEqual(res_st.route, "steam")


class TestRoutingAndExecution(unittest.TestCase):
    def _make_install(self, root: Path, with_shortcut: bool = True) -> qsc.QuakeZeroInstall:
        qz_dir = root / "quakezero"
        bin_dir = qz_dir / "bin"
        bin_dir.mkdir(parents=True)
        binary = bin_dir / "quakezero-vulkan.x86_64"
        binary.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        binary.chmod(0o755)
        shortcut = (
            qsc.SteamShortcut(
                vdf_path=root / "shortcuts.vdf",
                app_name="Quake Zero",
                appid=2517784596,
                game_id="10813802498226126848",
                exe=f'"{binary}"',
                start_dir=f'"{qz_dir}/"',
                launch_options="SDL_VIDEO_DRIVER=x11 %command%",
            )
            if with_shortcut
            else None
        )
        return qsc.QuakeZeroInstall(
            qz_dir=qz_dir,
            binary=binary,
            shortcut=shortcut,
            steam_bin="/usr/bin/steam",
        )

    def test_running_no_password_writes_join_file_atomically(self):
        with tempfile.TemporaryDirectory() as td:
            inst = self._make_install(Path(td))
            req = qsc.parse_connect_uri("steam://connect/192.223.24.156:27961")
            with mock.patch.object(qsc, "is_quakezero_running", return_value=True), mock.patch.object(
                os, "execv"
            ) as mock_exec:
                plan = qsc.plan_and_execute_connect(req, inst, no_probe=True, dry_run=False)
            self.assertEqual(plan["mode"], "join_running_file")
            self.assertEqual((inst.qz_dir / "quakezero-join.txt").read_text(encoding="ascii"), "192.223.24.156:27961")
            mock_exec.assert_not_called()

    def test_cold_launch_writes_join_file_and_execs_steam_shortcut(self):
        with tempfile.TemporaryDirectory() as td:
            inst = self._make_install(Path(td))
            req = qsc.parse_connect_uri("steam://connect/192.223.24.156:27961")
            with mock.patch.object(qsc, "is_quakezero_running", return_value=False), mock.patch.object(
                os, "execv"
            ) as mock_exec:
                plan = qsc.plan_and_execute_connect(req, inst, no_probe=True, dry_run=False)
            self.assertEqual(plan["mode"], "launch_steam_shortcut_join_file")
            self.assertEqual((inst.qz_dir / "quakezero-join.txt").read_text(encoding="ascii"), "192.223.24.156:27961")
            mock_exec.assert_called_once_with(
                "/usr/bin/steam",
                [
                    "/usr/bin/steam",
                    "-cef-disable-gpu",
                    "-noverifyfiles",
                    "-silent",
                    "steam://rungameid/10813802498226126848",
                ],
            )

    def test_dry_run_never_touches_disk_or_execs(self):
        with tempfile.TemporaryDirectory() as td:
            inst = self._make_install(Path(td))
            req = qsc.parse_connect_uri("steam://connect/192.223.24.156:27961")
            with mock.patch.object(qsc, "is_quakezero_running", return_value=False), mock.patch.object(
                os, "execv"
            ) as mock_exec:
                plan = qsc.plan_and_execute_connect(req, inst, no_probe=True, dry_run=True)
            self.assertTrue(plan["dry_run"])
            self.assertFalse((inst.qz_dir / "quakezero-join.txt").exists())
            mock_exec.assert_not_called()

    def test_running_with_password_uses_steam_callback(self):
        with tempfile.TemporaryDirectory() as td:
            inst = self._make_install(Path(td))
            req = qsc.parse_connect_uri("steam://connect/192.223.24.156:27961/my%20pass")
            with mock.patch.object(qsc, "is_quakezero_running", return_value=True), mock.patch.object(
                os, "execv"
            ) as mock_exec:
                plan = qsc.plan_and_execute_connect(req, inst, no_probe=True, dry_run=False)
            self.assertEqual(plan["mode"], "join_running_steam_callback")
            mock_exec.assert_called_once_with(
                "/usr/bin/steam",
                [
                    "/usr/bin/steam",
                    "-cef-disable-gpu",
                    "-noverifyfiles",
                    "-silent",
                    "steam://connect/192.223.24.156:27961/my%20pass",
                ],
            )

    def test_cli_zero_args_and_open_games_passthrough(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = qsc.main(["--dry-run"])
        self.assertEqual(rc, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["action"], "steam_passthrough")
        self.assertNotIn("-silent", data["command"])

        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = qsc.main(["--dry-run", "steam://open/games"])
        self.assertEqual(rc2, 0)
        data2 = json.loads(buf2.getvalue())
        self.assertEqual(data2["action"], "steam_passthrough")
        self.assertIn("steam://open/games", data2["command"])


class TestDesktopInstallRoundTrip(unittest.TestCase):
    def test_install_preserves_actions_and_uninstall_restores_exact_bytes(self):
        original_steam = (
            "[Desktop Entry]\n"
            "Name=Steam\n"
            "Exec=/usr/bin/steam -cef-disable-gpu %U\n"
            "MimeType=x-scheme-handler/steam;x-scheme-handler/steamlink;\n\n"
            "[Desktop Action Store]\n"
            "Name=Store\n"
            "Exec=/usr/bin/steam steam://store\n\n"
            "[Desktop Action Library]\n"
            "Name=Library\n"
            "Exec=/usr/bin/steam steam://open/games\n"
        )
        with tempfile.TemporaryDirectory() as td:
            apps = Path(td)
            steam_desktop = apps / "steam.desktop"
            steam_desktop.write_text(original_steam, encoding="utf-8")

            bin_path = apps / "quakezero-steam-connect"
            info = qsc.install_desktop_handlers(bin_path=bin_path, apps_dir=apps, run_xdg_tools=False)
            self.assertTrue((apps / "steam.desktop.pre-qz-connect.bak").is_file())
            self.assertTrue((apps / "quakezero-connect.desktop").is_file())

            installed_text = steam_desktop.read_text(encoding="utf-8")
            self.assertIn(f"Exec={bin_path} %U\n", installed_text)
            self.assertIn("Exec=/usr/bin/steam steam://store\n", installed_text)
            self.assertIn("Exec=/usr/bin/steam steam://open/games\n", installed_text)
            self.assertEqual(info["steam_desktop_exec"], f"{bin_path} %U")

            uninfo = qsc.uninstall_desktop_handlers(apps_dir=apps, run_xdg_tools=False)
            self.assertEqual(uninfo["restored_from"], "backup")
            self.assertEqual(steam_desktop.read_text(encoding="utf-8"), original_steam)
            self.assertFalse((apps / "quakezero-connect.desktop").exists())
            self.assertFalse((apps / "steam.desktop.pre-qz-connect.bak").exists())


if __name__ == "__main__":
    unittest.main()
