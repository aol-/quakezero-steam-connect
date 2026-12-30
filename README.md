# quakezero-steam-connect

Route browser **Connect** buttons (`steam://connect/<ip>:<port>`, `steam://run/282440//+connect ...`, `quakelive://`, and `quakezero://`) from server browsers like [ql.syncore.org](https://ql.syncore.org/#) directly into **[Quake Zero](https://github.com/foressssst/quakezero)** on Linux — instead of launching original Proton Quake Live (`AppID 282440`) — while keeping Steam Non-Steam Shortcut launch options, Steam Game Recording, and normal Steam behavior for every other game intact.

## How It Works

1. **Multi-game safe UDP probe:** On `steam://connect/<ip>:<port>`, `quakezero-steam-connect` sends a fast parallel Quake 3 `getinfo` + Source `A2S_INFO` (with `0x41` challenge support and `EDF` 64-bit `GameID` parsing) UDP query (default 350 ms timeout).
   - Quake Live / Quake Zero servers (`AppID 282440`, `baseq3`/`quakelive`, or Quake 3 `infoResponse`) route to **Quake Zero**.
   - Non-Quake Steam servers (e.g., CS2 `730`, TF2 `440`, Rust `252490`) pass straight through untouched to `/usr/bin/steam`.
2. **Zero-dialog cold launch via Steam Non-Steam Shortcut:** Reads Steam's binary `userdata/<userid>/config/shortcuts.vdf`, finds your **Quake Zero** shortcut, computes its 64-bit `steam://rungameid/<game_id>` (`(appid << 32) | 0x02000000`), atomically writes `<qz_dir>/quakezero-join.txt`, and launches the Steam shortcut without URI launch-parameter confirmation dialogs. Quake Zero's native `CL_LauncherJoinFrame()` + `CL_IntroHold()` consumes `quakezero-join.txt` and connects automatically while preserving Steam Overlay, Steam Game Recording, `gamemoderun`, and custom launch options.
3. **Instant in-game server switching:** If Quake Zero is already running (detected via `$XDG_RUNTIME_DIR/quakezero-game.lock` and `/proc`), it atomically writes `<qz_dir>/quakezero-join.txt` so the running client switches servers within ~250 ms without spawning a second instance.
4. **Password-protected servers:** For `steam://connect/<ip>:<port>/<password>` links, uses Quake Zero's `STEAM_CB_GAME_SERVER_CHANGE_REQUESTED` callback (`Steam_CB_ServerChange`) once running (or `+set password ... +connect ...` in standalone `--direct` mode).
5. **Non-connect Steam links & desktop icon preserved:** Launching Steam with no arguments or clicking `steam://open/*`, `steam://store/*`, or non-connect `steam://rungameid/*` links executes `/usr/bin/steam` normally.

## Install

Requires Python 3.10+ (standard library only, zero external packages).

```bash
./install.sh
```

`install.sh`:
- Symlinks `quakezero-steam-connect` to `$HOME/.local/bin/quakezero-steam-connect`.
- Backs up `$HOME/.local/share/applications/steam.desktop` to `steam.desktop.pre-qz-connect.bak`.
- Updates only the `[Desktop Entry]` `Exec=` line in `steam.desktop` (preserving all `[Desktop Action ...]` entries).
- Registers `quakezero-connect.desktop` for `x-scheme-handler/quakelive` and `x-scheme-handler/quakezero` and refreshes `update-desktop-database`.

## Usage

```bash
# Inspect auto-discovered Quake Zero path, Steam shortcut GameID, and XDG handlers
quakezero-steam-connect status --json

# Test live UDP server classification against a Quake Live server
quakezero-steam-connect probe 192.223.24.156:27961 --json

# Dry-run a steam://connect URI without launching or touching quakezero-join.txt
quakezero-steam-connect --dry-run "steam://connect/192.223.24.156:27961"

# Revert steam.desktop from backup and remove quakelive:// / quakezero:// handler
quakezero-steam-connect uninstall
```

## Configuration (CLI Flags & Environment Variables)

| Flag | Environment Variable | Purpose |
| --- | --- | --- |
| `--qz-dir DIR` | `QUAKEZERO_DIR` | Override Quake Zero install directory (default: auto-discovered from Steam shortcut, `quakezero.desktop`, or `$HOME/Games/quakezero`) |
| `--steam-dir DIR` | `STEAM_DIR` | Override Steam root directory (default: `$HOME/.local/share/Steam` or `$HOME/.steam/steam`) |
| `--steam-bin PATH` | `STEAM_BIN` | Override Steam executable path (default: `steam` on `PATH` or `/usr/bin/steam`) |
| — | `QUAKEZERO_STEAM_FLAGS` | Space-separated flags forwarded to Steam (default: `-cef-disable-gpu -noverifyfiles`, plus `-silent` for connect/run URIs) |
| `--direct` | — | Launch Quake Zero binary directly instead of its Steam Non-Steam Shortcut |
| `--no-probe` | — | Skip the UDP Quake 3 / `A2S_INFO` probe on `steam://connect/` URIs |
| `--probe-timeout SEC` | — | UDP probe timeout in seconds (default: `0.35`) |
| `--fallback TARGET` | — | Routing fallback on UDP timeout: `quakezero` (default) or `steam` |

## Testing

```bash
python3 -m unittest discover -s tests -v
```

## License

GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE).
