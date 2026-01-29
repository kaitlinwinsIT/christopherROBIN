Purpose
- Deploy a Cowrie SSH honeypot in Docker and open a tmux cockpit (monitor flags, interactive agent, live JSON logs, htop).
- Safe defaults: auto‑blocking disabled unless you lower `BLOCK_THRESHOLD`.

What’s Here
- `ops/christopherROBIN` — main Bash deployer (Ubuntu/WSL).
- `Start-ChristopherRobin.ps1` — Windows launcher that calls WSL.
- `start-christopherROBIN.bat` — one‑click Windows shortcut.
- `docker-compose.yml` — reference; the runtime compose is written to `~/honeypot/cowrie/docker-compose.yml`.
- `netwatcher/` — traffic helper (now a git submodule).

Quick Start (Windows)
- Double‑click `start-christopherROBIN.bat`, or run `./Start-ChristopherRobin.ps1`.
- To target a specific WSL distro: `./Start-ChristopherRobin.ps1 -Distro Ubuntu`.

Quick Start (WSL/Linux)
- `sudo bash /mnt/c/Users/kaitw/OneDrive/Documents/christopherROBIN/ops/christopherROBIN`
- Example with overrides: `TZ=UTC COWRIE_HOST_PORT=2223 FLAG_THRESHOLD=3 BLOCK_THRESHOLD=10 sudo -E bash /path/to/ops/christopherROBIN`

Config Flags (PowerShell params -> env inside WSL)
- `-Port` -> `COWRIE_HOST_PORT` (host port, default 2222)
- `-TZ` -> `TZ` (default America/Vancouver)
- `-FlagThreshold` -> `FLAG_THRESHOLD` (default 5)
- `-BlockThreshold` -> `BLOCK_THRESHOLD` (default 9999 to keep blocking off)
- `-Delay` -> `DELAY` (default 0.5s between checks)
- `-Env @{ CLIENT_INFO_PERMISSION='GRANTED' }` -> permission status banner for client info monitor (default NOT_GRANTED)
- `-Env @{ KEY='value' }` -> extra env vars
- Example: `./Start-ChristopherRobin.ps1 -Port 2223 -TZ UTC -FlagThreshold 3`

Requirements
- Docker available in WSL (Docker Desktop with WSL integration recommended).
- `tmux`, `jq`, `python3`; the installer attempts to `apt-get` missing pieces.

Stop / Uninstall
- Stop Cowrie: `cd ~/honeypot/cowrie && docker compose down`
- Kill tmux session: inside tmux, `exit` each pane, or `tmux kill-session -t christopherROBIN`

Git Layout Notes
- This folder is now its own repo (branch `main`).
- `netwatcher/` is a submodule pointing to `/mnt/c/Users/kaitw/OneDrive/Documents/netwatcher-origin.git` (branch `main`). Use `git submodule update --init --recursive` after clone, and push changes from inside `netwatcher/`.
