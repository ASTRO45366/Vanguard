# Vanguard

A free anti-cheat for **My Hero Ultra Rumble** tournaments. Skins and cosmetic mods are fine; cheats get caught.

Vanguard is a community project. It is not made by, or affiliated with, Bandai Namco or Endeavor HQ.

## Download

Get `MHUR_Scanner.exe` from the [Releases](../../releases) page or from [mhurvanguard.online](https://mhurvanguard.online).
Each release lists the file's SHA-256, so you can check you have the real file:

```
certutil -hashfile MHUR_Scanner.exe SHA256
```

If Windows shows a blue warning, click **More info → Run anyway**. It appears because the app is new and not yet known to Microsoft.

## How it works

**Host:** open the website → **Host a lobby** → share the 6-character code → watch every player's status live.

**Player:** open Vanguard → enter your name and the lobby code → press **Start Live Guard**.

While Live Guard runs, Vanguard checks the mods in your game folder and the programs running next to the game, and reports a status to the host every few seconds. Reports are signed, so a recorded "clean" message can't be replayed or forged.

To keep lobbies available for real tournaments, the server limits how many lobbies one internet connection can create, how many players one connection can bring into a lobby, and how often a connection can try to join. A lobby closes after 10 hours, or earlier when only one internet connection has players in it for a while. The host dashboard warns before either happens.

Two checks also work without a lobby:

- **Scan my mods** checks every mod in your game folder. Besides the file list, it reads the assets inside skins: a skin that carries bigger hit bodies, borrows another character's hit bodies or re-links skills is reported even though it looks cosmetic.
- **Deep PC scan** looks for cheat files across your PC: deleted ones, ones renamed to hide what they are, ones inside .zip files, loaders in the game folder, older copies in Windows restore points, and records Windows keeps of cheat tools that ran. Run Vanguard as administrator for the full scan.

## What is in this repository

Everything except the detection rules.

The rules (what Vanguard looks for, and what it deliberately skips) live in a private file, `vanguard_rules.py`. Publishing it would tell cheaters exactly what to avoid. This repository has `vanguard_rules_example.py` instead: the same settings with harmless placeholder values, so the code runs and the tests pass.

Official releases are built from this code plus the private rules file. A build made from this repository alone detects nothing real, and the host's dashboard shows its players as **Unverified (developer build)**.

## What Vanguard reads and sends

- It reads: the files in your game's mod folder, the list of running programs and loaded drivers, and window titles. A Deep PC scan also reads file names on your drives, the files in your download folders and the game folder, Windows' records of programs that ran and files that were opened, installed drivers, and Windows restore points. It only reports what matches its rules, and **Deep PC scan results stay on your PC**.
- It sends to the tournament server: your player name, the lobby code, the scan result and any warnings, a fingerprint of your mod list and game files, and a fingerprint of the scanner itself.
- It does not send your files, passwords or account details, and it does not change anything on your PC.

## Building from source

Requires Windows and Python 3.12+.

```
python -m pip install -r requirements-client.txt
python build_client.py
```

`build_client.py` needs `vanguard_rules.py` and a `VANGUARD_BUILD_SECRET` in `.env` (see `.env.example`). Without the private rules it stops, because a build with placeholder rules would detect nothing. `python build_client.py --new-secret` makes a new release secret first. The secret is never stored in the exe as plain text, and each official release can use a new one: the server accepts the previous release for a few days, then only the new one.

To run the scanner from source with the placeholder rules: `python MHUR_Scanner.py`.

## Running the server

```
python -m pip install -r requirements.txt
python server.py
```

Settings come from environment variables (see `.env.example` and `deploy/vanguard.env.example`). `deploy/` has the setup for a small Linux VM behind a Cloudflare Tunnel.

## Tests

```
python -m unittest discover -s tests
```

Tests that check the real rules are kept private along with the rules.

## Problems and false positives

If Vanguard flags a mod or program that isn't a cheat, DM `astro_realll_94563` on Discord with the file name, so the rules can be fixed.

To report a way around Vanguard, see [SECURITY.md](SECURITY.md). Please don't post bypasses publicly.

## Disclaimer

Vanguard is **not believed to be a virus**, but there are always risks involved with running any `.exe` file, so use it at your own risk.
