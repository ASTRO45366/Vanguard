# Vanguard

Vanguard helps organizers run **My Hero Ultra Rumble** tournaments with cosmetic mods. Players run a Windows scanner and the host follows their status on a live dashboard. This is a community project independent of Bandai Namco and Endeavor HQ.

[Download for Windows](https://mhurvanguard.online/download) · [Host a lobby](https://mhurvanguard.online/#host) · [Release notes and checksums](https://github.com/ASTRO45366/Vanguard/releases) · [Contribute](CONTRIBUTING.md)

## What's new in 2.0.1

The scanner follows the character mesh's primary physics link. This helps distinguish separate cloth simulation from changes to the character's collision geometry. It also checks a shared collision asset against each affected character and flags unresolved costume links for review. A change in summed collision volume alone cannot establish a gameplay advantage.

A host should investigate a **Review** result before deciding what to do. A clean report covers the checks that ran and cannot guarantee fair play.

## Verify the Windows download

The current website download can change as new versions ship. For **2.0.1**, the unsigned Windows executable is `MHUR_Scanner.exe` (17,237,504 bytes). In PowerShell, open the download folder and run

```powershell
Get-FileHash .\MHUR_Scanner.exe -Algorithm SHA256
```

Compare the result with the checksum for the version you downloaded. The SHA-256 for 2.0.1 is

```text
a839bb3b7e828ad35d71ceefc7b7fc7636e2f2ee2e84cf5306560f24612119de
```

If the hash differs or Windows reports a security concern, stop and verify the source before running the file. A matching checksum confirms the file matches this release. It does not establish that the program is safe.

## Run a tournament

1. The host opens [Vanguard](https://mhurvanguard.online/#host), creates a lobby and shares the six-character join code. Keep the dashboard link private. Anyone with that link can manage the lobby.
2. Players launch the official scanner, enter their tag and code, and choose **Start Live Guard**. Keep it running for the match.
3. The host opens a player's name to review their file list, warnings and connection history. The default lobby limit is 24 connected players. Disconnected players remain visible for review.
4. Keep the dashboard open. By default a lobby expires after five minutes without a host check-in or twenty minutes without player activity in an empty lobby. Additional lifetime and abuse limits apply.

## What the scanner checks and shares

- **Scan my mods** checks packages in the game folder. The scanner can inspect internal paths and supported Unreal assets, including collision geometry and character links.
- **Live Guard** monitors the mod folder, processes, loaded modules and drivers, and window titles. It can temporarily lock mod files during a match. It sends the lobby code, player tag, device identifier, scanner version, status, warnings, mod report and file fingerprints to the tournament service. The host can see filenames, results and part of the game folder path, which may contain a Windows username. The service processes network addresses for connection and abuse limits.
- **Deep PC scan** is optional. It can examine files and archives, deleted file records, Windows activity records, drivers and restore points. Full coverage requires administrator access. Its report stays on the PC unless you share it yourself.

## For developers

The public tree contains the Windows client, Flask server, dashboard, asset readers, example rules, build and deployment tools, and tests. The official build uses a separate production rules file and release credentials. **The public checkout alone cannot reproduce the official EXE or provide tournament verification.**

Use Python 3.12 or later. From a clean checkout in a virtual environment, run

```sh
python -m pip install -r requirements.txt
python -m unittest discover -s tests
```

On Windows, preview the client with example rules using

```powershell
python -m pip install -r requirements-client.txt
python MHUR_Scanner.py
```

The example rules support local development. Use the test suite for simulated lobbies. The client defaults to the public service. Point both API URLs at your own test server before trying Live Guard with development settings.

For a local server, set a private random `VANGUARD_BUILD_SECRET` of at least 32 bytes in the environment. Keep `CF_TOKEN` unset for local testing. On Windows, run `python server.py` and open `http://127.0.0.1:5000`. Linux hosting examples are in [deploy/](deploy/).

The Windows packager requires a complete rules module and a release secret. It stops if only example rules are present. Maintainers can run `python build_client.py` in a private build environment. Keep operational settings, player reports and production rules out of pull requests.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the development workflow and [SECURITY.md](SECURITY.md) for private reporting.
