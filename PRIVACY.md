# Privacy

sf-patch-day runs on your own computer, offline. It collects no data and sends nothing anywhere.

## What it does not do

- It makes no network connections. `scan` asks Windows to check a signature with revocation checks off and
  certificate downloads limited to the PC's cache, so that check stays offline too.
- It has no telemetry, analytics, crash reporting or update checks.
- It starts no other programs. It never loads or runs the DLLs or programs it checks: it only reads their bytes
  (headers, version data, export and import names, signature data, and the text it searches). A PyInstaller
  program's contents are decompressed in memory, never written to disk or run.
- It loads sf-pex-tools' Python files only for `drift`: `init` reads your mod's scripts with it, and `snapshot` and
  `check` use it when a mods file lists script functions or replaced scripts. It comes from the folder you name with
  `--pex-tools`, the `SF_PEX_TOOLS` environment variable, or a `sf-pex-tools` folder next to its own folder.

## What it reads

- the DLLs, programs, zips, folders, mods files and baselines you name on the command line, and a PDB file with the same name
  next to a DLL (in the same folder or the same zip folder), when there is one;
- for `scan --compare`, every file in both zips or folders, to compare them by SHA-256 (in memory; nothing is
  unpacked to disk);
- in a DLL, the debug record that holds its PDB path (only the file name is shown), and the file and DLL names
  written in its text (shown without their folders);
- the game folder: `Starfield.exe`'s and SFSE's version data, the folder names in the game folder, `Data` and
  `Data\SFSE` (to find the plugins folder in any spelling), the `Data\SFSE\Plugins` folder, the master plugins and
  archives your mods file names, and, for `fingerprint`, the masters of the plugin you name;
- for `drift`: your mod's plugin, scripts and archives (`init`), the masters' script archives, and, for the
  replaced-script check, every archive named after that master (`<Master> - <name>.ba2`);
- for `creations`: the game's Creations catalog (`ContentCatalog.txt`, in your local app data folder or, on Linux, in
  the Proton folder of each Steam library, unless you name another with `--catalog`) and the saved earlier copy of it;
- to find the game when you don't give `--game` or `--data`: Steam's location from the Windows registry
  (`SteamPath`, `InstallPath`), Steam's `libraryfolders.vdf`, and whether `<drive>:\XboxGames\Starfield\Content`
  exists on each drive.

## What it writes

- `drift init` writes the mods file you name; `drift snapshot` writes the baseline you name. Both refuse to write
  inside the game folder.
- `creations` writes a copy of the Creations catalog on its first run and with `--save`: to
  `%LOCALAPPDATA%\sf-patch-day\ContentCatalog-saved.txt` (on Linux, `$XDG_STATE_HOME/sf-patch-day`, by
  default `~/.local/state/sf-patch-day`), or to the file you name with `--saved`. It makes that folder when it isn't there.
- `--log <file>` writes a troubleshooting log to that file. It isn't checked against the game folder.

Nothing else.

## What the output contains

The report shows the paths of the files it read, and each plugin's name and author as its DLL states them. A log
also shows the game folder it found, which includes your Steam library path. Read a log before you post it.

## Downloading it

Downloading sf-patch-day from GitHub is covered by GitHub's own
[privacy statement](https://docs.github.com/site-policy/privacy-policies/github-general-privacy-statement). Its
author receives only the public download counts GitHub shows.

## Questions

Open an issue at https://github.com/taosecurity/sf-patch-day/issues.
