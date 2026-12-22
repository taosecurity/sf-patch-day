# sf-patch-day: instructions for AI assistants

Follow these steps in order. Every command here has been run on the release.

## 1. What it's for, and when to use it

Use sf-patch-day after a Starfield game update, or before installing an SFSE plugin download, to answer:

- `dlls`: which SFSE plugin DLLs load on this game version, and what each waits for (SFSE, Address Library, its
  author). It also says which framework each plugin was built with (CommonLibSF, plain SFSE or can't tell) and
  whether it shows signs of using Address Library. Each readable DLL also gets a "risk evidence" line (network,
  process launch, runtime DLL loading and code patching imports, with lines under it for the bundled library an import
  may come from and the file and DLL names in the DLL's text), "signature scans" is printed only with signs of
  a pattern scanner (else "says signature scans, but no pattern-scan signs found"), and a "can't tell" plugin gets
  a "framework hints" line.
- `drift`: for a mod author, whether an update changed the records, quest stages or script functions their mod
  relies on in a master plugin, or a master script their mod replaces with its own copy (exit 2 = rebuild).
- `creations`: which Creations were added, removed or updated (version, title, files, size, achievement-friendly)
  since a copy of the game's `ContentCatalog.txt` saved on an earlier run.
- `scan`: for any downloaded Windows program or DLL (not only SFSE plugins), what it is (native, .NET,
  PyInstaller, installer, packed), whether it has an embedded signature and whether Windows accepts it (checked
  offline), what it imports, and signs of going online (network imports, web addresses, IP addresses, network
  names in its text, .NET network names, and web addresses and network names in a PyInstaller app's own scripts
  and in the packages bundled with it, which can be libraries or the app's own code). Evidence, not a
  verdict; it never runs the file. `scan --compare <old> <new>` lists what changed between two releases.

Don't use it to edit plugins, turn mods on or off, or download anything. It does none of those.

## 2. Prerequisites

- Python 3.11 or newer (`python --version`). No other packages.
- Optional, for drift only (init reading the mod's scripts, and the function and replaced-script checks of snapshot
  and check):
  sf-pex-tools 0.5.1 from https://github.com/taosecurity/sf-pex-tools/releases.

## 3. Install

1. Download `sf-patch-day-<version>.zip` and its `.sha256` from https://github.com/taosecurity/sf-patch-day/releases.
   The direct links have a `v` before the version in the tag:
   `https://github.com/taosecurity/sf-patch-day/releases/download/v0.9.1/sf-patch-day-0.9.1.zip` (add `.sha256`
   for the checksum file).
2. Check the hash, in the folder that holds the zip: `certutil -hashfile sf-patch-day-0.9.1.zip SHA256` (Windows)
   or `sha256sum sf-patch-day-0.9.1.zip` (Linux). It must match the `.sha256` file.
3. Unzip it. The zip holds one folder, `sf-patch-day-0.9.1\`, with `sf-patch-day.py`, `sf-patch-day.cmd` and
   `sf_patch_day\` inside. "The unzipped folder" below means that folder.
4. Optional: unzip sf-pex-tools 0.5.1 into a folder named `sf-pex-tools` next to the `sf-patch-day` folder.

## 4. Prove the install works

From the unzipped folder:

```
python -I tests/test_sf_patch_day.py
python -I tests/test_shared_cases.py
python -I tests/test_scan.py
```

It must end with `OK` (some tests say `skipped` when sf-pex-tools isn't installed; that's fine). Then
`python -I sf-patch-day.py --version` prints `sf-patch-day 0.9.1`.

## 5. Common tasks

Run commands from the unzipped folder. On Windows, `sf-patch-day.cmd` can replace `python -I sf-patch-day.py`.
Options go after the command name. Without `--game`, `dlls` finds the game itself: the Steam folders (from the
registry, `%ProgramFiles(x86)%\Steam` and every Steam library), then Game Pass (`<drive>:\XboxGames\Starfield\Content`
on every drive); on Linux, the usual Steam folders under the home folder.

| Task | Command |
|---|---|
| Check installed SFSE plugins | `python -I sf-patch-day.py dlls` |
| Check a download before installing it | `python -I sf-patch-day.py dlls "<path to the .zip>"` |
| Check one DLL (verdict and framework) | `python -I sf-patch-day.py dlls "<path to the .dll>"` |
| Judge against a version not installed yet | `python -I sf-patch-day.py dlls --game-version 1.16.250` |
| Name the game folder | `python -I sf-patch-day.py dlls --game "<folder holding Starfield.exe>"` |
| What is this program, is it signed, does it go online | `python -I sf-patch-day.py scan "<path to the .exe, .dll, .zip or folder>"` |
| The same, as JSON | `python -I sf-patch-day.py scan --json "<path>"` |
| What changed between two releases | `python -I sf-patch-day.py scan --compare "<old zip or folder>" "<new>"` (add `--json`) |
| Check a Mod Organizer 2 mods folder | `python -I sf-patch-day.py dlls "%LOCALAPPDATA%\ModOrganizer\Starfield\mods"` |
| Machine-readable report | add `--json` (dlls, drift check, creations) |
| Start a mods file from a mod's plugin | `python -I sf-patch-day.py drift init "<MyMod.esm>" -o mods.json` |
| The same, naming the sf-pex-tools folder | `python -I sf-patch-day.py drift init "<MyMod.esm>" -o mods.json --pex-tools "<sf-pex-tools folder>"` |
| Take a baseline | `python -I sf-patch-day.py drift snapshot --mods mods.json -o baseline.json` |
| Check after an update | `python -I sf-patch-day.py drift check --mods mods.json --baseline baseline.json` |
| Masters in a mod manager folder | add `--plugin-dir "<folder>"` (drift, fingerprint; repeatable) |
| Probe FormIDs for in-game checks | `python -I sf-patch-day.py fingerprint "<Plugin.esm>"` |
| What changed in the Creations since the saved copy | `python -I sf-patch-day.py creations` (the first run only saves a copy) |
| Accept the changes as the new saved copy | `python -I sf-patch-day.py creations --save` |
| Name the catalog or the saved copy | add `--catalog "<ContentCatalog.txt>"` or `--saved "<file>"` (creations) |

The mods file format is in README.md ("The mods file") and `examples/mods.schema.json`. `drift init` lists the
master records the plugin overrides. With sf-pex-tools (found through `--pex-tools`, `SF_PEX_TOOLS` or a
`sf-pex-tools` folder next to sf-patch-day's folder) it also reads the mod's compiled scripts: those the plugin
names (attached, fragment and alias scripts), the `.pex` files under `Scripts\` next to the plugin, and those in
`<Mod> - <name>.ba2` archives next to it (the PC archive only, when `_xbox` or `_ps5` copies sit beside it). Run
it on the plugin in the mod's own folder: in the shared Data folder only loose scripts in the mod's own namespace,
or, without a namespace, named by its plugin or used by its own scripts (a helper it calls, a parent it extends),
count as the mod's; a helper whose functions are all native (an SFSE plugin's script) doesn't. It adds the master script functions they call (`ba2` and
`functions`), the master quests they set stages on (`records` with `stages`) and the master scripts the mod ships
its own copy of (`replaces`); README.md "What init finds in your scripts" lists what it can't see. Without
sf-pex-tools, init prints `note: scripts not read: ...` and the author adds those by hand. In the shared Data
folder init doesn't list loose copies of master scripts under `replaces` (a `note:` line names them). A mods file
written before 0.8.0 has no `replaces`, so `check` is silent about replaced scripts: run `init` again into a new
file, or add the list by hand. `check` then prints `SKIP` (exit 1) for scripts the baseline doesn't hold: they
weren't compared, and an update since that baseline may have changed them. Have the author compare the master's
copies with their own before `snapshot --force`, and take the new baseline only after any rebuild `check` asks
for. `check` also prints `SKIP` (exit 1) for each function the baseline doesn't hold, such as one added to the
mods file after the snapshot, and names it. Have the author compare those with the calls in their scripts before
`snapshot --force`, in the same way. The same goes for each record the baseline doesn't hold, once the master has
changed since the snapshot (also for a record the snapshot didn't find): have the author compare it with what the mod relies on. A `SKIP` line that says a name isn't
there now and isn't in the baseline means a wrong name or something an update removed: have the author check which. A `WARN` line naming a key in the mods file means a
misspelled or unknown key: nothing under it is checked, so have the author correct it (`snapshot` and `check` both
print it). A `CHANGED` line that names another sf-pex-tools version may only mean the script was compiled again:
have the author run `check` with the snapshot's version before they rebuild. A `note:` line saying init couldn't read an archive means that archive's scripts aren't in the mods file: have
the author fix it and run init again. A `note:` line saying a
call passes a different number of arguments than the installed master takes, or calls a function no master defines
now, means the mod was built against another game version. A `--pex-tools` folder that doesn't hold sf-pex-tools
stops init with exit 3 before anything is written. When init finds nothing it can watch by name (no overridden
master records with Editor IDs, or none whose master the plugin lists, and nothing from the scripts; the second
case prints its own note: the plugin may be damaged or unusual), init still exits 0 but writes an empty
`"masters"` and says "has nothing to watch yet"; `drift snapshot` refuses that file (exit 3) until at least one entry
is added.

## 6. Inputs, outputs, exit codes and the log

- Inputs: DLLs, zips and folders (dlls); a mods file, a baseline, the game's Data folder and optional
  `--plugin-dir` folders (drift); the game's `ContentCatalog.txt` (default `%LOCALAPPDATA%\Starfield`, for Steam
  and Game Pass) and a saved copy (default `%LOCALAPPDATA%\sf-patch-day\ContentCatalog-saved.txt`; Linux
  `$XDG_STATE_HOME/sf-patch-day`) (creations); programs, DLLs, zips and folders (scan: a file given by name is read whatever its extension; in folders (subfolders and the zips in them
  included) and in zips, only `.exe` and `.dll` files).
- Outputs: a report on stdout. The text reports of `dlls`, `drift check` and `creations`, and every failed run, end with a
  `RESULT:` line. With `--json` a finished run prints only its JSON report (`dlls --json` can do so with exit 3,
  naming unreadable files under `problems`); a run that stops before its report prints plain text (WARNING lines,
  then `RESULT: CANNOT CHECK`) on stdout, and a command-line mistake prints `RESULT: CANNOT CHECK` on stderr. Judge
  a run by its exit code; try to parse stdout as JSON, and fall back to the text when that fails. In the `dlls`
  JSON, each SFSE plugin has `framework` (`"CommonLibSF"`, `"plain SFSE"` or `"can't tell"`), `framework_why`,
  `framework_evidence`, `uses_address_library` and `address_library_evidence`, and the report has `frameworks`
  (the three counts); README.md "Which framework a plugin uses" explains them. The framework never changes the
  exit code. Also in the `dlls` JSON: `skipped_dlls` (DLLs below the installed plugins folder, which SFSE doesn't
  load), per DLL `imports`, `risk` and `whose_code` (`libraries`, `write_imports`, `hash_imports`, `file_names`, `dll_names`); per SFSE plugin `signature_scan_evidence`
  (`null` unless its version data says signature scans) and, for "can't tell" only, `framework_hints`; in the report
  `risk_counts` and `risk_dlls_read`. Risk evidence, the scan wording and the hints never change a verdict or exit
  code. An import shows what a DLL can call, not what it does, and "no pattern-scan signs" means no text signs were
  found, not proof: a scanner that keeps its patterns as byte arrays leaves none. `drift init` writes the mods file you
  name; `drift snapshot` writes the baseline you name. Both refuse to overwrite without `--force` and refuse to
  write inside the game folder. `creations` writes only its saved copy: on the first run, and with `--save` (a
  temporary file, then a replace); it refuses a saved copy in the game folder or the catalog's folder. Its JSON has
  `counts`, `added`, `removed`, `updated` (each with `changes`), `result` and `exit`; `Timestamp` is never
  compared, because the game rewrites it when a save loads. `--log` writes the log file you name, and isn't checked against
  the game folder: name a file outside it. Nothing else is written. Never rerun `snapshot --force` in place of `check` after
  an update: that replaces the baseline the check needs.
- Exit codes: dlls 0 all work, 1 some need Address Library / may fail / need newer SFSE / SFSE missing, 2 SFSE
  refuses some (locked, blocked by name, or damaged version data), or a Game Pass install with an SFSE plugin checked (Game Pass with none checked gives 0), 3 can't read or
  bad command. drift check 0 no change, 1 changed but unused, a name to check, a check skipped (a record, function or replaced script the baseline doesn't hold, for one) or a WARN (copies of a file, or a mods file key that isn't known),
  2 rebuild, 3 can't read or bad command. creations 0 no changes or a first copy saved, 1 changes, 3 can't check
  (catalog missing or broken, saved copy broken, or a refused `--saved`). init, snapshot and fingerprint: 0 done, 3
  problem. scan 0 every file read, 3 a file or path couldn't be read, or no `.exe` or `.dll` was found in
  what was given (its findings never change the exit code). A program read only in part (a damaged import table, a
  PyInstaller file that can't be read, or more bundled data than the limit) counts as read, so exit 0 doesn't mean
  that all of it was read: see `how_sure`, and `unreadable`, `unreadable_count` and `cut` under `pyinstaller` (`unreadable` stops at 50 names). The scan JSON has `files` (each with `file`, `size`, `sha256`, `what`, `built_with`, `signature`, `imports`, `risk`, `exports`,
  `text`, `pyinstaller`, `network_signs`, `how_sure`, or `error`), `problems`, `summary` and `exit`. The
  `scan --compare` JSON has `old`, `new`, `top_folders_ignored`, `added`, `removed`, `changed` (each with `program`, which is null for a file that isn't an `.exe` or `.dll`, a zip included:
  `link_time` (seconds since 1970, null when the file holds no date), `signature`, `imports`, `findings`,
  `harmless_addresses` (the numbers `added` and `removed`),
  `how_sure`, `problems`), `unchanged`, `summary`, `problems` and
  `exit` (0 all read, 3 otherwise; differences don't change it, and neither does a program read only in part, whose
  own `problems` say what is missing).
- Log: `--verbose` writes it to stderr; `--log <file>` writes it to a file. Off unless asked.

## 7. Limits

- Read-only on the game folder. Never uploads anything; no network use at all (scan's Windows signature check
  runs offline).
- scan is evidence, not a verdict: a packed program or one that loads code at run time can hide more than its
  imports and text show. It doesn't decompile PyInstaller scripts or open the DLLs and programs bundled with
  them, installers or .NET single-file bundles, and it checks only embedded signatures (Windows' own catalog-signed files show as not signed).
  Report its findings as they are; never call a program safe or harmful from them alone.
- creations compares two copies of the catalog only, so it needs a copy saved before the update; it doesn't read
  the Creations' own files.
- Applies SFSE's loading rule only. A plugin that passes can still misbehave in game; "MAY FAIL" needs a test.
- Doesn't judge DLLs without SFSE version data (ASI plugins, proxy DLLs).
- Risk evidence is imports only (what a DLL can call), and "no pattern-scan signs" is not proof of fixed addresses.
- The framework comes from text left in the DLL (and a same-name PDB beside it). A stripped or packed DLL, or a
  plain-SFSE plugin with no SFSE source paths compiled in, gives "can't tell": report that as it is, never guess.
- SFSE doesn't support the Game Pass version of Starfield; dlls says so on Game Pass installs. There, give
  `--game-version`: the Game Pass program file can't be read for its version.
- `--log`, `-o` and `creations --saved` take only a name ending in `.txt`, `.log`, `.json`, `.md` or `.csv`, or with no
  ending. They refuse any other, folders, colon names (on Windows) and input files. A long-path
  prefix (`\\?\`) can slip past the game-folder write check. On Linux, folders that differ only in case
  are not both named (the first in name order is used).
- drift's replaced-script check compares the master's archive copies only, and says that one changed, not whether
  the mod's copy still works.
- drift sees only what the mods file lists. init reads the mod's scripts only with sf-pex-tools, and can't see
  quests or stage numbers worked out while the game runs, or calls made through another object's functions. A
  mod's changed copy of a master script counts as the mod's own; the mod is never listed as its own master.
