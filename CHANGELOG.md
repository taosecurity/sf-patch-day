# Changelog

## 0.9.1 (unreleased)

### Changed

- `--log`, `-o` and `creations --saved` now take only a name that ends in `.txt`, `.log`, `.json`, `.md` or `.csv`, or that has no ending. Any other ending is refused (exit 3) and the file is left alone. 0.9.0 refused a list of plugin, archive, script and program endings and took the rest, so it replaced a game save (`.sfs`) or a backup (`.bak`) without complaint. If a script of yours writes to another ending, give it one of these. A name that ends in a version, such as `baseline-1.16.244`, has the ending `.244`: call it `baseline-1.16.244.json`. If you keep a saved copy for `creations --saved` under another ending, such as `catalog.bak`, rename it to end in `.txt`.
- The docs and the "not found" message name sf-pex-tools 0.5.1. Version 0.1.0 and newer still work.

### Example

Made-up files. The mods file called `TM_Glob` a `MISC` record when the snapshot was taken, so the baseline doesn't hold it. The update then removed it:

    > .\sf-patch-day.cmd drift check --mods mods.json --baseline baseline.json --data Data
    NOTE   ExampleCreation.esm: UPDATED (was 370 bytes, 2026-12-22T15:03; now 322 bytes, 2026-12-22T15:03); highest own FormID 000802 -> 000801
    SKIP     ExampleCreation.esm: TM_Glob not found now, and not in the baseline (added to the mods file after the snapshot, or not found then). Check each Editor ID and type; if they're right, an update removed the record
    RESULT: no rebuild found, but some checks were skipped (see SKIP above; exit 1)

    > .\sf-patch-day.cmd drift snapshot --mods mods.json -o report.bak --force --data Data
    RESULT: CANNOT CHECK: -o/--out report.bak doesn't end in .txt, .log, .json, .md or .csv (its ending is ".bak"; a name with no ending is fine too). Fix: give -o/--out a new file name in your own folder (for example report.txt); nothing was written.

### Fixes

- `drift check` said only "not found now or in the baseline (check the Editor ID)" about a listed record that the snapshot hadn't found and that the master didn't have now, so it could end in "no rebuild needed". It is a `SKIP` now, which says that an update may have removed the record. 0.9.0 has this bug.
- `drift check` didn't notice that an update had marked a listed record as deleted when the record's data was still in the file, so it could end in "no rebuild needed". It says `GONE` now, and `snapshot` counts such a record as not found. 0.9.0 has this bug. A baseline that 0.9.0 took after such an update still holds the record as found, and `check` compares records only once the master has changed again. So when `check` says that nothing changed, run `snapshot --force` once with 0.9.1: it names each listed record that it doesn't find.
- `creations --log` could replace the game's own `ContentCatalog.txt` when `--catalog` wasn't given. It refuses that file now. 0.9.0 has this bug.
- The mods file schema (`examples/mods.schema.json`) allowed unknown keys in a master or a record entry, which the tool warns about. It refuses them now. 0.9.0 has this.
- The refusal of a key written twice in the mods file didn't say which master it was in. 0.9.0 has this.
- `dlls` didn't list the DLL names in a plugin's text when `GetProcAddress` was its only loading import. It does now, and says that the plugin can find functions by name, not that it can load DLLs. 0.9.0 has this bug.
- `scan` said "network signs: none found" for a program of which it read only a part: a packed one, an installer, a self-extracting archive, or a PyInstaller program or import table that it couldn't read in full. It now says "none found in what could be read". 0.9.0 has this bug.
- `scan` said "network signs: none found" for a PyInstaller program that has DLLs and programs bundled in it, which `scan` lists but doesn't open, so a bundled helper program that uses the network went without a word. The line now says "none found in what could be read", and `how sure` says that they weren't opened. 0.9.0 has this bug.
- `scan` said "web addresses only (...; nothing else points to network use)" for such a program, and for a .NET launcher or single-file app. It now says "web addresses only in what could be read". 0.9.0 has this bug.
- `scan` said "network signs: none found" for a .NET app launcher, whose code is in the `.dll` beside it. It now says "none found in the launcher; the program's .NET code is in the .dll beside it", and `how sure` says to scan that file too. 0.9.0 has this bug.
- `scan` left out the modules of a PyInstaller program built from Python 2 without a word, and could say that it found no network signs. It now counts the modules that it couldn't read. 0.9.0 has this bug.
- `scan` didn't search an app's own script whose name starts with `pyi_`, because it took it for PyInstaller's. 0.9.0 has this bug.
- `scan` told some modules that Python added or removed (`compression` and `_compression` in 3.14) by the version of Python that ran `scan`, not the program's, so the same program could list other packages. 0.9.0 has this bug.
- `scan --compare` showed a `how sure` note that was true of one release only without saying which. It now starts with `old:` or `new:`. 0.9.0 has this.
- `scan --compare` didn't compare names inside a release's top folder when that release spelled the folder in two letter cases (`MyMod/` and `mymod/`), so its files were listed as added and removed. 0.9.0 has this bug.
- `scan --compare` listed a packed program as changed in how it was made when only the measured figure differed. 0.9.0 has this bug.

## 0.9.0 (2026-12-22)

### What's new

- `drift snapshot` and `drift check` name each key in the mods file that they don't know, at the top level or in a master or record entry, in a `WARN` line. `check` then ends with exit 1, or 2 when something needs a rebuild.
- `dlls` says that a plugin's seven `bcrypt.dll` imports may come from CommonLibSF, where they work out a SHA-512 hash and don't use the network. New JSON key `whose_code.hash_imports`.
- `scan --compare` says how many usually harmless addresses were added or removed. New JSON key `harmless_addresses`.
- `scan` is much faster on a large program: 12 seconds instead of 61 for a 51 MB one, with both versions run at the same time on one PC.
- A baseline now records which sf-pex-tools version took it. New JSON key `unreadable_count` under `pyinstaller`.
- `PRIVACY.md` names the Creations catalog that `creations` reads and the copy of it that it saves.
- The docs and the "not found" message name sf-pex-tools 0.4.0. Version 0.1.0 and newer still work.

### Changed

- `dlls` says LOCKED for a plugin that SFSE refuses on this game version, also when its Address Library file is missing. 0.7.0, 0.8.0 and 0.8.1 said NEEDS ADDRESS LIBRARY for it, although SFSE refuses it with or without that file. Such a plugin now gives exit 2 instead of 1. A plugin that only waits for the file still says NEEDS ADDRESS LIBRARY, and the RESULT line counts both.

### Example

Made-up files. The mods file says `record` for `records`, the snapshot was taken with sf-pex-tools 0.2.0, and the check ran with 0.4.0:

    > .\sf-patch-day.cmd drift check --mods mods.json --baseline baseline.json --data Data
    WARN   mods file: "ExampleCreation.esm" has the key "record", which sf-patch-day doesn't know, so nothing under it is checked. Known keys: used_by, ba2, records, functions, replaces
    OK     ExampleCreation.esm: unchanged since 2026-12-22 (MyMod.esm)
    ACTION   scripts/EC/DoorScript.pex: CHANGED in ExampleCreation - Main.ba2, and MyMod.esm replaces it: compare the new source with your copy and rebuild. Or it was only compiled again: the snapshot was taken with sf-pex-tools 0.2.0 and this check used 0.4.0, which can list the same code differently. To tell, run this check again with sf-pex-tools 0.2.0 (--pex-tools <its folder>)
    RESULT: ACTION NEEDED: rebuild the mods named above (exit 2)

### Fixes

- `--log` and `-o` could replace a program: with a name such as `tool.exe\.` or `tool.exe\x\..`, which Windows reads as `tool.exe`, or with a program or script name ending in `.asi`, `.bat`, `.cmd`, `.com`, `.hta`, `.js`, `.msi`, `.ps1`, `.psm1`, `.py`, `.pyw`, `.scr`, `.sh`, `.sys`, `.vbs` or `.wsf`. `creations --saved` checks the same list. All are refused now, and so is a `--log` name that only differs from the `-o` file by a dot or space at the end. 0.7.0, 0.8.0 and 0.8.1 have this bug.
- `scan` and `scan --compare` said nothing when one of the app's modules in a PyInstaller program lies past the end of the module archive, or when the data of a compressed module or entry script is cut short. They also read an entry script that runs past the end of the archive into data that follows it, such as a signature, as if it were whole. They name all of these now, say why most of them couldn't be read, and say how many there are. Python's own modules, bundled DLLs and data files are still only listed, not opened or checked. 0.7.0, 0.8.0 and 0.8.1 have this bug.
- `drift check` reported a replaced script as CHANGED when it was only compiled again and the baseline was taken with another sf-pex-tools version. It still says `ACTION`, and now says that this may be the reason. If your baseline was taken before 0.9.0, it doesn't name the version: run `check` again with the sf-pex-tools version you used for the snapshot, or compare the script by hand. 0.8.0 and 0.8.1 have this bug.
- `drift check` passed over a misspelled or misplaced key in the mods file, so what was under it was never checked. 0.7.0, 0.8.0 and 0.8.1 have this bug: run `check` with 0.9.0 and read its `WARN` lines.
- `drift snapshot` and `drift check` read only the last of two equal keys in the mods file, such as two `records` lists for one master, and didn't say so. What was under the first one was never checked. They refuse such a file now (exit 3) and name the key. 0.7.0, 0.8.0 and 0.8.1 have this bug.
- `dlls` said a plugin "can load DLLs" when the only such import was `GetProcAddress`. 0.8.0 and 0.8.1 have this bug.
- `drift init` didn't name replaced scripts in its messages on what to add to the mods file. Neither did the message that `snapshot` and `check` print for a mods file with an empty `masters`. 0.8.0 and 0.8.1 have this bug.
- The `how sure` line of `scan` said that only the scripts and the module names of a PyInstaller program were read. The modules in the module archive that aren't Python's or PyInstaller's own were searched for web addresses too, and the line says so now. It also says when some of them couldn't be read. 0.6.0, 0.7.0, 0.8.0 and 0.8.1 have this.
- `scan` said "network signs: none found" for a PyInstaller program whose only web addresses were in its bundled packages, which is where the app's own code often is. It also left out the network names (such as `urlopen`) in those packages without saying so. Both count as network signs now, and the report names the packages. They can be libraries, so read those lines before you judge the app. 0.6.0, 0.7.0, 0.8.0 and 0.8.1 have this bug.
- `scan` counted a license, schema or certificate address in the scripts of a PyInstaller program as a network sign. It now counts such addresses, in the scripts and in the bundled packages, with the "usually harmless" ones, as it does in the rest of the file. In the JSON they are under `text`, `harmless_urls`, and no longer under `pyinstaller`, `code_signs`. 0.6.0, 0.7.0, 0.8.0 and 0.8.1 have this bug.
- `scan` took the plain words "requests", "socket" and "websocket" in the text of a PyInstaller program's own scripts ("this function requests a copy") for network names, and gave a network sign for them. They count now only where code would use them, such as `import requests` or `requests.get`. 0.6.0, 0.7.0, 0.8.0 and 0.8.1 have this bug.
- `scan` took an app's own module in a PyInstaller program for Python's when it has the name of a module that Python removed, such as `parser` (removed in 3.10) or `chunk` (removed in 3.13), and didn't search it. It now goes by the Python version of the program. 0.6.0, 0.7.0, 0.8.0 and 0.8.1 have this bug.
- `scan --compare` said "findings: the same" when usually harmless addresses had changed, without saying so. 0.8.0 and 0.8.1 have this.
- `scan` could miss a host name or address in a Windows string table, or show a host name, IP address or web address with an extra character. 0.8.1 has this bug. 0.6.0, 0.7.0 and 0.8.0 show the extra character on web addresses too.

## 0.8.1 (2026-12-22)

### Fixes

- `drift check` didn't compare a function that you added to the mods file after the snapshot, didn't say so, and could end in `RESULT: no change (exit 0)`. It now prints `SKIP` (exit 1) and names each function that the baseline doesn't hold. 0.7.0 and 0.8.0 have this bug. If you used one of them, run `drift check` again with 0.8.1. Compare each function it names with the call in your own script, by hand, and rebuild if they differ. Only then take a new baseline with `snapshot --force`. If you already took a new baseline after an update, `check` can't name these functions, so compare by hand every function you added to the mods file.
- `drift check` said "no rebuild needed" about a record that you added to the mods file after the snapshot, although it didn't compare that record and the update may have changed it. It now prints `SKIP` and names each such record, also for a master that the baseline doesn't hold, and for a record that the snapshot didn't find (a wrong type in the mods file, for example). The exit code was 1 and stays 1. 0.7.0 and 0.8.0 have this bug.
- `drift check` also said "no rebuild needed" when an update removed a record or function that the baseline doesn't hold. It now prints `SKIP`, names it, and says to check the name or look for its removal. A record or function that the snapshot looked for and didn't find, and that still isn't there, is a `NOTE`. For a function, that needs a baseline taken with 0.8.1. 0.7.0 and 0.8.0 have this bug.
- `scan` didn't find bare host names and IP addresses stored as UTF-16 text, so `scan --compare` could report the same findings for a program whose server had changed. Both find them now. UTF-16 address-like text right after a name that ends in "Version" (the entries of a program's version resource) is left out. 0.7.0 and 0.8.0 have this bug.
- `--log`, `-o` and `creations --saved` didn't refuse the name of an `.exe` file, although the README said they refuse program files. With `--log`, the program was replaced by the log. All three refuse an `.exe` name now. 0.7.0 and 0.8.0 have this bug.

### Example

Made-up files. `GiveReward` was added to the mods file after the snapshot:

    > .\sf-patch-day.cmd drift check --mods mods.json --baseline baseline.json --data Data
    OK     ExampleCreation.esm: unchanged since 2026-12-22 (MyMod.esm)
    SKIP     scripts/EC/QuestScript.pex: GiveReward() not compared: not in the baseline (added to the mods file after the snapshot, or not found then). An update since the snapshot may have changed the arguments: compare each function with the calls in your scripts by hand before you run snapshot --force
    RESULT: no rebuild found, but some checks were skipped (see SKIP above; exit 1)

## 0.8.0 (2026-12-22)

### What's new

- `drift` watches the master scripts your mod replaces with its own copy. `init` lists them under a new `replaces` part of the mods file, `snapshot` keeps hashes of the master's own copy, and `check` reports when an update changed its code, added it or removed it (exit 2). A script that was only compiled again counts as unchanged, with two limits that the README names under "Scripts your mod replaces". These checks need sf-pex-tools.
- If your mods file is from an earlier version, run `init` again into a new file, or add `replaces` by hand. `check` prints `SKIP` for these scripts until you take a new baseline. Compare the master's copies with yours by hand first: an update since the old baseline may have changed them.

### Example

Made-up files:

    > .\sf-patch-day.cmd drift check --mods mods.json --baseline baseline.json --data Data
    OK     ExampleCreation.esm: unchanged since 2026-12-22 (MyMod.esm)
    ACTION   scripts/EC/DoorScript.pex: CHANGED in ExampleCreation - Main.ba2, and MyMod.esm replaces it: compare the new source with your copy and rebuild
    RESULT: ACTION NEEDED: rebuild the mods named above (exit 2)

### Fixes

- When sf-pex-tools isn't found, the message now names version 0.2.0, as the README does. It said 0.1.0, which still works.
- `init` now prints a `note:` line for an archive it can't open. Before, only the log named it, and the archive's scripts were missing from the mods file without a word.

## 0.7.0 (2026-12-22)

### What's new

- `scan --compare <old> <new>` shows what changed between two releases: files added, removed and changed by SHA-256, and for each changed program the imports added and removed, link time, signature and findings.
- `dlls` says which bundled library (Dear ImGui, CommonLibSF or spdlog) a risk or file-writing import may come from, as a hint, and lists the file and DLL names written in the DLL's text (`whose_code` in `--json`).
- The `framework hints` line for a "can't tell" plugin also gives the PDB file name it records and how many type names each namespace has, or `no RTTI`.

### Example

    > .\sf-patch-day.cmd scan --compare SomeTool-1.0.0.zip SomeTool-1.0.1.zip
    ...
    CHANGED  SomeTool.exe (51,673,497 -> 51,673,739 bytes)
      ...
      imports: the same
      findings: the same
    ...
    RESULT: COMPARED: 0 added, 0 removed, 5 changed, 5 unchanged (evidence only, not a verdict)

### Fixes

`dlls` now follows SFSE's own checks, so some verdicts and reasons differ from 0.6.0:

- Only version data format 0 is refused; a plugin with no name in its version data is refused.
- The plugins SFSE blocks or limits by name are judged that way.
- SFSE's order is used: Address Library, then the version list, then the SFSE version. A plugin that lacks its Address Library file and is also locked now says NEEDS ADDRESS LIBRARY (exit 1), and its reason says the file alone won't be enough.
- A plugin with the old Address Library flag also needs the Address Library file.
- In the installed plugins folder, only the DLLs directly in it are judged; a NOTE names each one skipped further down.
- The RESULT line says when SFSE for the game version is missing.

Also fixed:

- `scan` no longer calls a program Go when it only holds Go's build-info marker in read-only data.
- `scan` finds network names in a PyInstaller program's own scripts that it missed before (about 1 in 8 in a test on Python's own library).
- `scan` shows C++ export names as they are (`?width@ios_base...`), not with codes such as `\x3f` for `?`.
- `creations --saved` refuses the same unsafe file names as `--log` and `-o`, `--log` refuses the file `-o` or the saved catalog uses, and a colon in an output file name is refused on Windows only.

## 0.6.0 (2026-12-10)

### What's new

A new command, `scan`, checks any downloaded Windows program or DLL, not only SFSE plugins, without running it. For each file it reports:

- **What it is:** native, .NET, a .NET launcher or single-file app, PyInstaller, an NSIS or Inno Setup installer, a self-extracting archive, UPX or another packer, Go, or an SFSE plugin.
- **Whether it's signed:** the embedded signature, the name it gives, and whether Windows accepts it. Windows checks it offline. The name is shown as confirmed only when Windows accepts the signature.
- **What it imports:** each DLL with its function count, and the same risk evidence as `dlls`.
- **Signs of going online:** network imports, web addresses, host names and IP addresses in its text, network names it doesn't import, and .NET network names.
- **For PyInstaller programs:** the app's entry scripts, the packages bundled, and the web addresses and network names in the app's own scripts. The contents are read in memory, never unpacked to disk or run.

`--json`, `--show-strings` and `--list-bundle` give more detail. Everything it reports is evidence, not a verdict.

### Changed

sf-patch-day now needs Python 3.11 or newer. Python 3.9 and 3.10 no longer get security fixes.

### Example

    > .\sf-patch-day.cmd scan "D:\Downloads\SomeTool\SomeTool.exe"
    ...
    == SomeTool.exe
      what it is: 64-bit x64 Windows program, windowed (GUI); native code, nothing packed found
      signed: no, no embedded signature (Windows signs its own files through catalogs, which this check doesn't read)
      risk evidence (not a verdict): network (winhttp.dll: WinHttpConnect, WinHttpOpen, +8 more); process launch (CreateProcessW)
      web addresses (1): https://api.github.com/repos/someone/SomeTool/releases/latest
      network signs: network imports, web addresses
    ...
    RESULT: SCANNED (evidence only, not a verdict)

## 0.5.4 (2026-12-10)

### What's new

`dlls --json` has a new key, `pluginsFolder`: `"missing"` (the game has no `Data\SFSE\Plugins` folder), `"read"` (the game's folder was read) or `"not used"` (you gave paths). Existing output lines and JSON keys stay as they were.

`--log` and `-o` now refuse a path that names a plugin, archive or program file, a folder, a name with a colon, or one of the input files, so a typo can't overwrite something that matters. A JSON file that can't be read is reported with its name instead of an unexpected error. The tool now runs five shared test sets of damaged files, output paths and odd text. Two limits they found are in README "Known limits".

### Fixed

With no SFSE plugins folder, the Address Library line says it was not looked for, and the RESULT line says no plugins were checked, instead of claiming a result. `fingerprint` names `--data` in its warning when you gave it. The release job in CI can be rerun safely and never replaces a file already published. On Python 3.9 for Windows, a network path the PC can't reach no longer stops the game-folder check with an unexpected error.

### Example

This run checks a made-up game folder that has no SFSE plugins folder:

    > .\sf-patch-day.cmd dlls --game D:\Games\Starfield --game-version 1.16.244
    ...
    No DLLs to check.

    RESULT: no SFSE plugins folder, so no plugins were checked (no DLLs)

With `--json` the report also holds `"pluginsFolder": "missing"`.

## 0.5.3 (2026-11-27)

### Fixed

A DLL with a huge number of sections (a made-up one with 65,535 sections and 65,536 export names took minutes) no longer stalls `dlls`. The export readers now refuse a file with more than 96 sections, as the import reader already did, and the DLL is listed as unreadable with that reason.

`dlls` with no paths no longer ends with `RESULT: some files couldn't be read` and exit 3 when the game has no `Data\SFSE\Plugins` folder, which is always the case on Game Pass. It says that no SFSE plugins are installed and exits 0. Two cases still give another code, as the README exit-code table says: on Steam, a missing SFSE for this game version gives 1, and on Game Pass, a checked SFSE plugin gives 2. A path you give that doesn't exist, or a plugins folder that this account can't read, still gives exit 3. On Linux and Proton, where folder names are case-sensitive but the game's aren't, a plugins folder spelled in other case (`Data/sfse/plugins`) is found and checked, as the game would load it.

Smaller fixes: `fingerprint <path>` now also searches the game's Data folder for the masters of a plugin outside Data, so a light or medium master isn't counted as full, and prints a `WARNING` line when a master isn't found. `drift check` reads the baseline before it scans the masters, so a mistyped `--baseline` is reported at once, and a hand-damaged master entry in a baseline is a `CANNOT CHECK` that names the file instead of an unexpected error. A game folder is Game Pass only when it holds `appxmanifest.xml`, so a Steam library inside a folder named XboxGames is no longer treated as Game Pass.

### Example

This run checks a made-up Game Pass install that has no SFSE plugins folder (0.5.2 ended it with `RESULT: some files couldn't be read` and exit 3):

    > .\sf-patch-day.cmd dlls --game D:\Games\Starfield --game-version 1.16.244
    sf-patch-day 0.5.3 dlls
    No SFSE plugins folder (D:\Games\Starfield\Data\SFSE\Plugins): no SFSE plugins are installed.
    Game version: 1.16.244 (given with --game-version)
    SFSE: this is a Game Pass install, and SFSE doesn't support Game Pass, so SFSE plugins don't load here and no SFSE update will change that
    Address Library: versionlib-1-16-244-0.bin NOT FOUND in the folders checked (plugins that use it wait for its update)

    No DLLs to check.

    RESULT: everything checked loads (no DLLs)

## 0.5.2 (2026-11-27)

### What's new

`creations` now shows the invisible format and line-separator characters in Creation titles and file lists as `\uNNNN`, the same way the `dlls` report does since 0.5.1. Those names come from other authors, and a right-to-left override (U+202E) in a title could make the line read differently from what it holds. Before, only control characters were escaped there; the head lines that name the catalog and the saved copy are escaped now too. The `drift` report lines (the `drift init` master lines and notes, the snapshot summary, its "not found" lines and every `drift check` finding), the `fingerprint` line and the `WARNING:` lines about copies of a file that differ only in case get the same escaping, because they hold names from your mods file, your plugins and your folders. The `--json` output was already safe and doesn't change.

`dlls` also finds more signs of a pattern scanner in a plugin whose version data claims signature scans. Pattern text with only one A-F byte and no wildcard (such as `40 53 48 83 EC 20`, a common function start) now counts, and so does the text "find pattern" (as in a "failed to find pattern" message). Tables of digit-only numbers still don't count. On the 50 real SFSE plugins we checked, no label, verdict or exit code changed. On other plugins one can: a plugin that claims signature scans and now shows one of these signs no longer gets the MAY FAIL reason for a claim with no pattern-scan signs.

### Example

This run compares two made-up catalogs, where the new Creation's title holds a right-to-left override (output shortened to the changed lines):

    > .\sf-patch-day.cmd creations
    ADDED   Example Tools \u202edexiF (TM_22222222-2222-2222-2222-222222222222) version 1.2.0, files: ExampleTools.esm
    RESULT: CHANGES: 1 added, 0 removed, 0 updated. Test these Creations before you play; run with --save to make this the new saved copy.

Before 0.5.2 the override itself was printed, so a terminal that honors it showed the rest of the line reversed (`dexiF` read as `Fixed`).

## 0.5.1 (2026-11-27)

### Fixed

The `dlls` text report now shows every control character in text it takes from a DLL, a zip member name or a file name as `\xNN` (or `\uNNNN`, or `\UNNNNNNNN` above U+FFFF), including the plugin's author, which 0.5.0 printed as it was. A hostile DLL could put an ESC sequence or a newline in the author field of its version data and so rewrite the terminal or fake a report line. The same escape now covers every other line of the text report (file names, zip member names, reasons, notes) and every line of the troubleshooting log (`--verbose`, `--log`), which also printed file and zip member names as they were, and the `RESULT: CANNOT CHECK` line of a run that stops (with any command), which can quote a file, zip member or BA2 member name. The invisible format characters (such as the zero-width joiner U+200D and the soft hyphen U+00AD) are shown the same way. A file name with a broken character (a lone UTF-16 surrogate) is shown as `\uNNNN` and no longer stops a run with `--log` with an unexpected error. Other text prints exactly as before, and the JSON output was already safe. Verdicts and exit codes don't change.

### Example

This run uses one made-up DLL whose author field holds an escape code and a line break that would otherwise have printed a fake `RESULT:` line (every name in it is made up; output shortened to the DLL's own lines):

    > .\sf-patch-day.cmd dlls C:\Example\Plugins --game-version 1.16.244
    WORKS                  ExampleHostile.dll
        'ExampleHostile' by Mallory\x1b[2J\x0aRESULT: everything checked loads, plugin version 16.0.0; fixed addresses; no structure promise
        why: lists 1.16.244

## 0.5.0 (2026-11-27)

### What's new

sf-patch-day 0.5.0 makes `dlls` say more about each SFSE plugin DLL, so you can judge one without a separate strings scan. Each DLL it can read gets a "risk evidence" line that lists which network, process-launch, runtime-DLL-loading and code-patching functions it imports (evidence, not a verdict: an import shows what a DLL can call, not what it does). A plugin whose version data claims signature scans now reads "signature scans" only when the DLL shows signs of a pattern scanner; otherwise it reads "says signature scans, but no pattern-scan signs found" (no signs is not proof, because a scanner can keep its patterns as byte arrays). A plugin whose framework is "can't tell" gets a "framework hints" line with the libraries and SFSE types it names and its own Address Library and game version text. Verdicts and exit codes don't change.

### Example

This run uses three made-up DLLs (every name in it is made up):

    > .\sf-patch-day.cmd dlls C:\Example\Plugins --game-version 1.16.244
    WORKS                  ExampleClaim.dll
        'ExampleClaim' by AuthorA, plugin version 2; says signature scans, but no pattern-scan signs found; no structure promise
        framework: can't tell (no CommonLibSF or SFSE source signs); Address Library: no signs
        framework hints: none (a stripped or packed DLL leaves none)
        risk evidence (not a verdict): runtime DLL loading (GetProcAddress) [the C runtime imports these itself]; code patching (VirtualProtect, FlushInstructionCache) [most SFSE plugins have this (SFSE's hooks need it)]
        why: lists 1.16.244
    WORKS                  ExampleHooks.dll
        'ExampleHooks' by AuthorC, plugin version 1; fixed addresses; no structure promise
        framework: can't tell (no CommonLibSF or SFSE source signs); Address Library: no signs
        framework hints: libraries spdlog (CommonLibSF plugins use spdlog and fmt, but so do others); SFSE plugin API types (SFSETaskInterface); its own game version check text: "Only game version 1.16.244 is supported"
        risk evidence (not a verdict): runtime DLL loading (GetProcAddress) [the C runtime imports these itself]; code patching (VirtualProtect, FlushInstructionCache) [most SFSE plugins have this (SFSE's hooks need it)]
        why: lists 1.16.244
    WORKS                  ExampleScanner.dll
        'ExampleScanner' by AuthorB, plugin version 3; signature scans; no structure promise
        framework: can't tell (no CommonLibSF or SFSE source signs); Address Library: no signs
        framework hints: none (a stripped or packed DLL leaves none)
        risk evidence (not a verdict): network (ws2_32.dll: WSAStartup, getaddrinfo, connect); process launch (CreateProcessW); runtime DLL loading (GetProcAddress) [the C runtime imports these itself]; code patching (VirtualProtect, FlushInstructionCache) [most SFSE plugins have this (SFSE's hooks need it)]
        why: lists 1.16.244

    Frameworks: CommonLibSF 0, plain SFSE 0, can't tell 3
    Risk evidence: network 1, process launch 1, runtime DLL loading 3, code patching 3 (of 3 DLLs read)
    RESULT: everything checked loads (works: 3)

On a real run over 41 DLLs (the 15 plugins in a Steam install's SFSE folder plus 26 DLLs from other mods), 7 DLLs read "says signature scans, but no pattern-scan signs found", and the summary read `Risk evidence: network 7, process launch 7, runtime DLL loading 32, code patching 29 (of 41 DLLs read)`.

### Changes

- `dlls` prints a risk evidence line for each readable DLL and a `Risk evidence:` summary line; JSON `imports`, `risk`, `risk_counts` and `risk_dlls_read`. A DLL whose import table isn't fully read (damaged entries, more than 20,000 imported functions, more than 4,096 imported DLLs in one table, or more than 96 sections) says so on its line and in the summary.
- `dlls` prints "signature scans" only with signs of a pattern scanner, and otherwise "says signature scans, but no pattern-scan signs found" (the MAY FAIL reason and its what to do line are reworded); JSON `signature_scan_evidence`.
- `dlls` prints a `framework hints` line for "can't tell" plugins; JSON `framework_hints`. Text quoted from a DLL shows control characters, the double quote and the backslash as `\xNN`.
- README.md "What else `dlls` prints about each DLL" explains all three.

## 0.4.0 (2026-11-25)

### What's new

sf-patch-day 0.4.0 adds the `creations` command, which lists the Creations that were added, removed or updated since you last looked. The game keeps the list of your installed Creations in `ContentCatalog.txt`. The first run saves a copy of that file, and each later run compares the game's file with the copy and names every Creation whose version, title, files, size or achievement setting changed. Run it after a game update or a visit to the Creations menu, so you know which Creations to test. The game's file is only read. The other commands haven't changed.

### Example

This run uses two made-up catalogs (every name in it is made up):

    > .\sf-patch-day.cmd creations
    Creations catalog: C:\Users\Player\AppData\Local\Starfield\ContentCatalog.txt (4 Creations)
    Compared with: C:\Users\Player\AppData\Local\sf-patch-day\ContentCatalog-saved.txt (saved 2026-11-20 14:03, 4 Creations)
    ADDED   Example Outfits (TM_55555555-5555-5555-5555-555555555555) version 1.2.0, files: ExampleOutfits.esm, ExampleOutfits - Main.ba2
    REMOVED Old Example Patch (TM_22222222-2222-2222-2222-222222222222) version 0.9.0, files: OldExamplePatch.esm
    UPDATED Example Ships (TM_11111111-1111-1111-1111-111111111111): version 1.0.0 -> 1.1.0; files added: ExampleShips - Textures.ba2
    Unchanged: 1. Timestamp-only changes (the game rewrites these when you load a save): 1, not shown.
    RESULT: CHANGES: 1 added, 1 removed, 1 updated. Test these Creations before you play; run with --save to make this the new saved copy.

On a real Steam catalog of 58 Creations, with one entry edited and one removed from the saved copy, the result line read `CHANGES: 1 added, 0 removed, 1 updated`, and 28 entries whose only change was the game's `Timestamp` were counted but not listed.

### Changes

- New command `creations [--catalog FILE] [--saved FILE] [--save] [--json]`. It reads `%LOCALAPPDATA%\Starfield\ContentCatalog.txt` (Steam and Game Pass; on Linux, the Proton prefix of each Steam library) and keeps its copy in `%LOCALAPPDATA%\sf-patch-day\ContentCatalog-saved.txt` (on Linux, `$XDG_STATE_HOME/sf-patch-day`). README.md, "creations: what a Creations update changed", explains it.
- The saved copy changes only on the first run and with `--save`. A saved copy in the game folder or the catalog's folder is refused.
- `Timestamp` is never compared, because the game rewrites it when a save loads.
- Exit codes: 0 no changes or a first copy saved, 1 changes, 3 can't check.
- A catalog with a number too long or too large to read (or NaN) is refused as not a catalog. Control characters in a Creation's title, files or other fields are shown as `\xNN` in the report, so a title can't add a line or send terminal codes.

## 0.3.0 (2026-11-24)

### What's new

sf-patch-day 0.3.0 says which framework each SFSE plugin was built with: CommonLibSF, plain SFSE (SFSE's own plugin API without CommonLibSF), or "can't tell". It also says whether the plugin shows signs of using Address Library. Each answer comes with the evidence that decided it. sf-patch-day reads the DLL's bytes for this, and a same-name PDB beside it when there is one. It never loads or runs the DLL, and it says "can't tell" rather than guess. The verdicts and exit codes haven't changed.

### Example

This is a real run on one installed plugin (the mod and author names changed):

    > .\sf-patch-day.cmd dlls "C:\Program Files (x86)\Steam\steamapps\common\Starfield\Data\SFSE\Plugins\NewModB.dll"
    sf-patch-day 0.3.0 dlls
    Game version: 1.16.244 (read from C:\Program Files (x86)\Steam\steamapps\common\Starfield\Starfield.exe)
    SFSE: 0.2.21 for this game version found (sfse_1_16_244.dll)
    Address Library: versionlib-1-16-244-0.bin found (C:\Program Files (x86)\Steam\steamapps\common\Starfield\Data\SFSE\Plugins)

    WORKS                  NewModB.dll
        'NewModB' by AuthorB, plugin version 1.4.17; Address Library; 1.14.70+ structure layout
        framework: CommonLibSF (11 CommonLibSF source paths, commonlib-shared, 17 RE type names); Address Library: yes (version data, versionlib file name, Address Library text)
        why: lists 1.16.244

    Frameworks: CommonLibSF 1, plain SFSE 0, can't tell 0
    RESULT: everything checked loads (works: 1)

On a Steam install with 15 SFSE plugins, the last lines read `Frameworks: CommonLibSF 3, plain SFSE 7, can't tell 5`.

### Changes

- `dlls` prints a `framework:` line for each SFSE plugin and a `Frameworks:` count before the `RESULT:` line. README.md, "Which framework a plugin uses", explains the signs it counts and the rule it applies.
- `dlls --json` adds the keys `framework`, `framework_why`, `framework_evidence`, `uses_address_library` and `address_library_evidence` to each SFSE plugin, and `frameworks` to the report. No key was renamed or removed.
- A PDB with the same name as the DLL, in the same folder or the same zip folder, is read too. A PDB bigger than 1 GB (512 MB inside a zip) is skipped.
- The README shows how to check one DLL (`dlls <file.dll>`).
- The README says that Vortex deploys mods into Data and Mod Organizer 2 never does.

## 0.2.2 (2026-11-23)

### What's new

sf-patch-day 0.2.2 makes the `drift init` log clearer when a master plugin isn't installed. The log now says which master is missing, where it used to say that the master's copy "can't be read". The result is the same as in 0.2.1: the script's quest stages are credited to your mod. The mods file and the command line haven't changed.

### Example

This is the tool's real output on a made-up test mod whose master list names a plugin, Later.esm, that isn't in the Data folder. The last line comes from the log file written with `--log`:

    > .\sf-patch-day.cmd drift init ..\MyMod\MyMod.esm -o mods.json --data ..\Data --pex-tools ..\sf-pex-tools --log init.log
    wrote mods.json: 1 overridden record(s), 0 master script function(s) your scripts call and 1 master quest(s) they set stages on, in 1 master(s)
      read 0 of your mod's own script(s) with sf-pex-tools 0.1.0 (..\sf-pex-tools)
      TestMaster.esm: 1 record(s), 1 with quest stages
    note: masters not found, so FE/FD record numbers may be misread: Later.esm (give --data or --plugin-dir)
    Next: check the file, add anything else your mod relies on, then run drift snapshot (with sf-pex-tools, for the function checks).

    init.log: TM:Starter on QUST 01000800: Later.esm isn't installed and might hold the last copy; its stages are credited to MyMod.esm

### Changes

- When a master that isn't installed is the reason init can't compare a master's copy of a record, the log line names that master ("Later.esm isn't installed and might hold the last copy"). A master that is installed but whose copy can't be read still gets "the master's copy can't be read".
- The CI workflow of the public repository now uses the current majors of its actions (checkout 7, setup-python 7, upload-artifact 7, download-artifact 8), each pinned by commit, so the run has no Node.js 20 warning.

## 0.2.1 (2026-11-22)

### What's new

sf-patch-day 0.2.1 makes `drift init` more exact about which quest stages your mod's scripts set. It no longer credits your mod with stages that a master's own script sets on a master record you override, and it says so when a record's fragment scripts can be read two ways. The format of the mods file hasn't changed.

### Example

This is the tool's real output on a made-up test mod whose dialogue record has a fragment section that fits both layouts:

    > .\sf-patch-day.cmd drift init ..\MyMod\MyMod.esm -o mods.json --data ..\Data --pex-tools ..\sf-pex-tools
    wrote mods.json: 1 overridden record(s), 0 master script function(s) your scripts call and 0 master quest(s) they set stages on, in 1 master(s)
      read 1 of your mod's own script(s) with sf-pex-tools 0.1.0 (..\sf-pex-tools)
      TestMaster.esm: 1 record(s)
    note: the fragment scripts of 1 INFO record(s) can be read two ways; the full entry (as xEdit reads it) layout was used, the usual one for INFO: 02000801
    Next: check the file, add anything else your mod relies on, then run drift snapshot (with sf-pex-tools, for the function checks).

### Fixes

- A master's attached script on a master record your plugin overrides no longer counts as yours when the master's copy of the record already has it with the same quest and stage properties. A script your plugin adds to the record, one whose quest or stage property your plugin changes, or your mod's own copy of it, still counts.
- When a master that could hold that record isn't installed or can't be read, the script still counts as yours, as in 0.2.0, since init can't tell whose it is.
- A script of your mod that wasn't read because of the safety limit (5,000 scripts) still counts as yours, so its quest stages on an overridden master record are kept.
- The safety limit's `note:` line counts only your mod's own unread scripts and says "at least". Before, it could count other mods' loose scripts. Past the limit, a loose script with no namespace that only your scripts' code reaches is counted only when it has code of its own (not all native).
- The fragment count of a dialogue, package or scene record comes only from the flag bits that have a fragment (the low 2 for dialogue and scenes, the low 3 for packages), as xEdit reads it. A higher bit set by another tool no longer stops the rest of the record from being read.

### Changes

- When a record's fragment scripts can be read two ways (an empty fragment script name, which Mutagen and xEdit lay out differently), init still uses the usual layout for that record type and now says so in one `note:` line per record type (up to 20 FormIDs; the log lists them all). No record in the game's own plugins reads two ways.
- In the game's Data folder, a loose script with no namespace that your scripts call is no longer read as your mod's when all its functions are native (the script of an SFSE plugin, whose code is in its DLL). The mods file doesn't change; only the script count and the `note:` line do.
- The `--verbose` log says how each of these was decided.

### Download

Download `sf-patch-day-0.2.1.zip` and its `.sha256` file below, unzip it anywhere and follow the Install steps in the README. It needs Python 3.9 or newer and nothing else; sf-pex-tools 0.1.0 is optional.

## 0.2.0 (2026-11-21)

### What's new

sf-patch-day tells you, after a Starfield update, which of your SFSE plugins still load, and it tells mod authors whether the update changed anything their mod relies on. In 0.2.0, `drift init` reads your mod's compiled scripts. It adds the master script functions they call and the master quest stages they set to the mods file, so a script-only mod no longer starts with an empty file that has to be filled by hand.

This needs sf-pex-tools 0.1.0 in a folder next to sf-patch-day (or `--pex-tools <folder>`). Without it, init works as before and says how to get the script part.

### Example

    > .\sf-patch-day.cmd drift init ..\MyMod\MyMod.esm -o mods.json
    wrote mods.json: 0 overridden record(s), 40 master script function(s) your scripts call and 15 master quest(s) they set stages on, in 1 master(s)
      read 4 of your mod's own script(s) with sf-pex-tools 0.1.0 (C:\temp\patchday-example\sf-pex-tools)
      Starfield.esm: 15 record(s), 15 with quest stages, 40 function(s) in 15 script(s) from Starfield - Misc.ba2
    Next: check the file, add anything else your mod relies on, then run drift snapshot (with sf-pex-tools, for the function checks).

    > .\sf-patch-day.cmd drift snapshot --mods mods.json -o baseline.json
    Starfield.esm: 15 record(s) (0 not found), highest own FormID 3FFD59, probe 3FFD49, 40 function(s)
    wrote baseline.json

    > .\sf-patch-day.cmd drift check --mods mods.json --baseline baseline.json
    OK     Starfield.esm: unchanged since 2026-11-20 (MyMod.esm)
    RESULT: no change (exit 0)

The run is on a real Steam install, with a script-only mod of ours renamed MyMod.esm. In 0.1.3 the same mod gave an empty mods file. Every quest stage and function init found was then found again by snapshot in Starfield.esm and its scripts.

### How it works

- init reads the scripts the plugin names (attached scripts, and the fragment and alias scripts of quests, dialogue, scenes, packages, perks and terminal menus), the `.pex` files under `Scripts\` next to the plugin, and those in the mod's own `<Mod> - <name>.ba2` archives. When a Creations build folder also holds `_xbox` or `_ps5` archives, only the PC archive is read. The masters' scripts come from their own archives in the Data folder and `--plugin-dir` folders.
- Which copy of a script counts follows the game: a loose file beats every archive, and a later archive beats an earlier one. A changed copy of a master script that your mod ships is your mod's own script, and your mod is never listed as its own master.
- When the plugin is in the Data folder, `Data\Scripts` holds every mod's loose scripts. There a loose script counts as yours when its namespace is one your mod uses and no master uses, or, without a namespace or for a `Fragments:` script, when your plugin names it or one of your mod's own scripts uses it (a helper it calls, a parent it extends), and a `note:` line lists the ones taken in through your scripts. A loose copy of a master script there gets a `note:` line.
- Each master script function your scripts call is listed under the master script that defines it, with that master's archive in `ba2`. An inherited function goes under the parent script that defines it.
- A `note:` line says when a call passes a different number of arguments than the installed master's function takes, or calls a function no master script defines now. Either means the mod was built against another game version.
- Quests your scripts call `SetStage` or `SetCurrentStageID` on are listed with their stages when the quest is a script property your plugin fills. A quest your plugin overrides and attaches the script to counts too. Stages written in the script or filled as Int properties are listed, also when they are handed down through your script's own functions.
- A stage number worked out while the game runs (or above 65535) isn't listed, and the quest's `why` text says so. README "What init finds in your scripts" lists the other limits.
- The output is the same for the same mod and game files, and the file is valid against `examples/mods.schema.json`. The format of the mods file hasn't changed.

### Changes

- `drift init` has a `--pex-tools <folder>` option, like `snapshot` and `check`. A folder that doesn't hold sf-pex-tools stops init with exit 3 before anything is written.
- `drift init` refuses an existing output file (without `--force`) before it reads anything, instead of after.
- New tests build tiny made-up scripts, script data and archives, and use sf-pex-tools' own made-up test archive as the master's scripts. They skip without sf-pex-tools.

### Download

Download `sf-patch-day-0.2.0.zip` and its `.sha256` file below, unzip it anywhere and follow the Install steps in the README. It needs Python 3.9 or newer and nothing else; sf-pex-tools 0.1.0 is optional.

## 0.1.3 (2026-11-20)

### What's new

This is a small maintenance release. sf-patch-day tells you, after a Starfield update, which of your SFSE plugins still load and what each one waits for, and it tells mod authors whether the update changed anything their mod relies on. In 0.1.3, `drift init` explains what to do when your mod changes no master records, the `drift` command handles a missing step in its own code, and the release was installed and run from a clean folder before it went out.

### Example

    > .\sf-patch-day.cmd drift init MyMod.esm -o mods.json
    wrote mods.json: 0 overridden record(s) in 0 master(s)
    note: the plugin overrides no master records with Editor IDs; add records your scripts use by hand
    Next: mods.json has nothing to watch yet. Add at least one master with the records, quest stages or script functions your mod relies on (README section 'The mods file', examples/mods.example.json), then run drift snapshot.

    > .\sf-patch-day.cmd drift snapshot --mods mods.json -o baseline.json
    RESULT: CANNOT CHECK: mods.json doesn't follow the mods file format:
      "masters" is empty, so there is nothing to watch: add at least one master with the records, quest stages or script functions your mod relies on
    Fix: see the README section 'The mods file' and examples/mods.example.json.

The run is on a real Steam install, with the mod's name changed.

### Fixes

- The `drift` command now answers a missing step (`sf-patch-day drift` alone) itself, with the help and a `RESULT: CANNOT CHECK` line, instead of relying on the main program to stop it first. Nothing changes for someone typing the command; another Python program that calls the `drift` code directly now gets the same answer instead of an error. A new test checks this.
- `drift init` on a mod that changes no master records (many script-based mods) used to end with "Next: ... then run drift snapshot", and snapshot then refused the empty file with a general format message. Now init says the file has nothing to watch yet and what to add, and snapshot says the "masters" list is empty. The clean-folder test found this; a new test checks it.

### Download

Download `sf-patch-day-0.1.3.zip` and its `.sha256` file below, unzip it anywhere and follow the Install steps in the README. It needs Python 3.9 or newer and nothing else.

## 0.1.2 (2026-11-20)

### What's new

This is a small fix release. sf-patch-day tells you, after a Starfield update, which of your SFSE plugins still load and what each one waits for, and it tells mod authors whether the update changed anything their mod relies on. In 0.1.2, a command typed without its step now gets the help and a clear RESULT line instead of an unexpected error, and the troubleshooting log ends with the run's exit code.

### Example

    > .\sf-patch-day.cmd drift
    usage: sf-patch-day drift [-h] step ...

    positional arguments:
      step
        init      write a starting mods file from your mod's plugin
        snapshot  write a baseline from the installed masters
        check     compare the installed masters with the baseline

    options:
      -h, --help  show this help message and exit
    RESULT: CANNOT CHECK: no drift step given. Fix: run sf-patch-day drift init, snapshot or check (see the help above).

    > .\sf-patch-day.cmd dlls
    sf-patch-day 0.1.2 dlls
    Game version: 1.16.244 (read from C:\Program Files (x86)\Steam\steamapps\common\Starfield\Starfield.exe)
    SFSE: 0.2.21 for this game version found (sfse_1_16_244.dll)
    Address Library: versionlib-1-16-244-0.bin found (C:\Program Files (x86)\Steam\steamapps\common\Starfield\Data\SFSE\Plugins)

    MAY FAIL               NewModA.dll
        'NewModA' by AuthorA, plugin version 110; signature scans; no game structures
        why: version independent by signature scans
        what to do: SFSE loads it; it works only if the code it searches for is unchanged. Test it, or check its page
    ...

    RESULT: some plugins wait for an update or need testing (may fail: 3, works: 12)

The `dlls` run is on a real Steam install, with mod and author names changed and the output shortened.

### Fixes

- `sf-patch-day` with no command, and `sf-patch-day drift` with no step, now print the help and then a `RESULT: CANNOT CHECK` line on stderr, like every other command-line mistake (exit 3). Before, `drift` with no step stopped with an "unexpected error".
- The troubleshooting log now ends with the run's exit code ("exit code 3") instead of "done". A log file that couldn't be opened gets no last line.
- A new test checks that a `--json` run doesn't change the output of a later run in the same process.

### Download

Download `sf-patch-day-0.1.2.zip` and its `.sha256` file below, unzip it anywhere and follow the Install steps in the README. It needs Python 3.9 or newer and nothing else.

## 0.1.1 (2026-11-20)

This release has small fixes to the case-insensitive file name lookup added in 0.1.0 (used on Linux and Proton, where file names are case-sensitive but the game's aren't).

- When several files in a folder differ only in case, a WARNING names them and says the game may load another copy than the one checked. It shows in the normal output (once per file), also when a run fails (with or without `--json`), and `drift check` reports it at its own level, WARN (exit 1; level "WARN" in `--json` findings).
- A plugin given as a bare file name (run from its own folder) has its masters looked for in the current folder.
- A folder that can't be listed is logged and tried again on the next lookup, instead of being skipped for the rest of the run.
- A folder given two ways (a trailing slash, another case on Windows) is listed once.
- `drift snapshot`, `drift check` and `drift init` start with a fresh look at the folders even when called from another Python program.
- A test now runs the lookup as on a case-sensitive file system on every platform.

## 0.1.0 (2026-11-19)

This is the first release.

- `dlls` reads each SFSE plugin DLL's version data (from installed folders, single DLLs or zips) and gives one verdict per plugin for a game version: WORKS, NEEDS ADDRESS LIBRARY, MAY FAIL, NEEDS NEWER SFSE, LOCKED, NOT AN SFSE PLUGIN or UNREADABLE. It uses the same rule SFSE uses at startup. It reports the base layer too: the game version from Starfield.exe (or `--game-version`), SFSE for that version, and the Address Library file for it.
- `drift init`, `drift snapshot`, `drift check`: a mods file lists the records, quest stages and script functions a mod relies on in its masters; snapshot takes a baseline and check says whether an update changed them (exit 2 = rebuild). init writes a starting mods file from a mod's own overrides. Function checks use sf-pex-tools 0.1.0 when it's installed.
- `fingerprint` prints a plugin's probe FormID and highest own FormID, for in-game update checks.
- The tool has `--verbose` and `--log <file>`, `--json` (dlls, drift check), Steam and Game Pass found automatically, and MO2 and Vortex folders as options. It is read-only on the game folder and makes no network use.
- Names are matched the way the game matches them: Editor IDs, script paths, function names and plugin and archive file names ignore case, on Linux (Proton) too.
