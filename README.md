# sf-patch-day

sf-patch-day tells you, after a Starfield update, which of your SFSE plugins still load and what each one waits
for. For mod authors, it also says whether the update changed anything your mod relies on, so you know whether to
rebuild it. And it lists which Creations were added, removed or updated since you last looked, so you know what to
test. Before you trust a downloaded tool or mod DLL, `scan` tells you what it is, whether it's signed and whether it shows signs of going online.

Download the latest zip from [Releases](https://github.com/taosecurity/sf-patch-day/releases), unzip it, open a
Command Prompt in the folder (see [Install](#install)) and run:

```
.\sf-patch-day.cmd dlls
```

For AI assistants: step-by-step instructions are in [AGENTS.md](AGENTS.md).

## Example

This is a real run on a Steam install with 18 SFSE plugins (mod and author names, and the file names that would
give them away, changed, and the output shortened):

```
> .\sf-patch-day.cmd dlls
sf-patch-day 0.9.1 dlls
Game version: 1.16.244 (read from C:\Program Files (x86)\Steam\steamapps\common\Starfield\Starfield.exe)
SFSE: 0.2.21 for this game version found (sfse_1_16_244.dll)
Address Library: versionlib-1-16-244-0.bin found (C:\Program Files (x86)\Steam\steamapps\common\Starfield\Data\SFSE\Plugins)

MAY FAIL               NewModA.dll
    'NewModA' by AuthorA, plugin version 110; signature scans; no game structures
    framework: can't tell (no CommonLibSF or SFSE source signs); Address Library: no signs
    framework hints: libraries spdlog, fmt, toml, Xbyak (CommonLibSF plugins use spdlog and fmt, but so do others); PDB name NewModA.pdb; RTTI families std 41, spdlog 93, toml 14, Hooks 4, Xbyak 4, fmt 2, MoreHooks 1, other 1
    risk evidence (not a verdict): runtime DLL loading (LoadLibraryExW, GetProcAddress) [the C runtime imports these itself]; code patching (VirtualProtect, FlushInstructionCache; text: Xbyak)
    whose code (a hint, not proof): WriteFile may come from spdlog (found in this DLL; the plugin's own code can use the same imports)
    file names in its text: %s_%llX_%s.bin, NewModA.ini, NewModA.log, NewModA-map.csv (it can write files: CreateFileW, WriteFile, CreateDirectoryW)
    DLL names in its text: mscoree.dll (it can load DLLs: LoadLibraryExW, GetProcAddress)
    why: version independent by signature scans
    what to do: SFSE loads it; it works only if the code it searches for is unchanged. Test it, or check its page
WORKS                  NewModB.dll
    'NewModB' by AuthorB, plugin version 1.4.22; Address Library; 1.14.70+ structure layout
    framework: CommonLibSF (12 CommonLibSF source paths, commonlib-shared, 7 RE type names); Address Library: yes (version data, versionlib file name, Address Library text)
    risk evidence (not a verdict): network (ws2_32.dll: ntohl, WSAGetLastError, htons); process launch (CreateProcessA, CreateProcessW); runtime DLL loading (LoadLibraryA, LoadLibraryW, GetProcAddress); code patching (VirtualProtect, FlushInstructionCache; other processes: VirtualProtectEx, WriteProcessMemory, VirtualAllocEx, CreateRemoteThread)
    whose code (a hint, not proof): ntohl, WSAGetLastError, htons, CreateProcessA, CreateProcessW, LoadLibraryA, LoadLibraryW, GetProcAddress, VirtualProtect, FlushInstructionCache, VirtualProtectEx, WriteProcessMemory, VirtualAllocEx, CreateRemoteThread, CreateFileA, CreateFileW, std::_Fiopen, BCryptOpenAlgorithmProvider, BCryptCloseAlgorithmProvider, BCryptGetProperty, BCryptCreateHash, BCryptHashData, BCryptFinishHash, BCryptDestroyHash may come from CommonLibSF, where the BCrypt ones work out a SHA-512 hash and don't use the network; WriteFile, _fsopen, remove, rename, _mkdir may come from spdlog (found in this DLL; the plugin's own code can use the same imports)
    file names in its text: Macros.json, ControlMap_Custom.txt, loadorder.txt, plugins.txt, Profile.json, {}-{}.bin, {}.log (it can write files: CreateFileA, CreateFileW, WriteFile, MoveFileExW, +7 more)
    DLL names in its text: OtherModA.dll, OtherModB.dll, xinput1_3.dll, XINPUT1_4.dll, xinput9_1_0.dll (it can load DLLs: LoadLibraryA, LoadLibraryW, GetProcAddress)
    why: lists 1.16.244
...
WORKS                  NewModC.dll
    'NewModC' by AuthorC, plugin version 7.0.0; fixed addresses; no structure promise
    framework: plain SFSE (1 SFSE source path; no CommonLibSF signs); Address Library: no signs
    risk evidence (not a verdict): code patching (VirtualProtect) [most SFSE plugins have this (SFSE's hooks need it)]
    why: lists 1.16.244
...

Frameworks: CommonLibSF 5, plain SFSE 6, can't tell 7
Risk evidence: network 2, process launch 3, runtime DLL loading 10, code patching 17 (of 18 DLLs read)
RESULT: some plugins wait for an update or need testing (may fail: 3, works: 15)
```

The first three lines are the base layer that every plugin needs: the game version, SFSE for that version, and the
Address Library file for it. Then each plugin gets a verdict, a reason and, when there is something to do, what to
do. Fifteen plugins work, and three say they find the game's code by searching for it, so they need a quick test
after an update. The last lines sum it up, and the exit code (1 here) says the same thing to scripts.

Each plugin's `framework` line says what it was built with (see
[Which framework a plugin uses](#which-framework-a-plugin-uses)); a plugin it can't place also gets a
`framework hints` line. The `risk evidence` line lists what the DLL imports that could reach the network, start
programs, load other DLLs or patch code, and the lines under it say which bundled library an import may come from
and which file and DLL names the DLL holds: evidence to look at, not a verdict (see
[What else `dlls` prints about each DLL](#what-else-dlls-prints-about-each-dll)).

What it promises:

- It only reads. It never changes the game's or a mod's files, and it refuses to write its baselines, mods files and
  saved copies in the game folder. `--log` isn't checked for that: give it a file in your own folder.
- It never connects to the internet.
- It works with Steam and Game Pass installs, and with mods managed by Mod Organizer 2 or Vortex.
- It runs on Windows and Linux (Proton installs too), with Python 3.11 or newer and nothing else.

This tool was built with [Claude Code](https://claude.com/claude-code).

## Contents

- [Install](#install)
- [Words used here](#words-used-here)
- [dlls: which SFSE plugins still load](#dlls-which-sfse-plugins-still-load)
- [drift: does my mod need a rebuild](#drift-does-my-mod-need-a-rebuild)
- [The mods file](#the-mods-file)
- [creations: what a Creations update changed](#creations-what-a-creations-update-changed)
- [fingerprint](#fingerprint)
- [scan: what is this program?](#scan-what-is-this-program)
- [Where things are: Steam, Game Pass, MO2 and Vortex](#where-things-are-steam-game-pass-mo2-and-vortex)
- [Exit codes](#exit-codes)
- [Logs](#logs)
- [Known limits](#known-limits)
- [Found a mistake?](#found-a-mistake)
- [Credits and license](#credits-and-license)

## Install

sf-patch-day is a Python program that uses only Python's standard library, so there is nothing else to install. It
needs Python 3.11 or newer.

1. Install Python 3.11 or newer from [python.org](https://www.python.org/downloads/). On the first screen of the
   installer, tick **Add python.exe to PATH**. To check that it worked, open a new Command Prompt and type
   `python --version`. It should print a version number.
2. Download `sf-patch-day-0.9.1.zip` and its `.sha256` file from the
   [releases page](https://github.com/taosecurity/sf-patch-day/releases) and unzip the zip anywhere. If you want
   to check the download, run `certutil -hashfile sf-patch-day-0.9.1.zip SHA256` (on Linux,
   `sha256sum sf-patch-day-0.9.1.zip`) and compare the result with the `.sha256` file.
3. The zip holds one folder, `sf-patch-day-0.9.1`. Open it in File Explorer, click the address bar at the top, type `cmd` and press Enter. A
   Command Prompt window opens in that folder, ready for the commands in this README.
4. Run `.\sf-patch-day.cmd --version`. It should print `sf-patch-day 0.9.1`.

`.\sf-patch-day.cmd` works in both Command Prompt and PowerShell. It only starts `python -I sf-patch-day.py` with the
options you give it, so on Linux type `python3 -I sf-patch-day.py` instead. To check the install
fully, run the tests: `python -I tests/test_sf_patch_day.py`, `python -I tests/test_scan.py` and `python -I tests/test_shared_cases.py` (the shared house cases: damaged files, output paths, odd text). Each ends with `OK`.

**Optional, for `drift` script reading and the function and replaced-script checks only:** download [sf-pex-tools 0.5.1](https://github.com/taosecurity/sf-pex-tools/releases)
the same way and unzip it into a folder named `sf-pex-tools` next to the `sf-patch-day` folder. You can also point
to it with `--pex-tools <folder>` or the `SF_PEX_TOOLS` environment variable.

## Words used here

- **SFSE:** the Starfield Script Extender, which loads `.dll` plugins that add features the game lacks. Each game
  update can break them until they are updated. The game must be started through SFSE for them to load.
- **SFSE plugin:** a `.dll` file in the game's `Data\SFSE\Plugins` folder that SFSE loads when the game starts.
- **Address Library:** a data file that many SFSE plugins use to find game functions after an update. It has one
  file per game version, such as `versionlib-1-16-244-0.bin`.
- **Signature scans:** another way for a plugin to find the game's code, by searching for known byte patterns. It
  needs no Address Library, but it fails if an update changed those bytes.
- **Plugin:** a mod's data file (`.esm`, `.esp` or `.esl`). It adds or changes records in the game.
- **Master:** a plugin that another plugin needs loaded before it. Starfield.esm is the master of nearly every mod.
- **Record:** one thing in a plugin, such as a weapon, a quest, a location or a setting.
- **Override:** a later plugin's copy of a record from an earlier one, which replaces it in the game.
- **FormID:** a record's number, such as `0002B560`. The first two digits depend on the load order.
- **Editor ID:** a record's readable name, such as `MQ101`, used by the Creation Kit and xEdit.
- **Quest stage:** a numbered step of a quest. Scripts move a quest on by setting its stages.
- **BA2:** Bethesda's archive format. Mods pack their scripts, models and textures into `.ba2` files.
- **Papyrus:** Starfield's scripting language. Scripts are compiled into `.pex` files that the game runs, and a
  script's functions can be called by other mods' scripts.
- **Creation:** a mod published on Bethesda's own Creations store.

## dlls: which SFSE plugins still load

Each SFSE plugin DLL carries a small block of version data. It says which game versions the plugin supports and how
it finds the game's code. SFSE reads it when the game starts and turns off plugins that don't fit. sf-patch-day
applies the same rule before you launch, either for the plugins you have installed or for a download you're about to
install.

```
.\sf-patch-day.cmd dlls                                  your installed plugins (the game's Data\SFSE\Plugins)
.\sf-patch-day.cmd dlls "Downloads\SomePlugin-1.2.zip"   a download, before you install it
.\sf-patch-day.cmd dlls "Downloads\SomePlugin.dll"       one DLL
.\sf-patch-day.cmd dlls --game-version 1.16.250          judge your plugins against a version you don't have yet
```

First it reports the base layer:

- **Game version**, read from `Starfield.exe` (or given with `--game-version`).
- **SFSE** for that version (`sfse_1_16_244.dll` for 1.16.244). If it's missing, every SFSE plugin waits for an
  SFSE update.
- **Address Library** file for that version (`versionlib-1-16-244-0.bin`), searched in what you gave and in the
  game's plugin folder.

Then it gives one verdict per DLL:

| Verdict | What it means | What to do |
|---|---|---|
| WORKS | It lists this game version, or it's version independent and what it needs is present. | Nothing. |
| NEEDS ADDRESS LIBRARY | It finds the game's code through Address Library (either format), and the file for this version isn't installed. | Install the new Address Library file when it's released. |
| MAY FAIL | Its version data says it finds the game's code by searching for byte patterns, so SFSE loads it on any version. | It works only if those patterns are unchanged (or, with no pattern-scan signs, if its fixed addresses still fit): test it, or check its page. |
| NEEDS NEWER SFSE | It asks for a newer SFSE than the one installed. | Update SFSE. |
| LOCKED | SFSE refuses it: it doesn't list this version and isn't version independent, SFSE blocks that plugin (or an old version of it) by name, or its version data is damaged (format 0, or no plugin name). A plugin that also lacks its Address Library file is LOCKED too, because SFSE refuses it with or without that file. | Turn it off until its author releases an update or a fixed build. |
| NOT AN SFSE PLUGIN | No SFSE version data (an ASI plugin, a helper DLL, a proxy DLL, or SFSE itself). | Not judged. |
| UNREADABLE | Damaged, or not a Windows DLL. | Download it again. |

Each line also shows the plugin's own name, author and version, and how it finds the game's code. A **hint** line
appears when a DLL's code names an Address Library file but its version data doesn't say so.

Here is the same install from the [Example](#example), judged against a game version that isn't out yet (mod and
author names changed, output shortened):

```
> .\sf-patch-day.cmd dlls --game-version 1.16.250
sf-patch-day 0.9.1 dlls
Game version: 1.16.250 (given with --game-version)
SFSE: NOT FOUND for this game version (sfse_1_16_250.dll is missing). Every SFSE plugin waits for an SFSE update from its authors.
Address Library: versionlib-1-16-250-0.bin NOT FOUND in the folders checked (plugins that use it wait for its update)

LOCKED                 MyMod.dll
    'MyMod' by MyName, plugin version 2; Address Library; no structure promise
    framework: can't tell (no CommonLibSF or SFSE source signs); Address Library: yes (version data, versionlib file name, Address Library text)
    framework hints: its own Address Library reader text: "Address Library not found: ", "Unsupported Address Library file: "; its own game version check text: "Only game version 1.16.244 is supported; not patching"; PDB name MyMod.pdb; RTTI families std 30, other 1
    risk evidence (not a verdict): code patching (VirtualProtect, FlushInstructionCache) [most SFSE plugins have this (SFSE's hooks need it)]
    file names in its text: MyMod.log, versionlib-{}-{}-{}-0.bin (it can write files: CreateFileW, CreateDirectoryW, std::_Fiopen)
    why: lists only 1.16.244 (it uses Address Library but makes no structure promise, so SFSE treats it as locked)
    what to do: SFSE refuses it on this game version: turn it off until its author releases an update
LOCKED                 NewModC.dll
    'NewModC' by AuthorC, plugin version 7.0.0; fixed addresses; no structure promise
    framework: plain SFSE (1 SFSE source path; no CommonLibSF signs); Address Library: no signs
    risk evidence (not a verdict): code patching (VirtualProtect) [most SFSE plugins have this (SFSE's hooks need it)]
    why: lists only 1.16.244
    what to do: SFSE refuses it on this game version: turn it off until its author releases an update
...
NEEDS ADDRESS LIBRARY  NewModB.dll
    'NewModB' by AuthorB, plugin version 1.4.22; Address Library; 1.14.70+ structure layout
    framework: CommonLibSF (12 CommonLibSF source paths, commonlib-shared, 7 RE type names); Address Library: yes (version data, versionlib file name, Address Library text)
    risk evidence (not a verdict): network (ws2_32.dll: ntohl, WSAGetLastError, htons); process launch (CreateProcessA, CreateProcessW); runtime DLL loading (LoadLibraryA, LoadLibraryW, GetProcAddress); code patching (VirtualProtect, FlushInstructionCache; other processes: VirtualProtectEx, WriteProcessMemory, VirtualAllocEx, CreateRemoteThread)
    whose code (a hint, not proof): ntohl, WSAGetLastError, htons, CreateProcessA, CreateProcessW, LoadLibraryA, LoadLibraryW, GetProcAddress, VirtualProtect, FlushInstructionCache, VirtualProtectEx, WriteProcessMemory, VirtualAllocEx, CreateRemoteThread, CreateFileA, CreateFileW, std::_Fiopen, BCryptOpenAlgorithmProvider, BCryptCloseAlgorithmProvider, BCryptGetProperty, BCryptCreateHash, BCryptHashData, BCryptFinishHash, BCryptDestroyHash may come from CommonLibSF, where the BCrypt ones work out a SHA-512 hash and don't use the network; WriteFile, _fsopen, remove, rename, _mkdir may come from spdlog (found in this DLL; the plugin's own code can use the same imports)
    file names in its text: Macros.json, ControlMap_Custom.txt, loadorder.txt, plugins.txt, Profile.json, {}-{}.bin, {}.log (it can write files: CreateFileA, CreateFileW, WriteFile, MoveFileExW, +7 more)
    DLL names in its text: OtherModA.dll, OtherModB.dll, xinput1_3.dll, XINPUT1_4.dll, xinput9_1_0.dll (it can load DLLs: LoadLibraryA, LoadLibraryW, GetProcAddress)
    why: uses Address Library; versionlib-1-16-250-0.bin was not found
    what to do: install the Address Library file for this game version when its author releases it
...

Frameworks: CommonLibSF 5, plain SFSE 6, can't tell 7
Risk evidence: network 2, process launch 3, runtime DLL loading 10, code patching 17 (of 18 DLLs read)
RESULT: some plugins are locked to other game versions; SFSE for this game version is missing (locked: 8, needs address library: 6, may fail: 4)
```

Options:

- `--game <folder>`: the folder holding `Starfield.exe`.
- `--game-version X.Y.Z`: judge against this version instead of the installed one.
- `--json`: print the report as JSON.
- `--verbose`, `--log <file>`: write a troubleshooting log (see [Logs](#logs)).

Paths can be DLLs, zips or folders. A folder you name is searched, including its subfolders and any zips inside them.
The installed plugins folder (when you give no path) is read at its top level only, because SFSE loads only the DLLs
directly in it; a `NOTE` line names each DLL skipped further down, and `--json` lists them as `skipped_dlls`.

### Which framework a plugin uses

Most SFSE plugins are built in one of two ways: on **CommonLibSF**, a large C++ library for Starfield plugins, or on
**plain SFSE**, the plugin API that comes with SFSE and nothing more. For each SFSE plugin, `dlls` reads the DLL's
bytes (it never loads or runs the DLL) and prints a `framework` line:

```
    framework: CommonLibSF (12 CommonLibSF source paths, commonlib-shared, 7 RE type names); Address Library: yes (version data, versionlib file name, Address Library text)
    framework: plain SFSE (1 SFSE source path; no CommonLibSF signs); Address Library: no signs
    framework: can't tell (no CommonLibSF or SFSE source signs); Address Library: no signs
```

The brackets give the evidence that decided it:

- **CommonLibSF** when the DLL holds at least one CommonLibSF source path (such as `commonlibsf\src\SFSE\...`), the
  text `commonlib-shared` (CommonLibSF's shared part), or at least 3 names of CommonLibSF's game classes (its `RE`,
  `REL` and `REX` namespaces).
- **plain SFSE** when there is no CommonLibSF sign and the DLL holds at least one of SFSE's own source paths
  (`sfse_common\...` or `sfse\sfse\...`).
- **can't tell** otherwise. sf-patch-day doesn't guess.

The word "CommonLibSF" on its own is not a sign, because other libraries name CommonLibSF's file formats too. If a
PDB (the debug symbols file) with the same name sits next to the DLL, in the same folder or the same zip folder, it
is read the same way and its signs count too: `(15 CommonLibSF source paths in the DLL, 624 in its PDB, ...)`. The
3-name test for game classes applies to the DLL and the PDB one at a time, because both files often name the same
class.
Many plugins ship without one, and a PDB bigger than 1 GB (512 MB inside a zip) is skipped.

**Address Library** says `yes` when the version data says the plugin uses it, when the DLL names a `versionlib`
file, or when it holds the text "Address Library". `no signs` means none of those were found, not that the plugin
surely doesn't use it.

The framework is information only: it doesn't change the verdict or the exit code. The last lines of the report
count the plugins (`Frameworks: CommonLibSF 3, plain SFSE 7, can't tell 5`).

With `--json`, each SFSE plugin also gets these keys (helper DLLs and unreadable files don't):

- `framework`: `"CommonLibSF"`, `"plain SFSE"` or `"can't tell"`;
- `framework_why`: the text in the brackets;
- `framework_evidence`: `commonlibsf_paths`, `commonlib_shared`, `re_types` and `sfse_paths` (the DLL's counts),
  `exports` (which of `SFSEPlugin_Load`, `SFSEPlugin_Version` and `SFSEPlugin_Preload` it exports), `pdb` (the
  PDB read, or `null`) and `pdb_counts` (the PDB's four counts, or `null`);
- `uses_address_library` (`true` or `false`) and `address_library_evidence` (the list in the brackets).

The report also gets `frameworks`, the three counts.

### What else `dlls` prints about each DLL

Three more lines help you judge a plugin by hand. None of them changes a verdict or the exit code.

**Risk evidence.** Every DLL `dlls` can read gets a line that lists which Windows functions it imports from four
groups: network (anything imported from a networking DLL such as `ws2_32.dll` or `winhttp.dll`), process launch
(`CreateProcessW`, `ShellExecuteW` and the like), runtime DLL loading (`LoadLibraryW` with `GetProcAddress`) and code
patching (`VirtualProtect`, `WriteProcessMemory` and the like):

```
    risk evidence (not a verdict): network (ws2_32.dll: WSAStartup, getaddrinfo, connect); process launch (CreateProcessW); runtime DLL loading (GetProcAddress) [the C runtime imports these itself]; code patching (VirtualProtect, FlushInstructionCache) [most SFSE plugins have this (SFSE's hooks need it)]
    risk evidence (not a verdict): none of the four kinds in its imports
```

An import shows what a DLL **can** call, not what it does. Nearly every SFSE plugin patches code, because SFSE's hooks
need `VirtualProtect`, so those names carry a note instead of looking like a warning. Programs built with the static
C runtime also import `LoadLibraryExW` and `GetProcAddress` for themselves, and `ShellExecute` also opens web pages
and folders. Only function names from sf-patch-day's own table are printed. The report ends with a summary line such
as `Risk evidence: network 1, process launch 1, runtime DLL loading 3, code patching 3 (of 3 DLLs read)`. A damaged
import table is noted and skipped, never fatal. An import table that isn't fully read (damaged entries, more than
20,000 imported functions, more than 4,096 imported DLLs in one table, or a file with more than 96 sections, whose
imports aren't read at all) says so on its line, as `(import table not fully read: ...)`, and the summary adds how many
DLLs that was.

**Signature scans, only with evidence.** A DLL's version data can claim that it finds the game's code by signature
scanning. `dlls` now looks for signs of a scanner in the DLL: byte-pattern text such as `48 8B ?? ?? E8 ?? ??` (a
whole text string of six or more hex bytes or `?`/`??` wildcards, with at least one wildcard or at least one byte
that holds a letter A-F, so `40 53 48 83 EC 20` counts but a table of digit-only numbers doesn't), scanner words
such as "FindPattern" or "find pattern", or a scanner class name. With signs the plugin reads
`signature scans`. Without them it reads `says signature scans, but no pattern-scan signs found`, and a plugin that
SFSE would load only because of that claim (it doesn't list this game version or use Address Library, and it promises
no game structures or the 1.14.70+ layout) gets the MAY FAIL reason "version independent by its version data's
signature-scan claim, but no pattern-scan signs were found (not proof: a scanner can keep its patterns as byte
arrays), so it may use fixed addresses and refuse to load or crash on this version", and the what to do line "SFSE
loads it, but it may use fixed addresses that changed on this version. Test it, or check its page".

"No pattern-scan signs" means no text signs were found. It is not proof: a scanner that stores its patterns as byte arrays, or as
pattern text inside a longer string, leaves none. The verdict is still SFSE's rule and is not changed.

**Whose code.** A DLL often has libraries built into it, and their imports aren't the plugin's own choice. When the
DLL holds text from Dear ImGui, CommonLibSF or spdlog, a `whose code` line names the risk imports and file-writing
imports that library is known to use. It is a hint, not proof: the plugin's own code can use the same imports. The
line also covers seven `bcrypt.dll` functions that CommonLibSF's hash code calls. They work out a SHA-512 hash and
don't use the network. They are put down to CommonLibSF only when the DLL imports all seven. Two
more lines list the file and DLL names found as text in the DLL, without their folders, beside what it can write or
load. A DLL whose only loading import is `GetProcAddress` gets "it can find functions by name" instead of "it can load DLLs", because that function alone loads no DLL. A message can end in a file name too, so text with spaces counts as a name only when no word after a space starts
with a lowercase letter (`User Data.json`, but not `Failed to load config.ini`). Each of the three lines shows only when it has something to say, as in the [Example](#example). `scan` doesn't
show them.

**Framework hints.** For a DLL whose framework is "can't tell", a `framework hints` line lists what could still place
it: well-known libraries named in its type information (`spdlog`, `fmt`, `toml`, `DKUtil` and a few more), SFSE's own
plugin API types (`SFSETaskInterface` and the other four), quoted text from its own Address Library reader or game
version check (cut to 80 characters, with unusual characters shown as `\xNN`), the file name of its PDB (the name
`SFSEPlugin.pdb` is noted as a plain SFSE plugin template's), and how many type names each outermost namespace has
(`RTTI families`, up to 8 named), or `no RTTI`. A library name or a PDB name is a hint, not proof of a framework:
other plugins use `spdlog` and `fmt` too. The `Frameworks:` counts stay as they are. Two real examples:

```
    framework hints: libraries spdlog, fmt, toml, Xbyak (CommonLibSF plugins use spdlog and fmt, but so do others); PDB name NewModA.pdb; RTTI families std 41, spdlog 93, toml 14, Hooks 4, Xbyak 4, fmt 2, MoreHooks 1, other 1
    framework hints: its own Address Library reader text: "Address Library not found: ", "Unsupported Address Library file: "; its own game version check text: "Only game version 1.16.244 is supported; not patching"; PDB name MyMod.pdb; RTTI families std 30, other 1
```

With `--json`, each readable DLL also gets `imports` (`dlls`, `count`, `delayed`, `problem`) and `risk` (`network`,
`process_launch`, `dll_loading` and `code_patching`, each with its `imports` and `note`; `network` also has `dlls` and
`unlisted`, the count of other functions per networking DLL, and `code_patching` has `other_process` and `text`) and
`whose_code` (`libraries`, each with its `name` and `imports`; `write_imports`; `hash_imports`, whichever of the seven
`bcrypt.dll` functions above the DLL imports, with or without CommonLibSF; `file_names`; `dll_names`); each SFSE plugin gets
`signature_scan_evidence` (`null` unless its version data claims signature scans, `[]` when it does but nothing was
found); a "can't tell" plugin also gets `framework_hints` (`libraries`, `sfse_api_types`, `address_library_text`,
`version_check_text`, `pdb_name`, `rtti_families` and `rtti_other`). The report gets `risk_counts` (the four counts) and
`risk_dlls_read`.

The text report never shows a control character from a DLL: in any text taken from a DLL, a zip member name or a file name, an escape code, a newline or an invisible direction mark is shown as `\xNN` (or `\uNNNN`, or `\UNNNNNNNN` above U+FFFF), so a hostile DLL can't rewrite your terminal or fake a report line. The troubleshooting log (`--verbose`, `--log`) and the `RESULT: CANNOT CHECK` line of a run that stops escape their text the same way. The invisible format characters are escaped too, so a name that uses a zero-width joiner (U+200D) or a soft hyphen (U+00AD) shows it as `\u200d` or `\xad`. Other text prints as it is.

## drift: does my mod need a rebuild

This part is for mod authors whose mod builds on records in another plugin: Starfield.esm, a DLC such as Shattered
Space, a Creation, or another author's mod. You list the records, quest stages and script functions your mod uses,
and the scripts it replaces with its own copy. sf-patch-day takes a baseline and, after an update, tells you whether
any of them changed.

```
.\sf-patch-day.cmd drift init MyMod.esm -o mods.json                       1. a starting list from your plugin
.\sf-patch-day.cmd drift snapshot --mods mods.json -o baseline.json         2. the baseline, while your mod works
.\sf-patch-day.cmd drift check --mods mods.json --baseline baseline.json    3. after each game or Creation update
```

1. `init` lists every master record your plugin overrides (ships a changed copy of). Any change to those means
   rebuild. With sf-pex-tools installed, it also reads your mod's compiled scripts and adds the master script
   functions they call, the master quest stages they set and the master scripts your mod replaces (see
   [What init finds in your scripts](#what-init-finds-in-your-scripts)).
   Without sf-pex-tools it says so, and you add the functions, quest stages and replaced scripts by hand (see
   [The mods file](#the-mods-file)).

   When init finds nothing it can watch by name (no overridden master records with Editor IDs, or none whose
   master the plugin lists, which it notes as possibly damaged or unusual, and nothing from the scripts), it writes
   a mods file with nothing in it yet and says so: add at least one entry before you run `snapshot`.
2. `snapshot` records facts about each listed record: its FormID, type, a hash of its contents, its quest stages
   and condition count, the argument count of each listed script function, and two hashes (of the
   file and of its code) of the master's own copy of each script your mod replaces. Take it when your mod is built and
   working. Keep `mods.json` and `baseline.json` with your mod's source.
3. `check` compares the installed masters with the baseline.

A real `init` run on a script-only mod that changes no master records (mod name changed), with sf-pex-tools in a
folder next to sf-patch-day:

```
> .\sf-patch-day.cmd drift init ..\MyMod\MyMod.esm -o mods.json
wrote mods.json: 0 overridden record(s), 40 master script function(s) your scripts call and 15 master quest(s) they set stages on, in 1 master(s)
  read 4 of your mod's own script(s) with sf-pex-tools 0.1.0 (C:\temp\patchday-example\sf-pex-tools)
  Starfield.esm: 15 record(s), 15 with quest stages, 40 function(s) in 15 script(s) from Starfield - Misc.ba2
Next: check the file, add anything else your mod relies on, then run drift snapshot (with sf-pex-tools, for the script checks).
```

A real run, with a mods file that lists one quest and one global from Starfield.esm:

```
> .\sf-patch-day.cmd drift snapshot --mods mods.json -o baseline.json
Starfield.esm: 2 record(s) (0 not found), highest own FormID 3FFD59, probe 3FFD49
wrote baseline.json

> .\sf-patch-day.cmd drift check --mods mods.json --baseline baseline.json
OK     Starfield.esm: unchanged since 2026-11-20 (MyMod.esm)
RESULT: no change (exit 0)
```

Each line of a `check` report starts with a level:

- `OK`: the master file is unchanged.
- `NOTE`: the master changed, but not in anything your mod uses, or a name in your mods file needs checking. It's
  worth a look, but no rebuild is needed.
- `WARN`: a folder holds several files whose names differ only in case (Linux and Proton), so the game may load a
  different copy than the one checked: remove the extra copies. Or your mods file has a key that sf-patch-day
  doesn't know, so nothing under it is checked: correct its spelling (see [The mods file](#the-mods-file)).
- `ACTION`: something your mod uses changed. A copied record changed, a record or quest stage is gone, a FormID
  moved, a script function is gone or takes a different number of arguments, or a master script your mod replaces
  changed, is new or is gone. Rebuild, and retest. The last line
  then reads `RESULT: ACTION NEEDED: rebuild the mods named above (exit 2)`.
- `SKIP`: a check couldn't run (function and replaced-script checks without sf-pex-tools, or a record, function or
  replaced script the baseline doesn't hold).

Options:

- `--data <folder>`: the game's Data folder (found automatically).
- `--plugin-dir <folder>`: a folder searched first for masters. Repeat it for several.
- `--pex-tools <folder>`: where sf-pex-tools is. `init` reads your scripts with it; `snapshot` and `check` compare
  the listed functions and replaced scripts with it. Without this option, sf-patch-day looks in `SF_PEX_TOOLS` and then in a
  `sf-pex-tools` folder next to its own.
- `--json`: print the `check` report as JSON.
- `--force`: let `init` and `snapshot` overwrite their files. Take a new baseline only after you rebuild your mod,
  never instead of `check`, and read the next paragraph first if `check` named something it didn't compare.
- `--verbose`, `--log <file>`: write a troubleshooting log.

A function you add to `functions` after the snapshot isn't in the baseline, so `check` prints `SKIP` (exit 1), names
it and doesn't compare it. The same goes for the functions of a master you add, and for a baseline taken without
sf-pex-tools. An update since the snapshot may have changed a function's arguments, and a new baseline would hide
that. So compare each named function with the calls in your scripts by hand first, rebuild if you need to, and then
run `snapshot --force`. A record you add to `records` after the snapshot gets the same `SKIP` once the master has
changed since the snapshot, and so do the records of a master you add: compare each named record with what your mod
relies on, such as its copy of the record. A listed record that the snapshot looked for and didn't find (a wrong Editor
ID or type, for example) gets the same `SKIP`, once the master has changed. When such a function or record isn't in the
master now either, the `SKIP` line says so: check the name, and if it's right, an update removed it, before or after the
snapshot.

Names are matched the way the game matches them: Editor IDs, script paths and function names ignore case, and
record types are read in upper case. A stage, script or function that is missing now and was also missing
when you took the baseline is a `NOTE` (check the name), not a rebuild. A record in that state is a `SKIP` (see above). A baseline taken before 0.8.1 doesn't hold the
functions it missed, so those get a `SKIP`. `snapshot` already names the records it
can't find on its summary line, and `check` compares records again only after the master changed, so check the
snapshot's line for typos.

A baseline holds:

- the sf-patch-day version, the date, and the sf-pex-tools version when sf-pex-tools was used;
- for each master: its file name, size, modification time and hash, and its highest own FormID and probe FormID;
- for each listed record: its Editor ID, type, FormID and a hash, and a quest's stage numbers, or the condition count
  and a hash of the conditions (for condition forms and story manager nodes);
- for each listed function: its script's path, its name and its argument count;
- for each replaced script: its path, the archive's name and two hashes.

It never holds record contents or script code, so you can keep it in a public repository. One thing to check first:
when `snapshot` says the function or replaced-script checks were skipped because sf-pex-tools couldn't be loaded or is
too old, the baseline holds that message too, with the folder's path.

## The mods file

The mods file is a JSON file that lists what your mod relies on. [examples/mods.example.json](examples/mods.example.json)
is a made-up example, and [examples/mods.schema.json](examples/mods.schema.json) describes the format.

```json
{
 "mod": "MyQuestTweaks.esm",
 "masters": {
  "ExampleCreation.esm": {
   "ba2": "ExampleCreation - Main.ba2",
   "records": [
    {"edid": "EC_StartConditions", "type": "CNDF", "copied": true},
    {"edid": "EC_MainQuest01", "type": "QUST", "stages": [100, 200]}
   ],
   "functions": {"scripts/ExampleCreation/EC_MainQuest01Script.pex": ["GiveReward"]},
   "replaces": ["scripts/ExampleCreation/EC_DoorScript.pex"]
  }
 }
}
```

- `masters`: one entry per master plugin, by file name.
- `records`: each record your mod relies on, by Editor ID. Set `copied: true` when your plugin ships a copy of it,
  and list in `stages` the quest stages your scripts set.
- `type` (four letters, such as QUST) is optional. When every record has one, scanning a big master such as
  Starfield.esm is much faster. `why` and `used_by` are notes shown in the report.
- `functions`: the master's script functions your scripts call by name, listed by script path inside `ba2`. These
  checks need sf-pex-tools.
- `replaces`: the master's scripts that your mod ships its own copy of, by script path (see
  [Scripts your mod replaces](#scripts-your-mod-replaces)). These checks need sf-pex-tools too.

`snapshot` and `check` name each key that they don't know, such as `record` for `records`, or `replaces` beside
`masters` instead of inside a master's entry, in a `WARN` line. Nothing under such a key is checked. `check` then ends with exit 1, or 2 when
something needs a rebuild. `snapshot` still writes the baseline. A key written twice in the same place, such as two
`records` lists for one master, is refused (exit 3), because only the last one would count.

### Scripts your mod replaces

When your mod ships its own copy of a master's script, the game runs your copy, and an update that changes the
master's script doesn't reach your players. `check` tells you when that happens. `snapshot` reads the master's own
copy of each script listed under `replaces`, from that master's archives (`<Master> - <name>.ba2`), never from a
loose file, and `check` compares the code. A script that was only compiled again, or only moved to another archive
of the same master, counts as unchanged. So does one where only upper and lower case differ, also in text, because
the compiler can change that by itself. Two limits remain. A letter-case change in the name of a variable, property,
function or local variable can still show as CHANGED, because the names are sorted before they are compared. And
versions of sf-pex-tools before 0.3.0 list Auto properties whose names start with `temp` alike, so with them an
update that only swaps two of them shows as unchanged.

Another version of sf-pex-tools can list the same code differently. So when a script shows as CHANGED and the
baseline was taken with another version, or doesn't say which (one taken before 0.9.0), the line says so: run
`check` again with the version you used for the snapshot (`--pex-tools <its folder>`). If the script still shows as
CHANGED, the version isn't the reason. It stays `ACTION` (exit 2).

When one of the master's archives can't be read, or none is found, both
commands stop with exit 3 and name it. They also stop when sf-pex-tools can't read a listed script: versions
before 0.3.0 can't read one that checks for an array type (`is Form[]`). Take that script out of `replaces` and compare it
by hand. Opening all of Starfield's general archives added about 25 seconds to each run on one PC.

This run uses made-up files. The master's update gave a function of the replaced script a new argument:

```
> .\sf-patch-day.cmd drift init MyMod\MyMod.esm -o mods.json --data Data
wrote mods.json: 0 overridden record(s), 0 master script function(s) your scripts call and 0 master quest(s) they set stages on, in 1 master(s)
  read 1 of your mod's own script(s) with sf-pex-tools 0.5.1 (C:\Tools\sf-pex-tools)
  ExampleCreation.esm: 0 record(s), 1 script(s) your mod replaces
Next: check the file, add anything else your mod relies on, then run drift snapshot (with sf-pex-tools, for the script checks).

> .\sf-patch-day.cmd drift snapshot --mods mods.json -o baseline.json --data Data
ExampleCreation.esm: 0 record(s) (0 not found), highest own FormID 000000, probe 000000, 1 replaced script(s)
wrote baseline.json

> .\sf-patch-day.cmd drift check --mods mods.json --baseline baseline.json --data Data
OK     ExampleCreation.esm: unchanged since 2026-12-22 (MyMod.esm)
ACTION   scripts/EC/DoorScript.pex: CHANGED in ExampleCreation - Main.ba2, and MyMod.esm replaces it: compare the new source with your copy and rebuild
RESULT: ACTION NEEDED: rebuild the mods named above (exit 2)
```

A mods file written before 0.8.0 has no `replaces`, so `check` says nothing about replaced scripts: run `init` again
(into a new file, and copy over what you added by hand), or add the list yourself. A baseline taken before 0.8.0, or
without sf-pex-tools, gives a `SKIP` (exit 1) for the listed scripts: they weren't compared. An update since that
baseline may have changed the master's copy, and a new baseline would hide it. So compare the master's copy with
yours by hand first, rebuild if you need to, and then run `snapshot --force`.

### What init finds in your scripts

With sf-pex-tools, `init` reads the scripts your plugin names (the scripts attached to its records, and the
fragment and alias scripts of its quests, dialogue, scenes, packages, perks and terminal menus) and the compiled
scripts (`.pex`) your mod ships: loose ones under `Scripts\` next to the plugin, and the ones in its own archives
(`MyMod - Main.ba2` and other `MyMod - <name>.ba2` files next to it). When a Creations build folder holds both
`MyMod - Main.ba2` and `MyMod - Main_xbox.ba2` (or `_ps5`), only the PC archive is read. The masters' scripts come
from their own archives (such as `Starfield - Misc.ba2`) in the Data folder and `--plugin-dir` folders.

Which copy of a script counts follows the game's rule: a loose file beats every archive, and a later archive beats
an earlier one. So when your mod ships its own changed copy of a master's script (in its archive, or loose), that
copy is your mod's own script, not the master's, and your mod is never listed as its own master. `init` lists each
such script under that master's `replaces`. When a `note:` line says that an archive couldn't be read, its scripts
aren't in the mods file: fix that archive and run init again.

Where your plugin sits matters for loose scripts:

- In its own folder (your source folder, or a mod manager's folder for this mod), every loose `.pex` under
  `Scripts\` is your mod's.
- In the game's Data folder (or a `--plugin-dir` folder), `Data\Scripts` holds every mod's loose scripts. There a
  loose script counts as yours when its namespace (the part before the first `:`, such as `MyMod` in
  `MyMod:QuestScript`) is one your plugin's scripts or your archive use and no master uses, or, for a script with
  no namespace or a `Fragments:` script, when your plugin names it or one of your mod's own scripts uses it (as a
  helper it calls with `callstatic` or a parent it extends; a type it only declares isn't enough). A `note:` line
  lists the scripts taken in that way.
- There, a helper whose functions are all native (the script of an SFSE plugin, whose code is in its DLL) is left
  out: it's another mod's, and there's no code in it to read.
- In the Data folder, a master installed loose is recognized by the scripts its own records name. A loose copy of
  a master script there could be any mod's, so init reads the master's archive copy and doesn't list the script
  under `replaces`. A `note:` line names up to 20 of them: add your own to `replaces` by hand, or run init on the
  plugin in your mod's own folder.
- Settled limits in the shared Data folder: a bare helper taken in through `callstatic` or a parent can bring in
  its own `callstatic` targets and parents too, and a bare script the mod only holds in a property or variable
  isn't read. Run init on the plugin in your mod's own folder to avoid both.

From the code it adds:

- Each master script function your scripts call, under the script that defines it. A call to a function a script
  inherits is listed under the parent that defines it, such as `scripts/scriptobject.pex` for `StartTimer`. The
  master's archive goes in `ba2`. If a call passes a different number of arguments than the installed master's
  function takes, or calls a function no master script defines now, init says so in a `note:` line: your mod was
  built against another version of the game, so rebuild it.
- Each master quest your scripts call `SetStage` or `SetCurrentStageID` on, with the stage numbers, when the quest
  is a script property your plugin fills (or the quest itself, when your plugin attaches the script, or a quest
  fragment script, to an override of a master quest). A stage number counts when it is written in the script or
  comes from an Int property your plugin fills. Quests and stages handed down through your script's own functions,
  such as `Step(MyQuest, 100)` calling `akQuest.SetStage(aiStage)`, are followed too. A quest your plugin overrides
  keeps its `copied: true` record and gets the stages added.
- A master's own fragment and alias scripts, kept in your plugin's copy of a master record, are the master's and
  aren't read for stages. So is a master's attached script that the master's copy of the record already has, with
  the same values for the quest and stage properties it reads. A master script your plugin adds to the record, one
  whose quest or stage property your plugin changes, or one your mod ships its own copy of, is read as yours (and so
  is one on a record whose master copy can't be read or whose master isn't installed; the log says which).

What it can't see: a quest or stage number worked out while the game runs (a variable, a calculation, a number
above 65535, a quest found with `Game.GetForm` or `GetOwningQuest()`), and calls made through another object's own
functions. Such a quest is left out, and a quest with an unknown stage says so in its `why` text.

A loose script in the Data folder that doesn't match the rules above is left out; to have init read all of your
loose scripts, run it on the plugin in your own folder. Script properties of type Var (which the Creation Kit
can't fill) are skipped.

A mod with more than 5,000 scripts of its own is read up to that limit, with a `note:` line that says at least how
many more weren't read (the scripts those reference aren't found, so there may be more). A script that wasn't read
still counts as your mod's for the records it's attached to.

When a record's fragment scripts can be read two ways that both fit (Mutagen and xEdit lay out an empty fragment
script name differently), init uses the usual layout for that record type and says so in a `note:` line per record
type, with up to 20 FormIDs (the `--verbose` log lists every one).

Check the file and add anything else by hand. The same mod and the same game files always give the same file.

## creations: what a Creations update changed

The game keeps a list of the Creations you have installed in `ContentCatalog.txt`: each one's title, version and
files. `creations` compares that list with a copy it saved on an earlier run, and lists the Creations that were
added, removed or updated since then. Run it after a game update or a visit to the Creations menu, before you test.

Titles and file lists come from other authors, so `creations` (like `drift`) shows control, format and
line-separator characters in them as `\xNN`, `\uNNNN` or (above U+FFFF) `\UNNNNNNNN`, as `dlls` does.

```
.\sf-patch-day.cmd creations
```

The first run saves a copy of the catalog and reports nothing. Run it again after the next update to see what
changed. This run uses two made-up catalogs (every name in it is made up):

```
> .\sf-patch-day.cmd creations
Creations catalog: C:\Users\Player\AppData\Local\Starfield\ContentCatalog.txt (4 Creations)
Compared with: C:\Users\Player\AppData\Local\sf-patch-day\ContentCatalog-saved.txt (saved 2026-11-20 14:03, 4 Creations)
ADDED   Example Outfits (TM_55555555-5555-5555-5555-555555555555) version 1.2.0, files: ExampleOutfits.esm, ExampleOutfits - Main.ba2
REMOVED Old Example Patch (TM_22222222-2222-2222-2222-222222222222) version 0.9.0, files: OldExamplePatch.esm
UPDATED Example Ships (TM_11111111-1111-1111-1111-111111111111): version 1.0.0 -> 1.1.0; files added: ExampleShips - Textures.ba2
Unchanged: 1. Timestamp-only changes (the game rewrites these when you load a save): 1, not shown.
RESULT: CHANGES: 1 added, 1 removed, 1 updated. Test these Creations before you play; run with --save to make this the new saved copy.
```

- **Where it looks:** `%LOCALAPPDATA%\Starfield\ContentCatalog.txt`, for Steam and Game Pass alike. On Linux
  (Proton), the same folder inside each Steam library's `compatdata/1716740` prefix. Give another file with
  `--catalog <file>`. The game's file is only read.
- **The saved copy:** `%LOCALAPPDATA%\sf-patch-day\ContentCatalog-saved.txt` (on Linux,
  `$XDG_STATE_HOME/sf-patch-day`, by default `~/.local/state/sf-patch-day`). It is an exact copy of the game's file,
  so you can open it. Give another file with `--saved <file>`. sf-patch-day refuses a saved copy in the game folder
  or in the folder that holds the catalog.
- **The saved copy stays as it is** until you add `--save`, so running the command twice shows the same report.
  When you have looked at the changes, run it with `--save` to make the current catalog the new starting point.
- **What counts as a change:** a Creation's version, title, files (compared without regard to upper or lower
  case), size, or whether it is achievement-friendly, and any field a later game version adds. The version is
  shown without the date number the game puts in front of it (`1757190740.1.0.0` shows as `1.0.0`); `--json` keeps
  it whole. When only that date number changed, the line says `re-uploaded (same version 1.0.0)`. The `Timestamp` field is never compared, because the game rewrites it when a save loads. Those entries
  are only counted, and `--verbose` lists their IDs.
- **JSON:** `--json` prints `counts`, `added`, `removed`, `updated` (each with its `changes`), `result` and `exit`.
- **Exit codes:** 0 no changes (or a first copy saved), 1 changes, 3 can't check (the catalog is missing or broken,
  or the saved copy is broken; the message says how to fix it).

## fingerprint

`fingerprint` prints two FormIDs of a plugin: its probe FormID and its highest own FormID. The probe is its newest
record of a type that `Game.GetFormFromFile` always finds (QUST, GLOB, KYWD, FLST, MISC or WEAP, in its own group).
A mod that checks in game whether a master has been updated can probe the FormID just above these: if it exists,
the master has new records.

```
> .\sf-patch-day.cmd fingerprint ShatteredSpace.esm
ShatteredSpace.esm: probe FormID 176200 (highest own FLST/GLOB/KYWD/MISC/QUST/WEAP in its own group), highest own FormID 1764C2 (over all records)
```

## scan: what is this program?

`scan` reads a Windows program or DLL without running it and tells you what it is, whether it's signed, what it
imports and whether it shows signs of going online. Use it on a downloaded tool or mod DLL before you trust it. It
reads files, folders and zips; in folders and zips it reads every `.exe` and `.dll`.

```
> .\sf-patch-day.cmd scan "D:\Downloads\SomeTool\SomeTool.exe"
sf-patch-day 0.9.1 scan
Read only: nothing was run, loaded, unpacked or sent anywhere. Everything below is evidence, not a verdict.

== SomeTool.exe
  file: 523,776 bytes, SHA-256 b32fe7e4...
  what it is: 64-bit x64 Windows program, windowed (GUI); native code, nothing packed found
  signed: no, no embedded signature (Windows signs its own files through catalogs, which this check doesn't read)
  imports: 16 DLLs, 150 functions: kernel32.dll (42), winhttp.dll (10), ...
  risk evidence (not a verdict): network (winhttp.dll: WinHttpConnect, WinHttpOpen, +8 more); process launch (CreateProcessW)
  web addresses (1): https://api.github.com/repos/someone/SomeTool/releases/latest
  network signs: network imports, web addresses
  how sure: static signs show what it could do, not what it does

Read 1 of 1 program file(s): 1 with network signs, 0 signed (0 valid on this PC).
RESULT: SCANNED (evidence only, not a verdict)
```

(This example is shortened, and the tool's name is made up.)

What each line means:

- **what it is:** 32 or 64 bit, program or DLL, and how it was made. The list under it names what matters for
  reading the rest: a **.NET** program (its native imports show only `mscoree.dll`; read it with a .NET decompiler
  such as ILSpy), a **.NET launcher** or **single-file app**, **PyInstaller** (a Python app bundled in a program),
  an **NSIS** or **Inno Setup** installer, a self-extracting archive, **UPX** or another packer (a code section
  that looks compressed or encrypted), **Go**, or an **SFSE plugin** (run `dlls` for its version verdict).
- **signed:** whether the file has an embedded Authenticode signature, who it claims to be from, and, on Windows,
  whether Windows itself accepts it: `valid`, `untrusted` (often a self-made certificate), `modified` (the file
  was changed after signing), `expired` and others, each with its meaning. Windows checks it offline: no
  revocation check, and certificates come only from the PC's cache. A file inside a zip, or on Linux, is
  reported as "not checked". The signer is shown as "by" a name only when Windows accepted the signature, and
  that name is the one Windows read from the certificate it checked. Otherwise it reads "claims to be from" the
  name "(not confirmed)", because anyone can write any name into a certificate. When the signature holds more
  than one certificate that fits the signer and Windows didn't confirm one, no name is shown.
  Windows' own files are signed through catalogs, which this check doesn't read, so they show as not signed.
- **imports:** each imported DLL with its number of functions, and the same `risk evidence` line as `dlls`
  (network, process launch, runtime DLL loading and code patching).
- **web addresses, host names, IP-address-like text:** found in the file's text (plain and UTF-16). Version
  numbers that look like addresses (1.0.0.0) are left out, and so is UTF-16 address-like text right after a name that
  ends in "Version" (the entries of a program's version resource). Certificate, schema and license addresses are counted
  as "usually harmless" and not listed (add `--show-strings` to see them), and they are no network sign. That goes for
  those in a PyInstaller program's Python code too. Addresses inside the signature itself are skipped.
- **network names in its text but not in its imports:** network DLL or function names written in the file but
  not imported. A program that loads DLLs at run time can reach them this way. Only plain text is searched for these
  names, not UTF-16.
- **.NET network names:** for .NET programs, names such as `HttpClient` and `System.Net.Http`.
- **PyInstaller bundle:** the Python version, the app's entry scripts, the other packages bundled (libraries, or
  the app's own code), the network modules bundled (`urllib.request`, `socket` and others; bundled isn't proof
  they're used), web addresses and network names found in the app's own scripts, and how many web addresses and
  which network names the other packages hold (add `--show-strings` to see them by module). `requests`, `socket` and
  `websocket` are also plain words, so in a longer text they count only where code would use them, such as
  `import requests` or `requests.get`. Add `--list-bundle` to list everything bundled. `scan` reads only the app's entry scripts, the module archive and
  the modules in it that aren't Python's or PyInstaller's own, as text, not decompiled. If one of these lies past
  the end of the archive, or its data is cut short or damaged, the report counts it and names it as one that
  couldn't be read. Python's own modules, bundled DLLs and data files are only listed: `scan` doesn't open them
  or check that they are whole. That includes Python code that a program keeps in files outside the module archive.
- **network signs:** a one-line summary. "web addresses only" usually means a home page or help link. "network signs
  in other bundled Python packages" can come from a library or from the app's own code: the PyInstaller lines name the
  packages. "none found in what could be read" and "web addresses only in what could be read" mean that a part of the
  program wasn't read: it is packed, an installer or a self-extracting archive, its import table couldn't be read in
  full, or it is a PyInstaller program that couldn't be read in full or that has DLLs and programs bundled in it, which
  `scan` only lists. For a .NET launcher or single-file app, "none found in the launcher" says where
  the program's own code is, and only the "web addresses only" line has the words "in what could be read". `how sure`
  says which it is.
- **how sure:** what limits the evidence, such as a packed file, a .NET program, bundled Python code that
  couldn't be read, or bundled DLLs and programs that weren't opened.

Options: `--json` prints the report as JSON (each file's `what`, `built_with`, `signature`, `imports`, `risk`,
`exports`, `text`, `pyinstaller`, `network_signs` and `how_sure`; under `pyinstaller`, `unreadable` names up to 50
of the bundled files that couldn't be read, mostly with the reason, and `unreadable_count` counts them all, with the modules of one archive whose names couldn't be read as one entry); `--show-strings` lists every address and name
instead of the first 15; `--list-bundle` lists a PyInstaller program's contents. Exit 0 when every file was read,
3 when a file or path couldn't be read (the others are still reported).

### What changed between two releases

`scan --compare <old> <new>` takes two zips or two folders (or one of each), such as a tool's last release and its new
one. It lists the files added, removed and changed by SHA-256. For each changed program it lists the imports added and
removed, the link time, the signature, the findings that changed and `how sure`. Usually harmless addresses
(certificates, schemas, licenses) that were added or removed are only counted, on their own line. A `how sure` note that is
true of one release only starts with `old:` or `new:`. A real run on two releases of one of
our tools, with the names changed and the output shortened:

```
> .\sf-patch-day.cmd scan --compare SomeTool-1.0.0.zip SomeTool-1.0.1.zip
sf-patch-day 0.9.1 scan --compare
Read only: nothing was run, loaded, unpacked or sent anywhere. Everything below is evidence, not a verdict.
old: SomeTool-1.0.0.zip
new: SomeTool-1.0.1.zip
each side keeps everything in one folder (SomeTool-1.0.0 and SomeTool-1.0.1): names are compared inside it
...
CHANGED  README.md (262,780 -> 263,110 bytes)
  SHA-256 old 0aa5f7f060b1652958b945ba65e518e82acdced607916234e18307d4745df18b
  SHA-256 new 10571aa04af43e4d3916d7f8e93655b06b724c7aef292189c03fe030b9abfa76
CHANGED  SomeTool.exe (51,673,497 -> 51,673,739 bytes)
  SHA-256 old fb0584bf2d81619716229150c58aaeb08d47c0e763da15a4cee0a6f8905cbf4a
  SHA-256 new 90ac5c8e4f50bf4347083e26f8529e658ac8ee55b46ebeb3c393eabb12f44e2a
  link time: 2026-11-19 23:28:00 UTC in both
  signature: unsigned in both
  imports: the same
  findings: the same
  how sure: .NET single-file app: the .NET code bundled inside wasn't read (a self-contained app also carries all of .NET, network parts included), so its network use can't be seen here; it loads DLLs at run time, so it can reach functions that aren't in its imports; static signs show what it could do, not what it does

RESULT: COMPARED: 0 added, 0 removed, 5 changed, 5 unchanged (evidence only, not a verdict)
```

When a side keeps all its files in one top folder (often named by version; letter case doesn't count) and more names
match without it, names are compared inside that folder, and the report says so. Added programs and zips aren't looked into: run `scan` on them.
For a changed zip inside a release, only its size and hash are given: run `scan --compare` on its old and new copy. `--json`
gives `old`, `new`, `top_folders_ignored`, `added`, `removed`, `changed` (each with `program`: `link_time`, `signature`,
`imports`, `findings`, `harmless_addresses` (the numbers `added` and `removed`), `how_sure` and `problems`), `unchanged`, `summary`, `problems` and `exit`. A program that holds
no link date (most .NET DLLs and Go programs) shows `none`, and `null` in `--json`. Go and Rust programs store their
texts back to back, so an address in one can end with the start of the next text, and the same address can be listed
as both added and removed; a NOTE says so. The files and modules bundled in a PyInstaller program are compared by name
only, so one that changed under the same name isn't listed; a NOTE says that too. Exit 0 when every file
was read, 3 otherwise, or when there was nothing to compare; differences don't change the exit code. A program read only
in part (see [Exit codes](#exit-codes)) counts as read, and a NOTE under it says what is missing. A large program takes a
while (about half a minute to compare two releases of a 51 MB one).

## Where things are: Steam, Game Pass, MO2 and Vortex

Without `--game` or `--data`, sf-patch-day looks for the game in this order:

1. **Steam:** the Steam folder from the registry and `C:\Program Files (x86)\Steam`, plus every library in
   `steamapps\libraryfolders.vdf`, as `<library>\steamapps\common\Starfield`. On Linux: `~/.steam/steam`,
   `~/.local/share/Steam` and the Flatpak Steam folder.
2. **Game Pass:** `<drive>:\XboxGames\Starfield\Content` on every drive. SFSE doesn't support the Game Pass
   version, so `dlls` says so. `drift` works normally. On Game Pass give `--game-version` to `dlls`,
   because sf-patch-day can't read the version from the Game Pass program file.

Vortex keeps mods in its staging folder and deploys them into Data. MO2 never copies them there. It keeps them in its own
folders and shows them only to programs it starts:

- **Mod Organizer 2:** each mod is a folder under `mods\` (by default in `%LOCALAPPDATA%\ModOrganizer\Starfield`,
  or next to `ModOrganizer.exe` for a portable install). Check them with
  `.\sf-patch-day.cmd dlls "%LOCALAPPDATA%\ModOrganizer\Starfield\mods"`, and give a master that lives in a mod folder to
  drift with `--plugin-dir "<that mod's folder>"`.
- **Vortex:** the staging folder, by default `%APPDATA%\Vortex\starfield\mods\<mod name>\`, or the deployed copy in
  the game's Data folder (the default).

## Exit codes

| Code | dlls | drift check |
|---|---|---|
| 0 | Every plugin checked works. | No change. |
| 1 | Some plugins need Address Library, may fail, or need a newer SFSE, or SFSE for this version is missing. | A master changed, but nothing your mod uses; a name to check; a check was skipped (such as for a record, function or replaced script the baseline doesn't hold); or a WARN (copies of a file, or a key in the mods file that isn't known). |
| 2 | SFSE refuses at least one plugin (LOCKED), or the install is Game Pass and an SFSE plugin was checked (SFSE doesn't run there; with no plugin checked, Game Pass alone gives 0). | Rebuild: something your mod uses changed. |
| 3 | A file couldn't be read, or the command was wrong. | A file couldn't be read, or the command was wrong. |

`creations` returns 0 when nothing changed or it saved a first copy, 1 when Creations were added, removed or
updated, and 3 when it can't check. `drift init`, `drift snapshot` and `fingerprint` return 0 on success and 3 on a
problem. `scan` returns 0 when every file was read and 3 when one couldn't be; its findings, and the differences `--compare` finds, never change the exit code. Scripts should rely on the exit code.

A program that `scan` could read only in part still counts as read, so the exit code stays 0. That happens with a damaged
import table, a file in a PyInstaller program that can't be read, or more bundled data than the tool unpacks in memory. The
report says what is missing: `scan` in its `how sure` line or the lines about the PyInstaller program, and `--compare` in
a NOTE (`problems` under the file's `program` in `--json`).

The rest of this section is for people who read the output from a script:

- The text reports of `dlls`, `drift check` and `creations`, and every failed run, end with a `RESULT:` line.
- With `--json`, a finished report is JSON only, with the exit code in its `exit` field. `dlls --json` can return
  such a report with exit 3, listing the files it couldn't read under `problems`.
- A run that stops before its report prints plain text instead, even with `--json`: any WARNING lines about copies
  of a file, then `RESULT: CANNOT CHECK` on stdout.
- A command-line mistake (an unknown option, a missing argument) prints its `RESULT: CANNOT CHECK` line on stderr.

## Logs

Add `--verbose` to write a troubleshooting log to the screen (stderr), or `--log <file>` to write it to a file. It
records what was read (files, versions, flags), each decision and why, and the full error on a crash. It ends with
the run's exit code. Nothing is logged unless you ask. Include the log when you report a problem.

## Known limits

- `dlls` applies SFSE's own loading rule. A plugin that passes it can still misbehave if the update changed the
  game code it patches, and only its author can say. "MAY FAIL" plugins need a test.
- It doesn't judge DLLs without SFSE version data (ASI plugins, proxy DLLs).
- Risk evidence is the read-only check for risky DLLs: it lists imports, so it shows what a DLL can call, not what it does, and a DLL can load code at run time without importing anything unusual.
- "No pattern-scan signs" means no text signs were found, not proof: a scanner that stores its patterns as byte arrays leaves none.
- The framework line reads text left in the DLL. A stripped, packed or obfuscated DLL gives "can't tell", and so
  does a plain-SFSE plugin that compiled none of SFSE's source paths in. The counts are evidence, not a license or
  build audit.
- `drift` sees only what the mods file lists. `init` fills it from your overrides and, with sf-pex-tools, from your
  compiled scripts, but it can't see quests or stage numbers worked out while the game runs (see
  [What init finds in your scripts](#what-init-finds-in-your-scripts)).
- The replaced-script check says that the master's copy changed, not whether your copy still works with the game:
  compare the new source yourself. It reads only the master's own archives, so a master script installed only as a
  loose file isn't watched.
- `creations` can only show what changed between two copies of the catalog: it needs a copy saved before the
  update. It reads only the catalog, not the Creations' own files.
- `scan` shows what a program could do, not what it does. A packed program, or one that loads code at run time, can hide more than its imports and text show. It reads a PyInstaller app's scripts as text and doesn't decompile them, and it doesn't look inside installers or .NET single-file bundles.
- `scan` checks only embedded signatures, and only on Windows. Windows' own files, signed through catalogs, show as not signed.
- It doesn't download updates, and it doesn't turn plugins off for you.
- `--log`, `-o` and `creations --saved` write only to a name that ends in `.txt`, `.log`, `.json`, `.md` or `.csv`, or
  that has no ending. They refuse any other ending, a folder, a name with a colon (on Windows), and one of the input
  files; `--log` also refuses the other file the run writes, and with `scan --compare` any place inside a folder being
  compared.
- In a PyInstaller program built from Python 2, `scan` can miss the network names `requests`, `socket` and `websocket`,
  and it can't read modules whose names are stored in Python 2's way. The report counts those. It can also list
  Python 2's own modules, such as `urllib2`, as other packages.
- In a PyInstaller program built with Python 3.7 or older (Python 2 too), `scan` takes a module of the app's own for
  Python's, and doesn't search it, when it has the name of a module that a later Python up to 3.8 added, such as
  `secrets` or `dataclasses`.
- A Windows long-path prefix (`\\?\`) is not treated as the same folder as the plain spelling, so the check that
  stops a write into the game folder can miss it.
- On Linux, when two folders differ only in letter case (`Data/SFSE/Plugins` and `Data/sfse/Plugins`),
  sf-patch-day uses the first in name order and does not name both.
- A baseline edited by hand with a wrong-type value, or a master entry with a missing field, can end in
  "unexpected error" with exit 3. sf-patch-day never writes such a baseline.

## Found a mistake?

Open an issue: https://github.com/taosecurity/sf-patch-day/issues. Changes are listed in
[CHANGELOG.md](CHANGELOG.md).

## Credits and license

sf-patch-day was made by Richard Bejtlich. It applies the plugin loading rule of
[SFSE](https://sfse.silverlock.org), the Starfield Script Extender, and reads the Address Library files that SFSE
plugin authors use; it ships neither. Reading scripts and checking script functions and replaced scripts use
[sf-pex-tools](https://github.com/taosecurity/sf-pex-tools) when it's installed. Starfield belongs to Bethesda
Softworks, and sf-patch-day ships no game files.

sf-patch-day is released under the MIT license (see [LICENSE](LICENSE)).
