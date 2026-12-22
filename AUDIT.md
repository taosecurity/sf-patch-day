# sf-patch-day: audits

## Release review of 0.9.1 (2026-12-22)

Range v0.9.0..2e195fe (public repo): output names have one short list of accepted endings, `drift check` gives a `SKIP` or `GONE` for records that an update removed or marked as deleted, and `scan` says when its network line covers only a part of a program. Four rounds of `/code-review high`, with minor findings and ones older than the change included, and one of `/security-review`; the last round of each was clean on 2e195fe. The code review rounds had 31 findings in all, some of them repeats, and 10 were blocking.

- Before the reviews, a bug hunt on real programs found one problem, fixed in 8f7b0fd: `scan` said that nothing else points to network use for a program that it had read only in part.
- Code review round 1, on 8f7b0fd: 8 findings, 5 blocking, fixed in 8205bfc. The refusal of an existing `creations --saved` copy with another ending gave advice that lost the comparison; `scan` said "none found" for installers and packed programs; it dropped Python 2 module names without a word; it listed `_compression` as another package; and the README said that `--log` is checked against the game folder, which it isn't.
- Code review round 2, on 8205bfc: 10 findings, 4 blocking, fixed in 897d4e7. `drift check` said "no rebuild needed" when an update had marked a listed record as deleted; `scan` said "none found" for a .NET launcher, whose code is in another file; the refusal of a name such as `baseline-1.16.244` misled; and the README was wrong about the network line of a .NET single-file app.
- Code review round 3, on 897d4e7: 6 findings, 1 blocking, fixed in 2e195fe. `scan` said "none found" for a PyInstaller program whose bundled DLLs and programs it lists but doesn't open.
- Code review round 4, on 2e195fe: clean, 0 blocking of 7 findings.
- Each code fix has a test that fails without it.
- Security review round 1, on 2e195fe: clean, no findings. It was done by reading the code. A run on made-up files then confirmed two points: every ending that 0.9.0 refused is still refused with the file unchanged, and terminal control codes in a mods file or a bundled file's name are escaped in the report. The way sf-pex-tools is found and the permissions of the GitHub workflow didn't change.
- Considered in the security review, and not a finding: a program made to hide something can give its own module the name of one that a newer Python added, such as `profiling`, and claim that Python version, so `scan` takes the module for Python's own. The same was already possible in 0.9.0 with any other name of Python's own.
- Left unfixed because they don't block:
  - `drift check`: a script or function that the snapshot looked for in vain, and that isn't there now, gets a `NOTE`, not a `SKIP`. The exit code is 1, and the line says to check the path.
  - `drift init` lists a master's quest that the master marks as deleted. `snapshot` then says that it wasn't found.
  - `scan`: an app's own script whose name starts with `pyi_rth_` isn't searched, and a script bundled as a data file is only listed. A .NET library that makes launchers can be called a launcher itself.
  - `--log` replaces any file with an accepted ending or none that you name, other than the run's own inputs. The README says to give it a file in your own folder. `--help` doesn't list the accepted endings; the refusal and the README do.
  - The mods file schema allows unknown keys at the top level. The tool names them in a `WARN` line.
- Review receipts: written for every round, kept outside the repo.
- After the reviewed commit only docs changed: the CHANGELOG date and this section.

## Release review of 0.9.0 (2026-12-22)

Range v0.8.1..bc941af (public repo): more output names are refused, `scan` is faster and says more about a PyInstaller program's bundled files, `drift` names mods file keys it doesn't know, and `dlls` says LOCKED before a missing Address Library file. Six rounds of `/code-review high`, with minor findings and ones older than the change included, and one of `/security-review`; the last round of each was clean on bc941af. The code review rounds had 55 findings in all, some of them repeats, and 14 were blocking.

- Before the reviews, a bug hunt found no blocking problem. It fixed two messages, in 59368aa: one for an empty mods file that didn't mention replaced scripts, and the refusal of an output name, which didn't say "script".
- Code review round 1, on 59368aa: 5 findings, 1 blocking, fixed in 7f10e5e. The README and the CHANGELOG promised a check of every bundled file, but `scan` checks only the ones it reads.
- Code review round 2, on 7f10e5e: 13 findings, 4 blocking, fixed in 36d3b44. `drift` passed over a list at the top level of the mods file, and read only the last of two equal keys. The `how sure` line of `scan` said that bundled modules weren't read, although they were. A CHANGELOG line was wrong about older versions.
- Code review round 3, on 36d3b44: 7 findings, 1 blocking, fixed in 0274d8b. `scan` said "network signs: none found" for a PyInstaller program whose addresses are in its bundled packages.
- Code review round 4, on 71e4ea9: 10 findings, 4 blocking, fixed in f8deddd. Plain words such as "requests" in a text counted as network names; an app's own module with the name of one that Python removed wasn't searched; `PRIVACY.md` didn't name the Creations catalog and its saved copy; and `scan --help` said that only the app's scripts are searched.
- Code review round 5, on f8deddd: 10 findings, 4 blocking, fixed in 74103da and bc941af. License links and PyInstaller's own splash screen module counted as network signs; the `how sure` line didn't say that Python code outside the module archive isn't searched; and `PRIVACY.md` didn't give the Linux folder of the saved catalog.
- Each code fix has a test that fails without it.
- Code review round 6, on bc941af: clean, 0 blocking of 10 findings.
- Security review round 1, on bc941af: clean, nothing of high or medium severity, 4 low notes (below). It was done by reading the code. It checked that nothing from a scanned file is run or loaded as code, that no text from a scanned file, a mods file or a baseline can choose where a file is written, that such text is escaped before it is printed, that nothing connects to a network, and that only the release job of the GitHub workflow can write.
- Low notes from the security review, left unfixed. Each needs a program made to hide something, and such a program had other easy ways to hide it from 0.8.1:
  - `dlls` no longer lists the DLL names in a plugin's text when `GetProcAddress` is its only loading import. A plugin can use that function to get at one that loads DLLs. The "risk evidence" line still names `GetProcAddress`, and the JSON has the names.
  - `scan` can miss `socket`, `requests` or `websocket` in Python code that a program holds as text in an unusual form, such as `import os,socket`.
  - A string table made for the purpose can split a web address into two parts that `scan` doesn't find.
  - An app's own module named `pyi_splash` is taken for PyInstaller's and isn't searched. The same was already true of a module with the name of one of Python's own.
- Left unfixed because they don't block:
  - `scan`: "network signs: none found" doesn't repeat that some of a program's bundled code couldn't be read. The lines above it and the `how sure` line say so.
  - `scan`: an app's entry script whose name starts with `pyi_` isn't searched, and a UTF-16 host name or IP address right after certain plain text can lose its first character, as in 0.8.1.
  - `drift`: the refusal of a key written twice names the key, but not the master it is under. A comment key in a master or record entry gives a `WARN` and exit 1.
  - Output names: some endings that Windows can run or open, such as `.vbe`, `.jar`, `.lnk` and `.reg`, are still accepted.
- Not tested on a real PyInstaller program: the fixes for bundled files were tested on made-up ones, some of them filled with real Python modules.
- Review receipts: written for every round, kept outside the repo.
- After the reviewed commit only docs changed: the CHANGELOG date and this section.

## Release review of 0.8.1 (2026-12-22)

Range v0.8.0..c42e50e (public repo): `drift check` names what it didn't compare, `scan` finds UTF-16 host names and addresses, and an `.exe` name is refused as an output. Two rounds of `/code-review high` and one of `/security-review`; the last round of each was clean on c42e50e.

- Before the reviews, a bug hunt found one blocking problem, fixed in 8e5ca34: `drift check` said "no rebuild needed" about a record that was added to the mods file after the snapshot, although it hadn't compared that record.
- Code review round 1, on 8e5ca34: 10 findings, 3 blocking, fixed in c42e50e. All three were one fault: when an update removed a record or function that the baseline doesn't hold, `drift check` said "no rebuild needed" or nothing.
- Each fix has a test that fails on the old code.
- Code review round 2, on c42e50e: clean, 0 blocking of 6 findings.
- Security review round 1, on c42e50e: clean, 0 findings. It checked that the new UTF-16 finds hold only letters, digits, dots and hyphens and are never opened or contacted, that names from a mods file or a baseline are escaped before they are printed and never become a file path, and that only the command line can choose an output's name.
- Left unfixed because they don't block:
  - `scan`: a host name or address in a Windows string table, or right after certain plain text, can be missed or gain a character. In 317 real programs and DLLs, neither case occurred.
  - `scan`: network DLL names in UTF-16 aren't listed, 500 plain host names crowd out the UTF-16 ones, and a version entry such as `v2.14.1.77` is listed as address-like.
  - `drift check`: a record listed with a wrong type at the snapshot, corrected later and then removed by an update, still gets a `NOTE` (exit 1). A mistyped record that was added after the snapshot isn't mentioned until the master changes.
  - Output names: other program endings (`.cmd`, `.ps1`, `.asi`) are accepted, and so is a program's name with `\.` after it (`tool.exe\.`), which Windows reads as the program itself.
- Review receipts: written for every round, kept outside the repo.
- After the reviewed commit only docs changed: the README, the CHANGELOG and this section.

## Release review of 0.8.0 (2026-12-22)

Range v0.7.0..3a330af (public repo): `drift` watches the master scripts a mod replaces. Four rounds of `/code-review high` and one of `/security-review`; the last round of each was clean on 3a330af.

- Before the reviews, a bug hunt found one wrong message, fixed in 864d102: when sf-pex-tools isn't found, the tool said to install 0.1.0, not 0.2.0.
- Code review round 1, on 864d102: 3 blocking findings, fixed in f4b67e2. A master script that was only compiled again read as CHANGED; an archive that couldn't be read made its scripts look GONE; and replaced scripts missing from the baseline weren't clearly reported as not compared.
- Code review round 2, on f4b67e2: 3 blocking findings, fixed in 3f9e1b2, which also made the check simpler. A script sf-pex-tools can't read stopped the run with no fix named; `init` left out an archive it couldn't open without saying so; and a script the master didn't ship at the snapshot but ships now was only a NOTE.
- Code review round 3, on 3f9e1b2: 1 blocking finding, fixed in 3a330af. The compiler can change letter case by itself, and that read as CHANGED.
- Each fix has a test that fails on the old code.
- Code review round 4, on 3a330af: clean, 0 blocking.
- Security review round 1, on 3a330af: clean, nothing of high or medium severity. It checked that script paths in a mods file and names in an archive never become a file path, that archives and scripts are only read in memory, that text from them is escaped before it is printed, and that a mods file can't choose which sf-pex-tools is loaded. One low note: when sf-pex-tools can't be loaded or is too old, the baseline holds the message with its folder's path. 0.7.0 already did that for function checks. The README now says so.
- Left unfixed because they don't block: a letter-case change in a name can still show as CHANGED; sf-pex-tools 0.2.0 lists Auto properties whose names start with `temp` alike; one script that sf-pex-tools can't read stops the run; a damaged console archive beside a good PC one stops the run; and archives of one master spread over several folders are ordered by folder.
- Review receipts: written for every round, kept outside the repo.
- After the reviewed commit only docs changed: the README, the CHANGELOG and this section.

## Release review of 0.7.0 (2026-12-22)

Range v0.6.0..9f4ec74 (public repo): `scan --compare`, the `dlls` verdicts in SFSE's own order, whose code an import may be, more framework hints, and the Go fix. Eight rounds of `/code-review high` and one of `/security-review`; the last round of each was clean on 9f4ec74.

- Before the reviews, a bug hunt ran the documented commands on real files. It found one blocking problem, fixed in 7eff092: `scan --compare` showed C++ and by-number imports as codes.
- Code review round 1: 8 blocking findings, fixed in 25b85d4 to fe5a944. `--log` could empty a file in a compared folder; lists cut at 500 gave false or missing differences; build hashes were shown as link dates; unread PyInstaller parts and look-alike certificates weren't mentioned; an unzipped release didn't line up with a zip that wraps it in a folder; zips of thousands of files took minutes; and `dlls` missed a DLL name in a real plugin.
- Rounds 2 to 7: 12 blocking findings (3, 3, 2, 1, 2 and 1), fixed in c18636a to 9f4ec74. All but one were `scan --compare` saying something untrue or leaving out what it hadn't compared, such as a signer called "the same" when it can't be told, a host name listed as removed that the new program still holds, bundled files that changed under the same name, and programs inside a changed zip. The other was `dlls` listing a message such as "Failed to load config.ini" as a file name.
- Each fix has its own test.
- Code review round 8, on 9f4ec74: clean, 0 blocking. Its one finding is that a program read only in part still gives exit 0. `scan` already did that in 0.6.0 and the report says what is missing, so the behavior stays and the README and AGENTS.md now explain it.
- Security review round 1, on 9f4ec74: clean, 0 findings. It checked that text from a scanned file is escaped before it is printed, that nothing read is run, unpacked to disk or deserialized, that a log can't overwrite an input, that an unconfirmed signer is never shown as confirmed, and the release job's new checksum comparison.
- Left unfixed because they don't block: a damaged LZMA-compressed zip member stops the run with "unexpected error" (exit 3); `--compare` has no size limit when it hashes the files in a zip; two zips joined into one file are compared by the last one only; and an added DLL entry with no functions, or a DLL that moved between normal and delay loading, isn't listed.
- Review receipts: written for every round, kept outside the repo.
- After the reviewed commit only docs changed: the README, AGENTS.md, the CHANGELOG date and this section.

## Release review of 0.6.0 (2026-12-10)

Range v0.5.4..00d15d0 (public repo), the new `scan` command. Four rounds of `/code-review high` and three of `/security-review`; the last round of each was clean on 00d15d0.

- Round 1 (both reviews, on a1a0c3e): 10 blocking findings from the code review, all fixed in 3cd078f with a test each. They included crashes on damaged zips and bundles, a too-broad "harmless address" list, a too-broad module-name filter, and the Python version hint in the `.cmd`. The security review raised one candidate below its reporting bar: a look-alike certificate could put a made-up signer name next to "valid". It was fixed anyway, so the signer is matched by issuer and serial number and the name is labelled "not confirmed" unless Windows accepted the signature.
- Round 2 (on 3cd078f): the code review found 3 blocking findings (slow filters on crafted files, false .NET network names in self-contained single-file apps, and license and Microsoft certificate links no longer counted as harmless). They were fixed in 7ab84f5. The security review found that a padded serial number still let our own certificate reader pick a look-alike while Windows checked the real certificate (MEDIUM). Fixed in 00d15d0: the name shown with "valid" is now the one Windows read from the certificate it checked.
- Round 3 (code review on 7ab84f5): 2 blocking findings, both in code the fix rounds added, so that code was removed rather than patched again (the match cap; the reworded single-file .NET result).
- Round 4 (both reviews, on 00d15d0): clean, 0 blocking. The code review's one "important" finding was memory use on a crafted multi-gigabyte file of fake host names, which is not blocking under the release rules. Its nits (wording when Windows accepts a file but gives no name, JSON flag tidiness, a ctypes structure comment) were left unfixed.
- Known limit, not fixed: a PyInstaller bundle can hide a bare host name by naming a module after it. String-level evidence was never proof against a program that builds addresses at run time.
- Review receipts: written, kept outside the repo.

## Release review of 0.5.4 (2026-12-10)

Range v0.5.3..3e8d588 (public repo).

- Code review (`/code-review high`), round 1 on v0.5.3..79f4479: clean, 0 blocking.
- Security review (`/security-review`), round 1 on v0.5.3..79f4479: clean, 0 blocking.
- CI then failed on Windows with Python 3.9 only: `os.path.realpath` raises an error there for a network path the PC can't reach. Fixed in 3e8d588 (fall back to the absolute path), with a test that fails on the old code.
- Code review round 2 and security review round 2, both on v0.5.3..3e8d588: clean, 0 blocking.
- Nits were left unfixed because they are not blocking and don't affect normal use: the colon check on Linux paths in `check_output`, `--log` equal to `-o` is not compared, a rerun of the release step doesn't compare existing assets' checksums, and the `dlls` RESULT line repeats the no-plugins-folder note.
- Review receipts: written for every round, kept outside the repo.
- After the reviewed commit only docs changed: this section was updated.

## Release review of 0.5.3 (2026-11-27)

Backfilled on 2026-12-04 from NOTES.md; the review itself ran on the date in the heading.

- Code review (`/code-review high`) of the release diff, v0.5.2 to commit 96eda42, in five rounds. Rounds 1 to 4 each found one blocking problem and each was fixed before the next round. Round 5 was clean (0 blocking, no code changed).
- The blocking fixes: a plugins folder spelled in another case (`Data/sfse/plugins`) is now found on Linux and Proton instead of reporting that no SFSE plugins are installed; AGENTS.md now says exit 2 applies to Game Pass only when an SFSE plugin was checked; the CHANGELOG now says that Steam without SFSE still exits 1, and its example shows the Address Library line the tool prints; and an SFSE folder this account can't read is a CANNOT READ with exit 3 again, not an all-clear.
- Security review (`/security-review`) of the same range, round 1: clean (0 findings). It checked that folder names taken from directory listings are used only when they equal Data, SFSE or Plugins ignoring case, that the baseline is read with plain `json.load`, and that nothing in the range uses pickle, eval, a shell or a subprocess.
- Findings that don't block (edge cases and wording) were kept as leftovers for a later version; they are listed in NOTES.md and in the tool reviews notes.
