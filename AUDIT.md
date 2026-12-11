# sf-patch-day: audits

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
