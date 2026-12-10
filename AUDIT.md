# sf-patch-day: audits

## Release review of 0.5.4 (2026-12-10)

Range v0.5.3..79f4479 (public repo).

- Code review (`/code-review high`), round 1: clean, 0 blocking.
- Security review (`/security-review`), round 1: clean, 0 blocking.
- Four nits were left unfixed because they are not blocking and don't affect normal use: the colon check on Linux paths in `check_output`, `--log` equal to `-o` is not compared, a rerun of the release step doesn't compare existing assets' checksums, and the `dlls` RESULT line repeats the no-plugins-folder note.
- Review receipts: written for both rounds, kept outside the repo.
- After the reviewed commit only docs changed: the CHANGELOG heading was dated and this section added.

## Release review of 0.5.3 (2026-11-27)

Backfilled on 2026-12-04 from NOTES.md; the review itself ran on the date in the heading.

- Code review (`/code-review high`) of the release diff, v0.5.2 to commit 96eda42, in five rounds. Rounds 1 to 4 each found one blocking problem and each was fixed before the next round. Round 5 was clean (0 blocking, no code changed).
- The blocking fixes: a plugins folder spelled in another case (`Data/sfse/plugins`) is now found on Linux and Proton instead of reporting that no SFSE plugins are installed; AGENTS.md now says exit 2 applies to Game Pass only when an SFSE plugin was checked; the CHANGELOG now says that Steam without SFSE still exits 1, and its example shows the Address Library line the tool prints; and an SFSE folder this account can't read is a CANNOT READ with exit 3 again, not an all-clear.
- Security review (`/security-review`) of the same range, round 1: clean (0 findings). It checked that folder names taken from directory listings are used only when they equal Data, SFSE or Plugins ignoring case, that the baseline is read with plain `json.load`, and that nothing in the range uses pickle, eval, a shell or a subprocess.
- Findings that don't block (edge cases and wording) were kept as leftovers for a later version; they are listed in NOTES.md and in the tool reviews notes.
