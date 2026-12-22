"""The PMT shared test sets (PMTW6 D1), adopted in 0.5.4: one test per case, so a failure names the case id.

The cases live in tests/shared (a byte-for-byte copy of the house sets; tests/shared/ADOPTION.json is this tool's own
file). A case this tool leaves as a known limit is listed in ADOPTION.json "known_limits": its test is skipped and
prints that line. Everything runs the real command line as a child process (python -I sf-patch-day.py), so a crash
shows up as a traceback or an exit code and never takes the test run down. Made-up names only.

What each set is run against:
  1 out-paths      --log, -o (drift init, drift snapshot) and creations --saved
  2 damaged-inputs --mods (drift snapshot), --baseline (drift check), --catalog (creations)
  3 damaged-plugins the plugin given to fingerprint, with the set's folder as --data
  4 terminal-text  a master name in a mods file (drift snapshot), and a plugin name given to fingerprint
  5 paths-and-programs the tool's own folder comparison (cli.inside); it searches no PATH, so the program lookups
                   and the UNC policy cases are not applicable (see ADOPTION.json)
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unicodedata
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
SHARED = os.path.join(HERE, "shared")
sys.path.insert(0, ROOT)
from sf_patch_day import cli, creations  # noqa: E402

LAUNCHER = os.path.join(ROOT, "sf-patch-day.py")
WINDOWS = os.name == "nt"


def _load(*parts):
    with open(os.path.join(SHARED, *parts), encoding="utf-8") as f:
        return json.load(f)


ADOPTION = _load("ADOPTION.json")
OK = ADOPTION["exit_codes"]["ok"]
FINDING = ADOPTION["exit_codes"]["finding"]
REFUSE = ADOPTION["exit_codes"]["refuse"]
KNOWN = ADOPTION["known_limits"]
PLAIN = os.path.join(SHARED, "damaged-plugins", "SharedTest-Plain.esm")


def _case_insensitive_fs():
    d = tempfile.mkdtemp()
    try:
        open(os.path.join(d, "aB"), "w").close()
        return os.path.exists(os.path.join(d, "AB"))
    finally:
        shutil.rmtree(d, ignore_errors=True)


CASE_INSENSITIVE = _case_insensitive_fs()


def _bad_char(ch):
    return unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp") and ch not in "\n\r\t"


class Base(unittest.TestCase):
    def setUp(self):
        self.T = os.path.realpath(tempfile.mkdtemp(prefix="spd-shared-"))
        self.addCleanup(shutil.rmtree, self.T, True)
        self.env = dict(os.environ)
        for k in ("LOCALAPPDATA", "APPDATA", "XDG_STATE_HOME"):  # never read or write the real saved catalog
            self.env[k] = os.path.join(self.T, "appdata")
        self.env["PYTHONIOENCODING"] = "utf-8"

    def known(self, case_id):
        if case_id in KNOWN:
            self.skipTest("known limit: " + KNOWN[case_id])

    def run_cli(self, args, limit=60):
        t0 = time.time()
        p = subprocess.run([sys.executable, "-I", LAUNCHER] + args, capture_output=True, cwd=self.T, env=self.env,
                           timeout=limit)
        self.elapsed = time.time() - t0
        return p.returncode, p.stdout.decode("utf-8", "replace"), p.stderr.decode("utf-8", "replace")

    def never(self, code, out, err, what=""):
        self.assertNotIn("Traceback", out + err, f"{what}: a Python traceback")
        self.assertTrue(0 <= code < 128, f"{what}: exit code {code}")

    def data(self):
        """A Data folder holding a Starfield.esm stand-in (the plain test plugin)."""
        d = os.path.join(self.T, "data")
        os.makedirs(d, exist_ok=True)
        shutil.copyfile(PLAIN, os.path.join(d, "Starfield.esm"))
        return d

    def mods_file(self, path, text=None):
        with open(path, "w", encoding="utf-8", newline="\n") as f:
            f.write(text if text is not None else json.dumps(
                {"masters": {"Starfield.esm": {"records": [{"edid": "BejSharedRecord"}]}}}))
        return path

    def baseline(self):
        """A valid baseline made by drift snapshot, and the mods file it came from."""
        mods = self.mods_file(os.path.join(self.T, "mods.json"))
        base = os.path.join(self.T, "baseline.json")
        code, so, se = self.run_cli(["drift", "snapshot", "--mods", mods, "-o", base, "--data", self.data()])
        self.assertIn(code, OK + FINDING, so + se)
        self.assertTrue(os.path.isfile(base), so + se)
        return mods, base


# ---------------------------------------------------------------- set 1: output paths
class OutPathTests(Base):
    pass


def _make_out_path_test(case, option):
    def test(self):
        self.known(case["id"])
        if case.get("only_if") == "windows" and not WINDOWS:
            self.skipTest("Windows only")
        if case.get("only_if") == "case_insensitive_fs" and not CASE_INSENSITIVE:
            self.skipTest("a case-sensitive file system")
        if case.get("clean_dir"):
            self.skipTest("not applicable: see ADOPTION.json")
        if ":" in case["out"] and not WINDOWS:
            self.skipTest("a colon in a file name is a stream only on Windows")
        T = self.T
        for d in case.get("dirs", []):
            os.makedirs(os.path.join(T, d), exist_ok=True)
        for f in case.get("files", []):
            os.makedirs(os.path.dirname(os.path.join(T, f)), exist_ok=True)
            with open(os.path.join(T, f), "w", encoding="utf-8", newline="") as fh:
                fh.write("input")
        for link in case.get("links", []):
            src, dst = os.path.join(T, link["from"]), os.path.join(T, link["to"])
            try:
                (os.symlink if link["kind"] == "symlink" else os.link)(dst, src)
            except (OSError, NotImplementedError) as e:
                self.skipTest(f"this system can't make a {link['kind']}: {e}")
        out = T + os.sep + case["out"].replace("/", os.sep)  # as written (trailing dots, a colon, other letter case)
        inp = os.path.join(T, case["input"]) if case.get("input") else None
        data = self.data()
        if option == "--log":
            # a creations run: the input (when the case has one) is the catalog file the run reads
            args = ["creations", "--catalog", inp or os.path.join(T, "missing-catalog.txt"),
                    "--saved", os.path.join(T, "saved.txt"), "--log", out]
        elif option == "--saved":
            # the catalog is the case's input, or a made-up one in a folder of its own (--saved can't sit beside it)
            catalog = inp
            if not catalog:
                os.makedirs(os.path.join(T, "game-catalog"))
                catalog = self.mods_file(os.path.join(T, "game-catalog", "ContentCatalog.txt"),
                                         json.dumps({creations.HEADER: {"Version": "1.1"}}))
            args = ["creations", "--catalog", catalog, "--saved", out]
        else:
            mods = inp or self.mods_file(os.path.join(T, "mods-in.json"))  # the input is the mods file
            args = ["drift", "snapshot", "--mods", mods, "--data", data, "-o", out]
            if inp:
                args.append("--force")  # so the refusal can't be the plain "already exists" one
        code, so, se = self.run_cli(args)
        self.never(code, so, se, case["id"])
        if inp:
            with open(inp, encoding="utf-8", newline="") as f:
                self.assertEqual(f.read(), "input", "the input was changed")
        if case["expect"] == "write":
            self.assertTrue(os.path.isfile(out) and os.path.getsize(out) > 0,
                            f"the file was not written (exit {code}): {so}{se}")
            if option in ("-o", "--saved"):
                self.assertIn(code, OK + FINDING, so + se)
        else:
            self.assertIn(code, REFUSE, f"expected a refusal, got exit {code}: {so}{se}")
            self.assertTrue(any(line.startswith("RESULT: CANNOT CHECK:") and option in line
                                for line in (so + se).splitlines()), f"no RESULT line names {option}: {so}{se}")
            for link in case.get("links", []):
                with open(os.path.join(T, link["to"]), encoding="utf-8") as f:
                    self.assertEqual(f.read(), "input", "written through a link")
            if "." + case["out"].rsplit(".", 1)[-1].lower().rstrip(". ") in _load("out-paths.json")["mod_file_extensions"]:
                self.assertFalse(os.path.exists(out) and os.path.getsize(out) > 0, "a file was written")
    return test


_OUT = _load("out-paths.json")
for _c in _OUT["cases"]:
    for _opt in ("--log", "-o", "--saved"):
        setattr(OutPathTests, "test_%s_%s" % (_opt.strip("-"), _c["id"].replace("-", "_")),
                _make_out_path_test(_c, _opt))


# ---------------------------------------------------------------- set 2: damaged input files
class DamagedInputTests(Base):
    pass


JSON_OPTIONS = ("--mods", "--baseline", "--catalog")
TEXT_OPTIONS = ("--catalog",)


def _make_input_test(entry, option, case_id):
    def test(self):
        self.known(entry["file"])
        self.known(case_id)
        os.makedirs(os.path.join(self.T, "in"))
        dst = os.path.join(self.T, "in", entry["file"])
        shutil.copyfile(os.path.join(SHARED, "damaged-inputs", entry["file"]), dst)
        with open(dst, "rb") as f:
            before = f.read()
        data = self.data()
        if option == "--mods":
            args = ["drift", "snapshot", "--mods", dst, "-o", os.path.join(self.T, "b.json"), "--data", data]
        elif option == "--baseline":
            mods, _ = self.baseline()
            args = ["drift", "check", "--mods", mods, "--baseline", dst, "--data", data]
        else:
            args = ["creations", "--catalog", dst, "--saved", os.path.join(self.T, "saved", "saved.txt")]
        code, so, se = self.run_cli(args, limit=entry.get("time_limit_s", 10) * 3)
        self.never(code, so, se, case_id)
        self.assertLess(self.elapsed, 30, "took too long")
        with open(dst, "rb") as f:
            self.assertEqual(f.read(), before, "the input was changed")
        if entry["answer"] == "refuse":
            self.assertIn(code, REFUSE, f"expected a refusal, got exit {code}: {so}{se}")
            self.assertIn(entry["file"], so + se, "the message doesn't name the file")
        else:  # read or read_or_refuse
            self.assertIn(code, OK + FINDING + REFUSE, so + se)
            if code in REFUSE:
                self.assertIn(entry["file"], so + se, "the message doesn't name the file")
    return test


_INPUTS = _load("damaged-inputs", "manifest.json")
for _e in _INPUTS["files"]:
    for _opt in (JSON_OPTIONS if _e["kind"] == "json" else TEXT_OPTIONS):
        setattr(DamagedInputTests, "test_%s_%s" % (_opt.strip("-"), _e["file"].replace("-", "_").replace(".", "_")),
                _make_input_test(_e, _opt, "%s@%s" % (_e["file"], _opt)))


# ---------------------------------------------------------------- set 3: damaged plugins
class DamagedPluginTests(Base):
    pass


CONTROL_PLUGINS = ("SharedTest-Plain.esm", "SharedTest-Light.esm", "SharedTest-Medium.esm")


def _make_plugin_test(entry):
    def test(self):
        self.known(entry["file"])
        data = self.data()
        for n in CONTROL_PLUGINS + (entry["file"],):
            shutil.copyfile(os.path.join(SHARED, "damaged-plugins", n), os.path.join(data, n))
        code, so, se = self.run_cli(["fingerprint", entry["file"], "--data", data], limit=entry.get("time_limit_s", 10) * 3)
        self.never(code, so, se, entry["file"])
        self.assertLess(self.elapsed, 30, "took too long")
        ans = entry["answer"]
        if ans == "read":
            self.assertIn(code, OK, f"expected a normal read, got exit {code}: {so}{se}")
            self.assertNotIn("WARNING", so, "a warning for a plugin that should read normally")
        else:
            # fingerprint reads the header and the record walk only. Either a normal read (it has no "problem found"
            # answer of its own) or a refusal that names the file; never a crash.
            self.assertIn(code, OK + REFUSE, f"exit {code}: {so}{se}")
            if code in REFUSE:
                self.assertIn(entry["file"], so + se, "the message doesn't name the file")
        bad = sorted({hex(ord(c)) for c in so + se if _bad_char(c)})
        self.assertEqual(bad, [], "raw control or format characters reached the output: %s" % bad)
    return test


for _e in _load("damaged-plugins", "manifest.json")["files"]:
    setattr(DamagedPluginTests, "test_" + _e["file"].replace("-", "_").replace(".", "_"), _make_plugin_test(_e))


# ---------------------------------------------------------------- set 4: text that must not reach the terminal raw
class TerminalTextTests(Base):
    pass


def _make_text_test(case):
    def test(self):
        self.known(case["id"])
        rep = case.get("repeat")
        text = rep["text"] * rep["count"] if rep else case["text"]
        rules = case["rules"]
        # The text is planted as a master name in a mods file (JSON carries any character): the tool names it.
        mods = os.path.join(self.T, "mods.json")
        with open(mods, "w", encoding="utf-8", newline="\n") as f:
            json.dump({"masters": {text + ".esm": {"records": [{"edid": "BejSharedRecord"}]}}}, f)
        code, so, se = self.run_cli(["drift", "snapshot", "--mods", mods, "-o", os.path.join(self.T, "b.json"),
                                     "--data", self.data()], limit=60)
        self.never(code, so, se, case["id"])
        shown = so + se
        if "bounded_time" in rules:
            self.assertLess(self.elapsed, 20, "took too long")
        if "no_raw" in rules or "one_line" in rules:
            bad = sorted({hex(ord(c)) for c in shown if _bad_char(c)})
            self.assertEqual(bad, [], "raw characters in the output: %s" % bad)
        if "unchanged" in rules and text in shown:
            return
        if "unchanged" in rules:
            self.assertNotIn("\\u", shown, "a normal name was escaped")
        if "unchanged_or_marked_cut" in rules:
            self.assertLess(len(shown), 20 * len(text) + 10000)
    return test


for _c in _load("terminal-text.json")["cases"]:
    setattr(TerminalTextTests, "test_" + _c["id"].replace("-", "_"), _make_text_test(_c))


# ---------------------------------------------------------------- set 5: path spellings
class PathsAndProgramsTests(Base):
    pass


def _make_spelling_test(case):
    def test(self):
        self.known(case["id"])
        if (case["flavor"] == "windows") != WINDOWS:
            self.skipTest("a %s path spelling" % case["flavor"])
        a, b = case["a"], case["b"]
        if case["relation"] == "same":
            got = cli.inside(a, b) and cli.inside(b, a)
        else:
            got = cli.inside(a, b)
        self.assertEqual(got, case["expect"])
    return test


for _c in _load("paths-and-programs.json")["spellings"]:
    setattr(PathsAndProgramsTests, "test_spelling_" + _c["id"].replace("-", "_"), _make_spelling_test(_c))


class CaseTwinTests(Base):
    def test_case_twin_folders(self):
        self.known("c-case-twin-folders")
        if CASE_INSENSITIVE:
            self.skipTest("a case-insensitive file system")


if __name__ == "__main__":
    unittest.main()
