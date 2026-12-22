# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Richard Bejtlich
"""Tests for sf-patch-day scan (0.6.0): made-up program files only (makers.py), nothing from anyone's program."""
import contextlib
import hashlib
import io
import json
import marshal
import os
import random
import re
import shutil
import struct
import sys
import tempfile
import unittest
import zipfile
import zlib
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

import makers as mk  # noqa: E402
from sf_patch_day import cli, pe, pyinst, scan, sign  # noqa: E402

WINDOWS = sys.platform == "win32"


def run(*argv):
    out = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
        try:
            code = cli.main(list(argv))
        except SystemExit as e:
            code = e.code
    return code, out.getvalue()


class Temp(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sf-patch-day-scan-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def put(self, name, data):
        path = os.path.join(self.tmp, name)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path

    def scan_json(self, *paths):
        code, out = run("scan", "--json", *paths)
        return code, json.loads(out)


NET_IMPORTS = [("winhttp.dll", ["WinHttpOpen", "WinHttpConnect"], False), ("kernel32.dll", ["CreateFileW"], False)]
PLAIN_IMPORTS = [("kernel32.dll", ["CreateFileW", "ReadFile"], False)]


class TestPEParts(unittest.TestCase):
    def test_new_header_fields(self):
        p = pe.PE(mk.pe_file(imports=PLAIN_IMPORTS))
        self.assertEqual(p.machine, 0x8664)
        self.assertTrue(p.is_dll)  # pe_file's characteristics 0x2022 include the DLL flag
        self.assertFalse(p.is_dotnet())
        self.assertIsNone(p.certificate_table())
        self.assertEqual(p.overlay_offset(), len(p.data))
        self.assertEqual(p.section_info[0][0], b".rdata")

    def test_dotnet_and_certificate_directories(self):
        data = mk.signed_pe(mk.set_dir(mk.pe_file(), 14, 0x1000, 72))
        p = pe.PE(data)
        self.assertTrue(p.is_dotnet())
        off, size = p.certificate_table()
        self.assertEqual(data[off + 6:off + 8], b"\x02\x00")

    def test_certificate_table_outside_the_file_is_ignored(self):
        data = mk.set_dir(mk.pe_file(), 4, 0x7FFFFFF0, 0x100)
        self.assertIsNone(pe.PE(data).certificate_table())


class TestSigner(unittest.TestCase):
    def test_reads_signer_org_and_issuer(self):
        who = sign.signer(mk.signature_blob("Jane Maker", "Maker Org", "Some CA"))
        self.assertEqual(who, {"subject": "Jane Maker", "organization": "Maker Org", "issuer": "Some CA"})

    def test_damaged_blobs_give_none(self):
        blob = mk.signature_blob()
        for bad in (b"", blob[:12], blob[:8] + b"\x30\x84\xff\xff\xff\xff", blob[:40],
                    struct.pack("<IHH", 8, 0x200, 1) + blob[8:]):
            self.assertIsNone(sign.signer(bad))

    def test_no_signer_matching_the_serial(self):
        good = mk.signature_blob(serial=b"\x05")
        bad = good.replace(b"\x02\x01\x05", b"\x02\x01\x06", 1)  # the certificate's serial only
        self.assertIsNone(sign.signer(bad))

    def test_look_alike_certificates(self):
        # (security review, 0.6.0) The certificate set isn't signed, so anyone can add a certificate with the
        # signer's serial number. One with another issuer must not be named; two that both fit name no one.
        fake = ("Big Famous Corp", "Big Famous Corp", "Famous CA", b"\x05")
        blob = mk.signature_blob("Small Shop", "Small Shop", "Real CA", b"\x05", extra_certs=[fake])
        self.assertEqual(sign.signer(blob)["subject"], "Small Shop")
        twin = ("Big Famous Corp", "Big Famous Corp", "Real CA", b"\x05")
        blob = mk.signature_blob("Small Shop", "Small Shop", "Real CA", b"\x05", extra_certs=[twin])
        self.assertEqual(sign.signer(blob), {"ambiguous": True})
        # The signer's own certificate listed twice is still one certificate (code review round 2).
        same = ("Small Shop", "Small Shop", "Real CA", b"\x05")
        blob = mk.signature_blob(*same, extra_certs=[same])
        self.assertEqual(sign.signer(blob)["subject"], "Small Shop")

    @unittest.skipUnless(WINDOWS, "Windows' own check")
    def test_made_up_signature_is_not_valid(self):
        d = tempfile.mkdtemp()
        try:
            path = os.path.join(d, "x.exe")
            with open(path, "wb") as f:
                f.write(mk.signed_pe(mk.pe_file()))
            word, meaning, code, who = sign.verify(path)
            self.assertIsNone(who)
            self.assertNotEqual(word, "valid")
            self.assertNotEqual(code, 0)
        finally:
            shutil.rmtree(d, ignore_errors=True)

    def test_verify_is_none_off_windows(self):
        if not WINDOWS:
            self.assertIsNone(sign.verify("anything"))


def pyi_program(script=b"", modules=(), extra_entries=(), **kw):
    entries = [("s", "pyiboot01_bootstrap", b"boot", True), ("s", "app", script, True),
               ("z", "PYZ.pyz", mk.pyz(list(modules)), False)] + list(extra_entries)
    return mk.pe_file(imports=PLAIN_IMPORTS) + mk.carchive(entries, **kw)


URL = b"https://api.mytool-site.org/check/latest"  # example.net counts as harmless


class TestPyInstaller(unittest.TestCase):
    def test_summary(self):
        script = b"z" + bytes([len(URL)]) + URL + b"i" + b"\x00" * 8 + b"z\x07urlopen"
        data = pyi_program(script, [("json", b"x"), ("mytool.net", b"z\x1chttps://tool.example.net/api0"),
                                    ("urllib.request", b"x")], [("b", "python312.dll", b"MZ", True)])
        p = pe.PE(data)
        s = pyinst.summarize(data, pyinst.find(data, p.overlay_offset()))
        self.assertEqual(s["python"], "3.12")
        self.assertEqual(s["entry_scripts"], ["app"])
        self.assertEqual(s["startup_scripts"], 1)
        self.assertEqual(s["binaries"], ["python312.dll"])
        self.assertEqual(s["modules"], 3)
        self.assertEqual(s["stdlib_modules"], 2)
        self.assertEqual(s["other_packages"], {"mytool": 1})
        self.assertIn("urllib.request", s["network_modules"])
        app = [c for c in s["code_signs"] if c["where"] == "app"][0]
        self.assertEqual(app["urls"], [URL.decode()])  # cut at the string's own length, not "latesti"
        self.assertIn("urlopen", app["names"])
        mod = [c for c in s["code_signs"] if c["where"] == "mytool.net"][0]
        self.assertEqual(mod["urls"], ["https://tool.example.net/api"])

    def test_name_followed_by_a_type_letter(self):
        # z, Z and their 0x80 forms are short strings with a length byte; r (a reference) and z start the next item.
        for blob in (b"\xda\x07urlopenr\x05\0\0\0", b"z\x07urlopenz\x01x", b"Z\x07urlopen)", b"the urlopen call"):
            self.assertEqual(pyinst._strings_info(blob), ([], ["urlopen"]), blob)
        self.assertEqual(pyinst._strings_info(b"z\x08urlopens"), ([], []))  # part of a longer name

    def test_damaged_tables(self):
        base = mk.pe_file()
        for pkg in (mk.carchive([("s", "app", b"x", True)], pkglen_delta=10 ** 6),           # start before the file
                    mk.carchive([("s", "app", b"x", True)], toc_override=b"\xff" * 40),      # entry length too big
                    mk.carchive([("s", "app", b"x", True)], toc_override=struct.pack("!I", 3) + bytes(30))):
            data = base + pkg
            with self.assertRaises(pyinst.BundleError):
                pyinst.summarize(data, pyinst.find(data))

    def test_hostile_module_lists(self):
        for toc in (b"(" * 50 + b"\x01\x00\x00\x00",                          # nested too deep
                    b"[" + struct.pack("<i", 10 ** 8),                          # a list longer than allowed
                    b"r" + struct.pack("<i", 5),                                # a reference to nothing
                    b"[" + struct.pack("<i", 1) + b"a" + struct.pack("<i", 10 ** 7),  # a name too long
                    b"\x07",                                                     # an unknown item type
                    b"i\x05\x00\x00\x00",                                        # not a list at all
                    b"{[\x01\x00\x00\x00i\x01\x00\x00\x00i\x00\x00\x00\x000",     # a list as a dict key
                    b"{)\x01[\x00\x00\x00\x00i\x00\x00\x00\x000"):              # a tuple holding a list as a key
            with self.assertRaises(pyinst.BundleError):
                pyinst.read_pyz(mk.pyz([], toc_override=toc))

    def test_unreadable_pyz_is_reported_not_fatal(self):
        data = mk.pe_file() + mk.carchive([("s", "app", b"x", True), ("z", "PYZ.pyz", b"PYZ\0" + bytes(4) +
                                                                       struct.pack("!i", 999999), False)])
        s = pyinst.summarize(data, pyinst.find(data))
        self.assertTrue(any("PYZ.pyz" in u for u in s["unreadable"]))

    def test_decompression_limit(self):
        bomb = zlib.compress(bytes(4 * 1024 * 1024))
        old = pyinst.MAX_ENTRY_OUT
        pyinst.MAX_ENTRY_OUT = 1024 * 1024
        try:
            b = pyinst.Budget()
            out, short = b.inflate(bomb)
            self.assertEqual((len(out), short), (1024 * 1024, False))
            self.assertTrue(b.cut)
        finally:
            pyinst.MAX_ENTRY_OUT = old

    def test_dict_module_list_and_refs(self):
        # Older PyInstaller wrote a dict; marshal may share repeated items by reference.
        toc = (b"{" + b"\xfa\x04mod1" + b")\x03i\x00\x00\x00\x00i\x11\x00\x00\x00i\x01\x00\x00\x00" +
               b"z\x04mod2" + b")\x03i\x00\x00\x00\x00i\x11\x00\x00\x00r\x00\x00\x00\x00" + b"0")
        # 'r 0' refers to the first flagged item, the string "mod1", which isn't an int: that entry is skipped
        self.assertEqual(pyinst.read_pyz(mk.pyz([], toc_override=toc)), ([("mod1", 17, 1)], 1))


class TestScanReport(Temp):
    def test_network_program(self):
        extra = ("x" * 8).encode() + b"\0" + "https://update.mytool.org/v1".encode("utf-16-le") + b"\0\0" + \
            b"\0http://8.8.4.4/q\0 127.0.0.1 \0 1.0.0.0 \0 10.0.0.0 \0 api.mytool.com \0"
        path = self.put("net.exe", mk.pe_file(imports=NET_IMPORTS, extra=extra))
        code, rep = self.scan_json(path)
        self.assertEqual(code, 0)
        f = rep["files"][0]
        self.assertIn("https://update.mytool.org/v1", f["text"]["urls"])  # UTF-16
        self.assertIn("http://8.8.4.4/q", f["text"]["urls"])
        self.assertEqual(f["text"]["ips"], ["8.8.4.4", "127.0.0.1"])     # version numbers left out
        self.assertEqual(f["text"]["hosts"], ["api.mytool.com"])
        self.assertEqual(f["network_signs"][:2], ["network imports", "web addresses"])
        self.assertEqual(f["signature"]["status"], "unsigned")
        self.assertEqual(f["imports"]["per_dll"], {"winhttp.dll": 2, "kernel32.dll": 1})
        code, text = run("scan", path)
        self.assertIn("network (winhttp.dll: WinHttpOpen, WinHttpConnect)", text)
        self.assertIn("network signs: network imports, web addresses, IP-address-like text", text)
        self.assertIn("RESULT: SCANNED", text)

    def test_quiet_program_and_harmless_addresses(self):
        extra = b"\0http://www.w3.org/2000/svg\0http://schemas.microsoft.com/SMI/2005\0"
        path = self.put("quiet.exe", mk.pe_file(imports=PLAIN_IMPORTS, extra=extra))
        code, text = run("scan", path)
        self.assertEqual(code, 0)
        self.assertIn("network signs: none found", text)
        self.assertIn("usually harmless addresses (certificates, schemas, licenses): 2", text)
        self.assertIn("native code, nothing packed found", text)

    def test_names_in_text_but_not_imported(self):
        path = self.put("dyn.dll", mk.pe_file(imports=[("kernel32.dll", ["LoadLibraryW", "GetProcAddress"],
                                                         False)], extra=b"\0wininet.dll\0InternetOpenUrlW\0"))
        f = self.scan_json(path)[1]["files"][0]
        self.assertEqual(f["text"]["named_not_imported"], ["wininet.dll", "InternetOpenUrlW"])
        self.assertIn("it loads DLLs at run time", " ".join(f["how_sure"]))

    def test_network_names_are_searched_in_long_words_only(self):
        # 0.9.0: searching the whole file for these names took most of the time on a big program. They are searched
        # for only inside words long enough to hold one, so no name may be shorter or hold another character.
        for name in scan.NET_TEXT_NAMES:
            self.assertEqual(scan.NET_WORD.fullmatch(name.encode()).group(), name.encode())
        names = [n.encode() for n in scan.NET_TEXT_NAMES]
        data = (b"\0".join(names) + b"\0short\0a.b\0" + b"\xff".join(n.upper() for n in names) + b"\0x" +
                b".".join(names) + b"\0_" + b" ".join(b"my" + n for n in names) + b"(ws2_32.dll)winhttp.dll.bak")
        for ranges in ([(0, len(data))], [(0, 100), (105, len(data))], [(3, 40), (47, 900)]):
            self.assertEqual([(m.start(), m.group(1)) for m in scan._net_names(data, ranges)],
                             [(m.start(), m.group(1)) for m in scan._matches(scan.NET_TEXT, data, ranges)])
        searched = []

        class Counting:
            def finditer(self, data, start=0, end=None):
                searched.append((len(data) if end is None else end) - start)
                return iter(())
        with mock.patch.object(scan, "NET_TEXT", Counting()):
            scan.text_signs(b"\0ab \x01cd" * 10000 + b"\0winhttp.dll\0", [], False)
        self.assertEqual(searched, [len("winhttp.dll")])

    def test_certificate_addresses_left_out(self):
        blob = mk.signature_blob()
        blob += b"http://ocsp-in-cert.example.biz/x0" + bytes(-(len(blob) + 34) % 8)
        blob = struct.pack("<I", len(blob)) + blob[4:]
        path = self.put("signed.exe", mk.signed_pe(mk.pe_file(imports=PLAIN_IMPORTS), blob))
        f = self.scan_json(path)[1]["files"][0]
        self.assertEqual(f["text"]["urls"], [])
        self.assertTrue(f["signature"]["embedded"])
        self.assertEqual(f["signature"]["signer"], "Made-Up Signer")
        self.assertIn(f["signature"]["status"], ("not checked",) if not WINDOWS else
                      ("untrusted", "invalid", "modified", "not trusted", "unknown"))

    def test_dotnet(self):
        data = mk.set_dir(mk.pe_file(imports=[("mscoree.dll", ["_CorDllMain"], False)],
                                     extra=b"\0System.Net.Http\0HttpClient\0GetStringAsync\0"), 14, 0x1000, 72)
        f = self.scan_json(self.put("lib.dll", data))[1]["files"][0]
        self.assertTrue(f["dotnet"])
        self.assertEqual(f["text"]["dotnet_names"], ["System.Net.Http", "HttpClient", "GetStringAsync"])
        self.assertIn(".NET network names", f["network_signs"])

    def test_packers_and_installers(self):
        packed = mk.set_section(mk.pe_file(extra=os.urandom(16384)), name=b"UPX1", flags=0x60000020)
        nsis = mk.pe_file() + b"\0\0\0\0\xef\xbe\xad\xdeNullsoftInst" + bytes(100)
        go = mk.set_section(mk.pe_file(extra=b"\xff Go buildinf:" + bytes(16)), name=b".data", flags=0xC0000040)
        for name, data, key in (("p.exe", packed, "upx"), ("n.exe", nsis, "nsis"), ("g.exe", go, "go")):
            f = self.scan_json(self.put(name, data))[1]["files"][0]
            self.assertIn(key, [b["key"] for b in f["built_with"]], name)
        f = self.scan_json(os.path.join(self.tmp, "p.exe"))[1]["files"][0]
        self.assertIn("packed", [b["key"] for b in f["built_with"]])
        self.assertIn("packed:", " ".join(f["how_sure"]))

    def test_go_marker_outside_writable_data_is_not_go(self):
        mark = b"\xff Go buildinf:" + bytes(16)
        cases = {"constant.exe": mk.set_section(mk.pe_file(extra=mark), flags=0x40000040),       # read-only data
                 "code.exe": mk.set_section(mk.pe_file(extra=mark), name=b".text", flags=0x60000020),
                 "unaligned.exe": mk.set_section(mk.pe_file(extra=b"abc" + mark), flags=0xC0000040)}
        for name, data in cases.items():
            f = self.scan_json(self.put(name, data))[1]["files"][0]
            self.assertNotIn("go", [b["key"] for b in f["built_with"]], name)
        later = mk.set_section(mk.pe_file(extra=b"abc" + mark + bytes(15) + mark), flags=0xC0000040)
        self.assertEqual((later.find(mark, later.find(mark) + 1) - 0x400) % 16, 0)  # the second copy is aligned
        f = self.scan_json(self.put("later.exe", later))[1]["files"][0]
        self.assertIn("go", [b["key"] for b in f["built_with"]])

    def test_sfse_plugin_named(self):
        path = self.put("plugin.dll", mk.sfse_plugin(exports=[b"SFSEPlugin_Load"]))
        f = self.scan_json(path)[1]["files"][0]
        self.assertIn("sfse", [b["key"] for b in f["built_with"]])
        self.assertEqual(f["exports"]["names"], ["SFSEPlugin_Load", "SFSEPlugin_Version"])

    def test_pyinstaller_program(self):
        script = b"z" + bytes([len(URL)]) + URL + b"i"
        path = self.put("py.exe", pyi_program(script, [("webview.platforms.android.net", b"x"), ("json", b"y")],
                                              extra_entries=[], pyver=311))
        with open(path, "ab") as f:
            f.write(b"\0webview.platforms.android.net\0")  # a module name that looks like a host name
        code, text = run("scan", "--list-bundle", path)
        self.assertIn("PyInstaller (Python 3.11)", text)
        self.assertIn(f"network signs in the app's script app: addresses: {URL.decode()}", text)
        self.assertIn("[entry script] app", text)
        self.assertNotIn("host names", text)
        self.assertIn("network signs in the app's own Python code", text)

    def test_folder_zip_and_problems(self):
        exe = mk.pe_file(imports=PLAIN_IMPORTS)
        self.put("tool/a.exe", exe)
        self.put("tool/b.dll", exe)
        self.put("tool/readme.txt", b"hi")
        self.put("tool/broken.dll", b"MZ" + bytes(10))
        with zipfile.ZipFile(os.path.join(self.tmp, "tool", "pack.zip"), "w") as z:
            z.writestr("bin/c.exe", exe)
            z.writestr("notes.txt", "x")
        code, rep = self.scan_json(os.path.join(self.tmp, "tool"), os.path.join(self.tmp, "missing"))
        self.assertEqual(code, 3)
        names = [f["file"] for f in rep["files"]]
        self.assertEqual(names, ["a.exe", "b.dll", "broken.dll", os.path.join("pack.zip") + " :: bin/c.exe"])
        self.assertIn("error", rep["files"][2])
        self.assertEqual(rep["problems"][0]["problem"], "no such file or folder")
        zipped = rep["files"][3]
        self.assertEqual(zipped["signature"]["status"], "unsigned")
        code, text = run("scan", os.path.join(self.tmp, "tool"))
        self.assertIn("UNREADABLE", text)
        self.assertIn("RESULT: SCANNED WITH PROBLEMS", text)

    def test_signed_file_in_zip_not_checked(self):
        with zipfile.ZipFile(os.path.join(self.tmp, "s.zip"), "w") as z:
            z.writestr("s.exe", mk.signed_pe(mk.pe_file()))
        f = self.scan_json(os.path.join(self.tmp, "s.zip"))[1]["files"][0]
        self.assertEqual(f["signature"]["status"], "not checked")
        self.assertIn("inside a zip", f["signature"]["meaning"])

    def test_terminal_text_escaped(self):
        script = b"x"
        data = mk.pe_file() + mk.carchive([("s", "evil\x1b[2J\nRESULT: OK", script, True)])
        with zipfile.ZipFile(os.path.join(self.tmp, "e.zip"), "w") as z:
            z.writestr("odd\x1bname.exe", data)
        code, text = run("scan", os.path.join(self.tmp, "e.zip"))
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\nRESULT: OK", text)
        self.assertIn("\\x1b", text)

    def test_nothing_readable(self):
        path = self.put("x.exe", b"not a program")
        code, text = run("scan", path)
        self.assertEqual(code, 3)
        self.assertIn("RESULT: CANNOT CHECK", text)

    def test_damaged_zip_member_is_one_unreadable_file(self):
        # (code review, 0.6.0) cut-off deflate data raised zlib.error, which stopped the whole run.
        exe = mk.pe_file(imports=PLAIN_IMPORTS)
        zpath = os.path.join(self.tmp, "cut.zip")
        with zipfile.ZipFile(zpath, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("a.exe", exe)
            z.writestr("b.exe", exe + os.urandom(4096))
        with open(zpath, "rb") as f:
            raw = bytearray(f.read())
        start = raw.find(b"b.exe") + len(b"b.exe")  # b.exe's data follows its local header name
        raw[start + 20:start + 60] = os.urandom(40)
        with open(zpath, "wb") as f:
            f.write(raw)
        code, rep = self.scan_json(zpath)
        self.assertEqual(code, 3)
        self.assertEqual([("error" in f) for f in rep["files"]], [False, True])

    def test_harmless_list_needs_the_real_host(self):
        # (code review, 0.6.0) any ocsp./crl. host, or a look-alike after ? or #, was hidden as harmless.
        self.assertTrue(scan.harmless("http://ocsp.digicert.com/x"))
        self.assertTrue(scan.harmless("http://www.w3.org/2000/svg"))
        self.assertTrue(scan.harmless("https://www.microsoft.com/pkiops/crl/x.crl"))
        for bad in ("http://ocsp.attacker.xyz/beacon", "http://evil.ru?.w3.org", "http://evil.ru#.w3.org",
                    "http://w3.org@evil.ru/", "http://crl.evil.ru/", "http://notw3.org/", "https://aka.ms/evil"):
            self.assertFalse(scan.harmless(bad), bad)
        path = self.put("b.exe", mk.pe_file(extra=b"\0http://ocsp.attacker.xyz/beacon\0"))
        f = self.scan_json(path)[1]["files"][0]
        self.assertEqual(f["text"]["urls"], ["http://ocsp.attacker.xyz/beacon"])

    def test_dotnet_single_file_says_what_wasnt_read(self):
        # (code review rounds 1 and 2, 0.6.0) a self-contained single-file app carries all of .NET, so its .NET
        # names prove nothing: they aren't searched, and the report says the bundled code wasn't read.
        marker = struct.pack("<Q", 0x1234) + scan.DOTNET_BUNDLE
        path = self.put("single.exe", mk.pe_file(imports=PLAIN_IMPORTS, extra=marker + b"\0HttpClient\0"))
        f = self.scan_json(path)[1]["files"][0]
        self.assertIn("dotnet_bundle", [b["key"] for b in f["built_with"]])
        self.assertEqual(f["text"]["dotnet_names"], [])
        self.assertIn("bundled inside wasn't read", " ".join(f["how_sure"]))
        self.assertNotIn(".NET network names", f["network_signs"])
        # (code review round 3) never "none found" for code that wasn't checked
        code, text = run("scan", path)
        self.assertIn("network signs: none found in the launcher; the .NET code bundled inside wasn't checked", text)

    def test_folder_with_no_programs(self):
        os.makedirs(os.path.join(self.tmp, "docs"))
        with open(os.path.join(self.tmp, "docs", "readme.txt"), "w") as f:
            f.write("hello")
        code, text = run("scan", os.path.join(self.tmp, "docs"))
        self.assertEqual(code, 3)
        self.assertIn("RESULT: CANNOT CHECK (no .exe or .dll files found in what was given)", text)

    def test_harmless_addresses_cant_crowd_out_or_hide(self):
        # (code review round 2, 0.6.0) 500 harmless addresses filled the list before the real one; a bare host was
        # hidden by any address containing its name; MPL and Microsoft certificate links count as harmless.
        many = b"".join(b"\0http://www.w3.org/x/%d\0" % i for i in range(600))
        extra = many + b"\0http://www.w3.org/#c2.evil.ru\0 c2.evil.ru \0http://c2.evil.ru/beacon\0"
        f = self.scan_json(self.put("h.exe", mk.pe_file(extra=extra)))[1]["files"][0]
        self.assertEqual(f["text"]["urls"], ["http://c2.evil.ru/beacon"])
        self.assertEqual(f["text"]["hosts"], [])  # c2.evil.ru is the host of a listed address
        extra = b"\0http://mozilla.org/MPL/2.0/\0http://crl.microsoft.com/pki/crl/x.crl\0"
        f = self.scan_json(self.put("l.exe", mk.pe_file(extra=extra)))[1]["files"][0]
        self.assertEqual(f["text"]["urls"], [])
        self.assertEqual(len(f["text"]["harmless_urls"]), 2)
        f = self.scan_json(self.put("g.exe", mk.pe_file(extra=b"\0http://www.w3.org/#c2.evil.ru\0 c2.evil.ru \0")))[1]
        self.assertEqual(f["files"][0]["text"]["hosts"], ["c2.evil.ru"])

    def test_look_alike_signer_said_in_report(self):
        twin = ("Big Famous Corp", "Big Famous Corp", "Real CA", b"\x05")
        blob = mk.signature_blob("Small Shop", "Small Shop", "Real CA", b"\x05", extra_certs=[twin])
        code, text = run("scan", self.put("t.exe", mk.signed_pe(mk.pe_file(), blob)))
        self.assertIn("no name shown: more than one certificate in it claims to be the signer's", text)
        self.assertNotIn("Big Famous Corp", text)

    def test_module_name_hides_only_module_names(self):
        # (code review, 0.6.0) a bundled module 'api' hid the host api.evil.ru.
        path = self.put("m.exe", pyi_program(b"x", [("api", b"x"), ("webview.platforms.android", b"y")]))
        with open(path, "ab") as f:
            f.write(b"\0api.evil.ru\0webview.platforms\0")
        f = self.scan_json(path)[1]["files"][0]
        self.assertEqual(f["text"]["hosts"], ["api.evil.ru"])

    def test_unreadable_bundle_not_called_read(self):
        data = mk.pe_file() + mk.carchive([("s", "app", b"x", True)], toc_override=b"\xff" * 40)
        f = self.scan_json(self.put("u.exe", data))[1]["files"][0]
        self.assertIn("pyinstaller_unreadable", [b["key"] for b in f["built_with"]])
        notes = " ".join(f["how_sure"])
        self.assertIn("contents couldn't be read", notes)
        self.assertNotIn("only the app's own scripts", notes)

    def test_filtered_text_does_not_use_up_the_limit(self):
        # (code review, 0.6.0) 500 version numbers came before a real address and filled the list.
        versions = b"".join(b"\0%d.%d.%d.0\0" % (i // 100 + 1, i % 100, i % 7) for i in range(600))
        path = self.put("v.exe", mk.pe_file(extra=versions + b"\0 45.67.89.10 \0"))
        f = self.scan_json(path)[1]["files"][0]
        self.assertEqual(f["text"]["ips"], ["45.67.89.10"])

    def test_unconfirmed_signer_is_labelled(self):
        with zipfile.ZipFile(os.path.join(self.tmp, "c.zip"), "w") as z:
            z.writestr("c.exe", mk.signed_pe(mk.pe_file()))
        code, text = run("scan", os.path.join(self.tmp, "c.zip"))
        self.assertIn("signed: yes, claims to be from Made-Up Signer (Made-Up Org), issued by Made-Up CA "
                      "(not confirmed)", text)
        f = self.scan_json(os.path.join(self.tmp, "c.zip"))[1]["files"][0]
        self.assertFalse(f["signature"]["signer_confirmed"])

    def test_valid_shows_only_the_name_windows_checked(self):
        # (security review round 2, 0.6.0) a padded serial let our own reader pick a look-alike certificate while
        # Windows checked the real one, so a made-up name appeared next to "valid". The name shown with "valid"
        # now comes from Windows; without it, the file's own claim is labelled not confirmed.
        path = self.put("s.exe", mk.signed_pe(mk.pe_file()))  # its certificate says "Made-Up Signer"
        real = sign.verify
        try:
            sign.verify = lambda p: ("valid", "ok", 0, {"subject": "Real Signer", "organization": "Real Org",
                                                         "issuer": "Real CA"})
            code, text = run("scan", path)
            self.assertIn("signed: yes, by Real Signer (Real Org), issued by Real CA; valid", text)
            self.assertNotIn("Made-Up Signer", text)
            sign.verify = lambda p: ("valid", "ok", 0, None)
            code, text = run("scan", path)
            self.assertIn("claims to be from Made-Up Signer (Made-Up Org)", text)
            self.assertIn("(not confirmed)", text)
        finally:
            sign.verify = real

    @unittest.skipUnless(WINDOWS and os.path.isfile(sys.executable), "Windows' own check")
    def test_windows_names_a_real_signer(self):
        result = sign.verify(sys.executable)
        if result[0] != "valid":
            self.skipTest("this Python isn't signed")
        self.assertTrue(result[3]["subject"])

    def test_help_and_no_paths(self):
        code, _ = run("scan")
        self.assertEqual(code, 3)
        code, out = run("scan", "--help")
        self.assertEqual(code, 0)
        self.assertIn("Evidence, not a verdict", out)
        self.assertIn("app's own scripts and the other packages bundled with it", " ".join(out.split()))

    def test_log_written(self):
        path = self.put("q.exe", mk.pe_file(imports=PLAIN_IMPORTS))
        logf = os.path.join(self.tmp, "scan.log")
        run("scan", path, "--log", logf)
        with open(logf, encoding="utf-8") as f:
            text = f.read()
        self.assertIn("[scan] q.exe:", text)


def wide(text):
    return text.encode("utf-16-le")


class TestWideHostsAndAddresses(Temp):
    """(0.8.1) Bare host names and IP addresses stored as UTF-16, as .NET stores its text, follow the same rules as
    the ones in plain text."""

    def text(self, extra, name="w.exe"):
        return self.scan_json(self.put(name, mk.pe_file(imports=PLAIN_IMPORTS, extra=extra)))[1]["files"][0]["text"]

    def net_strings(self, *texts):
        """Texts as a .NET program keeps them: a length byte, the UTF-16 text, a flag byte, and the next one."""
        return b"\0" + b"".join(bytes([len(t) * 2 + 1]) + wide(t) + b"\0" for t in texts) + b"\0"

    def test_listed_and_counted_as_signs(self):
        path = self.put("w.exe", mk.pe_file(imports=PLAIN_IMPORTS, extra=self.net_strings(
            "api.mytool.org", "45.67.89.10")))
        code, text = run("scan", path)
        self.assertEqual(code, 0)
        self.assertIn("host names (1): api.mytool.org\n", text)
        self.assertIn("IP-address-like text (1): 45.67.89.10\n", text)
        self.assertIn("network signs: web addresses, IP-address-like text", text)

    def test_right_after_other_text(self):
        # Plain text ends in one zero byte, so its last letter and that byte look like a UTF-16 letter.
        t = self.text(b"\0some text\0" + wide("api.mytool.org") + b"\0\0" +
                      b"\0level 42\0" + wide("45.67.89.10") + b"\0\0")
        self.assertEqual((t["hosts"], t["ips"]), (["api.mytool.org"], ["45.67.89.10"]))

    def test_same_filters_as_plain_text(self):
        texts = ["www.w3.org", "Api.mytool.org", "me@mail.mytool.org", "api.mytool.organic", "console.info",
                 "1.0.0.0", "10.0.0.0", "255.255.255.255", "1.2.3.4.5", "1.2.3.400"]
        for name, extra in (("plain.exe", b"\0" + b"\0".join(t.encode() for t in texts) + b"\0"),
                            ("net.exe", self.net_strings(*texts)),
                            ("native.exe", b"\0\0" + b"\0\0".join(wide(t) for t in texts) + b"\0\0")):
            with self.subTest(name):
                t = self.text(extra, name)
                self.assertEqual((t["hosts"], t["ips"]), ([], []))

    def test_host_of_a_listed_address_and_both_forms_listed_once(self):
        t = self.text(self.net_strings("https://c2.evil.ru/beacon", "c2.evil.ru", "api.mytool.org", "45.67.89.10") +
                      b"\0api.mytool.org\0" + b"45.67.89.10\0")
        self.assertEqual((t["hosts"], t["ips"]), (["api.mytool.org"], ["45.67.89.10"]))

    def test_the_limit_covers_both_forms(self):
        t = self.text(b"\0" + b"".join(b"a%d.mytool.org\0" % i for i in range(400)) +
                      self.net_strings(*[f"b{i}.mytool.org" for i in range(400)]))
        self.assertEqual(len(t["hosts"]), scan.MAX_FOUND)

    def test_version_resource_is_not_an_address(self):
        # Every Windows program's version resource names its version in UTF-16, padded to four bytes.
        res = b"\0\0"
        for key in ("FileVersion", "ProductVersion", "Assembly Version"):
            entry = bytes(6) + wide(key) + b"\0\0"
            res += entry + bytes(-len(entry) % 4) + wide("2.14.1.77") + b"\0\0\0\0"
        self.assertEqual(self.text(res)["ips"], [])
        self.assertEqual(self.text(res + wide("2.14.1.77") + b"\0\0")["ips"], ["2.14.1.77"])

    def tabled(self, *blocks, after=b""):
        data = mk.pe_file(extra=mk.string_table(*blocks) + after)
        return mk.set_dir(data, 2, 0x1000, 0x1000)

    def test_string_table(self):
        # 0.9.0: in a Windows string table a length comes right before each string, and read as text it is one more
        # character: 46 is ".", 48 is "0", 97 is "a". It hid the string after it or was added to the one before it.
        for n in (1, 33, 45, 46, 48, 57, 65, 97, 122, 200):
            for text, kind in (("api.mytool.org", "hosts"), ("45.67.89.10", "ips"),
                               ("https://api.mytool.org/v1", "urls")):
                other = "y" * n
                long = text + " " * max(0, n - len(text))  # its own length, right before it, is n
                for strings in ([other, text], [text, other], [long]):
                    with self.subTest(n=n, text=text, strings=len(strings)):
                        data = self.tabled(strings)
                        t = scan.text_signs(data, [], False, tables=pe.PE(data).string_tables())
                        self.assertEqual({k: t[k] for k in ("hosts", "ips", "urls")},
                                         {"hosts": [], "ips": [], "urls": [], kind: [text]})
        t = self.scan_json(self.put("t.exe", self.tabled(["y" * 46, "api.mytool.org"], ["45.67.89.10", "y" * 48])))
        t = t[1]["files"][0]["text"]
        self.assertEqual((t["hosts"], t["ips"]), (["api.mytool.org"], ["45.67.89.10"]))

    def test_string_table_blocks(self):
        # A damaged block isn't read as a table: all of it is searched as before.
        cut = struct.pack("<H", 2) + wide("ok") + struct.pack("<H", 60000) + b"\0\0" + wide("api.mytool.org") + b"\0\0"
        data = self.tabled(["one", "two"], cut)
        (_s, _e, first), = pe.PE(data).string_tables()
        self.assertEqual((first[:3], len(first)), ([wide("one"), wide("two"), b""], 16))
        self.assertEqual(scan.text_signs(data, [], False, tables=pe.PE(data).string_tables())["hosts"],
                         ["api.mytool.org"])
        # Nor is plain text that is only marked as a string table: its first character was read as a length and
        # lost, and the address with it. 0.9.0 before its release did that. Zeros may follow a table's strings.
        whole = struct.pack("<H", 14) + wide("api.mytool.org") + bytes(30)
        for block, tables in ((wide("https://api.mytool.org/v1?x=" + "y" * 200), 0), (wide("api.mytool.org" + " " * 200), 0),
                              (whole + wide("45.67.89.10") + b"\0\0", 0), (whole + bytes(6), 1)):
            data = self.tabled(block)
            got = pe.PE(data).string_tables()
            self.assertEqual(len(got), tables)
            t = scan.text_signs(data, [], False, tables=got)
            self.assertIn("api.mytool.org", " ".join(t["hosts"] + t["urls"]))
            self.assertEqual(t["ips"], ["45.67.89.10"] if b"4\0005" in block else [])
        # Blocks that share bytes are read once, so a small file can't ask for a lot of work.
        same = bytearray(self.tabled(*[["a"]] * 3))
        for i in range(3):
            struct.pack_into("<I", same, 0x400 + 24 + 16 + 24 + 24 * 3 + 16 * i, 0x1000 + 200)
        self.assertEqual(len(pe.PE(bytes(same)).string_tables()), 1)
        # A directory that points back to itself, one cut off by the end of the file, and none at all.
        loop = bytearray(self.tabled(["a"]))
        struct.pack_into("<I", loop, 0x400 + 20, 0x80000000)
        self.assertEqual(pe.PE(bytes(loop)).string_tables(), [])
        for data in (self.tabled(["a"])[:0x400 + 30], mk.pe_file(), mk.pe_file(file_version=(1, 2, 3, 4))):
            self.assertEqual(pe.PE(data).string_tables(), [])

    def test_compare_reports_a_changed_server(self):
        for side, host, ip in (("old", "api.mytool.org", "45.67.89.10"), ("new", "collect.other.org", "45.67.89.11")):
            self.put(os.path.join(side, "tool.dll"),
                     mk.pe_file(imports=PLAIN_IMPORTS, extra=self.net_strings(host, ip)))
        code, text = run("scan", "--compare", os.path.join(self.tmp, "old"), os.path.join(self.tmp, "new"))
        self.assertEqual(code, 0)
        for line in ("host names added (1): collect.other.org", "host names removed (1): api.mytool.org",
                     "IP-address-like text added (1): 45.67.89.11", "IP-address-like text removed (1): 45.67.89.10"):
            self.assertIn(line, text)
        self.assertNotIn("findings: the same", text)


class TestCompare(Temp):
    def zip(self, name, files):
        path = os.path.join(self.tmp, name)
        with zipfile.ZipFile(path, "w") as z:
            for member, data in files.items():
                z.writestr(member, data)
        return path

    def releases(self):
        old = mk.pe_file(imports=PLAIN_IMPORTS, extra=b"\0https://old.example.org/a\0https://docs.mytool.org/v1\0")
        new = bytearray(mk.pe_file(imports=NET_IMPORTS, extra=b"\0https://new.mytool.org/v2\0https://docs.mytool.org/v1\0"))
        struct.pack_into("<I", new, 0x48, 86400)  # the link time
        a = self.zip("tool-1.zip", {"tool-1/tool.exe": old, "tool-1/gone.txt": b"x", "tool-1/same.txt": b"same",
                                    "tool-1/readme.txt": b"one"})
        for name, data in (("tool.exe", bytes(new)), ("same.txt", b"same"), ("readme.txt", b"two"),
                           ("extra.dll", mk.pe_file())):
            self.put(os.path.join("tool-2", "tool-2", name), data)
        return a, os.path.join(self.tmp, "tool-2"), old, bytes(new)

    def test_files_imports_link_time_and_findings(self):
        a, b, old, new = self.releases()
        # Each side keeps everything in its own version folder, so names are compared inside it.
        code, out = run("scan", "--compare", "--json", a, b)
        rep = json.loads(out)
        self.assertEqual(code, 0)
        self.assertEqual(rep["top_folders_ignored"], {"old": "tool-1", "new": "tool-2"})
        self.assertEqual([f["file"] for f in rep["added"]], ["extra.dll"])
        self.assertEqual([f["file"] for f in rep["removed"]], ["gone.txt"])
        self.assertEqual([f["file"] for f in rep["changed"]], ["readme.txt", "tool.exe"])
        self.assertEqual(rep["unchanged"], 1)
        exe = rep["changed"][1]
        self.assertEqual((exe["old"]["sha256"], exe["new"]["sha256"]),
                         (hashlib.sha256(old).hexdigest(), hashlib.sha256(new).hexdigest()))
        p = exe["program"]
        self.assertEqual(p["imports"], {"added": ["winhttp.dll!WinHttpConnect", "winhttp.dll!WinHttpOpen"],
                                        "removed": ["kernel32.dll!ReadFile"]})
        self.assertEqual(p["link_time"], {"old": None, "new": 86400})  # a link time of 0 is no date
        self.assertFalse(p["signature"]["changed"])
        self.assertIn("https://new.mytool.org/v2", p["findings"]["web addresses"]["added"])
        self.assertNotIn("https://docs.mytool.org/v1", p["findings"]["web addresses"]["added"])
        self.assertIn("network imports", p["findings"]["network signs"]["added"])
        code, text = run("scan", "--compare", a, b)
        self.assertIn("link time: none (the file holds 0 or a build hash, not a date) -> 1970-01-02 00:00:00 UTC",
                      text)
        self.assertIn("imports added (2): winhttp.dll!WinHttpConnect, winhttp.dll!WinHttpOpen", text)
        self.assertIn("RESULT: COMPARED: 1 added, 1 removed, 2 changed, 1 unchanged", text)

    def test_cpp_and_ordinal_names_are_readable(self):
        # C++ names hold ? and @, and an import by number is #n: both print as written; a control character doesn't.
        cpp = "?width@ios_base@std@@QEBA_JXZ"
        a = self.zip("a.zip", {"m.dll": mk.pe_file(imports=PLAIN_IMPORTS)})
        b = self.zip("b.zip", {"m.dll": mk.pe_file(export=[cpp.encode()], imports=[
            *PLAIN_IMPORTS, ("msvcp140.dll", [cpp, "Odd\x1bName"], False), ("ws2_32.dll", [111], False)])})
        code, text = run("scan", "--compare", a, b)
        self.assertEqual(code, 0)
        self.assertIn(f"imports added (3): msvcp140.dll!{cpp}, msvcp140.dll!Odd\\x1bName, ws2_32.dll!#111", text)
        self.assertIn(f"exports added (1): {cpp}", text)
        self.assertIn(f"exports: 1: {cpp}", run("scan", b)[1])

    def test_harmless_addresses_are_counted(self):
        # 0.9.0: an added or removed certificate, schema or license address wasn't mentioned at all.
        def release(name, *urls):
            return self.zip(name, {"t.exe": mk.pe_file(imports=PLAIN_IMPORTS, extra=b"\0" + b"\0".join(urls) + b"\0")})
        a = release("a.zip", b"http://ocsp.digicert.com/a", b"http://www.w3.org/x")
        b = release("b.zip", b"http://www.w3.org/x", b"http://www.w3.org/y", b"http://ns.adobe.com/z", b"http://ns.adobe.com/z")
        code, text = run("scan", "--compare", a, b)
        self.assertEqual(code, 0)
        self.assertIn("  findings: the same, apart from usually harmless addresses\n  usually harmless addresses "
                      "(certificates, schemas, licenses): 2 added, 1 removed\n", text)
        self.assertNotIn("digicert", text)
        p = json.loads(run("scan", "--compare", "--json", a, b)[1])["changed"][0]["program"]
        self.assertEqual((p["harmless_addresses"], p["findings"]), ({"added": 2, "removed": 1}, {}))
        # None added or removed: no line about them. With another finding, both are said.
        c = release("c.zip", b"http://www.w3.org/x", b"http://ocsp.digicert.com/a")
        text = run("scan", "--compare", a, c)[1]
        self.assertIn("  findings: the same\n", text)
        self.assertNotIn("usually harmless", text)
        text = run("scan", "--compare", a, release("d.zip", b"https://api.mytool.org/v1"))[1]
        self.assertIn("web addresses added (1): https://api.mytool.org/v1", text)
        self.assertIn("licenses): 0 added, 2 removed", text)
        self.assertNotIn("findings: the same", text)

    def test_same_release_and_signature_change(self):
        exe = mk.pe_file(imports=PLAIN_IMPORTS)
        a = self.zip("a.zip", {"t.exe": exe})
        code, text = run("scan", "--compare", a, a)
        self.assertEqual(code, 0)
        self.assertIn("RESULT: COMPARED: 0 added, 0 removed, 0 changed, 1 unchanged", text)
        b = self.zip("b.zip", {"T.exe": mk.signed_pe(exe)})  # the game's files don't care about letter case
        code, text = run("scan", "--compare", a, b)
        self.assertIn("signature: unsigned -> signed, Made-Up Signer (not confirmed), not checked", text)
        self.assertIn("imports: the same", text)
        self.assertIn("1 changed", text)

    def test_unread_code_is_said(self):
        marker = struct.pack("<Q", 0x1234) + scan.DOTNET_BUNDLE
        a = self.zip("a.zip", {"s.exe": mk.pe_file(imports=PLAIN_IMPORTS, extra=marker + b"one")})
        b = self.zip("b.zip", {"s.exe": mk.pe_file(imports=PLAIN_IMPORTS, extra=marker + b"two")})
        code, text = run("scan", "--compare", a, b)
        self.assertIn("findings: the same", text)
        self.assertIn("how sure: .NET single-file app: the .NET code bundled inside wasn't read", text)

    def test_problems(self):
        exe = mk.pe_file(imports=PLAIN_IMPORTS)
        a = self.zip("a.zip", {"t.exe": exe, "u.exe": exe})
        b = self.zip("b.zip", {"t.exe": b"not a program", "u.exe": exe})
        code, text = run("scan", "--compare", a, b)
        self.assertEqual(code, 3)
        self.assertIn("UNREADABLE", text)
        self.assertIn("RESULT: COMPARED WITH PROBLEMS: 0 added, 0 removed, 1 changed, 1 unchanged", text)
        for bad in ((a, os.path.join(self.tmp, "missing")), (a, self.put("plain.exe", exe))):
            code, text = run("scan", "--compare", *bad)
            self.assertEqual(code, 3)
            self.assertIn("RESULT: CANNOT CHECK", text)
            self.assertNotIn("REMOVED", text)  # one side unread is never "everything was removed"
        for paths in ((a,), (a, b, a)):
            code, text = run("scan", "--compare", *paths)
            self.assertEqual(code, 3)
            self.assertIn("RESULT: CANNOT CHECK: --compare takes two zips or folders", text)

    def test_names_that_differ_in_case_only(self):
        a = self.zip("a.zip", {"x.txt": b"one"})
        b = self.zip("b.zip", {"X.txt": b"two", "x.txt": b"one"})
        code, text = run("scan", "--compare", a, b)
        self.assertEqual(code, 3)
        self.assertIn("PROBLEM: new: x.txt: listed twice", text)

    def test_each_zip_is_opened_once(self):
        # Once to list and once to hash, however many files it holds: every open reads the whole file table.
        a = self.zip("a.zip", {f"f{i}.txt": b"x" for i in range(20)})
        with mock.patch.object(zipfile, "ZipFile", wraps=zipfile.ZipFile) as opened:
            code, _text = run("scan", "--compare", a, a)
        self.assertEqual(code, 0)
        self.assertEqual(opened.call_count, 4)

    def test_unreadable_folder_is_not_removed_files(self):
        for side in ("one", "two"):
            self.put(os.path.join(side, "plugins", "x.txt"), b"x")
            self.put(os.path.join(side, "y.txt"), b"y")
        real, locked = os.scandir, os.path.join(self.tmp, "two", "plugins")

        def scandir(path="."):
            if path == locked:
                raise PermissionError(13, "Permission denied", path)
            return real(path)

        with mock.patch.object(os, "scandir", scandir):
            code, text = run("scan", "--compare", os.path.join(self.tmp, "one"), os.path.join(self.tmp, "two"))
        self.assertEqual(code, 3)
        self.assertNotIn("REMOVED", text)
        self.assertIn("can't be read (Permission denied), so nothing was compared", text)
        self.assertIn("RESULT: CANNOT CHECK", text)

    def test_top_folder_on_one_side_only(self):
        # A release unzipped by hand has its files at the top; the next release's zip keeps them in tool-2/.
        self.put(os.path.join("mine", "tool.txt"), b"one")
        self.put(os.path.join("mine", "docs", "a.txt"), b"same")
        mine = os.path.join(self.tmp, "mine")
        wrapped = self.zip("tool-2.zip", {"tool-2/tool.txt": b"two", "tool-2/docs/a.txt": b"same"})
        code, text = run("scan", "--compare", mine, wrapped)
        self.assertEqual(code, 0)
        self.assertIn("the new side keeps everything in one folder (tool-2): names are compared inside it", text)
        self.assertIn("RESULT: COMPARED: 0 added, 0 removed, 1 changed, 1 unchanged", text)
        rep = json.loads(run("scan", "--compare", "--json", wrapped, mine)[1])
        self.assertEqual(rep["top_folders_ignored"], {"old": "tool-2", "new": None})
        # A mod whose own files all sit in one folder (SFSE) isn't mistaken for a wrapped one.
        plain = self.zip("m1.zip", {"SFSE/Plugins/m.txt": b"one"})
        wrapped = self.zip("m2.zip", {"m-2/SFSE/Plugins/m.txt": b"two"})
        code, text = run("scan", "--compare", plain, wrapped)
        self.assertIn("CHANGED  SFSE/Plugins/m.txt", text)

    def test_long_lists_are_compared_whole(self):
        many = b"".join(b"\0https://h%d.mytool.org/a\0" % i for i in range(600))
        a = self.zip("a.zip", {"t.exe": mk.pe_file(extra=many)})
        b = self.zip("b.zip", {"t.exe": mk.pe_file(extra=b"\0https://first.mytool.org/\0" + many +
                                                   b"\0https://last.mytool.org/\0")})
        rep = json.loads(run("scan", "--compare", "--json", a, b)[1])
        self.assertEqual(rep["changed"][0]["program"]["findings"]["web addresses"],
                         {"added": ["https://first.mytool.org/", "https://last.mytool.org/"], "removed": []})

    def test_unread_bundle_parts_are_said(self):
        damaged = [("z", "BAD.pyz", b"not a module list", False)]
        a = self.zip("a.zip", {"t.exe": pyi_program(b"one")})
        b = self.zip("b.zip", {"t.exe": pyi_program(b"two", extra_entries=damaged)})
        with mock.patch.object(pyinst, "MAX_ENTRY_OUT", 2):
            code, text = run("scan", "--compare", a, b)
        self.assertIn("NOTE: new: bundled files that couldn't be read (1): BAD.pyz (not a PYZ archive)", text)
        self.assertNotIn("NOTE: old: bundled files", text)
        self.assertIn("NOTE: old: stopped at the decompression limit: not everything bundled was read", text)

    def test_modules_past_the_end_or_cut_short_are_said(self):
        # (0.9.0) They were skipped without a word, or counted as read.
        half = zlib.compress(b"z" + bytes([len(URL)]) + URL + bytes(range(256)) * 20)[:-20]
        toc = mk.marshal_toc([("mytool.half", 0, 17, len(half)), ("mytool.far", 0, 900000, 50)])
        pyz = b"PYZ\0" + bytes(4) + struct.pack("!i", 17 + len(half)) + bytes(5) + half + toc
        script = zlib.compress(bytes(range(256)) * 20)[:-20]
        exe = mk.pe_file() + mk.carchive([("s", "app", script, False), ("z", "PYZ.pyz", pyz, False)])
        # the script's entry says "compressed", with only the first part of its data
        exe = exe.replace(struct.pack("!IIBc", len(script), len(script), 0, b"s"),
                          struct.pack("!IIBc", len(script), 5120, 1, b"s"))
        want = ("bundled files that couldn't be read (3): app (its data is cut short), mytool.half (its data is cut "
                "short), mytool.far (its place is past the end of the archive)")
        code, text = run("scan", self.put("t.exe", exe))
        self.assertEqual(code, 0)
        self.assertIn("    " + want, text)
        self.assertIn(URL.decode(), run("scan", "--show-strings", self.put("t.exe", exe))[1])  # what is there is read
        a, b = self.zip("a.zip", {"t.exe": pyi_program(b"one")}), self.zip("b.zip", {"t.exe": exe})
        self.assertIn("NOTE: new: " + want, run("scan", "--compare", a, b)[1])

    def test_a_script_that_runs_into_what_follows_the_archive_is_said(self):
        # (0.9.0) The end of the file counted, so a script could "hold" the text of a signature after the archive.
        exe = mk.pe_file() + mk.carchive([("s", "app", b"x = 1", False), ("z", "PYZ.pyz", mk.pyz([]), False)])
        exe = exe.replace(struct.pack("!IIBc", 5, 5, 0, b"s"), struct.pack("!IIBc", 2000, 5, 0, b"s"))
        b = self.scan_json(self.put("t.exe", exe + (URL + b" ") * 200))[1]["files"][0]["pyinstaller"]
        self.assertEqual((b["unreadable"], b["code_signs"]),
                         (["app (its place is past the end of the archive)"], []))

    def test_how_sure_says_what_was_read(self):
        # (0.9.0) It said that only the scripts and the module names were read, above a module's web addresses.
        exe = mk.pe_file() + mk.carchive([("s", "app", b"x", True),
                                          ("z", "PYZ.pyz", mk.pyz([("mytool.net", b" " + URL)]), False)])
        code, text = run("scan", self.put("t.exe", exe))
        self.assertIn("web addresses in other bundled packages: mytool (1)", text)
        self.assertIn("how sure: PyInstaller: the app's scripts, and the modules in its module archive that aren't "
                      "Python's or PyInstaller's own, were searched as text, not decompiled", text)

    def test_network_signs_in_the_modules_count(self):
        # (0.9.0) An app whose script only starts its own package got "network signs: none found", under a line that
        # counts the package's web addresses, and nothing at all was said about network names there.
        for name, code, line in (
                ("address", b" " + URL, "web addresses in other bundled packages: mytool (1)"),
                ("name", b"\xda\x07urlopen", "network names in other bundled packages: mytool (urlopen)")):
            path = self.put(f"{name}.exe", mk.pe_file() + mk.carchive([
                ("s", "app", b"from mytool.main import main", True),
                ("z", "PYZ.pyz", mk.pyz([("mytool.main", code), ("mytool.other", b"x")]), False)]))
            text = run("scan", path)[1]
            self.assertIn("    " + line + "\n", text)
            self.assertIn("  network signs: network signs in other bundled Python packages\n", text)
            self.assertIn("1 with network signs", text)
            self.assertIn("      mytool.main: ", run("scan", "--show-strings", path)[1])
        path = self.put("none.exe", mk.pe_file() + mk.carchive([
            ("s", "app", b"x", True), ("z", "PYZ.pyz", mk.pyz([("mytool.main", b"x")]), False)]))
        text = run("scan", path)[1]
        self.assertIn("network signs: none found", text)
        self.assertNotIn("in other bundled packages", text)

    def test_a_license_link_in_bundled_code_is_no_network_sign(self):
        # (0.9.0) Many libraries name their license's address in their documentation text.
        link = "http://www.apache.org/licenses/LICENSE-2.0"
        blob = marshal.dumps(compile(f'"""Licensed under {link}"""\nx = 1\n', "x.py", "exec"))
        for name, exe in (("script", pyi_program(blob)), ("module", pyi_program(b"x", [("somelib.main", blob)]))):
            path = self.put(name + ".exe", exe)
            text = run("scan", path)[1]
            self.assertIn("network signs: none found", text)
            self.assertNotIn("web addresses in other bundled packages", text)
            self.assertIn("usually harmless addresses (certificates, schemas, licenses): 1\n", text)
            self.assertIn(link, run("scan", "--show-strings", path)[1])
        both = self.put("both.exe", pyi_program(b"x", [("somelib.main", blob + b" " + URL)]))
        text = run("scan", both)[1]
        self.assertIn("web addresses in other bundled packages: somelib (1)", text)
        self.assertIn("  network signs: network signs in other bundled Python packages\n", text)
        f = self.scan_json(both)[1]["files"][0]
        self.assertEqual((f["pyinstaller"]["code_signs"][0]["urls"], f["text"]["harmless_urls"]),
                         ([URL.decode()], [link]))

    def test_pyinstallers_splash_module_is_its_own(self):
        # (0.9.0) pyi_splash talks to the splash screen over a local socket: a network sign for any app that has one.
        text = run("scan", self.put("t.exe", pyi_program(b"x", [("pyi_splash", b"\xda\x06socket")])))[1]
        self.assertIn("network signs: none found", text)
        self.assertNotIn("other packages", text)

    def test_a_plain_word_is_not_a_network_name(self):
        # (0.9.0) "This function requests a copy" in a library's documentation text was a network sign.
        plain = '"""This function requests a copy, or opens a socket. It requests.\n\nMore."""\nx = 1\n'
        for source, names in ((plain, []),
                              ("import requests\nrequests.get(u)\n", ["requests"]),
                              ("from requests.adapters import HTTPAdapter\n", ["requests"]),
                              ("import socket as s\n", ["socket"]),
                              ("x = 'code: import websocket; go()'\n", ["websocket"]),
                              ("x = 'code: from requests import get'\n", ["requests"])):
            blob = marshal.dumps(compile(source, "x.py", "exec"))
            self.assertEqual(pyinst._strings_info(blob), ([], names), source)
        blob = marshal.dumps(compile(plain, "x.py", "exec"))
        text = run("scan", self.put("t.exe", pyi_program(blob, [("mytool.main", blob)])))[1]
        self.assertIn("network signs: none found", text)

    def test_an_app_module_named_like_a_removed_python_module(self):
        # (0.9.0) An app's own parser.py was taken for the module that Python 3.10 removed, and never searched.
        for pyver, name, others in ((312, "parser", {"parser": 1}), (310, "parser", {"parser": 1}), (39, "parser", {}),
                                    (312, "chunk", {}), (313, "chunk", {"chunk": 1}), (313, "json", {})):
            data = mk.pe_file() + mk.carchive([("s", "app", b"x", True), (
                "z", "PYZ.pyz", mk.pyz([(name, b"\xda\x07urlopen")]), False)], pyver=pyver)
            s = pyinst.summarize(data, pyinst.find(data))
            self.assertEqual((s["other_packages"], len(s["code_signs"])), (others, len(others)), (pyver, name))

    def test_how_sure_says_when_a_module_could_not_be_read(self):
        # (0.9.0) Every module of an encrypted program "was searched".
        said = "searched as text, not decompiled, but not all of them could be read"
        toc = mk.marshal_toc([("mytool.main", 0, 900000, 5)])
        for modules, override, there in (([], toc, True), ([("mytool.main", b"x")], None, False)):
            exe = mk.pe_file() + mk.carchive([("s", "app", b"x", True),
                                              ("z", "PYZ.pyz", mk.pyz(modules, override), False)])
            self.assertEqual(said in run("scan", self.put("t.exe", exe))[1], there)
        with mock.patch.object(pyinst, "MAX_ENTRY_OUT", 2):
            self.assertIn(said, run("scan", self.put("t.exe", pyi_program(b"a longer script")))[1])

    def test_an_empty_module_is_not_cut_short(self):
        toc = mk.marshal_toc([("mytool.empty", 0, 17, 0)])
        exe = mk.pe_file() + mk.carchive([("s", "app", b"x", True), ("z", "PYZ.pyz", mk.pyz([], toc), False)])
        b = self.scan_json(self.put("t.exe", exe))[1]["files"][0]["pyinstaller"]
        self.assertEqual((b["unreadable"], b["unreadable_count"], b["cut"]), ([], 0, False))

    def test_every_unreadable_module_is_counted(self):
        # (0.9.0) The list stops at 50 names, and nothing said that there were more.
        toc = mk.marshal_toc([(f"mytool.m{i}", 0, 900000, 5) for i in range(73)])
        exe = mk.pe_file() + mk.carchive([("s", "app", b"x", True), ("z", "PYZ.pyz", mk.pyz([], toc), False)])
        path = self.put("t.exe", exe)
        self.assertIn("(73): mytool.m0 ", run("scan", path)[1])
        self.assertIn("archive), +63 more", run("scan", path)[1])
        self.assertIn("archive), +23 more", run("scan", "--show-strings", path)[1])
        b = self.scan_json(path)[1]["files"][0]["pyinstaller"]
        self.assertEqual((b["unreadable_count"], len(b["unreadable"])), (73, 50))
        a, b = self.zip("a.zip", {"t.exe": pyi_program(b"one")}), self.zip("b.zip", {"t.exe": exe})
        self.assertIn("archive), +58 more", run("scan", "--compare", a, b)[1])

    def test_a_bundle_that_cannot_be_read_is_a_problem(self):
        # (0.9.0) The README's "Exit codes" says so; --compare had it only among the findings.
        bad = mk.pe_file() + mk.carchive([("s", "app", b"x", True)], toc_override=b"\xff" * 40)
        a, b = self.zip("a.zip", {"t.exe": pyi_program(b"one")}), self.zip("b.zip", {"t.exe": bad})
        want = "new: PyInstaller, but its contents can't be read (a table of contents entry is damaged)"
        rep = json.loads(run("scan", "--compare", "--json", a, b)[1])
        self.assertIn(want, rep["changed"][0]["program"]["problems"])
        self.assertIn("NOTE: " + want, run("scan", "--compare", a, b)[1])

    def test_look_alike_certificate_is_said(self):
        shop = ("Small Shop", "Small Shop", "Real CA", b"\x05")
        twin = ("Big Famous Corp", "Big Famous Corp", "Real CA", b"\x05")
        exe, blob = mk.pe_file(), mk.signature_blob(*shop, extra_certs=[twin])
        a = self.zip("a.zip", {"t.exe": mk.signed_pe(exe, mk.signature_blob(*shop))})
        b = self.zip("b.zip", {"t.exe": mk.signed_pe(exe, blob)})
        code, text = run("scan", "--compare", a, b)
        self.assertIn("signature: signed, Small Shop (not confirmed), not checked -> signed, no name shown: more than "
                      "one certificate in it claims to be the signer's (a sign the signature was tampered with), not "
                      "checked", text)

    def test_link_time_only_when_it_is_one(self):
        dated = bytearray(mk.pe_file(pdb_path=b"made.pdb"))
        struct.pack_into("<I", dated, 0x48, 86400)
        hashed = bytearray(dated)
        struct.pack_into("<I", hashed, 0x48, 0xE1234567)
        struct.pack_into("<I", hashed, 0x400 + 12, 16)  # its debug entry now marks a reproducible build
        a = self.zip("a.zip", {"t.dll": bytes(dated)})
        b = self.zip("b.zip", {"t.dll": bytes(hashed)})
        code, text = run("scan", "--compare", a, b)
        self.assertIn("link time: 1970-01-02 00:00:00 UTC -> none (the file holds 0 or a build hash, not a date)", text)
        rep = json.loads(run("scan", "--compare", "--json", a, b)[1])
        self.assertEqual(rep["changed"][0]["program"]["link_time"], {"old": 86400, "new": None})

    def test_log_inside_a_compared_folder_is_refused(self):
        kept = self.put(os.path.join("two", "docs", "readme.txt"), b"keep me")
        self.put(os.path.join("one", "readme.txt"), b"x")
        one, two = os.path.join(self.tmp, "one"), os.path.join(self.tmp, "two")
        for log in (kept, os.path.join(two, "new.txt")):
            code, text = run("scan", "--compare", one, two, "--log", log)
            self.assertEqual(code, 3)
            self.assertIn("is inside a folder being compared", text)
        with open(kept, "rb") as f:
            self.assertEqual(f.read(), b"keep me")
        self.assertEqual(os.listdir(two), ["docs"])
        code, text = run("scan", "--compare", one, two, "--log", os.path.join(self.tmp, "log.txt"))
        self.assertEqual(code, 0)

    def test_signature_words_claim_no_more_than_was_checked(self):
        def signed(extra, org="Small Shop", **more):
            blob = mk.signature_blob("Small Shop", org, "Real CA", b"\x05", **more)
            return mk.signed_pe(mk.pe_file(extra=extra), blob)

        def line(old, new):
            text = run("scan", "--compare", old, new)[1]
            self.assertNotIn("signer the same", text)
            return next(x.strip() for x in text.splitlines() if x.startswith("  signature: "))

        twin = [("Big Famous Corp", "Big Famous Corp", "Real CA", b"\x05")]
        a = self.zip("a.zip", {"t.exe": signed(b"one", extra_certs=twin)})
        b = self.zip("b.zip", {"t.exe": signed(b"two", extra_certs=twin)})
        self.assertTrue(line(a, b).endswith("(a sign the signature was tampered with), not checked in both"))
        plain = self.zip("c.zip", {"t.exe": signed(b"three")})
        other = self.zip("d.zip", {"t.exe": signed(b"four", org="Other Shop")})
        self.assertEqual(line(plain, other), "signature: signed, Small Shop (not confirmed), not checked in both; the "
                                             "organization or issuer in the certificate differs")
        # Windows checked the old side and found it changed after signing; the new side is in a zip.
        self.put(os.path.join("old", "t.exe"), signed(b"one"))
        with mock.patch.object(sign, "verify", return_value=("modified", "changed after it was signed", 1, None)):
            self.assertEqual(line(os.path.join(self.tmp, "old"), plain),
                             "signature: signed, Small Shop (not confirmed), modified -> signed, Small Shop (not "
                             "confirmed), not checked")
        # Windows confirms the same signer on both sides; only the new file also holds a look-alike certificate.
        self.put(os.path.join("old", "t.exe"), signed(b"three"))
        self.put(os.path.join("new", "t.exe"), signed(b"two", extra_certs=twin))
        shop = {"subject": "Small Shop", "organization": "Small Shop", "issuer": "Real CA"}
        with mock.patch.object(sign, "verify", return_value=("valid", "valid on this PC", 0, shop)):
            self.assertEqual(line(os.path.join(self.tmp, "old"), os.path.join(self.tmp, "new")),
                             "signature: signed, Small Shop, valid in both")

    def test_host_name_beside_its_web_address(self):
        bare, both = b"\0api.mytool.org\0", b"\0api.mytool.org\0https://api.mytool.org/v1\0"
        a = self.zip("a.zip", {"t.exe": mk.pe_file(imports=PLAIN_IMPORTS, extra=bare)})
        b = self.zip("b.zip", {"t.exe": mk.pe_file(imports=PLAIN_IMPORTS, extra=both)})
        rep = json.loads(run("scan", "--compare", "--json", a, b)[1])
        self.assertEqual(rep["changed"][0]["program"]["findings"],
                         {"web addresses": {"added": ["https://api.mytool.org/v1"], "removed": []}})

    def test_linked_folder_is_not_removed_files(self):
        for side in ("one", "two"):
            self.put(os.path.join(side, "plugins", "x.txt"), b"x")
            self.put(os.path.join(side, "y.txt"), b"y")
        # Windows needs a special right to make a symbolic link, so an ordinary folder plays one.
        real, link = os.path.islink, os.path.join(self.tmp, "two", "plugins")
        with mock.patch.object(os.path, "islink", lambda p: p == link or real(p)):
            code, text = run("scan", "--compare", os.path.join(self.tmp, "one"), os.path.join(self.tmp, "two"))
        self.assertEqual(code, 3)
        self.assertNotIn("REMOVED", text)
        self.assertIn("is a link to another folder, so nothing was compared", text)
        self.assertIn("RESULT: CANNOT CHECK", text)

    def test_network_names_in_a_bundled_module(self):
        def found(old, new):
            a, b = (self.zip(n, {"t.exe": pyi_program(b"x", [("mytool.update", code)])})
                    for n, code in (("a.zip", old), ("b.zip", new)))
            findings = json.loads(run("scan", "--compare", "--json", a, b)[1])["changed"][0]["program"]["findings"]
            return findings.get("PyInstaller addresses and network names in its code")

        link = b"z" + bytes([len(URL)]) + URL
        self.assertEqual(found(b"z\x07urlopen", b"z\x07urlopen" + link),
                         {"added": ["mytool.update: " + URL.decode()], "removed": []})
        self.assertEqual(found(b"z\x07nothing", b"z\x07urlopen"), {"added": ["mytool.update: urlopen"], "removed": []})

    def test_other_issuer_is_said_when_the_status_differs_too(self):
        def signed(extra, issuer):
            blob = mk.signature_blob("Small Shop", "Small Shop", issuer, b"\x05")
            return mk.signed_pe(mk.pe_file(extra=extra), blob)

        note = "; the organization or issuer in the certificate differs"
        self.put(os.path.join("old", "t.exe"), signed(b"one", "Real CA"))
        shop = {"subject": "Small Shop", "organization": "Small Shop", "issuer": "Real CA"}
        for issuer, end in (("Self-Made CA", note), ("Real CA", "")):
            new = self.zip("new.zip", {"t.exe": signed(b"two", issuer)})
            with mock.patch.object(sign, "verify", return_value=("valid", "valid on this PC", 0, shop)):
                text = run("scan", "--compare", os.path.join(self.tmp, "old"), new)[1]
            self.assertIn("  signature: signed, Small Shop, valid -> signed, Small Shop (not confirmed), not checked" +
                          end + "\n", text)

    def test_addresses_that_run_into_the_next_text(self):
        def notes(old, new, go=False):
            mark = b"\xff Go buildinf:" + bytes(16) if go else b""
            a, b = (self.zip(n, {"t.exe": mk.set_section(mk.pe_file(extra=mark + text), flags=0xC0000040)})
                    for n, text in (("a.zip", old), ("b.zip", new)))
            return [x for x in run("scan", "--compare", a, b)[1].splitlines() if x.startswith("  NOTE: ")]

        address = b"\0https://api.mytool.org/v1"
        ran_on = notes(address + b"bytes.Buffer: too large\0", address + b"invalid slot number\0")
        self.assertEqual(len(ran_on), 1)
        self.assertIn("the same address can be listed as both added and removed", ran_on[0])
        self.assertEqual(notes(address + b"\0", address + b"\0https://docs.mytool.org/\0"), [])  # one more address
        self.assertEqual(len(notes(address + b"\0", address + b"\0docs.mytool.org\0", go=True)), 1)

    def test_program_with_a_zip_inside(self):
        with open(self.zip("inner.zip", {"readme.txt": b"same"}), "rb") as f:
            inner = f.read()
        a, b = (self.put(os.path.join(side, "setup.exe"), mk.pe_file(extra=side.encode()) + inner)
                for side in ("old", "new"))
        code, text = run("scan", "--compare", a, b)
        self.assertEqual(code, 3)
        self.assertIn("setup.exe: is a program or another file with a zip inside it", text)
        self.assertIn("RESULT: CANNOT CHECK", text)
        # What the message says to do works.
        code, text = run("scan", "--compare", os.path.dirname(a), os.path.dirname(b))
        self.assertEqual(code, 0)
        self.assertIn("RESULT: COMPARED: 0 added, 0 removed, 1 changed, 0 unchanged", text)

    def test_bundled_files_are_compared_by_name(self):
        def notes(old, new):
            a, b = self.zip("a.zip", {"t.exe": old}), self.zip("b.zip", {"t.exe": new})
            return [x for x in run("scan", "--compare", a, b)[1].splitlines() if x.startswith("  NOTE: ")]

        found = notes(*(pyi_program(b"x", extra_entries=[("b", "helper.dll", dll, True)]) for dll in (b"MZ1", b"MZ2")))
        self.assertEqual(len(found), 1)
        self.assertIn("compared by name only", found[0])
        self.assertEqual(notes(mk.pe_file(extra=b"one"), mk.pe_file(extra=b"two")), [])

    def test_every_bundled_name_is_compared(self):
        def findings(old, new):
            a, b = self.zip("a.zip", {"t.exe": old}), self.zip("b.zip", {"t.exe": new})
            return json.loads(run("scan", "--compare", "--json", a, b)[1])["changed"][0]["program"]["findings"]

        old = pyi_program(b"x", [("mytool.main", b"x"), ("json", b"x")])
        new = pyi_program(b"x", [("mytool.main", b"x"), ("mytool.updater", b"x"), ("json", b"x"), ("wave", b"x")],
                          [("x", "data/helper.exe", b"MZ", True), ("s", "pyi_rth_extra", b"x", True)])
        want = {"PyInstaller modules": ["mytool.updater", "wave"],
                "PyInstaller other bundled files": ["data/helper.exe", "pyi_rth_extra"]}
        self.assertEqual(findings(old, new), {k: {"added": v, "removed": []} for k, v in want.items()})
        self.assertEqual(findings(new, old), {k: {"added": [], "removed": v} for k, v in want.items()})

    def test_host_name_that_became_a_web_address(self):
        a = self.zip("a.zip", {"t.exe": mk.pe_file(imports=PLAIN_IMPORTS, extra=b"\0api.mytool.org\0old.mytool.org\0")})
        b = self.zip("b.zip", {"t.exe": mk.pe_file(imports=PLAIN_IMPORTS, extra=b"\0https://api.mytool.org/v1\0")})
        for old, new, url, host in ((a, b, "added", "removed"), (b, a, "removed", "added")):
            rep = json.loads(run("scan", "--compare", "--json", old, new)[1])
            self.assertEqual(rep["changed"][0]["program"]["findings"],
                             {"web addresses": {url: ["https://api.mytool.org/v1"], host: []},
                              "host names": {url: [], host: ["old.mytool.org"]}})

    def test_zip_inside_a_release(self):
        sides = []
        for side, imports in (("old", PLAIN_IMPORTS), ("new", NET_IMPORTS)):
            folder = os.path.join(self.tmp, side)
            os.mkdir(folder)
            self.zip(os.path.join(side, "Tool.ZIP"), {"plugin.dll": mk.pe_file(imports=imports)})
            sides.append(folder)
        code, text = run("scan", "--compare", *sides)
        self.assertEqual(code, 0)
        self.assertIn("  NOTE: the files inside this zip weren't compared: run scan --compare on its old and new copy",
                      text)
        self.assertNotIn("Added programs", text)
        self.zip(os.path.join("new", "Extra.zip"), {"x.dll": b"1"})
        self.assertIn("Added programs and zips aren't looked into here: run scan on them.",
                      run("scan", "--compare", *sides)[1])

    def test_outside_text_escaped(self):
        a = self.zip("a.zip", {"x": b"1"})
        b = self.zip("b.zip", {"x": b"1", "evil\x1b[2J\nRESULT: OK": b"2"})
        code, text = run("scan", "--compare", a, b)
        self.assertNotIn("\x1b", text)
        self.assertNotIn("\nRESULT: OK", text)


def bundle(script=b"x", modules=(), toc=None, pyver=312, scripts=()):
    """A program with a PyInstaller bundle: the app's script, more scripts, and a module archive."""
    entries = [("s", "app", script, True)] + [("s", n, b, True) for n, b in scripts]
    return mk.pe_file() + mk.carchive(entries + [("z", "PYZ.pyz", mk.pyz(list(modules), toc), False)], pyver=pyver)


class TestBundleWords(Temp):
    """0.9.1: what scan says about a PyInstaller program."""

    def zip(self, name, files):
        path = os.path.join(self.tmp, name)
        with zipfile.ZipFile(path, "w") as z:
            for member, data in files.items():
                z.writestr(member, data)
        return path

    def test_none_found_says_when_the_bundle_was_not_read(self):
        short = "  network signs: none found in what could be read\n"
        whole = "  network signs: none found\n"
        bad = mk.pe_file() + mk.carchive([("s", "app", b"x", True)], toc_override=b"\xff" * 40)
        far = bundle(toc=mk.marshal_toc([("mytool.main", 0, 900000, 5)]))
        for name, exe, limit, want in (("all read", bundle(), None, whole), ("unreadable", bad, None, short),
                                       ("in part", far, None, short), ("limit", bundle(b"a longer script"), 2, short)):
            path = self.put("t.exe", exe)
            with mock.patch.object(pyinst, "MAX_ENTRY_OUT", limit or pyinst.MAX_ENTRY_OUT):
                text = run("scan", path)[1]
            self.assertIn(want, text, name)

    def test_web_addresses_only_says_when_not_all_was_read(self):
        web = b"\0https://github.com/someone/sometool\0"
        toc = [("s", "app", b"x", True)]
        whole = "web addresses only (often a home page or help link; nothing else points to network use)\n"
        short = "web addresses only in what could be read (often a home page or help link)\n"
        for name, exe, want in (("read", mk.pe_file(extra=web) + mk.carchive(toc), whole),
                                ("unreadable", mk.pe_file(extra=web) + mk.carchive(toc, toc_override=b"\xff" * 40), short),
                                (".NET single-file", mk.pe_file(extra=web + b"\x10" + b"\0" * 7 + scan.DOTNET_BUNDLE), short)):
            self.assertIn("  network signs: " + want, run("scan", self.put("t.exe", exe))[1], name)

    def test_bundled_programs_are_named_as_not_opened(self):
        # The helper program uses the network, but scan only lists what is bundled: a plain "none found" said too much.
        helper = mk.pe_file(imports=[("WINHTTP.dll", ["WinHttpOpen"], False)])
        self.assertIn("  network signs: network imports\n", run("scan", self.put("helper.exe", helper))[1])
        note = "the DLLs and programs bundled in it were only listed, not opened"
        for web, want in ((b"", "none found in what could be read\n"),
                          (b"\0https://github.com/someone/sometool\0", "web addresses only in what could be read (")):
            exe = mk.pe_file(extra=web) + mk.carchive([("s", "app", b"x", True), ("b", "helper.exe", helper, True)])
            text = run("scan", self.put("t.exe", exe))[1]
            self.assertIn("  network signs: " + want, text)
            self.assertIn(note, text)
        self.assertNotIn(note, run("scan", self.put("t.exe", bundle()))[1])  # nothing of the kind in this one

    def test_an_app_script_named_pyi_something_is_searched(self):
        own = [(n, b"x") for n in ("pyiboot01_bootstrap", "pyi_rth_inspect", "pyimod02_importers", "_pyi_rth_utils")]
        data = bundle(scripts=own + [("pyi_helper", b"z\x07urlopen")])
        s = pyinst.summarize(data, pyinst.find(data))
        self.assertEqual((s["entry_scripts"], s["startup_scripts"]), (["app", "pyi_helper"], 4))
        self.assertEqual([c["where"] for c in s["code_signs"]], ["pyi_helper"])

    def test_compare_marks_a_note_that_one_release_has(self):
        partial = bundle(toc=mk.marshal_toc([("mytool.main", 0, 900000, 5)]))
        a, b = self.zip("a.zip", {"t.exe": bundle()}), self.zip("b.zip", {"t.exe": partial})
        line = [x for x in run("scan", "--compare", a, b)[1].splitlines() if x.startswith("  how sure: ")][0]
        notes = line.removeprefix("  how sure: ").split("; ")
        said = "searched as text, not decompiled"
        self.assertEqual([x.split("PyInstaller: ")[0] for x in notes if said in x], ["new: ", "old: "])
        self.assertIn(said + ", but not all of them could be read", notes[0])
        self.assertIn("static signs show what it could do, not what it does", notes)  # both have it: once, no mark

    def test_top_folders_that_differ_in_letter_case_are_one(self):
        a = self.zip("a.zip", {"MyMod/a.txt": b"1", "mymod/b.txt": b"2"})
        b = self.zip("b.zip", {"tool-2/a.txt": b"1", "tool-2/b.txt": b"2"})
        rep = json.loads(run("scan", "--compare", "--json", a, b)[1])
        self.assertEqual((rep["added"], rep["removed"], rep["unchanged"]), ([], [], 2))
        self.assertEqual(rep["top_folders_ignored"], {"old": "MyMod", "new": "tool-2"})

    def test_compare_leaves_out_a_packed_programs_new_figure(self):
        def packed(zeros, n):
            body = random.Random(n).randbytes(16384) + bytes(zeros)
            return mk.set_section(mk.pe_file(extra=body), name=b".text", flags=0x60000020)
        old, new = packed(0, 1), packed(1024, 2)
        figures = [re.search(r"\.text \((\d\.\d) bits", run("scan", self.put("t.exe", x))[1]).group(1)
                   for x in (old, new)]
        self.assertNotEqual(*figures)
        a, b = self.zip("a.zip", {"t.exe": old}), self.zip("b.zip", {"t.exe": new})
        rep = json.loads(run("scan", "--compare", "--json", a, b)[1])
        self.assertNotIn("how it was made", rep["changed"][0]["program"]["findings"])
        c = self.zip("c.zip", {"t.exe": mk.pe_file()})  # one that stops being packed is still said
        rep = json.loads(run("scan", "--compare", "--json", a, c)[1])
        self.assertIn(".text", rep["changed"][0]["program"]["findings"]["how it was made"]["removed"][0])

    def test_modules_a_newer_python_added(self):
        # The same on any scanning Python: its own list holds these names or doesn't.
        added = {"compression", "annotationlib", "tomllib"}
        for own in (pyinst.STDLIB | added, pyinst.STDLIB - added):
            for pyver, name, others in ((313, "compression", True), (314, "compression", False),
                                        (314, "annotationlib", False), (310, "tomllib", True),
                                        (311, "tomllib", False), (312, "json", False)):
                data = bundle(modules=[(name, b"\xda\x07urlopen")], pyver=pyver)
                with mock.patch.object(pyinst, "STDLIB", own):
                    s = pyinst.summarize(data, pyinst.find(data))
                want = ({name: 1}, 1) if others else ({}, 0)
                self.assertEqual((s["other_packages"], len(s["code_signs"])), want, (pyver, name))

    def test_network_line_of_programs_whose_contents_are_not_read(self):
        web = b"\0https://github.com/someone/sometool\0"
        none, only = "  network signs: none found in what could be read\n", "  network signs: web addresses only in what "
        noise = random.Random(1).randbytes(16384)
        for name, make in (("UPX", lambda x: mk.set_section(mk.pe_file(extra=x), name=b"UPX0")),
                           ("packed", lambda x: mk.set_section(mk.pe_file(extra=x + noise), name=b".text", flags=0x60000020)),
                           ("Inno Setup", lambda x: mk.pe_file(extra=x + b"Inno Setup Setup Data (6.2.0)\0")),
                           ("NSIS", lambda x: mk.pe_file(extra=x) + b"NullsoftInst"),
                           ("7-Zip", lambda x: mk.pe_file(extra=x) + b"7z\xbc\xaf\x27\x1c"),
                           ("zip", lambda x: mk.pe_file(extra=x) + b"PK\x03\x04"),
                           ("import table", lambda x: mk.pe_file(extra=x, imports=[(mk.BAD_IMPORT, [], False)]))):
            self.assertIn(none, run("scan", self.put("t.exe", make(b"\0plain text\0")))[1], name)
            self.assertIn(only, run("scan", self.put("t.exe", make(web)))[1], name)

    def test_a_dotnet_launcher_says_where_its_code_is(self):
        # Its code is in the .dll beside it, so a plain "none found" said too much.
        marker = bytes(8) + scan.DOTNET_BUNDLE
        path = self.put("Tool.exe", mk.pe_file(extra=marker))
        text = run("scan", path)[1]
        self.assertIn("  network signs: none found in the launcher; the program's .NET code is in the .dll beside "
                      "it\n", text)
        self.assertIn("  how sure: .NET app launcher: the program's .NET code is in the .dll beside it, so scan that "
                      "too; ", text)
        path = self.put("Tool.exe", mk.pe_file(extra=b"\0https://github.com/someone/sometool\0" + marker))
        self.assertIn("  network signs: web addresses only in what could be read (often a home page or help link)\n",
                      run("scan", path)[1])

    def test_python_2s_own_modules_can_count_as_other_packages(self):
        # A limit the README names: the list of Python's own modules is Python 3's.
        data = bundle(modules=[("urllib2", b"x"), ("os", b"x")], pyver=27)
        s = pyinst.summarize(data, pyinst.find(data))
        self.assertEqual((s["other_packages"], s["stdlib_modules"]), ({"urllib2": 1}, 1))

    def test_an_old_programs_module_can_count_as_pythons_own(self):
        # A limit the README names: additions are told by the program's version from Python 3.9 on, not before.
        for pyver, name, own in ((35, "secrets", 1), (36, "dataclasses", 1), (38, "graphlib", 0)):
            data = bundle(modules=[(name, b"z\x07urlopen")], pyver=pyver)
            s = pyinst.summarize(data, pyinst.find(data))
            self.assertEqual((s["stdlib_modules"], len(s["code_signs"])), (own, 1 - own), name)

    def test_modules_with_python_2_names_are_counted(self):
        def names(kind):
            return b"[\x01\0\0\0" + b"(\x02\0\0\0" + kind + struct.pack("<i", 10) + b"mytool.sub" + (
                b"(\x03\0\0\0" + b"".join(b"i" + struct.pack("<i", v) for v in (0, 17, 1)))
        text = run("scan", self.put("t.exe", bundle(toc=names(b"s"), pyver=27)))[1]
        self.assertIn("couldn't be read (1): PYZ.pyz (1 of its modules: the list isn't in the form that PyInstaller "
                      "4 to 6 write)", text)
        self.assertIn("  network signs: none found in what could be read\n", text)
        self.assertIn("but not all of them could be read", text)
        self.assertNotIn("(1 of its modules", run("scan", self.put("t.exe", bundle(toc=names(b"t"), pyver=27)))[1])

    def test_modules_a_newer_python_removed(self):
        removed = {"_compression", "sre_parse"}
        for own in (pyinst.STDLIB | removed, pyinst.STDLIB - removed):
            for pyver, name, others in ((313, "_compression", False), (314, "_compression", True),
                                        (314, "sre_parse", False), (315, "sre_parse", True)):
                data = bundle(modules=[(name, b"x")], pyver=pyver)
                with mock.patch.object(pyinst, "STDLIB", own):
                    s = pyinst.summarize(data, pyinst.find(data))
                self.assertEqual(s["other_packages"], {name: 1} if others else {}, (pyver, name))


if __name__ == "__main__":
    unittest.main()
