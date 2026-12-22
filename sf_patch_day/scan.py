# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Richard Bejtlich
"""scan: what a Windows program or DLL is, whether it's signed, what it imports and whether it shows signs of
going online, read without running it.

For checking a downloaded tool or mod DLL before you trust it. Everything here is evidence for a reader, never a
verdict: an import or a web address shows what a program could do, not what it does. Nothing is run, loaded,
unpacked to disk or sent anywhere. The only outside call is Windows' own signature check (sign.verify), which runs
offline.
"""
import collections
import contextlib
import datetime
import hashlib
import math
import os
import re
import struct
import zipfile
import zlib

from . import dlls, log, pe, pyinst, risk, sign

KINDS_OF_FILE = (".exe", ".dll")
SHOWN = 15            # addresses shown per list in the text report (all of them with --show-strings)
MAX_FOUND = 500       # addresses kept per list (JSON too)
MAX_CERT_TABLE = 4 * 1024 * 1024
ENTROPY_SAMPLE = 1024 * 1024
ENTROPY_PACKED = 7.2  # bits per byte; normal code is about 6, compressed or encrypted data close to 8

MACHINES = {0x14C: "32-bit x86", 0x8664: "64-bit x64", 0xAA64: "64-bit ARM", 0x1C4: "32-bit ARM"}
SUBSYSTEMS = {1: "driver or native", 2: "windowed (GUI)", 3: "console", 10: "EFI", 16: "boot application"}

URL_CHARS = rb"[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]"
URL_A = re.compile(rb"(?:https?|ftp|wss?)://" + URL_CHARS + rb"{3,200}")
URL_W = re.compile(rb"(?:h\0t\0t\0p\0(?:s\0)?|f\0t\0p\0|w\0s\0(?:s\0)?):\0/\0/\0(?:" + URL_CHARS + rb"\0){3,200}")
IP = re.compile(rb"(?<![0-9.])((?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3})"
                rb"(?![0-9.])")
# Bare host names, lowercase only and with a short list of endings: .info, .app, .co and .me also end code names
# (console.info), so they're left out.
HOST = re.compile(rb"(?<![A-Za-z0-9._/@-])((?:[a-z0-9][a-z0-9-]{0,62}\.)+(?:com|net|org|io|dev|gg|xyz|cloud|ru|cn|"
                  rb"de|uk))(?![A-Za-z0-9.-])")
# The same two in UTF-16, where a zero byte follows each character. Plain text right before a match ends in one zero
# byte too ("text\0"): its last character never starts a match, and never stops the one after it. A version resource
# names the program's version in UTF-16 ("FileVersion", zero bytes, 2.14.1.77): not an address.
IP_W = re.compile(rb"(?=[0-9]\0)(?<![ -~]{2})(?:(?<![0-9.]\0)|(?<=[ -~]{2}[0-9.]\0))"
                  rb"(?<!V\0e\0r\0s\0i\0o\0n\0\0\0)(?<!V\0e\0r\0s\0i\0o\0n\0\0\0\0\0)"
                  rb"((?:2\x005\0[0-5]\0|2\0[0-4]\0[0-9]\0|(?:1\0)?(?:[0-9]\0)?[0-9]\0)"
                  rb"(?:\.\0(?:2\x005\0[0-5]\0|2\0[0-4]\0[0-9]\0|(?:1\0)?(?:[0-9]\0)?[0-9]\0)){3})(?![0-9.]\0)")
HOST_W = re.compile(rb"(?=[a-z0-9]\0)(?<![ -~]{2})(?:(?<![A-Za-z0-9._/@-]\0)|(?<=[ -~]{2}[A-Za-z0-9._/@-]\0))"
                    rb"((?:[a-z0-9]\0(?:[a-z0-9-]\0){0,62}\.\0)+(?:c\0o\0m\0|n\0e\0t\0|o\0r\0g\0|i\0o\0|d\0e\0v\0|"
                    rb"g\0g\0|x\0y\0z\0|c\0l\0o\0u\0d\0|r\0u\0|c\0n\0|d\0e\0|u\0k\0))(?![A-Za-z0-9.-]\0)")
# Certificate, schema and license sites: a program names them without going online. Matched on the real host name
# only (the host itself or one of its subdomains), never on text elsewhere in the address.
HARMLESS_HOSTS = ("w3.org", "schemas.microsoft.com", "schemas.openxmlformats.org", "ns.adobe.com", "purl.org",
                  "xml.org", "xmlsoap.org", "digicert.com", "verisign.com", "symcb.com", "symcd.com", "symantec.com",
                  "thawte.com", "globalsign.com", "globalsign.net", "sectigo.com", "usertrust.com", "comodoca.com",
                  "entrust.net", "godaddy.com", "letsencrypt.org", "lencr.org", "identrust.com", "opensource.org",
                  "gnu.org", "fsf.org", "unicode.org", "example.com", "example.org", "example.net", "apache.org",
                  "creativecommons.org", "crl.microsoft.com", "mscrl.microsoft.com", "oneocsp.microsoft.com",
                  "ocsp.msocsp.com")
HARMLESS_PATHS = (("www.microsoft.com", "/pki"), ("go.microsoft.com", "/fwlink"), ("aka.ms", "/dotnet"),
                  ("mozilla.org", "/mpl"), ("www.mozilla.org", "/mpl"))
URL_PARTS = re.compile(r"^(?:[a-z]+://)?([^/?#@\\]*)(.*)$", re.I)


def harmless(text):
    """True for an address (or bare host name) on a certificate, schema or license site."""
    m = URL_PARTS.match(text)
    host, rest = _host(text), m.group(2)
    if "@" in text.split("://", 1)[-1].split("/", 1)[0]:
        return False  # user@host forms: the part before @ isn't the host
    if any(host == h or host.endswith("." + h) for h in HARMLESS_HOSTS):
        return True
    return any(host == h and rest.lower().startswith(p) for h, p in HARMLESS_PATHS)
NET_TEXT_NAMES = sorted({n for n in risk.NETWORK_FUNCS if len(n) >= 9 and not n.startswith("__")} |
                        set(risk.NETWORK_DLLS), key=len, reverse=True)
NET_TEXT = re.compile(rb"(?<![A-Za-z0-9_])(" + b"|".join(re.escape(n.encode()) for n in NET_TEXT_NAMES) +
                      rb")(?![A-Za-z0-9_])", re.I)
# A whole word long enough to hold one of those names. Finding these first is many times faster than NET_TEXT alone.
NET_WORD = re.compile(rb"[A-Za-z0-9_.]{%d,}" % min(len(n) for n in NET_TEXT_NAMES))
DOTNET_NET = re.compile(rb"(?<![A-Za-z0-9_])(HttpClient|WebClient|HttpWebRequest|WebRequest|TcpClient|"
                        rb"UdpClient|TcpListener|HttpListener|ClientWebSocket|DownloadString|DownloadFile|"
                        rb"DownloadData|UploadString|UploadData|UploadFile|GetStringAsync|PostAsync|"
                        rb"System\.Net\.Http|System\.Net\.Sockets|System\.Net\.WebSockets|Dns)(?![A-Za-z0-9_])")
# The .NET apphost's bundle marker (SHA-256 of ".net core bundle"): the 8 bytes before it hold the bundle's offset,
# 0 in a plain launcher.
DOTNET_BUNDLE = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")


def collect(inputs):
    """(items, problems) from files, folders and zips. A file given by name is read whatever its extension; in
    folders and zips, .exe and .dll files are read."""
    items, problems = [], []

    def from_zip(zpath, label_base):
        try:
            with zipfile.ZipFile(zpath) as z:
                for info in z.infolist():
                    if not info.is_dir() and info.filename.lower().endswith(KINDS_OF_FILE):
                        items.append(dlls.Item(f"{label_base} :: {info.filename}", zpath, info.filename))
        except (zipfile.BadZipFile, OSError, ValueError, struct.error, KeyError, RuntimeError, NotImplementedError,
                EOFError, zlib.error) as e:
            problems.append((zpath, f"not a readable zip ({e})"))

    for path in inputs:
        if os.path.isdir(path):
            def unreadable(e):
                problems.append((e.filename or path, f"can't be read ({e.strerror or e})"))
            for root, dirs, files in os.walk(path, onerror=unreadable):
                dirs.sort()
                for f in sorted(files):
                    full, low = os.path.join(root, f), f.lower()
                    if low.endswith(KINDS_OF_FILE):
                        items.append(dlls.Item(os.path.relpath(full, path), full))
                    elif low.endswith(".zip"):
                        from_zip(full, os.path.relpath(full, path))
        elif os.path.isfile(path):
            if path.lower().endswith(".zip"):
                from_zip(path, os.path.basename(path))
            else:
                items.append(dlls.Item(os.path.basename(path), path))
        else:
            problems.append((path, "no such file or folder"))
    return items, problems


# ---- the parts of one file's result ----------------------------------------------------------------------------
def _entropy(data, start, size):
    """Bits per byte over up to ENTROPY_SAMPLE bytes spread across the range."""
    size = min(size, len(data) - start)
    if size <= 0:
        return 0.0
    if size <= ENTROPY_SAMPLE:
        sample = bytes(data[start:start + size])
    else:
        step, chunk = size // 16, ENTROPY_SAMPLE // 16
        sample = b"".join(bytes(data[start + i * step:start + i * step + chunk]) for i in range(16))
    counts = collections.Counter(sample)
    n = len(sample)
    return -sum(c / n * math.log2(c / n) for c in counts.values())
# The start of the build-info block every Go program carries.
GO_MARK = b"\xff Go buildinf:"


def _is_go(p, data):
    """True when the Go build-info marker sits where Go's linker puts it: 16-byte aligned in a writable data section
    (a Windows program has no .go.buildinfo section). A program that only looks for the marker, such as a
    binary-analysis tool, keeps it in read-only data."""
    for _name, raw, rawsize, flags in p.section_info:
        if flags & 0xA0000000 != 0x80000000:  # writable and not executable
            continue
        i = data.find(GO_MARK, raw, raw + rawsize)
        while i >= 0:
            if (i - raw) % 16 == 0:
                return True
            i = data.find(GO_MARK, i + 1, raw + rawsize)
    return False


def built_with(p, data, overlay):
    """[(key, plain words)] about how the file was made or packed."""
    out = []
    if p.is_dotnet():
        out.append(("dotnet", ".NET program: its code is .NET, so the native imports show only mscoree.dll; "
                              "read it with a .NET decompiler such as ILSpy"))
    i = data.find(DOTNET_BUNDLE)
    if i >= 8:
        offset = int.from_bytes(data[i - 8:i], "little")
        out.append(("dotnet_bundle", ".NET single-file app: the .NET code is bundled inside, and the native "
                                     "imports describe only the launcher") if offset else
                   ("dotnet_launcher", ".NET app launcher: the program's .NET code is in a .dll of the same name "
                                       "beside it; scan that"))
    names = {n.lower() for n, _r, _s, _f in p.section_info}
    if names & {b"upx0", b"upx1", b"upx2", b".upx"} or data.find(b"UPX!", 0, min(len(data), 4096)) >= 0:
        out.append(("upx", "packed with UPX: the real imports are hidden until it runs"))
    tail = min(len(data), overlay + 1024 * 1024)
    if data.find(b"NullsoftInst", overlay, tail) >= 0:
        out.append(("nsis", "NSIS installer: the programs it installs are packed inside and weren't read"))
    if data.find(b"Inno Setup Setup Data") >= 0:
        out.append(("inno", "Inno Setup installer: the programs it installs are packed inside and weren't read"))
    if data.find(b"7z\xbc\xaf\x27\x1c", overlay, tail) >= 0:
        out.append(("7z_sfx", "self-extracting 7-Zip archive: the files inside weren't read"))
    elif bytes(data[overlay:overlay + 4]) == b"PK\x03\x04":
        out.append(("zip_sfx", "has a zip archive appended: the files inside weren't read"))
    if _is_go(p, data):
        out.append(("go", "built with Go: it carries its own network code, so network use needn't show in the "
                          "imports"))
    high = []
    for name, raw, rawsize, flags in p.section_info:
        if flags & 0x20000000 and rawsize >= 4096:  # executable
            e = _entropy(data, raw, rawsize)
            if e >= ENTROPY_PACKED:
                high.append(f"{risk.clean(name.decode('latin-1'))} ({e:.1f} bits per byte)")
    if high:
        out.append(("packed", "code section looks compressed or encrypted (packed or protected): "
                              + ", ".join(high)))
    return out


def what_it_is(p):
    machine = MACHINES.get(p.machine, f"machine type {p.machine:#06x}")
    kind = "DLL" if p.is_dll else "program"
    sub = SUBSYSTEMS.get(p.subsystem)
    return f"{machine} Windows {kind}" + (f", {sub}" if sub and not p.is_dll else "")


def signature(p, data, item):
    ct = p.certificate_table()
    out = {"embedded": bool(ct), "signer": None, "organization": None, "issuer": None, "status": None,
           "meaning": None, "ambiguous": False}
    if not ct:
        out["status"], out["meaning"] = "unsigned", ("no embedded signature (Windows signs its own files through "
                                                     "catalogs, which this check doesn't read)")
        return out
    who = sign.signer(bytes(data[ct[0]:ct[0] + min(ct[1], MAX_CERT_TABLE)]))
    if who and who.get("ambiguous"):
        out["ambiguous"], who = True, None
    if who:
        out["signer"], out["organization"], out["issuer"] = who["subject"], who["organization"], who["issuer"]
    if item.member is not None:
        out["status"], out["meaning"] = "not checked", "signed, not checked (inside a zip: unzip it to check)"
    else:
        result = sign.verify(item.path)
        if result is None:
            out["status"], out["meaning"] = "not checked", "signed, not checked (only Windows can check it)"
        else:
            out["status"], out["meaning"], code, checked = result
            out["code"] = f"{code:#010x}"
            if checked and checked["subject"]:  # Windows' own reading of the certificate it checked
                out["signer"], out["organization"], out["issuer"] = (checked["subject"], checked["organization"],
                                                                     checked["issuer"])
                out["signer_from_windows"] = True
    # The name is Windows-backed only when Windows accepted the signature; otherwise it's what the file claims.
    out["signer_confirmed"] = out["status"] == "valid" and bool(out.get("signer_from_windows"))
    return out


NOTE_PATCH = "common in programs: changing the protection of its own memory"
LOOK_ALIKE = ("no name shown: more than one certificate in it claims to be the signer's (a sign the signature was "
              "tampered with)")


def _matches(rx, data, ranges):
    for start, end in ranges:
        yield from rx.finditer(data, start, end)


def _net_names(data, ranges):
    """NET_TEXT's matches in the ranges, searched for only inside the words that can hold one."""
    for word in _matches(NET_WORD, data, ranges):
        yield from NET_TEXT.finditer(data, word.start(), word.end())


def _find(rx, data, ranges, wide=False, limit=MAX_FOUND, keep=None):
    """Distinct matches, up to limit (None: all); keep(text) filters before the limit counts, so filtered-out text
    can't push real finds past it."""
    out, seen = [], set()
    for m in _matches(rx, data, ranges):
        text = (m.group(1) if rx.groups else m.group()).decode("utf-16-le" if wide else "ascii", "replace")
        if text in seen:
            continue
        seen.add(text)
        if keep is None or keep(text):
            out.append(text)
            if len(out) == limit:
                break
    return out


def _host(url):
    m = URL_PARTS.match(url)
    return m.group(1).split(":")[0].lower().rstrip(".")


def _dotted_prefixes(modules):
    """Every bundled module name and each of its dotted starts (webview, webview.platforms, ...)."""
    out = set()
    for m in modules:
        parts = m.split(".")
        out.update(".".join(parts[:i]) for i in range(1, len(parts) + 1))
    return out


def _version_like(ip):
    """1.0.0.0, 6.2.0.0, 10.0.0.0: version numbers, not addresses."""
    parts = [int(x) for x in ip.split(".")]
    return parts[0] == 0 or parts[3] == 0 and (parts[0] < 10 or parts[1] == 0) or ip == "255.255.255.255"


def text_signs(data, imports, is_dotnet, skip=None, modules=(), full=False, tables=()):
    """Network signs in the file's text (ASCII and UTF-16). skip: (offset, size) of the certificate table, whose
    certificate addresses (OCSP, CRL, the signer's web site) aren't the program's own. modules: a PyInstaller
    bundle's dotted module names, which look like host names. is_dotnet: look for .NET network names. full: every
    find, with no limit per list (two cut lists can't be compared), and host names that are also in a web address.
    tables: pe.PE.string_tables(). The length before each string there reads as one more character, so those strings
    are searched by themselves: joined by line ends, which no find can hold."""
    most, few = (None, None) if full else (MAX_FOUND, 40)
    ranges = [(0, len(data))] if not skip else [(0, skip[0]), (skip[0] + skip[1], len(data))]
    holes = [t[:2] for t in tables] + ([(skip[0], skip[0] + skip[1])] if skip else [])
    wide_ranges, at = [], 0
    for start, end in sorted(holes):
        if start > at:
            wide_ranges.append((at, start))
        at = max(at, end)
    wide_ranges.append((at, len(data)))
    table_text = b"\n\0".join([b""] + [s for t in tables for s in t[2]] + [b""])

    def find_wide(rx, keep):
        return (_find(rx, data, wide_ranges, True, most, keep) +
                _find(rx, table_text, [(0, len(table_text))], True, most, keep))

    # Real and harmless addresses are kept apart before the limit, so harmless ones can't crowd out real ones.
    urls = list(dict.fromkeys(_find(URL_A, data, ranges, False, most, lambda u: not harmless(u)) +
                              find_wide(URL_W, lambda u: not harmless(u))))[:most]
    harmless_urls = list(dict.fromkeys(_find(URL_A, data, ranges, False, most, harmless) +
                                       find_wide(URL_W, harmless)))[:most]
    url_hosts = set() if full else {_host(u) for u in urls + harmless_urls}
    mods = _dotted_prefixes(modules)

    def real_host(h):
        return h not in url_hosts and not harmless(h) and h not in mods

    def real_ip(i):
        return not _version_like(i)

    hosts = list(dict.fromkeys(_find(HOST, data, ranges, False, most, real_host) +
                               find_wide(HOST_W, real_host)))[:most]
    ips = list(dict.fromkeys(_find(IP, data, ranges, False, most, real_ip) +
                             find_wide(IP_W, real_ip)))[:most]
    imported = {dll for dll, _f, _d in imports} | {f.lower() for _d, funcs, _x in imports for f in funcs}
    named = [n for n in dict.fromkeys(m.group(1).decode("ascii") for m in _net_names(data, ranges))
             if n.lower() not in imported and n.lower().removesuffix(".dll") + ".dll" not in imported]
    dotnet = _find(DOTNET_NET, data, ranges, limit=few) if is_dotnet else []
    return {"urls": urls, "harmless_urls": harmless_urls, "hosts": hosts, "ips": ips, "named_not_imported": named[:few],
            "dotnet_names": dotnet}


def harmless_apart(signs, text):
    """The bundled Python code's finds without the usually harmless addresses, which join the text's list of them."""
    known = dict.fromkeys(text["harmless_urls"] + [u for s in signs for u in s["urls"] if harmless(u)])
    text["harmless_urls"] = list(known)
    signs = [{**s, "urls": [u for u in s["urls"] if not harmless(u)]} for s in signs]
    return [s for s in signs if s["urls"] or s["names"]]


def scan_one(item, full=False):
    """One file's result. full: what --compare needs: every text find, and a "full" part with every imported
    function, every export name and the link time."""
    out = {"file": item.label}

    def read(data):
        r = {"size": len(data), "sha256": hashlib.sha256(data).hexdigest()}
        p = pe.PE(data, item.label)
        r["what"] = what_it_is(p)
        r["bits"], r["dll"], r["dotnet"] = (64 if p.is64 else 32), p.is_dll, p.is_dotnet()
        overlay = p.overlay_offset()
        r["overlay_bytes"] = len(data) - overlay
        r["built_with"] = [{"key": k, "text": t} for k, t in built_with(p, data, overlay)]
        try:
            block = pe.sfse_block(data, item.label)
        except pe.PEError:
            block = None
        if block is not None:
            r["built_with"].append({"key": "sfse", "text": "SFSE plugin: run sf-patch-day dlls for its game "
                                                           "version verdict"})
        r["signature"] = signature(p, data, item)
        entries, skipped, stopped = p.imports()
        r["imports"] = risk.imports_summary(entries, skipped, stopped)
        r["imports"]["per_dll"] = {risk.clean(dll): len(f) for dll, f, _d in entries}
        r["risk"] = risk.assess(entries, data)
        try:
            exports = sorted(n.decode("latin-1") for n in p.export_names())  # the text reports escape them
        except pe.PEError:
            exports = []
        r["exports"] = {"count": len(exports), "names": exports[:200]}
        if full:
            r["full"] = {"imports": sorted({f"{risk.clean(dll)}!{f}" for dll, funcs, _d in entries
                                            for f in funcs}),
                         "exports": exports, "link_time": p.link_date(), "modules": []}
        if r["risk"]["code_patching"]["note"] == risk.NOTE_PATCH:
            r["risk"]["code_patching"]["note"] = NOTE_PATCH
        cookie = pyinst.find(data, overlay)
        r["pyinstaller"], modules = None, ()
        if cookie is not None:
            try:
                r["pyinstaller"] = pyinst.summarize(data, cookie)
                # Dotted module names (webview.platforms.android) look like host names: left out of the hosts.
                modules = r["pyinstaller"].pop("module_names")
                if full:
                    r["full"]["modules"] = modules
                r["built_with"].append({"key": "pyinstaller", "text": f"PyInstaller (Python "
                                        f"{r['pyinstaller']['python']}): the app is Python code bundled inside, so "
                                        f"the native imports describe Python, not the app"})
            except (pyinst.BundleError, TypeError, struct.error, IndexError) as e:
                r["built_with"].append({"key": "pyinstaller_unreadable", "text": f"PyInstaller, but its contents "
                                                                               f"can't be read ({e})"})
        r["text"] = text_signs(data, entries, p.is_dotnet(), p.certificate_table(), modules, full,
                               p.string_tables())
        if r["pyinstaller"]:
            r["pyinstaller"]["code_signs"] = harmless_apart(r["pyinstaller"]["code_signs"], r["text"])
        return r

    try:
        out.update(dlls._with_bytes(item, read, what="a file read from a zip"))
    # zipfile can also raise zlib.error and struct.error on cut-off or damaged data: this file is unreadable, the
    # rest of the run goes on.
    except (pe.PEError, OSError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError,
            KeyError, zlib.error, struct.error) as e:
        out["error"] = str(e) if isinstance(e, pe.PEError) else f"{item.label}: can't be read ({e})"
        log.info("scan", out["error"])
        return out
    out["network_signs"] = network_signs(out)
    out["how_sure"] = how_sure(out)
    log.info("scan", f"{item.label}: {out['what']}, signature {out['signature']['status']}, "
                     f"{out['imports']['count']} imported functions, network signs: "
                     f"{', '.join(out['network_signs']) or 'none'}")
    return out


def network_signs(r):
    """The kinds of network evidence found, in plain words (empty: none)."""
    t, out = r["text"], []
    if "network" in risk.found_kinds(r["risk"]):
        out.append("network imports")
    if t["urls"] or t["hosts"]:
        out.append("web addresses")
    if t["ips"]:
        out.append("IP-address-like text")
    if t["named_not_imported"]:
        out.append("network names in its text")
    if t["dotnet_names"]:
        out.append(".NET network names")
    b = r.get("pyinstaller")
    if b and any(s["kind"] == "entry script" for s in b["code_signs"]):
        out.append("network signs in the app's own Python code")
    if b and any(s["kind"] == "module" for s in b["code_signs"]):  # often where the app's own code is
        out.append("network signs in other bundled Python packages")
    return out


def how_sure(r):
    keys = {b["key"] for b in r["built_with"]}
    notes = []
    if keys & {"upx", "packed"}:
        notes.append("packed: the imports and text read here may hide what it really does")
    if keys & {"nsis", "inno", "7z_sfx", "zip_sfx"}:
        notes.append("an installer or archive: scan the files it installs too")
    if "pyinstaller_unreadable" in keys:
        notes.append("PyInstaller, but its contents couldn't be read: the app's code wasn't checked")
    if "pyinstaller" in keys:
        notes.append("PyInstaller: the app's scripts, and the modules in its module archive that aren't Python's or "
                     "PyInstaller's own, were searched as text, not decompiled" +
                     (", but not all of them could be read" if r["pyinstaller"]["unreadable"] or
                      r["pyinstaller"]["cut"] else ""))
        if r["pyinstaller"]["binaries"]:
            notes.append("the DLLs and programs bundled in it were only listed, not opened")
    if "dotnet" in keys:
        notes.append(".NET: the native imports say little; the .NET names found are the better evidence")
    if "dotnet_bundle" in keys:
        notes.append(".NET single-file app: the .NET code bundled inside wasn't read (a self-contained app also "
                     "carries all of .NET, network parts included), so its network use can't be seen here")
    if "dotnet_launcher" in keys:
        notes.append(".NET app launcher: the program's .NET code is in the .dll beside it, so scan that too")
    if r["risk"]["dll_loading"]["imports"] and not r["risk"]["dll_loading"]["note"]:
        notes.append("it loads DLLs at run time, so it can reach functions that aren't in its imports")
    if r["imports"]["problem"]:
        notes.append(f"import table not fully read: {r['imports']['problem']}")
    notes.append("static signs show what it could do, not what it does")
    return notes


def run(inputs):
    items, problems = collect(inputs)
    log.info("scan", f"{len(items)} file(s) to read from {inputs}")
    results = [scan_one(i) for i in items]
    unreadable = [r for r in results if "error" in r]
    exit_code = 3 if problems or unreadable or not results else 0
    return {"inputs": inputs, "problems": [{"path": p, "problem": m} for p, m in problems], "files": results,
            "summary": {"files": len(results), "read": len(results) - len(unreadable),
                        "network_signs": sum(1 for r in results if r.get("network_signs")),
                        "signed": sum(1 for r in results if r.get("signature", {}).get("embedded")),
                        "valid": sum(1 for r in results if r.get("signature", {}).get("status") == "valid")},
            "exit": exit_code}


# ---- scan --compare: what changed between two releases ----------------------------------------------------------
TEXT_KINDS = (("urls", "web addresses"), ("hosts", "host names"), ("ips", "IP-address-like text"),
              ("named_not_imported", "network names in its text but not in its imports"),
              ("dotnet_names", ".NET network names"))
BUNDLE_KINDS = (("entry_scripts", "PyInstaller entry scripts"), ("binaries", "PyInstaller bundled DLLs and programs"),
                ("other_packages", "PyInstaller other packages"), ("network_modules", "PyInstaller network modules"))


def _sha256(item, z):
    """(size, SHA-256) of a file on disk, or of a member of the open zip z, read in pieces and never unpacked to
    disk."""
    h, size = hashlib.sha256(), 0
    with (z.open(item.member) if z else open(item.path, "rb")) as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
            size += len(chunk)
    return size, h.hexdigest()


READ_ERRORS = (OSError, ValueError, zipfile.BadZipFile, RuntimeError, NotImplementedError, EOFError, KeyError,
               zlib.error, struct.error)


def _listing(path, side):
    """({lowercase name with / separators: (name, Item)}, [problems]) for every file in one zip or folder."""
    files, problems = {}, []

    def add(name, item):
        if name.lower() in files:
            problems.append((f"{side}: {name}", "listed twice (upper and lower case count as the same); only the last "
                                                "copy is compared"))
        files[name.lower()] = (name, item)

    if os.path.isdir(path):
        def unreadable(e):
            raise e
        try:
            for root, dirs, names in os.walk(path, onerror=unreadable):
                dirs.sort()
                for d in (os.path.join(root, d) for d in dirs):
                    if os.path.islink(d):  # os.walk doesn't go into it (it does go into a Windows junction)
                        problems.append((d, "is a link to another folder, so nothing was compared. Fix: copy the "
                                            "release to a new folder with the real files in place of the link"))
                        return None, problems
                for f in sorted(names):
                    full = os.path.join(root, f)
                    name = os.path.relpath(full, path).replace(os.sep, "/")
                    add(name, dlls.Item(f"{side}: {name}", full))
        except OSError as e:  # the files in it would look removed or added
            problems.append((e.filename or path, f"can't be read ({e.strerror or e}), so nothing was compared. Fix: "
                                                 f"copy the release to a folder you can read"))
            return None, problems
    elif os.path.isfile(path):
        try:
            with zipfile.ZipFile(path) as z:
                with open(path, "rb") as f:
                    if f.read(2) != b"PK":  # zipfile also opens a zip that sits at the end of another file
                        problems.append((path, "is a program or another file with a zip inside it, and only that zip "
                                               "would be compared. Fix: put the old and the new file in a folder "
                                               "each, under the same name, and compare the folders"))
                        return None, problems
                for info in z.infolist():
                    if not info.is_dir():
                        name = info.filename.replace("\\", "/")
                        add(name, dlls.Item(f"{side}: {name}", path, info.filename))
        except (zipfile.BadZipFile, OSError, ValueError, struct.error, KeyError, RuntimeError, NotImplementedError,
                EOFError, zlib.error) as e:
            problems.append((path, f"not a readable zip ({e}); --compare takes two zips or folders"))
            return None, problems
    else:
        problems.append((path, "no such file or folder"))
        return None, problems
    return files, problems


def _inside_top(files):
    """(files named from inside the one top folder that holds them all, that folder's name), or None."""
    tops = [name.split("/", 1)[0] if "/" in name else None for name, _item in files.values()]
    if None in tops or len({t.lower() for t in tops}) != 1:  # letter case counts for nothing, as with the file names
        return None
    return {k.split("/", 1)[1]: (n.split("/", 1)[1], i) for k, (n, i) in files.items()}, tops[0]


def _line_up(old, new):
    """((old files, top folder left out or None), (new files, the same)): release zips often wrap everything in a
    folder named after the version, so the way that matches the most names is used, as they are if none is better."""
    a, b, in_a, in_b = (old, None), (new, None), _inside_top(old), _inside_top(new)
    ways = [(x, y) for x, y in ((a, b), (in_a, in_b), (in_a, b), (a, in_b)) if x and y]
    return max(ways, key=lambda way: len(way[0][0].keys() & way[1][0].keys()))


def _added_removed(old, new):
    old, new = list(dict.fromkeys(old)), list(dict.fromkeys(new))
    a, b = set(old), set(new)
    return {"added": [x for x in new if x not in a], "removed": [x for x in old if x not in b]}


def _finding_lists(r):
    """{what: [values]} for one program's findings."""
    # A packed section's measured figure differs with every build: not a change in how it was made.
    made = [re.sub(r" \(\d\.\d bits per byte\)", "", b["text"]) if b["key"] == "packed" else b["text"]
            for b in r["built_with"]]
    out = {"what it is": [r["what"]], "how it was made": made,
           "risk kinds": risk.found_kinds(r["risk"]), "code patching library text": r["risk"]["code_patching"]["text"],
           "network signs": r["network_signs"], "exports": r["full"]["exports"]}
    for key, title in TEXT_KINDS:
        out[title] = r["text"][key]
    b = r.get("pyinstaller") or {}
    for key, title in BUNDLE_KINDS:
        out[title] = list(b.get(key, []))
    out["PyInstaller modules"] = r["full"]["modules"]
    listed = {*b.get("entry_scripts", []), *b.get("binaries", [])}
    out["PyInstaller other bundled files"] = [e["name"] for e in b.get("toc", []) if e["name"] not in listed]
    out["PyInstaller addresses and network names in its code"] = [
        f"{s['where']}: {x}" for s in b.get("code_signs", []) for x in s.get("urls", []) + s.get("names", [])]
    return out


def _signature_changed(a, b):
    keys = ["embedded", "signer", "organization", "issuer"]
    # A file inside a zip is never checked, so "not checked" against a checked status isn't a change.
    if "not checked" not in (a["status"], b["status"]):
        keys.append("status")
    return any(a[k] != b[k] for k in keys)


def _not_read(r):
    """What of one program couldn't be read, in plain words."""
    b = r.get("pyinstaller") or {}
    return ([f"import table not fully read: {r['imports']['problem']}"] if r["imports"]["problem"] else []) + (
        [x["text"] for x in r["built_with"] if x["key"] == "pyinstaller_unreadable"]) + (
        [f"bundled files that couldn't be read {_unreadable(b, False, SHOWN)}"] if b.get("unreadable") else []) + (
        ["stopped at the decompression limit: not everything bundled was read"] if b.get("cut") else [])


def _run_together(a, b, findings):
    """A note when the changed addresses may be unchanged ones with other text after them, or nothing."""
    urls, hosts = findings["web addresses"], findings["host names"]
    is_go = any(x["key"] == "go" for r in (a, b) for x in r["built_with"])
    if urls["added"] and urls["removed"] or is_go and (urls["added"] + urls["removed"] +
                                                       hosts["added"] + hosts["removed"]):
        return ["an address is read up to the next space or zero byte. Go and Rust programs store their texts back to "
                "back, so there it can end with the start of another text, and the same address can be listed as both "
                "added and removed: compare the starts of the addresses"]
    return []


def _by_name_only(a, b):
    """A note when a bundled file could have changed without a finding, or nothing."""
    if a.get("pyinstaller") or b.get("pyinstaller"):
        return ["the files and modules bundled in a PyInstaller program are compared by name only, and its Python code "
                "only by the addresses and network names in it, so one that changed under the same name isn't listed"]
    return []


def _program_changes(old_item, new_item):
    a, b = scan_one(old_item, full=True), scan_one(new_item, full=True)
    errors = [r["error"] for r in (a, b) if "error" in r]
    if errors:
        return {"error": "; ".join(errors)}
    fa, fb = _finding_lists(a), _finding_lists(b)
    findings = {k: _added_removed(fa[k], fb[k]) for k in fa}
    harmless_urls = _added_removed(a["text"]["harmless_urls"], b["text"]["harmless_urls"])
    hosts = findings["host names"]  # a name the other side holds inside a web address is neither new nor gone
    for key, other in (("added", a), ("removed", b)):
        in_urls = {_host(u) for u in other["text"]["urls"] + other["text"]["harmless_urls"]}
        hosts[key] = [h for h in hosts[key] if h not in in_urls]
    return {"link_time": {"old": a["full"]["link_time"], "new": b["full"]["link_time"]},
            "signature": {"old": a["signature"], "new": b["signature"],
                          "changed": _signature_changed(a["signature"], b["signature"])},
            "imports": _added_removed(a["full"]["imports"], b["full"]["imports"]),
            "findings": {k: v for k, v in findings.items() if v["added"] or v["removed"]},
            "harmless_addresses": {k: len(v) for k, v in harmless_urls.items()},
            "how_sure": {"old": a["how_sure"], "new": b["how_sure"]},
            "problems": [f"{side}: {x}" for side, r in (("old", a), ("new", b)) for x in _not_read(r)] +
            _by_name_only(a, b) + _run_together(a, b, findings)}


def compare(old, new):
    """What changed from one zip or folder to another: files by SHA-256, and for each changed program its imports,
    link time, signature and findings."""
    log.info("compare", f"old {old}, new {new}")
    sides, problems = {}, []
    for side, path in (("old", old), ("new", new)):
        sides[side], found = _listing(path, side)
        problems += found
    rep = {"old": old, "new": new, "top_folders_ignored": None, "added": [], "removed": [], "changed": [],
           "unchanged": 0}
    usable = sides["old"] is not None and sides["new"] is not None
    if usable:
        (sides["old"], old_top), (sides["new"], new_top) = _line_up(sides["old"], sides["new"])
        if old_top or new_top:
            rep["top_folders_ignored"] = {"old": old_top, "new": new_top}
        hashes, unread = {"old": {}, "new": {}}, set()
        for side, path in (("old", old), ("new", new)):
            with contextlib.nullcontext() if os.path.isdir(path) else zipfile.ZipFile(path) as z:
                for key, (name, item) in sides[side].items():
                    try:
                        hashes[side][key] = (name, item) + _sha256(item, z)
                    except READ_ERRORS as e:
                        problems.append((item.label, f"can't be read ({e})"))
                        unread.add(key)
        a, b = hashes["old"], hashes["new"]
        for key in sorted((set(a) | set(b)) - unread):
            if key not in a or key not in b:
                name, _item, size, digest = (a.get(key) or b.get(key))
                rep["removed" if key in a else "added"].append({"file": name, "size": size, "sha256": digest})
            elif a[key][3] == b[key][3]:
                rep["unchanged"] += 1
            else:
                name, item, size, digest = b[key]
                entry = {"file": name, "old": {"size": a[key][2], "sha256": a[key][3]},
                         "new": {"size": size, "sha256": digest}, "program": None}
                if name.lower().endswith(KINDS_OF_FILE):
                    entry["program"] = _program_changes(a[key][1], item)
                    if "error" in entry["program"]:
                        problems.append((name, entry["program"]["error"]))
                rep["changed"].append(entry)
    total = len(rep["added"]) + len(rep["removed"]) + len(rep["changed"]) + rep["unchanged"]
    rep["problems"] = [{"path": p, "problem": m} for p, m in problems]
    rep["summary"] = {"added": len(rep["added"]), "removed": len(rep["removed"]), "changed": len(rep["changed"]),
                      "unchanged": rep["unchanged"]}
    rep["exit"] = 3 if problems or not usable or not total else 0
    log.info("compare", f"{rep['summary']}, {len(problems)} problem(s)")
    return rep


def _when(stamp):
    if stamp is None:
        return "none (the file holds 0 or a build hash, not a date)"
    return datetime.datetime.fromtimestamp(stamp, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _signature_words(s):
    if not s["embedded"]:
        return "unsigned"
    if s["ambiguous"] and not s["signer_confirmed"]:
        return f"signed, {LOOK_ALIKE}, {s['status']}"
    name = s["signer"] or "no signer name"
    return f"signed, {name}{'' if s['signer_confirmed'] else ' (not confirmed)'}, {s['status']}"


def _both_notes(notes):
    """Both releases' how sure notes: one that only one release has says which."""
    old, new = notes["old"], notes["new"]
    return [x if x in old and x in new else f"{'new' if x in new else 'old'}: {x}" for x in dict.fromkeys(new + old)]


def compare_report(rep, show_all=False):
    lines = ["Read only: nothing was run, loaded, unpacked or sent anywhere. Everything below is evidence, not a "
             "verdict.", f"old: {rep['old']}", f"new: {rep['new']}"]
    top = rep["top_folders_ignored"]
    if top:
        who, folder = (("each side", f"{top['old']} and {top['new']}") if top["old"] and top["new"] else
                       ("the old side", top["old"]) if top["old"] else ("the new side", top["new"]))
        lines.append(f"{who} keeps everything in one folder ({folder}): names are compared inside it")
    for word, key in (("ADDED", "added"), ("REMOVED", "removed")):
        for f in rep[key]:
            lines.append(f"{word:8} {f['file']} ({f['size']:,} bytes, SHA-256 {f['sha256']})")
    for c in rep["changed"]:
        lines.append(f"CHANGED  {c['file']} ({c['old']['size']:,} -> {c['new']['size']:,} bytes)")
        lines.append(f"  SHA-256 old {c['old']['sha256']}")
        lines.append(f"  SHA-256 new {c['new']['sha256']}")
        p = c["program"]
        if c["file"].lower().endswith(".zip"):
            lines.append("  NOTE: the files inside this zip weren't compared: run scan --compare on its old and new copy")
        if p is None:
            continue
        if "error" in p:
            lines.append(f"  UNREADABLE: {p['error']}")
            continue
        t = p["link_time"]
        lines.append(f"  link time: {_when(t['old'])} -> {_when(t['new'])}" if t["old"] != t["new"] else
                     f"  link time: {_when(t['new'])} in both")
        s = p["signature"]
        was, now = _signature_words(s["old"]), _signature_words(s["new"])
        other = s["old"]["signer"] == s["new"]["signer"] and any(s["old"][k] != s["new"][k]
                                                                 for k in ("organization", "issuer"))
        lines.append((f"  signature: {was} -> {now}" if was != now else f"  signature: {now} in both") + (
            "; the organization or issuer in the certificate differs" if other else ""))
        for word, key in (("added", "added"), ("removed", "removed")):
            if p["imports"][key]:
                lines.append(f"  imports {word} ({len(p['imports'][key])}): {_cut(p['imports'][key], show_all)}")
        if not p["imports"]["added"] and not p["imports"]["removed"]:
            lines.append("  imports: the same")
        for title, d in p["findings"].items():
            for key in ("added", "removed"):
                if d[key]:
                    lines.append(f"  {title} {key} ({len(d[key])}): {_cut(d[key], show_all)}")
        harmless_urls = p["harmless_addresses"]
        if not p["findings"]:
            lines.append("  findings: the same" + (", apart from usually harmless addresses"
                                                   if any(harmless_urls.values()) else ""))
        if any(harmless_urls.values()):
            lines.append(f"  usually harmless addresses (certificates, schemas, licenses): {harmless_urls['added']} added, "
                         f"{harmless_urls['removed']} removed")
        lines += [f"  NOTE: {x}" for x in p["problems"]]
        # "The same" is only as good as what was read: say what wasn't, for either side.
        lines.append(f"  how sure: {'; '.join(_both_notes(p['how_sure']))}")
    for p in rep["problems"]:
        lines.append(f"PROBLEM: {p['path']}: {p['problem']}")
    if any(f["file"].lower().endswith(KINDS_OF_FILE + (".zip",)) for f in rep["added"]):
        lines.append("Added programs and zips aren't looked into here: run scan on them.")
    sm = rep["summary"]
    lines.append("")
    counts = f"{sm['added']} added, {sm['removed']} removed, {sm['changed']} changed, {sm['unchanged']} unchanged"
    if not sum(sm.values()):
        lines.append("RESULT: CANNOT CHECK (nothing could be compared; see the lines above)" if rep["problems"] else
                     "RESULT: CANNOT CHECK (no files found in what was given)")
    else:
        word = "COMPARED" if rep["exit"] == 0 else "COMPARED WITH PROBLEMS"
        lines.append(f"RESULT: {word}: {counts} (evidence only, not a verdict)")
    return [log.show(x) for x in lines]


# ---- the text report ---------------------------------------------------------------------------------------------
def _cut(items, show_all, n=SHOWN):
    items = list(items)
    shown = items if show_all else items[:n]
    return ", ".join(shown) + (f", +{len(items) - len(shown)} more" if len(items) > len(shown) else "")


def _unreadable(b, show_all, n):
    """The count and names of the bundled files that couldn't be read (the list itself stops at 50 names)."""
    shown = b["unreadable"] if show_all else b["unreadable"][:n]
    more = b["unreadable_count"] - len(shown)
    return f"({b['unreadable_count']}): {', '.join(shown)}" + (f", +{more} more" if more else "")


# What built_with() finds that leaves a part of the program unread.
PARTLY_READ = {"upx", "packed", "nsis", "inno", "7z_sfx", "zip_sfx", "pyinstaller_unreadable", "dotnet_bundle",
               "dotnet_launcher"}


def text_report(rep, show_strings=False, list_bundle=False):
    lines = ["Read only: nothing was run, loaded, unpacked or sent anywhere. Everything below is evidence, not a "
             "verdict."]
    for r in rep["files"]:
        lines.append("")
        lines.append(f"== {r['file']}")
        if "error" in r:
            lines.append(f"  UNREADABLE: {r['error']}")
            continue
        lines.append(f"  file: {r['size']:,} bytes, SHA-256 {r['sha256']}")
        built = [b["text"] for b in r["built_with"]]
        lines.append(f"  what it is: {r['what']}" + ("" if built else "; native code, nothing packed found"))
        for b in built:
            lines.append(f"    - {b}")
        s = r["signature"]
        if s["embedded"]:
            org = f" ({s['organization']})" if s["organization"] and s["organization"] != s["signer"] else ""
            if s["signer_confirmed"]:  # the name Windows read from the certificate it checked
                who = f"by {s['signer']}{org}, issued by {s['issuer'] or 'unknown'}"
            elif s.get("ambiguous"):
                who = LOOK_ALIKE
            elif not s["signer"]:
                who = "signer's name can't be read"
            else:  # Windows didn't accept it, or didn't check it: the name is only what the file says
                who = f"claims to be from {s['signer']}{org}, issued by {s['issuer'] or 'unknown'} (not confirmed)"
            lines.append(f"  signed: yes, {who}; {s['status']}: {s['meaning']}")
        else:
            lines.append(f"  signed: no, {s['meaning']}")
        im = r["imports"]
        per = [f"{d} ({n})" for d, n in sorted(im["per_dll"].items(), key=lambda x: -x[1])]
        lines.append(f"  imports: {len(per)} DLLs, {im['count']} functions" + (f": {_cut(per, show_strings, 25)}"
                                                                                 if per else ""))
        if r["exports"]["count"]:
            lines.append(f"  exports: {r['exports']['count']}: {_cut(r['exports']['names'], show_strings, 10)}")
        lines.append(risk.text_line(r["risk"], im["problem"]).replace("    risk evidence", "  risk evidence", 1))
        t = r["text"]
        if t["urls"]:
            lines.append(f"  web addresses ({len(t['urls'])}): {_cut(t['urls'], show_strings)}")
        if t["hosts"]:
            lines.append(f"  host names ({len(t['hosts'])}): {_cut(t['hosts'], show_strings)}")
        if t["ips"]:
            lines.append(f"  IP-address-like text ({len(t['ips'])}): {_cut(t['ips'], show_strings)}")
        if t["named_not_imported"]:
            lines.append(f"  network names in its text but not in its imports (it may load them at run time): "
                         f"{_cut(t['named_not_imported'], show_strings)}")
        if t["dotnet_names"]:
            lines.append(f"  .NET network names: {_cut(t['dotnet_names'], show_strings)}")
        if t["harmless_urls"]:
            lines.append(f"  usually harmless addresses (certificates, schemas, licenses): {len(t['harmless_urls'])}"
                         + (f": {_cut(t['harmless_urls'], True)}" if show_strings else ""))
        b = r.get("pyinstaller")
        if b:
            lines += _bundle_lines(b, show_strings, list_bundle)
        signs = r["network_signs"]
        keys = {x["key"] for x in r["built_with"]}
        partly = keys & PARTLY_READ or im["problem"] or b and (b["unreadable"] or b["cut"] or b["binaries"])
        if not signs and "dotnet_bundle" in keys:
            lines.append("  network signs: none found in the launcher; the .NET code bundled inside wasn't checked")
        elif not signs and "dotnet_launcher" in keys:
            lines.append("  network signs: none found in the launcher; the program's .NET code is in the .dll beside it")
        elif not signs and partly:
            lines.append("  network signs: none found in what could be read")
        elif not signs:
            lines.append("  network signs: none found")
        elif signs == ["web addresses"] and partly:
            lines.append("  network signs: web addresses only in what could be read (often a home page or help link)")
        elif signs == ["web addresses"]:
            lines.append("  network signs: web addresses only (often a home page or help link; nothing else points "
                         "to network use)")
        else:
            lines.append(f"  network signs: {', '.join(signs)}")
        lines.append(f"  how sure: {'; '.join(r['how_sure'])}")
    for p in rep["problems"]:
        lines.append(f"PROBLEM: {p['path']}: {p['problem']}")
    sm = rep["summary"]
    lines.append("")
    lines.append(f"Read {sm['read']} of {sm['files']} program file(s): {sm['network_signs']} with network signs, "
                 f"{sm['signed']} signed ({sm['valid']} valid on this PC).")
    if not sm["files"] and not rep["problems"]:
        lines.append("RESULT: CANNOT CHECK (no .exe or .dll files found in what was given)")
    elif not sm["read"]:
        lines.append("RESULT: CANNOT CHECK (no program file could be read; see the lines above)")
    else:
        word = "SCANNED" if rep["exit"] == 0 else "SCANNED WITH PROBLEMS"
        lines.append(f"RESULT: {word} (evidence only, not a verdict)")
    return [log.show(x) for x in lines]


def _bundle_lines(b, show_all, list_bundle):
    out = [f"  PyInstaller bundle: Python {b['python']}, {b['entries']} entries, {b['modules']} Python modules "
           f"({b['stdlib_modules']} from the standard library)"]
    out.append(f"    the app's entry scripts: {', '.join(b['entry_scripts']) or 'none found'}")
    others = [f"{k} ({v})" for k, v in sorted(b["other_packages"].items())]
    if others:
        out.append(f"    other packages (libraries, or the app's own code): {_cut(others, show_all or list_bundle, 30)}")
    if b["binaries"]:
        out.append(f"    bundled DLLs and programs ({len(b['binaries'])}): "
                   f"{_cut(b['binaries'], show_all or list_bundle, 10)}")
    if b["network_modules"]:
        out.append(f"    network modules bundled (not proof they're used): {', '.join(b['network_modules'])}")
    for s in b["code_signs"]:
        if s["kind"] == "entry script":
            bits = ([f"addresses: {_cut(s['urls'], show_all)}"] if s["urls"] else []) + (
                [f"network names: {', '.join(s['names'])}"] if s["names"] else [])
            out.append(f"    network signs in the app's script {s['where']}: {'; '.join(bits)}")
    in_modules = [s for s in b["code_signs"] if s["kind"] == "module"]
    urls, names = {}, {}
    for s in in_modules:
        top = s["where"].split(".")[0]
        if s["urls"]:
            urls[top] = urls.get(top, 0) + len(s["urls"])
        if s["names"]:
            names.setdefault(top, set()).update(s["names"])
    if urls:
        out.append("    web addresses in other bundled packages: " +
                   _cut([f"{k} ({v})" for k, v in sorted(urls.items())], show_all or list_bundle, 20))
    if names:
        out.append("    network names in other bundled packages: " +
                   _cut([f"{k} ({', '.join(sorted(v))})" for k, v in sorted(names.items())],
                        show_all or list_bundle, 20))
    if show_all or list_bundle:
        out += [f"      {s['where']}: {', '.join(s['urls'] + s['names'])}" for s in in_modules]
    if b["unreadable"]:
        out.append(f"    bundled files that couldn't be read {_unreadable(b, show_all, 10)}")
    if b["cut"]:
        out.append("    stopped at the decompression limit: not everything was read")
    if list_bundle:
        out.append("    contents:")
        for e in b["toc"]:
            out.append(f"      [{pyinst.TYPES.get(e['type'], e['type'])}] {e['name']} ({e['size']:,} bytes)")
    return out
