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


def _matches(rx, data, ranges):
    for start, end in ranges:
        yield from rx.finditer(data, start, end)


def _find(rx, data, ranges, wide=False, limit=MAX_FOUND, keep=None):
    """Distinct matches, up to limit; keep(text) filters before the limit counts, so filtered-out text can't push
    real finds past it."""
    out, seen = [], set()
    for m in _matches(rx, data, ranges):
        text = (m.group(1) if rx.groups else m.group()).decode("utf-16-le" if wide else "ascii", "replace")
        if text in seen:
            continue
        seen.add(text)
        if keep is None or keep(text):
            out.append(text)
            if len(out) >= limit:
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


def text_signs(data, imports, is_dotnet, skip=None, modules=()):
    """Network signs in the file's text (ASCII and UTF-16). skip: (offset, size) of the certificate table, whose
    certificate addresses (OCSP, CRL, the signer's web site) aren't the program's own. modules: a PyInstaller
    bundle's dotted module names, which look like host names. is_dotnet: look for .NET network names."""
    ranges = [(0, len(data))] if not skip else [(0, skip[0]), (skip[0] + skip[1], len(data))]
    # Real and harmless addresses are kept apart before the limit, so harmless ones can't crowd out real ones.
    urls = list(dict.fromkeys(_find(URL_A, data, ranges, keep=lambda u: not harmless(u)) +
                              _find(URL_W, data, ranges, wide=True, keep=lambda u: not harmless(u))))[:MAX_FOUND]
    harmless_urls = list(dict.fromkeys(_find(URL_A, data, ranges, keep=harmless) +
                                       _find(URL_W, data, ranges, wide=True, keep=harmless)))[:MAX_FOUND]
    url_hosts = {_host(u) for u in urls + harmless_urls}
    mods = _dotted_prefixes(modules)
    hosts = _find(HOST, data, ranges, keep=lambda h: h not in url_hosts and not harmless(h) and h not in mods)
    ips = _find(IP, data, ranges, keep=lambda i: not _version_like(i))
    imported = {dll for dll, _f, _d in imports} | {f.lower() for _d, funcs, _x in imports for f in funcs}
    named = [n for n in dict.fromkeys(m.group(1).decode("ascii") for m in _matches(NET_TEXT, data, ranges))
             if n.lower() not in imported and n.lower().removesuffix(".dll") + ".dll" not in imported]
    dotnet = _find(DOTNET_NET, data, ranges, limit=40) if is_dotnet else []
    return {"urls": urls, "harmless_urls": harmless_urls, "hosts": hosts, "ips": ips, "named_not_imported": named[:40],
            "dotnet_names": dotnet}


def scan_one(item):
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
            exports = sorted(risk.clean(n.decode("latin-1")) for n in p.export_names())
        except pe.PEError:
            exports = []
        r["exports"] = {"count": len(exports), "names": exports[:200]}
        if r["risk"]["code_patching"]["note"] == risk.NOTE_PATCH:
            r["risk"]["code_patching"]["note"] = NOTE_PATCH
        cookie = pyinst.find(data, overlay)
        r["pyinstaller"], modules = None, ()
        if cookie is not None:
            try:
                r["pyinstaller"] = pyinst.summarize(data, cookie)
                # Dotted module names (webview.platforms.android) look like host names: left out of the hosts.
                modules = r["pyinstaller"].pop("module_names")
                r["built_with"].append({"key": "pyinstaller", "text": f"PyInstaller (Python "
                                        f"{r['pyinstaller']['python']}): the app is Python code bundled inside, so "
                                        f"the native imports describe Python, not the app"})
            except (pyinst.BundleError, TypeError, struct.error, IndexError) as e:
                r["built_with"].append({"key": "pyinstaller_unreadable", "text": f"PyInstaller, but its contents "
                                                                               f"can't be read ({e})"})
        r["text"] = text_signs(data, entries, p.is_dotnet(), p.certificate_table(), modules)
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
        notes.append("PyInstaller: only the app's own scripts and module names were read, not decompiled")
    if "dotnet" in keys:
        notes.append(".NET: the native imports say little; the .NET names found are the better evidence")
    if "dotnet_bundle" in keys:
        notes.append(".NET single-file app: the .NET code bundled inside wasn't read (a self-contained app also "
                     "carries all of .NET, network parts included), so its network use can't be seen here")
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


# ---- the text report ---------------------------------------------------------------------------------------------
def _cut(items, show_all, n=SHOWN):
    items = list(items)
    shown = items if show_all else items[:n]
    return ", ".join(shown) + (f", +{len(items) - len(shown)} more" if len(items) > len(shown) else "")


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
                who = ("no name shown: more than one certificate in it claims to be the signer's (a sign the "
                       "signature was tampered with)")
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
        unread = any(b["key"] == "dotnet_bundle" for b in r["built_with"])
        if not signs and unread:
            lines.append("  network signs: none found in the launcher; the .NET code bundled inside wasn't checked")
        elif not signs:
            lines.append("  network signs: none found")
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
    mods = {}
    for s in b["code_signs"]:
        if s["kind"] == "module":
            top = s["where"].split(".")[0]
            mods[top] = mods.get(top, 0) + len(s["urls"])
    if mods:
        out.append("    web addresses in other bundled packages: " +
                   _cut([f"{k} ({v})" for k, v in sorted(mods.items())], show_all or list_bundle, 20))
        if show_all or list_bundle:
            for s in b["code_signs"]:
                if s["kind"] == "module":
                    out.append(f"      {s['where']}: {', '.join(s['urls'])}")
    if b["unreadable"]:
        out.append(f"    couldn't be read: {_cut(b['unreadable'], show_all, 10)}")
    if b["cut"]:
        out.append("    stopped at the decompression limit: not everything was read")
    if list_bundle:
        out.append("    contents:")
        for e in b["toc"]:
            out.append(f"      [{pyinst.TYPES.get(e['type'], e['type'])}] {e['name']} ({e['size']:,} bytes)")
    return out
