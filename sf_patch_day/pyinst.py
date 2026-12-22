# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Richard Bejtlich
"""pyinst: what a PyInstaller program bundles, read without running or unpacking it.

A PyInstaller program is a small loader with a package (CArchive) appended: a table of contents, the app's entry
scripts, bundled DLLs and data, and one PYZ archive holding the Python modules. This module reads the table of
contents and the PYZ's module list, and decompresses (in memory, with limits) only the entry scripts and the modules
that aren't part of Python's standard library, to look for web addresses and network names in them.

Nothing is executed or unpacked to disk. Python's own marshal module is never used on the file's data (it isn't
safe for untrusted data): the PYZ's module list is read by a small reader that knows only lists, tuples, strings and
numbers.
"""
import re
import struct
import sys
import zlib

from . import log

COOKIE = b"MEI\x0c\x0b\x0a\x0b\x0e"
COOKIE_FMT = "!8sIIii64s"  # PyInstaller 2.1 and later
COOKIE_SIZE = struct.calcsize(COOKIE_FMT)
ENTRY_FMT = "!IIIIBc"
ENTRY_SIZE = struct.calcsize(ENTRY_FMT)

MAX_TOC = 64 * 1024 * 1024        # table of contents bytes
MAX_ENTRIES = 200000              # package entries, and PYZ modules
MAX_ENTRY_OUT = 64 * 1024 * 1024  # bytes decompressed from one entry
MAX_TOTAL_OUT = 512 * 1024 * 1024 # bytes decompressed per program, all entries together
MAX_RAW = 512 * 1024 * 1024       # bytes read from one stored (uncompressed) entry, such as the PYZ
MAX_NAME = 1024

TYPES = {"s": "entry script", "m": "module", "M": "package", "z": "Python module archive (PYZ)", "b": "binary",
         "x": "data", "o": "option", "l": "splash", "n": "link", "d": "dependency", "Z": "zip"}
OWN_PREFIXES = ("pyiboot", "pyi_rth_", "pyimod", "_pyi_rth")  # PyInstaller's own startup scripts

NETWORK_MODULES = ("urllib.request", "http.client", "socket", "ssl", "ftplib", "smtplib", "xmlrpc.client",
                   "requests", "urllib3", "httpx", "aiohttp", "websocket", "websockets", "webview", "pycurl",
                   "grpc", "paramiko")
# Names that network code uses, looked for in the strings of the app's own code: as a word of its own, or as a whole
# short string (its type and its length come first), because the next item's type byte can be a letter.
_NAMES = (b"urlopen", b"urlretrieve", b"HTTPSConnection", b"HTTPConnection", b"create_connection", b"getaddrinfo",
          b"urllib3", b"httpx", b"aiohttp", b"webbrowser", b"api.github.com")
# These are plain English words too ("this function requests a copy"), so inside a longer text they count only where
# code would use them: "import requests", "from requests import", "requests.get".
_WORDS = (b"requests", b"websocket", b"socket")
NETWORK_NAMES = re.compile(
    rb"(?<![A-Za-z0-9_])(?:" + b"|".join(map(re.escape, _NAMES)) + rb")(?![A-Za-z0-9_])|" +
    rb"(?<=import )(?:" + b"|".join(_WORDS) + rb")(?![A-Za-z0-9_])|" +
    rb"(?<![A-Za-z0-9_])(?:" + b"|".join(_WORDS) + rb")(?=\.[A-Za-z_]| import )|" +
    b"|".join(rb"(?<=[zZ\xda\xfa]" + re.escape(bytes([len(n)])) + b")" + re.escape(n) for n in _NAMES + _WORDS))


class BundleError(ValueError):
    pass


# ---- the package (CArchive) ------------------------------------------------------------------------------------
def find(data, start=0):
    """The cookie's offset in data[start:], or None. The last one wins (a signature may follow it)."""
    pos = data.rfind(COOKIE, start)
    return None if pos < 0 else pos


def python_version(n):
    return f"{n // 100}.{n % 100}" if n >= 100 else f"{n // 10}.{n % 10}"


def read_toc(data, cookie):
    """(python version text, [(type code, name, offset, compressed size, size, compressed)], package start)."""
    if cookie + COOKIE_SIZE > len(data):
        raise BundleError("the PyInstaller marker is cut short")
    _m, pkglen, tocoff, toclen, pyver, _lib = struct.unpack_from(COOKIE_FMT, data, cookie)
    start = cookie + COOKIE_SIZE - pkglen
    if start < 0 or tocoff < 0 or toclen < 0 or toclen > MAX_TOC or start + tocoff + toclen > cookie:
        raise BundleError("the PyInstaller table of contents points outside the file")
    toc = bytes(data[start + tocoff:start + tocoff + toclen])
    out, i = [], 0
    while i + ENTRY_SIZE <= len(toc):
        entlen, pos, clen, ulen, cflag, tcode = struct.unpack_from(ENTRY_FMT, toc, i)
        if entlen < ENTRY_SIZE or i + entlen > len(toc):
            raise BundleError("a table of contents entry is damaged")
        name = toc[i + ENTRY_SIZE:i + min(entlen, ENTRY_SIZE + MAX_NAME)].split(b"\0")[0]
        out.append((tcode.decode("latin-1"), name.decode("utf-8", "replace"), pos, clen, ulen, bool(cflag)))
        i += entlen
        if len(out) > MAX_ENTRIES:
            raise BundleError(f"more than {MAX_ENTRIES:,} entries")
    return python_version(pyver), out, start


class Budget:
    """How many bytes may still be decompressed for one program."""

    def __init__(self):
        self.left = MAX_TOTAL_OUT
        self.cut = False

    def inflate(self, blob):
        """(blob decompressed, up to the per-entry and per-program limits, or None when it isn't zlib data; whether
        the data ends too early)."""
        if not blob:  # an empty module: nothing to read
            return b"", False
        if self.left <= 0:
            self.cut = True
            return b"", False
        try:
            d = zlib.decompressobj()
            limit = min(MAX_ENTRY_OUT, self.left)
            out = d.decompress(blob, limit)
        except zlib.error:
            return None, False
        at_limit = bool(d.unconsumed_tail) or len(out) == limit
        if at_limit and not d.eof:
            self.cut = True
        self.left -= len(out)
        return out, not d.eof and not at_limit


PAST_END = "its place is past the end of the archive"
CUT_SHORT = "its data is cut short"


def _entry_bytes(data, start, end, entry, budget):
    """(the entry's bytes or None, why it couldn't be read in full or None). end: the cookie's offset, which every
    entry comes before."""
    _t, _n, pos, clen, _u, compressed = entry
    if pos < 0 or clen < 0 or start + pos + clen > end:
        return None, PAST_END
    if clen > MAX_RAW:
        budget.cut = True
    blob = bytes(data[start + pos:start + pos + min(clen, MAX_RAW)])
    if not compressed:
        return blob, None
    out, short = budget.inflate(blob)
    return out, "its data is damaged" if out is None else CUT_SHORT if short else None


# ---- a restricted marshal reader (the PYZ's module list only) -----------------------------------------------
class _M:
    def __init__(self, b):
        self.b, self.i, self.refs, self.count = b, 0, [], 0

    def _take(self, n):
        if n < 0 or self.i + n > len(self.b):
            raise BundleError("module list cut short")
        s = self.b[self.i:self.i + n]
        self.i += n
        return s

    def _i32(self):
        return struct.unpack("<i", self._take(4))[0]

    def read(self, depth=0):
        if depth > 10:
            raise BundleError("module list nested too deep")
        self.count += 1
        if self.count > MAX_ENTRIES * 8:
            raise BundleError("module list too long")
        code = self._take(1)[0]
        flag, t = code & 0x80, chr(code & 0x7F)
        slot = None
        if flag:
            slot = len(self.refs)
            self.refs.append(None)
        if t == "N":
            v = None
        elif t in "TF":
            v = t == "T"
        elif t == "i":
            v = self._i32()
        elif t == "l":
            n = self._i32()
            if abs(n) > 8:
                raise BundleError("number too long")
            v = 0
            for k in range(abs(n)):
                v |= struct.unpack("<H", self._take(2))[0] << (15 * k)
            v = -v if n < 0 else v
        elif t in "zZ":
            v = self._take(self._take(1)[0]).decode("latin-1")
        elif t in "aAtu":
            n = self._i32()
            if n > MAX_NAME * 4:
                raise BundleError("name too long")
            v = self._take(n).decode("utf-8", "replace")
        elif t == "s":
            n = self._i32()
            if n > MAX_NAME * 4:
                raise BundleError("bytes too long")
            v = bytes(self._take(n))
        elif t in "([)":
            n = self._take(1)[0] if t == ")" else self._i32()
            if n < 0 or n > MAX_ENTRIES:
                raise BundleError("list too long")
            v = [self.read(depth + 1) for _ in range(n)]
            v = v if t == "[" else tuple(v)
        elif t == "{":
            v = {}
            while self.b[self.i:self.i + 1] != b"0":
                k = self.read(depth + 1)
                try:
                    hash(k)
                except TypeError:
                    raise BundleError("a module list key that can't be a key")
                v[k] = self.read(depth + 1)
            self.i += 1
        elif t == "r":
            n = self._i32()
            if not 0 <= n < len(self.refs) or self.refs[n] is None:
                raise BundleError("bad reference")
            v = self.refs[n]
        else:
            raise BundleError(f"unexpected item type {t!r} in the module list")
        if slot is not None:
            self.refs[slot] = v
        return v


def read_pyz(blob):
    """([(module name, offset, size)], the number of list entries left out because they aren't in the form that
    PyInstaller 4 to 6 write, such as the byte string names of Python 2) from a PYZ archive's bytes."""
    if blob[:4] != b"PYZ\0" or len(blob) < 12:
        raise BundleError("not a PYZ archive")
    tocpos = struct.unpack_from("!i", blob, 8)[0]
    if not 12 <= tocpos < len(blob):
        raise BundleError("the PYZ module list points outside the archive")
    toc = _M(blob[tocpos:]).read()
    if not isinstance(toc, (dict, list, tuple)):
        raise BundleError("the PYZ module list isn't a list")
    items = toc.items() if isinstance(toc, dict) else toc
    out = []
    for item in items:
        if not (isinstance(item, (tuple, list)) and len(item) == 2 and isinstance(item[0], str)):
            continue
        name, info = item
        if isinstance(info, (tuple, list)) and len(info) == 3 and all(isinstance(x, int) for x in info):
            out.append((name[:MAX_NAME], info[1], info[2]))
    return out, len(items) - len(out)


# ---- the summary ---------------------------------------------------------------------------------------------
# Modules that Python removed, by the 3.x version that no longer has them. In a bundle of that version or a newer one,
# a module with such a name (parser, for example) is the app's or a library's.
REMOVED_STDLIB = {name: minor for minor, names in {
    8: "macpath", 9: "dummy_threading _dummy_thread", 10: "parser symbol formatter _bootlocale", 11: "binhex",
    12: "distutils asyncore asynchat imp smtpd",
    13: "aifc audioop cgi cgitb chunk crypt imghdr mailcap msilib nis nntplib ossaudiodev pipes sndhdr spwd sunau "
        "telnetlib uu xdrlib lib2to3",
    14: "_compression", 15: "sre_compile sre_constants sre_parse"}.items() for name in names.split()}
# Modules that Python added after 3.8, by the first 3.x version that has them (from each version's
# stdlib_module_names). In a bundle of an older version, a module with such a name is the app's or a library's, and in
# a newer one it's Python's own, whatever Python runs the scan.
ADDED_STDLIB = {name: minor for minor, names in {
    9: "graphlib zoneinfo _zoneinfo _aix_support _bootsubprocess", 11: "tomllib _tokenize _typing",
    12: "_pydatetime _pylong _sha2 _wmi",
    13: "_android_support _apple_support _colorize _interpchannels _interpqueues _interpreters _ios_support "
        "_opcode_metadata _pyrepl _suggestions _sysconfig",
    14: "annotationlib compression _ast_unparse _hmac _py_warnings _remote_debugging _types _zstd",
    15: "_math_integer profiling"}.items()
    for name in names.split()}
# The scanning Python's own list, plus PyInstaller's own modules.
STDLIB = frozenset(getattr(sys, "stdlib_module_names", ())) | {
    "__main__", "_pyi_rth_utils", "pyimod01_archive", "pyimod02_importers", "pyimod03_ctypes", "pyimod04_pywin32",
    "pyi_splash"}
URL = re.compile(rb"(?:https?|ftp|wss?)://[A-Za-z0-9._~:/?#\[\]@!$&'()*+,;=%-]{3,200}")


def _is_stdlib(top, pyver):
    """Whether a top-level module name is Python's (or PyInstaller's) own in a bundle of Python pyver ("3.12")."""
    if top in REMOVED_STDLIB:
        return tuple(map(int, pyver.split("."))) < (3, REMOVED_STDLIB[top])
    if top in ADDED_STDLIB:
        return tuple(map(int, pyver.split("."))) >= (3, ADDED_STDLIB[top])
    return top in STDLIB


SHORT_STR = {ord(c) | f for c in "zZ" for f in (0, 0x80)}
LONG_STR = {ord(c) | f for c in "aAuts" for f in (0, 0x80)}


def _trim(blob, m):
    """A URL found in marshalled code, cut to the length its string object says (the regex can run into the next
    item's type byte); None when nothing of a URL is left."""
    s, e = m.start(), m.end()
    if s >= 2 and blob[s - 2] in SHORT_STR and blob[s - 1] < e - s:
        e = s + blob[s - 1]
    elif s >= 5 and blob[s - 5] in LONG_STR:
        n = int.from_bytes(blob[s - 4:s], "little")
        if 0 < n < e - s:
            e = s + n
    text = bytes(blob[s:e])
    return text.decode("ascii") if URL.fullmatch(text) else None


def _strings_info(blob):
    urls = list(dict.fromkeys(u for u in (_trim(blob, m) for m in URL.finditer(blob)) if u))
    names = list(dict.fromkeys(m.group().decode("ascii") for m in NETWORK_NAMES.finditer(blob)))
    return urls, names


def summarize(data, cookie):
    """The 'pyinstaller' part of a scan result. Raises BundleError when the package can't be read."""
    pyver, toc, start = read_toc(data, cookie)
    budget = Budget()
    counts = {}
    for e in toc:
        counts[e[0]] = counts.get(e[0], 0) + 1
    scripts = [e for e in toc if e[0] == "s"]
    app_scripts = [e for e in scripts if not e[1].lower().startswith(OWN_PREFIXES)]
    out = {"python": pyver, "entries": len(toc), "by_type": {TYPES.get(k, k): v for k, v in sorted(counts.items())},
           "entry_scripts": [e[1] for e in app_scripts], "startup_scripts": len(scripts) - len(app_scripts),
           "binaries": [e[1] for e in toc if e[0] in "bn"], "modules": 0, "stdlib_modules": 0,
           "other_packages": {}, "network_modules": [], "module_names": [], "code_signs": [], "unreadable": [], "cut": False,
           "toc": [{"type": e[0], "name": e[1], "size": e[4]} for e in toc]}
    for e in app_scripts:
        blob, problem = _entry_bytes(data, start, cookie, e, budget)
        if problem:
            out["unreadable"].append(f"{e[1]} ({problem})")
        if blob is None:
            continue
        urls, names = _strings_info(blob)
        if urls or names:
            out["code_signs"].append({"where": e[1], "kind": "entry script", "urls": urls, "names": names})
    modules = []
    for e in toc:
        if e[0] != "z":
            continue
        blob, problem = _entry_bytes(data, start, cookie, e, budget)
        if blob is not None:
            try:
                modules, left_out = read_pyz(blob)
                if left_out:
                    out["unreadable"].append(f"{e[1]} ({left_out} of its modules: the list isn't in the form that "
                                             f"PyInstaller 4 to 6 write)")
            except BundleError as err:
                blob, problem = None, problem or err
        if problem:
            out["unreadable"].append(f"{e[1]} ({problem})")
        if blob is None:
            continue
        out["modules"] += len(modules)
        names = {m[0] for m in modules}
        out["module_names"] += sorted(names)
        out["network_modules"] += [n for n in NETWORK_MODULES if n in names and n not in out["network_modules"]]
        for name, pos, size in modules:
            top = name.split(".")[0]
            if _is_stdlib(top, pyver):
                out["stdlib_modules"] += 1
                continue
            out["other_packages"][top] = out["other_packages"].get(top, 0) + 1
            if pos < 0 or size < 0 or pos + size > len(blob):
                out["unreadable"].append(f"{name} ({PAST_END})")
                continue
            code, short = budget.inflate(blob[pos:pos + size])
            if code is None:  # encrypted (old PyInstaller) or damaged
                out["unreadable"].append(name)
                continue
            if short:  # what is there is still searched
                out["unreadable"].append(f"{name} ({CUT_SHORT})")
            urls, found = _strings_info(code)
            if urls or found:
                out["code_signs"].append({"where": name, "kind": "module", "urls": urls, "names": found})
    out["cut"] = budget.cut
    out["unreadable_count"] = len(out["unreadable"])
    out["unreadable"] = out["unreadable"][:50]
    log.info("pyinst", f"Python {pyver}, {len(toc)} entries, {out['modules']} modules "
                       f"({out['stdlib_modules']} standard library), {len(out['code_signs'])} places with addresses or network names"
                       f"{', decompression limit reached' if budget.cut else ''}")
    return out
