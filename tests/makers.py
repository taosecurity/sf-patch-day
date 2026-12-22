# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Richard Bejtlich
"""Writes the made-up files the tests use: tiny Windows DLL/EXE files (headers, an export table and a version
resource, no code) and tiny Starfield plugins. Nothing here comes from the game or from anyone's mod."""
import struct
import zlib


# ---- Windows program files ------------------------------------------------------------------------------------
def version_block(name="Test Plugin", author="Test Author", plugin_version=1, address=0, structure=0,
                  compatible=(), sfse_required=0, data_version=1, reserved_breaking=0):
    """An SFSEPlugin_Version block (604 bytes), laid out as in sfse PluginAPI.h."""
    b = bytearray(604)
    struct.pack_into("<II", b, 0, data_version, plugin_version)
    b[8:8 + len(name)] = name.encode("latin-1")
    b[264:264 + len(author)] = author.encode("latin-1")
    struct.pack_into("<II", b, 520, address, structure)
    for i, v in enumerate(compatible):
        struct.pack_into("<I", b, 528 + 4 * i, v)
    struct.pack_into("<I", b, 592, sfse_required)
    struct.pack_into("<I", b, 600, reserved_breaking)
    return bytes(b)


def game_version(major, minor, build):
    return (major & 0xFF) << 24 | (minor & 0xFF) << 16 | (build & 0xFFF) << 4


BAD_IMPORT = None  # an imports entry with this DLL name gets a descriptor whose addresses lie outside the file


def _import_tables(body, sect_va, imports, bits):
    """Writes made-up import and delay-load tables into body (a bytearray). imports: [(DLL name, [function names
    (str) or ordinals (int)], delay-loaded)]. Returns ((import rva, size), (delay-load rva, size))."""
    size, by_ordinal = (8, 1 << 63) if bits == 64 else (4, 1 << 31)
    fmt = "<Q" if bits == 64 else "<I"

    def align():
        while len(body) % 8:
            body.append(0)

    tables = []
    for dll, funcs, delayed in imports:
        if dll is BAD_IMPORT:
            tables.append((0x7FFF0000, 0x7FFF0000, 0x7FFF0000, delayed))
            continue
        name_at = len(body)
        body.extend(dll.encode("latin-1") + b"\0")
        values = []
        for f in funcs:
            if isinstance(f, int):
                values.append(by_ordinal | f)
            else:
                align()
                values.append(sect_va + len(body))
                body.extend(b"\0\0" + f.encode("latin-1") + b"\0")  # the hint, then the name
        align()
        int_at = len(body)
        body.extend(b"".join(struct.pack(fmt, v) for v in values) + bytes(size))
        iat_at = len(body)
        body.extend(b"".join(struct.pack(fmt, v) for v in values) + bytes(size))
        tables.append((sect_va + name_at, sect_va + int_at, sect_va + iat_at, delayed))
    align()
    handle_at = len(body)
    body.extend(bytes(8))
    imp_at = len(body)
    for name, int_rva, iat_rva, delayed in tables:
        if not delayed:
            body.extend(struct.pack("<5I", int_rva, 0, 0, name, iat_rva))
    body.extend(bytes(20))
    imp = (sect_va + imp_at, len(body) - imp_at)
    delay_at = len(body)
    for name, int_rva, iat_rva, delayed in tables:
        if delayed:
            body.extend(struct.pack("<8I", 1, name, sect_va + handle_at, iat_rva, int_rva, 0, 0, 0))
    body.extend(bytes(32))
    delay = (sect_va + delay_at, len(body) - delay_at) if any(t[3] for t in tables) else (0, 0)
    return imp, delay


def pe_file(export=None, block=b"", file_version=None, extra=b"", imports=(), bits=64, pdb_path=None):
    """A minimal PE (64-bit, or 32-bit with bits=32): one section holding an export table (export name, or a list
    of names, each -> block) and/or a VS_FIXEDFILEINFO, import tables (see _import_tables), plus `extra` bytes (for
    example a string)."""
    sect_va, sect_raw = 0x1000, 0x400
    body = bytearray()
    exp_rva = exp_size = rsrc_rva = rsrc_size = 0
    imp, delay = (0, 0), (0, 0)
    if imports:
        imp, delay = _import_tables(body, sect_va, imports, bits)
    if export is not None:
        names = [export] if isinstance(export, bytes) else list(export)
        n = len(names)
        exp_at = len(body)
        body += bytes(40)
        name_ats = []
        for name in names:
            name_ats.append(len(body))
            body += name + b"\0"
        dll_name_at = len(body)
        body += b"test.dll\0"
        while len(body) % 8:
            body += b"\0"
        block_at = len(body)
        body += block
        funcs_at = len(body)
        body += struct.pack("<I", sect_va + block_at) * n
        names_at = len(body)
        body += b"".join(struct.pack("<I", sect_va + a) for a in name_ats)
        ords_at = len(body)
        body += b"".join(struct.pack("<H", i) for i in range(n)) + b"\0\0"
        struct.pack_into("<IIHHIIIIIII", body, exp_at, 0, 0, 0, 0, sect_va + dll_name_at, 1, n, n,
                         sect_va + funcs_at, sect_va + names_at, sect_va + ords_at)
        exp_rva, exp_size = sect_va + exp_at, ords_at + 2 * n + 2 - exp_at
    if file_version is not None:
        rsrc_at = len(body)
        a, b_, c, d = file_version
        body += bytes(32)  # stands in for the resource directory before the version data
        body += struct.pack("<IIII", 0xFEEF04BD, 0x10000, a << 16 | b_, c << 16 | d) + bytes(36)
        rsrc_rva, rsrc_size = sect_va + rsrc_at, len(body) - rsrc_at
    debug = (0, 0)
    if pdb_path is not None:  # a debug directory of one CodeView entry: "RSDS", a GUID, an age and the PDB path
        at = len(body)
        record = b"RSDS" + bytes(20) + pdb_path + b"\0"
        body += struct.pack("<IIHHIIII", 0, 0, 0, 0, 2, len(record), sect_va + at + 28, sect_raw + at + 28) + record
        debug = (sect_va + at, 28)
    body += extra
    while len(body) % 0x200:
        body += b"\0"

    head = bytearray(sect_raw)
    head[0:2] = b"MZ"
    struct.pack_into("<I", head, 0x3C, 0x40)
    head[0x40:0x44] = b"PE\0\0"
    machine, opt_size, magic, dd = (0x8664, 240, 0x20B, 112) if bits == 64 else (0x14C, 224, 0x10B, 96)
    struct.pack_into("<HHIIIHH", head, 0x44, machine, 1, 0, 0, 0, opt_size, 0x2022)
    opt = 0x58
    struct.pack_into("<H", head, opt, magic)
    struct.pack_into("<I", head, opt + dd - 4, 16)
    struct.pack_into("<II", head, opt + dd, exp_rva, exp_size)
    struct.pack_into("<II", head, opt + dd + 8, *imp)
    struct.pack_into("<II", head, opt + dd + 16, rsrc_rva, rsrc_size)
    struct.pack_into("<II", head, opt + dd + 8 * 6, *debug)
    struct.pack_into("<II", head, opt + dd + 8 * 13, *delay)
    sh = opt + opt_size
    head[sh:sh + 8] = b".rdata\0\0"
    struct.pack_into("<IIII", head, sh + 8, len(body), sect_va, len(body), sect_raw)
    return bytes(head) + bytes(body)


def sfse_plugin(**kw):
    """An SFSE plugin; exports: more export names besides SFSEPlugin_Version (for example b"SFSEPlugin_Load")."""
    extra, imports, pdb_path = kw.pop("extra", b""), kw.pop("imports", ()), kw.pop("pdb_path", None)
    names = [b"SFSEPlugin_Version"] + list(kw.pop("exports", ()))
    return pe_file(names, version_block(**kw), extra=extra, imports=imports, pdb_path=pdb_path)


# Made-up text that stands in for what each framework leaves in a DLL (the paths and names are invented).
COMMONLIBSF_TEXT = (b"\0D:\\build\\commonlibsf\\src\\SFSE\\Made.cpp\0D:\\build\\commonlibsf\\src\\RE\\Up.cpp\0"
                    b"lib\\commonlib-shared\\LICENSE\0.?AVAlpha@RE@@\0.?AUBeta@RE@@\0.?AVGamma@REL@@\0")
PLAIN_SFSE_TEXT = b"\0F:\\x\\sfse\\sfse_common\\BranchTrampoline.cpp\0"
CLSF_PDB_TEXT = (b"\0D:\\build\\commonlibsf\\include\\RE\\Made.h\0RE::Alpha\0RE::Beta\0RE::Gamma\0"
                 b"RE::Delta\0")


def string_table(*blocks, rva=0x1000):
    """A resource section that holds only string tables (type 6), to load at rva: each block is a list of up to 16
    strings, or bytes to use as they are. Point directory 2 at it."""
    def directory(*entries):
        return bytes(12) + struct.pack("<HH", 0, len(entries)) + b"".join(struct.pack("<II", *e) for e in entries)

    raw = [b if isinstance(b, bytes) else b"".join(struct.pack("<H", len(s)) + s.encode("utf-16-le")
                                                   for s in b + [""] * (16 - len(b))) for b in blocks]
    n, sub = len(raw), 0x80000000
    names_at = 24
    langs_at = names_at + 16 + 8 * n
    entries_at = langs_at + 24 * n
    at = entries_at + 16 * n
    out = directory((6, sub | names_at)) + directory(*[(i + 1, sub | langs_at + 24 * i) for i in range(n)])
    out += b"".join(directory((1033, entries_at + 16 * i)) for i in range(n))
    for b in raw:
        out += struct.pack("<IIII", rva + at, len(b), 0, 0)
        at += len(b)
    return out + b"".join(raw)


# ---- scan: more parts of a program file --------------------------------------------------------------------------
PE_SECTION_HEADER = 0x58 + 240  # where pe_file's one section header starts (64-bit)


def set_dir(data, index, a, size):
    """pe_file's bytes with data directory `index` set to (a, size). 4: certificate table (a file offset), 14: .NET."""
    b = bytearray(data)
    struct.pack_into("<II", b, 0x58 + 112 + 8 * index, a, size)
    return bytes(b)


def set_section(data, name=None, flags=None):
    """pe_file's bytes with its section renamed (bytes, up to 8) and/or its characteristics set."""
    b = bytearray(data)
    if name is not None:
        b[PE_SECTION_HEADER:PE_SECTION_HEADER + 8] = name.ljust(8, b"\0")
    if flags is not None:
        struct.pack_into("<I", b, PE_SECTION_HEADER + 36, flags)
    return bytes(b)


def der(tag, *parts):
    body = b"".join(parts)
    n = len(body)
    if n < 0x80:
        return bytes([tag, n]) + body
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([tag, 0x80 | len(raw)]) + raw + body


def _der_name(cn, org=None):
    rdn = lambda oid, text: der(0x31, der(0x30, der(0x06, oid), der(0x0C, text.encode())))  # noqa: E731
    return der(0x30, rdn(b"\x55\x04\x03", cn), *([rdn(b"\x55\x04\x0a", org)] if org else []))


def _der_cert(signer, org, issuer, serial):
    tbs = der(0x30, der(0xA0, der(0x02, b"\x02")), der(0x02, serial), der(0x30), _der_name(issuer),
              der(0x30), _der_name(signer, org), der(0x30))
    return der(0x30, tbs, der(0x30), der(0x03, b"\0"))


def signature_blob(signer="Made-Up Signer", org="Made-Up Org", issuer="Made-Up CA", serial=b"\x01\x23",
                   extra_certs=()):
    """A WIN_CERTIFICATE holding a made-up PKCS#7 SignedData: one signer and its certificate, no real signature.
    extra_certs: more (signer, org, issuer, serial) certificates, put before the signer's own (look-alikes)."""
    certs = b"".join(_der_cert(*c) for c in extra_certs) + _der_cert(signer, org, issuer, serial)
    signer_info = der(0x30, der(0x02, b"\x01"), der(0x30, _der_name(issuer), der(0x02, serial)))
    signed = der(0x30, der(0x02, b"\x01"), der(0x31), der(0x30, der(0x06, b"\x2b\x06\x01")), der(0xA0, certs),
                 der(0x31, signer_info))
    content = der(0x30, der(0x06, bytes.fromhex("2a864886f70d010702")), der(0xA0, signed))
    blob = struct.pack("<IHH", 8 + len(content), 0x200, 2) + content
    return blob + bytes(-len(blob) % 8)


def signed_pe(data, blob=None, extra_after=b""):
    """data with a certificate table appended and pointed to by directory 4."""
    blob = signature_blob() if blob is None else blob
    return set_dir(data + blob, 4, len(data), len(blob)) + extra_after


def _marshal_str(s):
    b = s.encode()
    return (b"z" + bytes([len(b)]) if len(b) < 256 else b"a" + struct.pack("<i", len(b))) + b


def marshal_toc(entries):
    """A PYZ module list the way marshal writes it: [(name, (type, offset, size)), ...]."""
    out = b"[" + struct.pack("<i", len(entries))
    for name, typ, off, size in entries:
        out += b")\x02" + _marshal_str(name) + b")\x03" + b"".join(b"i" + struct.pack("<i", v)
                                                              for v in (typ, off, size))
    return out


def pyz(modules, toc_override=None):
    """A PYZ archive: modules is [(name, code bytes)]; each is stored zlib-compressed."""
    body, entries = bytearray(b"PYZ\0" + b"\x00\x0d\x0d\x0a" + bytes(4) + bytes(5)), []
    for name, code in modules:
        c = zlib.compress(code)
        entries.append((name, 0, len(body), len(c)))
        body += c
    toc_at = len(body)
    body += toc_override if toc_override is not None else marshal_toc(entries)
    struct.pack_into("!i", body, 8, toc_at)
    return bytes(body)


def carchive(entries, pyver=312, toc_override=None, pkglen_delta=0):
    """A PyInstaller package: entries is [(type code, name, data, compress)]; ends in the MEI cookie."""
    body, toc = bytearray(), bytearray()
    for code, name, data, compress in entries:
        stored = zlib.compress(data) if compress else data
        pos = len(body)
        body += stored
        nm = name.encode() + b"\0"
        nm += bytes(-(18 + len(nm)) % 16)
        toc += struct.pack("!IIIIBc", 18 + len(nm), pos, len(stored), len(data), int(compress),
                           code.encode()) + nm
    toc = toc_override if toc_override is not None else bytes(toc)
    tocpos = len(body)
    body += toc
    cookie_size = struct.calcsize("!8sIIii64s")
    pkglen = len(body) + cookie_size + pkglen_delta
    body += struct.pack("!8sIIii64s", b"MEI\x0c\x0b\x0a\x0b\x0e", pkglen, tocpos, len(toc), pyver,
                        b"python312.dll")
    return bytes(body)


# ---- Starfield plugins -----------------------------------------------------------------------------------------
def sub(sig, data):
    return sig.encode("ascii") + struct.pack("<H", len(data)) + data


def edid(text):
    return sub("EDID", text.encode("latin-1") + b"\0")


def record(sig, fid, subs, flags=0, compress=False):
    body = b"".join(subs)
    if compress:
        body = struct.pack("<I", len(body)) + zlib.compress(body)
        flags |= 0x40000
    return sig.encode("ascii") + struct.pack("<III", len(body), flags, fid) + bytes(8) + body


def group(label, records):
    content = b"".join(records)
    return b"GRUP" + struct.pack("<I", 24 + len(content)) + label.encode("ascii") + struct.pack("<I", 0) + bytes(8) + content


def plugin(flags=0x1, masters=(), groups=()):
    """A plugin: TES4 header (flags: 0x1 master, 0x100 light, 0x400 medium) and top-level groups."""
    subs = [sub("HEDR", struct.pack("<fII", 0.96, 0, 0x800))]
    for m in masters:
        subs += [sub("MAST", m.encode("latin-1") + b"\0"), sub("DATA", bytes(8))]
    return record("TES4", 0, subs, flags=flags) + b"".join(groups)


def quest(fid, name, stages, compress=False):
    return record("QUST", fid, [edid(name)] + [sub("INDX", struct.pack("<HH", s, 0)) for s in stages],
                  compress=compress)


def cndf(fid, name, conditions):
    return record("CNDF", fid, [edid(name)] + [sub("CTDA", struct.pack("<I", c) + bytes(28)) for c in conditions])


def glob(fid, name, value):
    return record("GLOB", fid, [edid(name), sub("FLTV", struct.pack("<f", value))])


# ---- script data: VMAD fields, compiled scripts (.pex) and general BA2 archives ----------------------------------
def _wstr(text):
    b = text.encode("latin-1")
    return struct.pack("<H", len(b)) + b


def vmad_value(ptype, value):
    """A VMAD property value: 1 Object (FormID), 2 String, 3 Int, 4 Float, 5 Bool, 6 Variable (no bytes, as xEdit
    reads it), 7 Struct ([(name, type, value)]), 11-15 arrays of those, 16 array of Variable (a count only), 17 array
    of structs."""
    if ptype == 6:
        return b""
    if ptype == 16:
        return struct.pack("<I", value)
    if ptype == 1:
        return struct.pack("<HhI", 0, -1, value)
    if ptype == 2:
        return _wstr(value)
    if ptype == 3:
        return struct.pack("<i", value)
    if ptype == 4:
        return struct.pack("<f", value)
    if ptype == 5:
        return bytes([1 if value else 0])
    if ptype == 7:
        return struct.pack("<I", len(value)) + b"".join(vmad_property(*m) for m in value)
    if 11 <= ptype <= 15:
        return struct.pack("<I", len(value)) + b"".join(vmad_value(ptype - 10, v) for v in value)
    if ptype == 17:
        return struct.pack("<I", len(value)) + b"".join(vmad_value(7, v) for v in value)
    raise ValueError(ptype)


def vmad_property(name, ptype, value):
    return _wstr(name) + bytes([ptype, 1]) + vmad_value(ptype, value)


def script_entry(name, props):
    return _wstr(name) + b"\x00" + struct.pack("<H", len(props)) + b"".join(vmad_property(*p) for p in props)


def quest_tail(script="", props=(), fragments=(), aliases=()):
    """The part of a quest's VMAD after its scripts, laid out as xEdit's Starfield definitions read it: the fragment
    script (with its properties), fragments [(stage, script name, function name)] and aliases
    [(alias id, [(script name, [(property, type, value)])])]."""
    out = b"\x03" + struct.pack("<H", len(fragments)) + (script_entry(script, props) if script else _wstr(""))
    for stage, sname, fname in fragments:
        out += struct.pack("<HhiB", stage, 0, 0, 0) + _wstr(sname) + _wstr(fname)
    out += struct.pack("<H", len(aliases))
    for alias, entries in aliases:
        out += struct.pack("<HhI", 0, alias, 0) + struct.pack("<HHH", 6, 2, len(entries))
        out += b"".join(script_entry(n, p) for n, p in entries)
    return out


def fragment_tail(sig, script="", props=(), fragments=(), phases=(), full_empty=False):
    """The part of an INFO, PACK, SCEN, PERK or TMLM VMAD after its scripts, as xEdit's Starfield definitions lay it
    out: a version byte; for INFO/PACK/SCEN a flags byte (one fragment per flag set), the script entry and the
    fragments; for PERK/TMLM the script entry and a u16 count of fragments, each with a u32 index; SCEN then has a
    u16 count of phase fragments (flag byte, u32 index). fragments and phases: [(script name, function name)].
    An empty script name is written as Mutagen writes it (the name only) or, with full_empty, as xEdit reads it
    (a status byte and a property count too)."""
    entry = script_entry(script, props) if script or full_empty else _wstr("")
    frag = [b"\x00" + _wstr(s) + _wstr(f) for s, f in fragments]
    if sig in ("INFO", "PACK", "SCEN"):
        out = b"\x03" + bytes([(1 << len(fragments)) - 1]) + entry + b"".join(frag)
        if sig == "SCEN":
            out += struct.pack("<H", len(phases)) + b"".join(
                struct.pack("<BI", 1, i) + b"\x00" + _wstr(s) + _wstr(f) for i, (s, f) in enumerate(phases))
        return out
    return b"\x03" + entry + struct.pack("<H", len(frag)) + b"".join(
        struct.pack("<I", i) + x for i, x in enumerate(frag))


def vmad(scripts, tail=b""):
    """A VMAD field (version 6, object format 2): scripts = [(script name, [(property, type, value)])]. tail is the
    data after the scripts (quest_tail() for a quest's fragment and alias scripts)."""
    out = struct.pack("<HHH", 6, 2, len(scripts))
    for name, props in scripts:
        out += script_entry(name, props)
    return sub("VMAD", out + tail)


_OPS = {"assign": (0x0D, 2, False), "cast": (0x0E, 2, False), "callmethod": (0x17, 3, True),
        "callparent": (0x18, 2, True), "callstatic": (0x19, 3, True), "return": (0x1A, 1, False),
        "propget": (0x1C, 3, False)}


def pex(name, parent="", variables=(), properties=(), functions=(), built=0, names_first=()):
    """A tiny compiled Papyrus script (PEX 3.12), made up for the tests.
    variables: [(name, type)]; properties: [(name, type, backing variable)] (auto properties);
    functions: [(name, [(param, type)], [(local, type)], [(op, [arg, ...])])] in the empty state, where an argument
    is "ident:x", "str:text", "int:3" or "None". A function may have a fifth item, its flags byte (0x2 = native).
    built (the compile time) and names_first (names put at the start of the name table) make a second build of the
    same script, as the compiler does."""
    strings = list(names_first)

    def s(text):
        if text not in strings:
            strings.append(text)
        return struct.pack("<H", strings.index(text))

    def val(arg):
        if arg == "None":
            return b"\x00"
        kind, _, text = arg.partition(":")
        if kind == "ident":
            return b"\x01" + s(text)
        if kind == "str":
            return b"\x02" + s(text)
        if kind == "int":
            return b"\x03" + struct.pack("<i", int(text))
        raise ValueError(arg)

    def func(params, locals_, code, flags=0):
        out = s("None") + s("") + struct.pack("<IB", 0, flags)
        out += struct.pack("<H", len(params)) + b"".join(s(n) + s(t) for n, t in params)
        out += struct.pack("<H", len(locals_)) + b"".join(s(n) + s(t) for n, t in locals_)
        out += struct.pack("<H", len(code))
        for op, args in code:
            num, fixed, variadic = _OPS[op]
            out += bytes([num]) + b"".join(val(a) for a in args[:fixed])
            if variadic:
                out += val(f"int:{len(args) - fixed}") + b"".join(val(a) for a in args[fixed:])
        return out

    obj = s(parent) + s("") + b"\x00" + struct.pack("<I", 0) + s("")
    obj += struct.pack("<H", 0)  # structs
    obj += struct.pack("<H", len(variables)) + b"".join(s(n) + s(t) + struct.pack("<I", 0) + b"\x00\x00"
                                                        for n, t in variables)
    obj += struct.pack("<H", 0)  # guards
    obj += struct.pack("<H", len(properties)) + b"".join(s(n) + s(t) + s("") + struct.pack("<IB", 0, 7) + s(v)
                                                         for n, t, v in properties)
    obj += struct.pack("<H", 1) + s("") + struct.pack("<H", len(functions))
    obj += b"".join(s(f[0]) + func(*f[1:]) for f in functions)
    body = struct.pack("<H", 0)  # user flags
    body += struct.pack("<H", 1) + s(name) + struct.pack("<I", len(obj) + 4) + obj
    head = struct.pack("<IBBHQ", 0xFA57C0DE, 3, 12, 4, built) + _wstr(name + ".psc") + _wstr("test") + _wstr("test")
    return head + struct.pack("<H", len(strings)) + b"".join(_wstr(t) for t in strings) + b"\x00" + body


def ba2(files):
    """A general BA2 (version 1, stored, no compression): files = [(stored name, bytes)]. Name hashes are 0."""
    head, rec = 24, 36
    off = head + rec * len(files)
    records, blobs = b"", b""
    for _name, data in files:
        records += struct.pack("<I4sIIQIII", 0, b"pex\0", 0, 0, off + len(blobs), 0, len(data), 0xBAADF00D)
        blobs += data
    names = b"".join(_wstr(n) for n, _ in files)
    return struct.pack("<4sI4sIQ", b"BTDX", 1, b"GNRL", len(files), off + len(blobs)) + records + blobs + names


# ---- the Creations catalog (ContentCatalog.txt) ---------------------------------------------------------------
def creation(title, version="1757190740.1.0.0", files=None, size=0, safe=True, timestamp=1757200000, **extra):
    """One made-up catalog entry, with the six fields the game writes."""
    e = {"AchievementSafe": safe, "Files": list(files if files is not None else [title.replace(" ", "") + ".esm"]),
         "FilesSize": size, "Timestamp": timestamp, "Title": title, "Version": version}
    e.update(extra)
    return e


def catalog(entries, version="1.1", bom=False):
    """A made-up ContentCatalog.txt (bytes): the header, then {id: entry}."""
    import json
    data = {"ContentCatalog": {"Description": "This file holds a database of any Creations downloaded or "
                                              "installed, in JSON format", "Version": version}}
    data.update(entries)
    raw = json.dumps(data, indent=2).encode("utf-8")
    return (b"\xef\xbb\xbf" + raw) if bom else raw
