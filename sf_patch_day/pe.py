# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Richard Bejtlich
"""Reads the few things sf-patch-day needs from Windows program files (PE format), without running them:

- a named export's file offset (SFSE plugins export a data block called SFSEPlugin_Version), the export names, and
- the file version from the version resource (VS_FIXEDFILEINFO), for Starfield.exe and sfse_loader.exe, and
- the names a DLL imports (the import and delay-load tables), for the risk evidence, and
- the file name of the PDB the debug directory records, for the framework hints, and
- for scan: the machine, subsystem, section names, the .NET header and certificate table positions, where the data
  after the last section starts, and the string tables in the resource section.

It reads headers, the export and import tables, the debug directory and the resource section only. No code is read, run or kept.
"""
import re
import struct


MAX_IMPORT_DLLS = 4096  # import descriptors read per directory
MAX_THUNKS = 20000      # function entries read per file, all imported DLLs together (real plugins: under 1,000)
MAX_IMPORT_NAME = 256   # bytes in a DLL or function name
MAX_RESOURCES = 20000   # resource directory entries read for the string tables; the rest is read as plain bytes
MAX_SECTIONS = 96       # a file with more sections (real plugins have under 10) gets no import reading, and says so


class PEError(Exception):
    """The file isn't a Windows program file this reader understands."""


class PE:
    def __init__(self, data, name="file"):
        """data: bytes or a read-only mmap of the whole file."""
        self.data, self.name = data, name
        try:
            self._parse()
        except (struct.error, IndexError, ValueError) as e:
            raise PEError(f"{name}: damaged or not a Windows program file ({e})")

    def _parse(self):
        d = self.data
        if d[:2] != b"MZ":
            raise PEError(f"{self.name}: not a Windows program file (no MZ header)")
        pe = struct.unpack_from("<I", d, 0x3C)[0]
        if d[pe:pe + 4] != b"PE\0\0":
            raise PEError(f"{self.name}: not a Windows program file (no PE header)")
        self.machine, nsect = struct.unpack_from("<HH", d, pe + 4)
        self.link_time = struct.unpack_from("<I", d, pe + 8)[0]  # seconds since 1970, or a build hash
        opt_size, self.characteristics = struct.unpack_from("<HH", d, pe + 20)
        opt = pe + 24
        magic = struct.unpack_from("<H", d, opt)[0]
        if magic not in (0x10B, 0x20B):
            raise PEError(f"{self.name}: unknown optional-header type {magic:#x}")
        self.is64 = magic == 0x20B
        self.image_base = struct.unpack_from("<Q", d, opt + 24)[0] if self.is64 else \
            struct.unpack_from("<I", d, opt + 28)[0]
        self.subsystem = struct.unpack_from("<H", d, opt + 68)[0]
        dd = opt + (112 if self.is64 else 96)
        n_dirs = struct.unpack_from("<I", d, dd - 4)[0]
        self.dirs = [struct.unpack_from("<II", d, dd + 8 * i) for i in range(min(n_dirs, 16))]
        self.sections = []
        self.section_info = []  # (name bytes, raw offset, raw size, characteristics), for scan
        sh = opt + opt_size
        for i in range(nsect):
            vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", d, sh + i * 40 + 8)
            self.sections.append((va, max(vsize, rawsize), rawptr, rawsize))
            if i < MAX_SECTIONS:
                flags = struct.unpack_from("<I", d, sh + i * 40 + 36)[0]
                self.section_info.append((bytes(d[sh + i * 40:sh + i * 40 + 8]).rstrip(b"\0"), rawptr, rawsize,
                                          flags))

    @property
    def is_dll(self):
        return bool(self.characteristics & 0x2000)

    def directory(self, index):
        """(rva, size) of data directory `index`, or (0, 0) when the file has none."""
        return self.dirs[index] if index < len(self.dirs) else (0, 0)

    def is_dotnet(self):
        """True when the file has a .NET (CLR) header: its code is .NET, and native imports show only mscoree.dll."""
        return bool(self.directory(14)[0])

    def certificate_table(self):
        """(file offset, size) of the Authenticode certificate table, or None. Unlike the other directories, this one
        holds a file offset, not an address."""
        off, size = self.directory(4)
        if not off or not size or off >= len(self.data) or size > len(self.data) - off:
            return None
        return off, size

    def overlay_offset(self):
        """Where the data after the last section starts (installers and PyInstaller keep their payload there), or
        the file size when there is none."""
        end = 0
        for _va, _size, raw, rawsize in self.sections[:MAX_SECTIONS]:
            if rawsize:
                end = max(end, raw + rawsize)
        return min(end, len(self.data))

    def off(self, rva):
        """File offset of a relative virtual address, or None when no section holds it."""
        for va, size, raw, rawsize in self.sections:
            if va <= rva < va + size and rva - va < rawsize:
                return rva - va + raw
        return None

    def _cstr(self, offset, limit=512):
        end = self.data.find(b"\0", offset, offset + limit)
        if end < 0:
            raise PEError(f"{self.name}: unterminated name in the export table")
        return bytes(self.data[offset:end])

    def _refuse_many_sections(self):
        """Each address lookup walks every section, so a file with a huge section count stalls the export readers
        (a 65,535-section file took minutes). Refuse it the way imports() does."""
        if len(self.sections) > MAX_SECTIONS:
            raise PEError(f"{self.name}: the file has {len(self.sections)} sections, more than the {MAX_SECTIONS} "
                          f"this tool reads")

    def export_offset(self, wanted):
        """File offset of the export called `wanted` (bytes), or None."""
        self._refuse_many_sections()
        if len(self.dirs) < 1:
            return None
        exp_rva, _ = self.dirs[0]
        if not exp_rva:
            return None
        e = self.off(exp_rva)
        if e is None:
            return None
        d = self.data
        n_funcs, n_names = struct.unpack_from("<II", d, e + 20)
        funcs, names, ords = struct.unpack_from("<III", d, e + 28)
        names_off, ords_off, funcs_off = self.off(names), self.off(ords), self.off(funcs)
        if None in (names_off, ords_off, funcs_off):
            return None
        for i in range(min(n_names, 65536)):
            name_off = self.off(struct.unpack_from("<I", d, names_off + 4 * i)[0])
            if name_off is not None and self._cstr(name_off) == wanted:
                ordinal = struct.unpack_from("<H", d, ords_off + 2 * i)[0]
                if ordinal >= n_funcs:
                    return None
                return self.off(struct.unpack_from("<I", d, funcs_off + 4 * ordinal)[0])
        return None

    def export_names(self):
        """The set of names in the export table (bytes); empty when there is none. Damaged entries are skipped."""
        self._refuse_many_sections()
        if len(self.dirs) < 1 or not self.dirs[0][0]:
            return set()
        e = self.off(self.dirs[0][0])
        if e is None:
            return set()
        d, out = self.data, set()
        try:
            n_names = struct.unpack_from("<I", d, e + 24)[0]
            names_off = self.off(struct.unpack_from("<I", d, e + 32)[0])
            if names_off is None:
                return out
            for i in range(min(n_names, 65536)):
                name_off = self.off(struct.unpack_from("<I", d, names_off + 4 * i)[0])
                if name_off is not None:
                    try:
                        out.add(self._cstr(name_off))
                    except PEError:
                        pass
        except (struct.error, IndexError, ValueError):
            pass
        return out

    def _import_name(self, rva):
        """The NUL-ended name at rva (bytes, 1 to MAX_IMPORT_NAME long), or None when it is outside the file,
        empty or too long."""
        o = self.off(rva) if rva >= 0 else None
        if o is None:
            return None
        end = self.data.find(b"\0", o, o + MAX_IMPORT_NAME + 1)
        if end <= o:
            return None
        return bytes(self.data[o:end])

    def _thunks(self, rva, base=0):
        """([function names, or '#n' for imports by ordinal], entries skipped) for one DLL's name table at rva.
        base is subtracted from the name addresses (the old delay-load form stores addresses, not RVAs). Each entry
        read uses one of self._left, the file's MAX_THUNKS (several DLLs can share one table); when none is left,
        reading stops and self._stopped is set."""
        size = 8 if self.is64 else 4
        fmt, by_ordinal = ("<Q", 1 << 63) if self.is64 else ("<I", 1 << 31)
        names, skipped, i = [], 0, 0
        while True:
            if self._left <= 0:
                self._stopped = True
                return names, skipped
            o = self.off(rva + i * size)
            self._left, i = self._left - 1, i + 1
            if o is None or o + size > len(self.data):
                return names, skipped + 1  # the table runs out of the file before its end mark
            t = struct.unpack_from(fmt, self.data, o)[0]
            if not t:
                return names, skipped
            if t & by_ordinal:
                names.append(f"#{t & 0xFFFF}")
                continue
            name = self._import_name((t & 0x7FFFFFFF) - base + 2)  # 2: the hint before the name
            if name is None:
                skipped += 1
            else:
                names.append(name.decode("latin-1"))

    def imports(self):
        """([(DLL name lowercased, [function names or '#n' ordinals], delay-loaded)], entries skipped, stopped) from
        the import directory and the delay-load directory. A damaged entry is skipped and counted, never fatal.
        stopped is None, or why reading stopped before the end (said in the report, so a file can't hide imports
        behind a limit). Limits: MAX_IMPORT_DLLS descriptors per directory, MAX_THUNKS function entries per file,
        names up to MAX_IMPORT_NAME bytes; a file with more than MAX_SECTIONS sections isn't read at all."""
        out, skipped, d = [], 0, self.data
        if len(self.sections) > MAX_SECTIONS:
            return out, 0, (f"the file has {len(self.sections)} sections, more than the {MAX_SECTIONS} this tool "
                            f"reads, so no imports were read")
        self._left, self._stopped, dll_limit = MAX_THUNKS, False, False
        for index, delayed in ((1, False), (13, True)):
            if len(self.dirs) <= index or not self.dirs[index][0]:
                continue
            if self._left <= 0:
                self._stopped = True
                break
            rva, step = self.dirs[index][0], (32 if delayed else 20)
            try:
                for i in range(MAX_IMPORT_DLLS + 1):
                    o = self.off(rva + i * step)
                    if o is None or o + step > len(d):
                        skipped += 1
                        break
                    if delayed:
                        attrs, name_rva, _handle, _iat, int_rva = struct.unpack_from("<5I", d, o)
                        if not any(struct.unpack_from("<8I", d, o)):
                            break
                        base = 0 if attrs & 1 else self.image_base  # bit 0 clear: the old form with addresses
                        table = int_rva  # the delay IAT holds stub code addresses, not names
                    else:
                        oft, _stamp, _chain, name_rva, ft = struct.unpack_from("<5I", d, o)
                        if not (oft or name_rva or ft):
                            break
                        base, table = 0, oft or ft
                    if i == MAX_IMPORT_DLLS:  # one more DLL after the limit: say so, don't call it damage
                        dll_limit = True
                        break
                    name = self._import_name(name_rva - base)
                    if name is None or not table:
                        skipped += 1
                        continue
                    funcs, bad = self._thunks(table - base, base)
                    skipped += bad
                    out.append((name.decode("latin-1").lower(), funcs, delayed))
                    if self._stopped:
                        break  # the file's entry limit is used up: the rest isn't read
            except (struct.error, IndexError, ValueError):
                skipped += 1
            if self._stopped:
                break
        why = ([f"reading stopped at the limit of {MAX_IMPORT_DLLS:,} imported DLLs in one table; the rest isn't "
                f"read"] if dll_limit else []) + ([f"reading stopped at the limit of {MAX_THUNKS:,} function entries; "
                                                   f"the rest isn't read"] if self._stopped else [])
        return out, skipped, "; ".join(why) or None

    def export_dll_name(self):
        """The DLL's own name in its export table, or None when there is none or it is damaged."""
        rva, _size = self.directory(0)
        e = self.off(rva) if rva and len(self.sections) <= MAX_SECTIONS else None
        if e is None or e + 16 > len(self.data):
            return None
        at = self.off(struct.unpack_from("<I", self.data, e + 12)[0])
        return None if at is None else bytes(self.data[at:at + 260]).split(b"\0")[0].decode("latin-1")

    def _debug_entries(self):
        """[(type, size, file offset)] from the debug directory, up to a damaged entry. A file with more than
        MAX_SECTIONS sections isn't looked up."""
        rva, size = self.directory(6)
        start = self.off(rva) if rva and len(self.sections) <= MAX_SECTIONS else None
        out = []
        try:
            for i in range(min(size // 28, 16) if start is not None else 0):  # IMAGE_DEBUG_DIRECTORY entries
                kind, length, _va, raw = struct.unpack_from("<4I", self.data, start + i * 28 + 12)
                out.append((kind, length, raw))
        except struct.error:
            pass
        return out

    def pdb_name(self):
        """The file name (no folders) of the PDB the file's debug directory records, or None. A damaged or missing
        record is None: the name is only a hint."""
        for kind, length, raw in self._debug_entries():
            if kind == 2 and self.data[raw:raw + 4] == b"RSDS":  # CodeView, PDB 7.0
                path = bytes(self.data[raw + 24:raw + min(length, 1024)]).split(b"\0")[0]  # after GUID and age
                return re.split(r"[\\/]", path.decode("utf-8", "replace"))[-1] or None
        return None

    def link_date(self):
        """The link time in seconds since 1970, or None when the file holds none: 0, or a build hash (a debug entry
        of type 16 marks a reproducible build)."""
        return None if any(kind == 16 for kind, _n, _raw in self._debug_entries()) else self.link_time or None

    def file_version(self):
        """(major, minor, build, revision) from the version resource, or None. Looks for the VS_FIXEDFILEINFO
        signature inside the resource section only."""
        if len(self.dirs) < 3 or not self.dirs[2][0]:
            return None
        rva, size = self.dirs[2]
        start = self.off(rva)
        if start is None:
            return None
        end = min(start + size, len(self.data))
        i = self.data.find(b"\xBD\x04\xEF\xFE", start, end)
        if i < 0 or i + 20 > len(self.data):
            return None
        ms, ls = struct.unpack_from("<II", self.data, i + 8)
        return (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)

    def string_tables(self):
        """[(start, end, [strings as UTF-16 bytes])] for each block of the string tables (resource type 6), by file
        offset. A block is 16 strings, each a 2-byte length and the text, with no end mark. One that isn't exactly
        that (damaged, or something else) is left out, and so is one that overlaps an earlier block."""
        base = self.off(self.directory(2)[0]) if self.directory(2)[0] and len(self.sections) <= MAX_SECTIONS else None
        if base is None:
            return []
        d, level, left = self.data, [base], MAX_RESOURCES
        for depth in range(3):  # the types, the blocks of type 6, the languages of each block
            found = []
            for at in level:
                try:
                    n = min(sum(struct.unpack_from("<HH", d, at + 12)), left)
                    left -= n
                    for i in range(n):
                        number, to = struct.unpack_from("<II", d, at + 16 + 8 * i)
                        if (depth or number == 6) and bool(to >> 31) == (depth < 2):  # the top bit: a directory
                            found.append(base + (to & 0x7FFFFFFF))
                except struct.error:
                    pass
            level = found
        blocks = []
        for at in level:
            try:
                rva, size = struct.unpack_from("<II", d, at)
            except struct.error:
                continue
            start = self.off(rva)
            if start is not None:
                blocks.append((start, min(start + size, len(d))))
        out, done = [], 0
        for start, end in sorted(set(blocks)):
            if start < done:
                continue
            at, strings = start, []
            while len(strings) < 16 and at + 2 <= end:
                after = at + 2 + 2 * struct.unpack_from("<H", d, at)[0]
                if after > end:
                    break
                strings.append(bytes(d[at + 2:after]))
                at = after
            if len(strings) == 16 and not any(d[at:end]):  # only zeros may follow
                out.append((start, at, strings))
            done = end
        return out


# ---- the SFSE plugin version block (sfse PluginAPI.h, struct SFSEPluginVersionData) ----------------------------
ADDR_SIG = 1        # kAddressIndependence_Signatures
ADDR_LIB = 2        # kAddressIndependence_AddressLibrary (the old format)
ADDR_LIB2 = 4       # kAddressIndependence_AddressLibraryV2 (Starfield 1.15.216 and later)
STRUCT_NONE = 1     # kStructureIndependence_NoStructs
STRUCT_1_14_70 = 8  # kStructureIndependence_1_14_70_Layout
BLOCK_SIZE = 604    # up to and including reservedBreaking


def pack_version(major, minor, build):
    """SFSE's MAKE_EXE_VERSION: the form game versions take inside the version block."""
    return (major & 0xFF) << 24 | (minor & 0xFF) << 16 | (build & 0xFFF) << 4


def version_text(v):
    return "" if not v else f"{v >> 24 & 0xFF}.{v >> 16 & 0xFF}.{v >> 4 & 0xFFF}"


def plugin_version_text(v):
    """Authors pick the plugin version number. Many pack it like a game version (0x15070000 is 21.7.0); small
    numbers are shown as they are."""
    return version_text(v) if v > 0xFFFFFF else str(v)


def sfse_block(data, name="file"):
    """The decoded SFSEPlugin_Version block as a dict, or None when the file isn't an SFSE plugin.
    Raises PEError when the file isn't a readable program file at all."""
    pe = PE(data, name)
    try:
        o = pe.export_offset(b"SFSEPlugin_Version")
    except (struct.error, IndexError, ValueError) as e:
        raise PEError(f"{name}: damaged export table ({e})")
    if o is None:
        return None
    if o + BLOCK_SIZE > len(data):
        raise PEError(f"{name}: the SFSEPlugin_Version block runs past the end of the file (damaged)")
    dv, pv = struct.unpack_from("<II", data, o)
    text = lambda a, b: bytes(data[o + a:o + b]).split(b"\0")[0].decode("latin-1")  # noqa: E731
    addr, struct_ind = struct.unpack_from("<II", data, o + 520)
    compat = [v for v in struct.unpack_from("<16I", data, o + 528) if v]
    se_req = struct.unpack_from("<I", data, o + 592)[0]
    reserved_breaking = struct.unpack_from("<I", data, o + 600)[0]
    return {"data_version": dv, "plugin_version": pv, "name": text(8, 264), "author": text(264, 520),
            "address": addr, "structure": struct_ind, "compatible": compat, "sfse_required": se_req,
            "reserved_breaking": reserved_breaking}


def mentions_address_library(data):
    """True when the file holds the text 'versionlib' (the Address Library file name), plain or UTF-16."""
    return data.find(b"versionlib") >= 0 or data.find("versionlib".encode("utf-16-le")) >= 0
