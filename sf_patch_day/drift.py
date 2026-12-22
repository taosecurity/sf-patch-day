# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Richard Bejtlich
"""drift: did a game or Creation update change what a mod relies on?

A mods file (JSON) lists, per master plugin (Starfield.esm, a DLC, a Creation or another mod), the records a mod
relies on by Editor ID, the quest stages its scripts set, the master's script functions it calls by name, and the
master's scripts it replaces with its own copy.
`snapshot` writes a baseline of those facts; `check` compares the installed masters with the baseline.

The baseline holds: the tool's and sf-pex-tools' versions and the date; per master its file name, size,
modification time, hash, highest own FormID and probe FormID; per record its Editor ID, type, FormID, hash, and
stage numbers or condition count and hash; per function its script path, name and argument count; per replaced
script its path, archive name and two hashes; and why a script check was skipped (that message can name the
sf-pex-tools folder). It never holds record contents or script code.
"""
import datetime
import hashlib
import json
import os
import struct

from . import VERSION, log
from .plugin import Plugin, PluginError, PluginReadError, check_copies, clear_cache, find_plugin, subrecords


class DriftError(Exception):
    """A file can't be read or the mods file is wrong (exit 3). The message names the file and the fix; `more`
    holds extra detail lines (the mods file's problems), which fail() prints one escaped line each."""

    def __init__(self, msg, more=()):
        super().__init__(msg)
        self.more = list(more)


# ---- the mods file ---------------------------------------------------------------------------------------------
def load_mods(path):
    repeated = []

    def pairs(items):
        d = dict(items)
        if len(d) < len(items):
            names = [k for k, _v in items]
            repeated.extend((d, k) for k in d if names.count(k) > 1)
        return d
    try:
        with open(path, encoding="utf-8") as f:
            mods = json.load(f, object_pairs_hook=pairs)
    except OSError as e:
        raise DriftError(f"can't read the mods file {path}: {e.strerror}. Fix: check the path.")
    except json.JSONDecodeError as e:
        raise DriftError(f"{path} isn't valid JSON (line {e.lineno}, column {e.colno}: {e.msg}). Fix: correct it; "
                         f"see examples/mods.example.json.")
    except (UnicodeDecodeError, RecursionError, ValueError) as e:  # not UTF-8 (a UTF-16 save from Notepad), too deep, a huge number
        raise DriftError(f"{path} can't be read as a mods file ({type(e).__name__}). Fix: save it as UTF-8 JSON like "
                         f"examples/mods.example.json.")
    problems = []
    for where, key in repeated:  # the hook runs from the inside out, so the master is known only now
        master = _master_of(mods, where)
        problems.append((f'"{master}": ' if master is not None else "") +
                        f'the key "{key}" is written twice in the same place, and only the last one would count: put '
                        f'what both hold under one')
    problems += validate_mods(mods)
    if problems:
        raise DriftError(f"{path} doesn't follow the mods file format:",
                         [f"  {p}" for p in problems] + ["Fix: see the README section 'The mods file' and examples/mods.example.json."])
    for spec in mods["masters"].values():
        for r in spec.get("records", []):
            if "type" in r:
                r["type"] = r["type"].upper()  # record types are upper case in the file (QUST, not qust)
    return mods


def _master_of(mods, target):
    """The name of the master whose entry holds the object target, or None."""
    masters = mods.get("masters") if isinstance(mods, dict) else None
    for name, spec in masters.items() if isinstance(masters, dict) else ():
        todo = [spec]  # not recursive: the file may be nested deeply
        while todo:
            v = todo.pop()
            if v is target:
                return name
            todo.extend(v.values() if isinstance(v, dict) else v if isinstance(v, list) else ())
    return None


# The keys in examples/mods.schema.json (a test keeps the two the same).
TOP_KEYS = ("mod", "about", "masters")
MASTER_KEYS = ("used_by", "ba2", "records", "functions", "replaces")
RECORD_KEYS = ("edid", "type", "copied", "stages", "why", "used_by")


def unknown_keys(mods):
    """A line for each key at the top level, or in a master or record entry, that sf-patch-day doesn't know: likely a
    misspelled or misplaced one, whose names nothing would watch. For a mods file that validate_mods accepts."""
    def line(where, key, known):
        return (f"mods file: {where} has the key \"{key}\", which sf-patch-day doesn't know, so nothing under it is "
                f"checked. Known keys: {', '.join(known)}")
    out = [line("the top level", k, TOP_KEYS) for k in mods if k not in TOP_KEYS + ("$schema",)]  # an editor's own key
    for name, spec in mods["masters"].items():
        out += [line(f'"{name}"', k, MASTER_KEYS) for k in spec if k not in MASTER_KEYS]
        for i, r in enumerate(spec.get("records", [])):
            out += [line(f'"{name}".records[{i}] ({r["edid"]})', k, RECORD_KEYS) for k in r if k not in RECORD_KEYS]
    return out


def validate_mods(mods):
    p = []
    if isinstance(mods, dict) and mods.get("masters") == {}:  # e.g. from drift init on a plugin with no overrides
        return ['"masters" is empty, so there is nothing to watch: add at least one master with the records, quest '
                'stages, script functions or replaced scripts your mod relies on']
    if not isinstance(mods, dict) or not isinstance(mods.get("masters"), dict) or not mods["masters"]:
        return ['the top level needs "masters": {"<plugin file>": {...}, ...} with at least one plugin']

    def twice(names):
        seen, dup = set(), []
        for n in names:
            k = n.replace("\\", "/").lower()
            (dup.append(n) if k in seen else seen.add(k))
        return dup
    for n in twice(mods["masters"]):
        p.append(f'"{n}" is listed twice (names ignore case): list each master once')
    for name, spec in mods["masters"].items():
        if not isinstance(spec, dict):
            continue
        recs = spec.get("records", [])
        if isinstance(recs, list):
            for n in twice([r["edid"] for r in recs if isinstance(r, dict) and isinstance(r.get("edid"), str)]):
                p.append(f'"{name}": record "{n}" is listed twice (Editor IDs ignore case)')
        if isinstance(spec.get("functions"), dict):
            for n in twice(list(spec["functions"])):
                p.append(f'"{name}": script "{n}" is listed twice (paths ignore case and slash direction)')
        if isinstance(spec.get("replaces"), list):
            for n in twice([s for s in spec["replaces"] if isinstance(s, str)]):
                p.append(f'"{name}".replaces: script "{n}" is listed twice (paths ignore case and slash direction)')
    for name, spec in mods["masters"].items():
        if not isinstance(spec, dict):
            p.append(f'"{name}": must be an object')
            continue
        if os.path.basename(name) != name or not name.lower().endswith((".esm", ".esp", ".esl")):
            p.append(f'"{name}": must be a plugin file name (.esm, .esp or .esl) with no folder')
        recs = spec.get("records", [])
        if not isinstance(recs, list):
            p.append(f'"{name}".records must be a list')
            recs = []
        for i, r in enumerate(recs):
            if not isinstance(r, dict) or not isinstance(r.get("edid"), str) or not r["edid"]:
                p.append(f'"{name}".records[{i}] needs "edid": "<Editor ID>"')
                continue
            st = r.get("stages", [])
            if not isinstance(st, list) or not all(isinstance(s, int) and 0 <= s <= 65535 for s in st):
                p.append(f'"{name}".records[{i}] ({r["edid"]}): "stages" must be a list of stage numbers')
            if "type" in r and not (isinstance(r["type"], str) and len(r["type"]) == 4):
                p.append(f'"{name}".records[{i}] ({r["edid"]}): "type" must be a 4-letter record type such as QUST')
            if "used_by" in r and not isinstance(r["used_by"], str):
                p.append(f'"{name}".records[{i}] ({r["edid"]}): "used_by" must be text')
        ub = spec.get("used_by", [])
        if not isinstance(ub, list) or not all(isinstance(u, str) for u in ub):
            p.append(f'"{name}".used_by must be a list of names, such as ["MyMod.esm"]')
        funcs = spec.get("functions", {})
        if funcs:
            if not isinstance(spec.get("ba2"), str):
                p.append(f'"{name}": "functions" needs "ba2": "<archive file name>" (the archive holding the scripts)')
            elif os.path.basename(spec["ba2"]) != spec["ba2"]:
                p.append(f'"{name}".ba2 must be a file name with no folder')
            if not isinstance(funcs, dict) or not all(
                    isinstance(k, str) and isinstance(v, list) and all(isinstance(n, str) for n in v)
                    for k, v in funcs.items()):
                p.append(f'"{name}".functions must map "scripts/<path>.pex" to a list of function names')
        rep = spec.get("replaces", [])
        if not isinstance(rep, list) or not all(isinstance(s, str) for s in rep):
            p.append(f'"{name}".replaces must be a list of script paths, such as ["scripts/<path>.pex"]')
    return p


# ---- reading the facts ----------------------------------------------------------------------------------------
def file_sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 22), b""):
            h.update(chunk)
    return h.hexdigest()


def record_facts(sig, fid, body, plugin):
    subs = subrecords(body)
    facts = {"type": sig, "formid": plugin.low(fid), "sha256": hashlib.sha256(body).hexdigest()}
    ctda = [d for s, d in subs if s == "CTDA"]
    if sig in ("CNDF", "SMQN"):
        facts["conditions"] = len(ctda)
        facts["conditions_sha256"] = hashlib.sha256(b"".join(ctda)).hexdigest()
    if sig == "QUST":
        facts["stages"] = sorted({struct.unpack_from("<H", d, 0)[0] for s, d in subs if s == "INDX" and len(d) >= 2})
    return facts


def pex_functions(listing):
    """{name: param count} for the functions of the empty state, from an sf-pex-tools listing."""
    funcs, state, current = {}, None, None
    for line in listing:
        if line.startswith("  state "):
            state, current = line.strip()[6:], None
        elif state == "''" and line.startswith("    function "):
            current = line.strip()[9:]
            funcs[current] = 0
        elif current and line.startswith("      param "):
            funcs[current] += 1
        elif not line.startswith("      "):
            current = None
    return funcs


def script_functions(tools, ba2_path, scripts):
    """{script: {function: param count} or None when the script isn't in the archive}."""
    ba2, pex = tools.ba2, tools.pex
    out = {}
    try:
        with ba2.Archive(ba2_path) as a:
            index = {e["key"]: e for e in a.entries}
            for script in scripts:
                key = ba2.name_key(script)
                e = index.get(key)
                if e is None:
                    out[script] = None
                    log.info("drift", f"{ba2_path}: {script} not in the archive")
                    continue
                if key in a.duplicates:
                    raise DriftError(f"{ba2_path}: {script} is stored more than once; can't tell which one the game uses")
                a.check_can_unpack([e])
                out[script] = pex_functions(pex.listing(a.read(e), script, ignore_debug=True))
                log.info("drift", f"{ba2_path}: {script}: {len(out[script])} function(s) in the empty state")
    except (ba2.BA2Error, pex.PexError, OSError) as e:
        raise DriftError(f"{ba2_path}: {e}")
    return out


def replaced_copies(tools, master, dirs, wanted):
    """{script: {"archive", "sha256", "code_sha256"} or None when no archive holds it}: the master's own copy
    of each script a mod replaces, from the last of its archives that holds one, as in scripts.analyze. Only the
    master's archives are read, never a loose file, which may be the mod's. code_sha256 is the hash of sf-pex-tools'
    listing, in lower case: the file itself also holds the compile time and a name table in a new order each time, so it
    differs after every recompile, and the compiler can change the case of names and text."""
    from .scripts import own_archives
    ba2, pex = tools.ba2, tools.pex
    out = dict.fromkeys(wanted)
    base, unreadable = os.path.splitext(master)[0], []
    paths = own_archives(base, dirs, unreadable)
    if unreadable:  # its scripts would look removed
        raise DriftError(f"can't read an archive of {master}: {'; '.join(unreadable)}. Fix: close the game and the "
                         f"Creation Kit, and check the file; if it's damaged, verify the game files in Steam or "
                         f"reinstall the mod it comes from.")
    if not paths:
        raise DriftError(f"no archive of {master} ({base} - <name>.ba2) was found in: {'; '.join(dirs)}, so the "
                         f"scripts under its \"replaces\" can't be checked. Fix: give the folder that holds it with "
                         f"--data or --plugin-dir, or take \"replaces\" out of the mods file if {master} has no "
                         f"archive.")
    for path in paths:
        try:
            with ba2.Archive(path) as a:
                index = {e["key"]: e for e in a.entries}
                for script in wanted:
                    key = ba2.name_key(script)
                    e = index.get(key)
                    if e is None:
                        continue
                    if key in a.duplicates:
                        raise DriftError(f"{path}: {script} is stored more than once; can't tell which one the game "
                                         f"uses")
                    a.check_can_unpack([e])
                    data = a.read(e)
                    try:
                        code = "\n".join(pex.listing(data, script, ignore_debug=True))
                    except pex.PexError as err:
                        raise DriftError(f"{path}: sf-pex-tools can't read a script your mod replaces: {err}. Fix: take "
                                         f"{script} out of \"replaces\" in the mods file and compare it by hand, or "
                                         f"use a newer sf-pex-tools that reads it.")
                    out[script] = {
                        "archive": os.path.basename(path),
                        "sha256": hashlib.sha256(data).hexdigest(),
                        "code_sha256": hashlib.sha256(code.lower().encode("utf-8", "surrogateescape")).hexdigest()}
                    log.info("drift", f"{path}: {script}: {len(data)} bytes, replaced by the mod")
        except (ba2.BA2Error, OSError) as e:
            raise DriftError(f"{path}: {e}")
    return out


def find_file(name, dirs, what):
    p = find_plugin(name, dirs)
    if not p:
        raise DriftError(f"{what} {name} wasn't found in: {'; '.join(dirs)}. Fix: give the game's Data folder with "
                         f"--data, or the mod manager folder that holds it with --plugin-dir.")
    return p


def take(mods, dirs, tools=None, tools_msg=""):
    """The baseline dict for the masters in the mods file, read from the first of `dirs` that holds each."""
    clear_cache()  # a fresh look at the folders, also for callers that don't go through the command line
    snap = {"tool": f"sf-patch-day {VERSION}", "taken": datetime.date.today().isoformat(), "masters": {}}
    if tools is not None:
        snap["pex_tools"] = tools.pex.VERSION  # versions can list the same code differently: see other_listing
    for name, spec in mods["masters"].items():
        path = find_file(name, dirs, "Master")
        recs = spec.get("records", [])
        types = {r["type"] for r in recs if r.get("type")}
        only = types if recs and all(r.get("type") for r in recs) else None
        try:
            with Plugin(path, dirs) as plugin:
                st = os.stat(path)
                max_own, probe, found = plugin.scan([r["edid"] for r in recs], only)
                entry = {
                    "size": st.st_size,
                    "modified": datetime.datetime.fromtimestamp(st.st_mtime).isoformat(timespec="minutes"),
                    "sha256": file_sha256(path),
                    "max_own_id": f"{max_own & plugin.mask:06X}",
                    "probe_id": f"{probe & plugin.mask:06X}",
                    "records": {},
                }
                for r in recs:
                    hit = found.get(r["edid"].lower())
                    try:
                        entry["records"][r["edid"]] = record_facts(*hit, plugin) if hit else None
                    except PluginError as e:
                        raise PluginError(f"{path}: {r['edid']}: {e}")
        except PluginReadError as e:
            raise DriftError(f"{e}. Fix: close the game and the Creation Kit, and check you can read the file.")
        except PluginError as e:
            raise DriftError(f"{e}. Fix: the file is damaged; verify the game files in Steam or reinstall the mod "
                             f"it comes from.")
        except OSError as e:
            raise DriftError(f"{path}: {e.strerror or e}. Fix: close the game and the Creation Kit, and check you can "
                             f"read the file.")
        log.info("drift", f"{name}: {path}, {len(found)} of {len(recs)} records found")
        if spec.get("functions"):
            if tools is None:
                entry["functions"] = None
                entry["functions_skipped"] = tools_msg or "sf-pex-tools not found"
            else:
                ba2_path = find_file(spec["ba2"], dirs, "Archive")
                got = script_functions(tools, ba2_path, list(spec["functions"]))
                entry["functions"] = {}
                for s, names in spec["functions"].items():
                    if got[s] is None:
                        entry["functions"][s] = None
                        continue
                    # Papyrus names ignore case: match the mods file's spelling to the script's either way.
                    low = {k.lower(): v for k, v in got[s].items()}
                    # None for a name the script doesn't have, so check knows the snapshot looked for it.
                    entry["functions"][s] = {n: low.get(n.lower()) for n in names}
        if spec.get("replaces"):
            if tools is None:
                entry["replaces"] = None
                entry["replaces_skipped"] = tools_msg or "sf-pex-tools not found"
            else:
                entry["replaces"] = replaced_copies(tools, name, dirs, spec["replaces"])
        snap["masters"][name] = entry
    return snap


# ---- comparing ---------------------------------------------------------------------------------------------------
ACTION, NOTE, SKIP, WARN, OK = "ACTION", "NOTE", "SKIP", "WARN", "OK"
RESNAPSHOT = "after you next rebuild your mod, take a new baseline with snapshot --force"


def _key(name):
    """How the game matches names: case ignored, either slash."""
    return name.replace("\\", "/").lower()


def _by_key(d):
    return {_key(k): v for k, v in (d or {}).items()}


def not_found(spec, entry):
    """Stages and functions in the mods file that the snapshot didn't find: likely typos, worth fixing before an
    update. (Records and scripts not found are already on the snapshot's summary line.)"""
    out = []
    for r in spec.get("records", []):
        facts = entry["records"].get(r["edid"])
        if facts is None:
            continue
        for s in r.get("stages", []):
            if s not in facts.get("stages", []):
                out.append(f"{r['edid']} stage {s}" + ("" if facts["type"] == "QUST" else " (only quests have stages)"))
    for script, names in (spec.get("functions") or {}).items():
        got = (entry.get("functions") or {}).get(script)
        if entry.get("functions") is None:
            break  # skipped: said already
        if got is None:
            continue
        out += [f"{script} function {n}()" for n in names if got.get(n) is None]
    return out


def check_baseline(base, path):
    """Refuses a baseline whose master entries lack what compare reads (a hand-damaged file)."""
    for name, e in base["masters"].items():
        if not isinstance(e, dict) or any(k not in e for k in ("sha256", "size", "modified", "max_own_id")):
            raise DriftError(f"the baseline {path} has a damaged entry for {name}. Fix: run drift snapshot again "
                             f"(only after checking your mod works with the masters as they are now).")


def other_listing(base, now):
    """What a CHANGED line for a replaced script adds when the baseline was taken with another sf-pex-tools version,
    or doesn't say which: that version may list the same code differently."""
    was, cur = base.get("pex_tools"), now.get("pex_tools")
    if was == cur:
        return ""
    if was is None:
        return (f". Or it was only compiled again: the baseline doesn't say which sf-pex-tools version took it (this "
                f"check used {cur}), and another version can list the same code differently. To tell, run this check "
                f"again with the version you used for the snapshot (--pex-tools <its folder>): if it still says "
                f"CHANGED then, the version isn't the reason")
    return (f". Or it was only compiled again: the snapshot was taken with sf-pex-tools {was} and this check used {cur}, "
            f"which can list the same code differently. To tell, run this check again with sf-pex-tools {was} "
            f"(--pex-tools <its folder>)")


def compare_replaced(name, spec, users, was_all, now_all, other=""):
    """compare()'s lines for the master scripts the mod replaces. Contents are compared, not archive names: a script
    that only moved to another archive of the same master is unchanged. So is one with the same file or the same code
    compiled again; the file counts too because a later sf-pex-tools may list code differently. A script the
    baseline doesn't hold is a SKIP: an update since the snapshot may have changed it, and a new baseline would
    hide that. other: what other_listing says, for a CHANGED line."""
    by_hand = ("An update since the snapshot may have changed the master's copy: compare it with yours by hand "
               "before you run snapshot --force")
    if was_all is None:
        return [(SKIP, f"  {name}: the scripts {users} replaces weren't compared: they aren't in the baseline (the "
                       f"snapshot is from before sf-patch-day 0.8.0, from before the mods file listed them, or ran "
                       f"without sf-pex-tools). {by_hand}")]
    lines, same = [], 0
    was_all = _by_key(was_all)
    for script in spec["replaces"]:
        cur, was = now_all[script], was_all.get(_key(script))
        if _key(script) not in was_all:
            lines.append((SKIP, f"  {script}: not compared: not in the baseline (added to the mods file after the "
                                f"snapshot). {by_hand}"))
        elif cur is None and was is None:
            lines.append((NOTE, f"  {script}: not in {name}'s archives now or in the baseline (check the path)"))
        elif cur is None:
            lines.append((ACTION, f"  {script}: GONE from {was['archive']}, and {users} replaces it: check that your "
                                  f"copy is still needed"))
        elif was is None:
            lines.append((ACTION, f"  {script}: NEW in {cur['archive']} (the baseline has no master's copy), and "
                                  f"{users} replaces it: compare the new source with your copy and rebuild"))
        elif cur["sha256"] != was["sha256"] and cur["code_sha256"] != was["code_sha256"]:
            lines.append((ACTION, f"  {script}: CHANGED in {cur['archive']}, and {users} replaces it: compare the new "
                                  f"source with your copy and rebuild{other}"))
        else:
            same += 1
    if same:
        lines.append((OK, f"  {name}: {same} script(s) {users} replaces: the master's copy is unchanged"))
    return lines


def compare_functions(spec, b, cur_funcs):
    """compare()'s lines for the master script functions the mod calls. b is the master's baseline entry ({} when it
    has none). A function the baseline doesn't hold is a SKIP, like a replaced script: an update since the snapshot
    may have changed or removed it, and a new baseline would hide that. A name that the snapshot looked for in vain,
    and that isn't there now, is a NOTE."""
    if cur_funcs is None:
        return []  # skipped (reported by compare) or none asked for
    lines, was_funcs = [], _by_key(b.get("functions"))
    missing = ("the snapshot ran without sf-pex-tools" if b.get("functions_skipped") else
               "added to the mods file after the snapshot, or not found then")
    for script, names in (spec.get("functions") or {}).items():
        was_script = was_funcs.get(_key(script))
        was = {k.lower(): v for k, v in (was_script or {}).items()}
        cur = cur_funcs.get(script)
        if cur is None:
            if was_script is not None:
                lines.append((ACTION, f"  {script}: script GONE from {spec['ba2']}"))
            elif _key(script) in was_funcs:
                lines.append((NOTE, f"  {script}: not in {spec['ba2']} now or in the baseline (check the path)"))
            else:
                lines.append((SKIP, f"  {script}: not in {spec['ba2']} now, and not in the baseline ({missing}). Check "
                                    f"the path; if it's right, an update since the snapshot removed the script"))
            continue
        new = []
        for fname in names:
            old = was.get(fname.lower())
            if cur.get(fname) is None:
                unlisted = "inherited functions and functions inside states aren't listed"
                if old is not None:
                    lines.append((ACTION, f"  {script}: function {fname}() is GONE (called by name)"))
                elif fname.lower() in was:
                    lines.append((NOTE, f"  {script}: function {fname}() not found now or in the baseline (check "
                                        f"the name; {unlisted})"))
                else:
                    lines.append((SKIP, f"  {script}: function {fname}() not found now, and not in the baseline "
                                        f"({missing}). Check the name ({unlisted}); if it's right, an update since "
                                        f"the snapshot removed the function"))
            elif old is None:
                new.append(f"{fname}()")
            elif cur[fname] != old:
                lines.append((ACTION, f"  {script}: {fname}() now takes {cur[fname]} arguments (was {old})"))
        if new:
            lines.append((SKIP, f"  {script}: {', '.join(new)} not compared: not in the baseline ({missing}). An update "
                                f"since the snapshot may have changed the arguments: compare each function with the "
                                f"calls in your scripts by hand before you run snapshot --force"))
    return lines


def new_records(name, edids, now_records):
    """compare()'s lines for the listed records the baseline doesn't hold: a SKIP, like such a function."""
    lines, missing = [], "added to the mods file after the snapshot, or not found then"
    here = [e for e in edids if now_records.get(e)]
    gone = [e for e in edids if not now_records.get(e)]
    if here:
        lines.append((SKIP, f"  {name}: {', '.join(here)} not compared: not in the baseline ({missing}). An update "
                            f"since the snapshot may have changed these records: compare each one with what your mod "
                            f"relies on by hand before you run snapshot --force"))
    if gone:
        lines.append((SKIP, f"  {name}: {', '.join(gone)} not found now, and not in the baseline ({missing}). Check "
                            f"each Editor ID and type; if they're right, an update since the snapshot removed the "
                            f"record"))
    return lines


def compare(base, now, mods):
    """[(level, text)]. ACTION = something the mod uses changed (rebuild); NOTE = changed, not used; SKIP = a check
    that couldn't run; OK = unchanged. Names are matched without regard to case, as the game does, so fixing a
    name's case in the mods file after the snapshot doesn't hide a check."""
    lines = []
    bm = _by_key(base.get("masters", {}))
    for name, spec in mods["masters"].items():
        users = ", ".join(spec.get("used_by", [])) or mods.get("mod") or "your mod"
        b, n = bm.get(_key(name)), now["masters"][name]
        if n.get("functions_skipped"):
            lines.append((SKIP, f"{name}: function checks skipped: {n['functions_skipped']}"))
        if b is None:
            lines.append((NOTE, f"{name}: not in the baseline (added to the mods file after the snapshot; {RESNAPSHOT})"))
            lines += new_records(name, [r["edid"] for r in spec.get("records", [])], n["records"])
            if spec.get("replaces"):
                lines += compare_replaced(name, spec, users, None, None)
            lines += compare_functions(spec, {}, n.get("functions"))
            continue
        base_records = _by_key(b.get("records"))
        if n.get("replaces_skipped"):
            lines.append((SKIP, f"{name}: replaced-script checks skipped: {n['replaces_skipped']}"))
        same = b["sha256"] == n["sha256"]
        if same:
            lines.append((OK, f"{name}: unchanged since {base.get('taken', '?')} ({users})"))
        else:
            lines.append((NOTE, f"{name}: UPDATED (was {b['size']:,} bytes, {b['modified']}; now {n['size']:,} "
                                f"bytes, {n['modified']}); highest own FormID {b['max_own_id']} -> {n['max_own_id']}"))
        new = []
        # Scripts live in the archive, which can change while the plugin doesn't: functions are always compared.
        for rule in ([] if same else spec.get("records", [])):
            edid = rule["edid"]
            was, cur = base_records.get(_key(edid)), n["records"].get(edid)
            who = rule.get("used_by", users)
            why = f": {rule['why']}" if rule.get("why") else ""
            if was is None:  # not held, or looked for in vain: nothing to compare it with (new_records words both)
                new.append(edid)
                continue
            if cur is None:
                lines.append((ACTION, f"  {edid}: GONE ({who}{why})"))
                continue
            if cur["formid"] != was["formid"] or cur["type"] != was["type"]:
                lines.append((ACTION, f"  {edid}: now {cur['type']} {cur['formid']} (was {was['type']} "
                                      f"{was['formid']}; {who})"))
            for stage in rule.get("stages", []):
                if stage in cur.get("stages", []):
                    continue
                if stage in was.get("stages", []):
                    lines.append((ACTION, f"  {edid}: stage {stage} is GONE ({who} sets it)"))
                else:
                    lines.append((NOTE, f"  {edid}: stage {stage} not found now or in the baseline (check the "
                                        f"number{'' if cur['type'] == 'QUST' else '; only quests have stages'})"))
            if cur["sha256"] == was["sha256"]:
                continue
            if rule.get("copied"):
                extra = ""
                if "conditions" in cur and "conditions" in was:
                    extra = f"; conditions {was['conditions']} -> {cur['conditions']}" + (
                        "" if cur["conditions_sha256"] != was["conditions_sha256"] else " (same conditions)")
                lines.append((ACTION, f"  {edid}: CHANGED, and {who} ships a copy of it: rebuild{extra}"))
            else:
                extra = ""
                if "stages" in cur and cur["stages"] != was.get("stages"):
                    added = sorted(set(cur["stages"]) - set(was.get("stages", [])))
                    removed = sorted(set(was.get("stages", [])) - set(cur["stages"]))
                    extra = f"; stages added {added or 'none'}, removed {removed or 'none'}"
                lines.append((NOTE, f"  {edid}: record changed ({who}: review){extra}"))
        lines += new_records(name, new, n["records"])
        if n.get("replaces") is not None:  # like functions: compared even when the plugin is the same
            lines += compare_replaced(name, spec, users, b.get("replaces"), n["replaces"], other_listing(base, now))
        lines += compare_functions(spec, b, n.get("functions"))
    return lines


def result(lines):
    """(exit code, RESULT line)."""
    levels = {lv for lv, _ in lines}
    if ACTION in levels:
        return 2, "RESULT: ACTION NEEDED: rebuild the mods named above (exit 2)"
    also = "; also see the WARN lines above" if WARN in levels else ""
    if SKIP in levels:
        return 1, f"RESULT: no rebuild found, but some checks were skipped (see SKIP above{also}; exit 1)"
    if NOTE in levels:
        return 1, ("RESULT: no rebuild needed, but see the NOTE lines above (a master changed in a way your mod "
                   f"doesn't use, or a name to check{also}; exit 1)")
    if WARN in levels:
        return 1, "RESULT: no change found, but see the WARN lines above (exit 1)"
    return 0, "RESULT: no change (exit 0)"


# ---- init: a starting mods file from a mod's own plugin ----------------------------------------------------------
def init(mod_path, dirs, tools=None, tools_msg=""):
    """(mods dict, notes, summary) listing every master record the mod overrides, as copied records, and, when
    sf-pex-tools is given (tools), the master script functions the mod's scripts call, the master quest stages
    they set and the master scripts the mod replaces. summary: counts for the report: "records" overridden,
    "functions" called, "quests" added for their stages, "staged" master quests whose stages the scripts set (added
    or overridden), "scripts" of the mod's own read (None without sf-pex-tools)."""
    clear_cache()
    check_copies(mod_path)  # before reading it: a second copy may explain a failure
    try:
        with Plugin(mod_path, dirs) as p:
            overrides = p.overrides()
            unknown = list(p.unknown)
            header_masters = list(p.masters)
    except (OSError, PluginError) as e:
        raise DriftError(f"{e}. Fix: check the path to your mod's plugin.")
    mod = os.path.basename(mod_path)
    masters, no_edid, no_master = {}, {}, 0
    for master, sig, fid, edid in overrides:
        if master is None:
            no_master += 1
            continue
        if not edid:
            no_edid[sig] = no_edid.get(sig, 0) + 1
            continue
        spec = masters.setdefault(master, {"used_by": [mod], "records": []})
        spec["records"].append({"edid": edid, "type": sig, "copied": True, "why": f"{mod} overrides this {sig}"})
    notes = []
    if unknown:
        notes.append(f"masters not found, so FE/FD record numbers may be misread: {', '.join(unknown)} "
                     f"(give --data or --plugin-dir)")
    if no_edid:
        notes.append("overridden records with no Editor ID can't be watched by name: " +
                     ", ".join(f"{n} {s}" for s, n in sorted(no_edid.items())))
    if no_master:
        notes.append(f"{no_master} record(s) point at a master the plugin doesn't list (damaged or unusual)")
    summary = {"records": sum(len(s["records"]) for s in masters.values()), "functions": 0, "quests": 0,
               "staged": 0, "scripts": None}
    if tools is None:
        notes.append(f"scripts not read: {tools_msg or 'sf-pex-tools not found'}. With sf-pex-tools, init also "
                     f"lists the master script functions your scripts call, the master quest stages they set and the "
                     f"master scripts your mod replaces")
        if not masters:
            notes.append("the plugin overrides no master records with Editor IDs; add records your scripts use by "
                         "hand")
        about = (f"Made by sf-patch-day {VERSION} drift init from {mod}, without sf-pex-tools. Add quest stages your "
                 f"scripts set, master script functions they call by name and master scripts your mod replaces; see "
                 f"the README.")
    else:
        _add_script_part(mod_path, dirs, tools, masters, notes, summary)
        masters = _in_load_order(masters, header_masters)
        if not masters and summary["scripts"] is None:
            notes.append("the plugin overrides no master records with Editor IDs; add records your scripts use by "
                         "hand")
        elif not masters:
            notes.append("found nothing to watch: the plugin overrides no master records with Editor IDs, and its "
                         "scripts call no master script functions, set no master quest stages and replace no master "
                         "scripts")
        about = (f"Made by sf-patch-day {VERSION} drift init from {mod}: the master records it overrides, the master "
                 f"script functions its scripts call, the master quest stages they set and the master scripts it "
                 f"replaces. Add anything else it relies on by hand; see the README.")
        if summary["scripts"] is None:  # the script part failed (its note says why)
            about = (f"Made by sf-patch-day {VERSION} drift init from {mod}; its scripts couldn't be read. Add quest "
                     f"stages your scripts set, master script functions they call by name and master scripts your "
                     f"mod replaces; see the README.")
    return {"mod": mod, "about": about, "masters": masters}, notes, summary


def _in_load_order(masters, header_masters):
    """The masters found from overrides first (as before), then the others in the plugin's master order."""
    order = {m.lower(): i for i, m in enumerate(header_masters)}
    old = [m for m, s in masters.items() if not s.get("_new")]
    new = sorted((m for m, s in masters.items() if s.get("_new")),
                 key=lambda m: (order.get(m.lower(), 1 << 20), m.lower()))
    out = {}
    for m in old + new:
        out[m] = masters[m]
        out[m].pop("_new", None)
    return out


def _add_script_part(mod_path, dirs, tools, masters, notes, summary):
    """Adds the script findings to `masters` (in place)."""
    from . import scripts
    mod = os.path.basename(mod_path)
    try:
        funcs, quests, snotes, stats = scripts.analyze(mod_path, dirs, tools)
        edids = scripts.quest_edids(quests, mod_path, dirs) if quests else {}
    except scripts.ScriptError as e:
        notes.append(f"scripts not read: {e}")
        return
    summary["scripts"] = stats["own"]
    notes += snotes

    def spec_for(master):
        if master not in masters:
            masters[master] = {"used_by": [mod], "records": [], "_new": True}
        return masters[master]

    no_edid = 0
    for (master, fid), q in sorted(quests.items(), key=lambda kv: (kv[0][0].lower(), str(edids.get(kv[0])), kv[0][1])):
        edid = edids.get((master, fid))
        if not edid:
            no_edid += 1
            log.info("drift", f"{master} quest {fid:08X} (in {mod}'s numbering): no Editor ID found")
            continue
        spec = spec_for(master)
        summary["staged"] += 1
        by = ", ".join(sorted(q["by"], key=str.lower))
        by = f"stages set by {'scripts' if len(q['by']) > 1 else 'script'} {by}"
        rec = next((r for r in spec["records"] if r["edid"].lower() == edid.lower()), None)
        if rec is None:
            rec = {"edid": edid, "type": "QUST"}
            spec["records"].append(rec)
            summary["quests"] += 1
            rec["why"] = by[0].upper() + by[1:]
        else:
            rec["why"] += f"; {by}"
        if q["stages"]:
            rec["stages"] = sorted(set(rec.get("stages", [])) | q["stages"])
        if q["unknown"]:
            rec["why"] += " (a stage number not known before the game runs isn't listed)"
    if no_edid:
        notes.append(f"{no_edid} master quest(s) the scripts set stages on have no Editor ID or weren't found in "
                     f"their master, so they can't be watched by name")
    for master in sorted(funcs, key=str.lower):
        spec = spec_for(master)
        spec["ba2"] = funcs[master]["ba2"]
        spec["functions"] = {s: sorted(f, key=str.lower)
                             for s, f in sorted(funcs[master]["scripts"].items(), key=lambda kv: kv[0].lower())}
        summary["functions"] += sum(len(v) for v in spec["functions"].values())
    for master, stored in sorted(stats["replaced"].items(), key=lambda kv: kv[0].lower()):
        spec_for(master)["replaces"] = sorted(stored, key=str.lower)
