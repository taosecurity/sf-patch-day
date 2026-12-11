# SPDX-License-Identifier: MIT
# SPDX-FileCopyrightText: 2026 Richard Bejtlich
"""sign: is a Windows program file signed (Authenticode), and by whom.

Two parts:
- signer(): the signer's name, read from the signature's certificates with a small DER reader. It works on any
  system and checks nothing: it only says who the signature claims to be from.
- verify(): on Windows only, asks Windows itself (WinVerifyTrust, through ctypes) whether the embedded signature is
  valid and trusted. Revocation checks are off and certificate downloads are limited to the local cache, so the
  check never goes online. A file inside a zip isn't verified (Windows needs a file on disk, and nothing is
  unpacked).

Catalog signatures (how Windows signs its own files, such as notepad.exe) are not read: such a file shows as having
no embedded signature.
"""
import os
import sys

from . import log

MAX_DER_DEPTH = 32
MAX_NAME = 200

# WinVerifyTrust results, in plain words.
RESULTS = {
    0: ("valid", "the signature is valid and Windows trusts the signer"),
    0x800B0100: ("unsigned", "no embedded signature"),
    0x80096010: ("modified", "the file was changed after it was signed"),
    0x800B0109: ("untrusted", "signed, but the signer's certificate chain ends in a root Windows doesn't trust "
                              "(often a self-made certificate)"),
    0x800B010A: ("untrusted", "signed, but the certificate chain can't be built from this PC's cache (offline "
                              "check)"),
    0x800B0101: ("expired", "signed, but a certificate has expired and the signature has no timestamp"),
    0x800B0111: ("distrusted", "signed with a certificate Windows explicitly distrusts"),
    0x800B0004: ("untrusted", "signed, but Windows doesn't trust the signer"),
    0x80092026: ("blocked", "this PC's security settings refused the check"),
    0x800B0003: ("unknown", "Windows doesn't know how to check this kind of file"),
    0x80096019: ("invalid", "the signature's certificate can't be used for code signing"),
    0x8009200D: ("invalid", "the signature can't be decoded"),
}


# ---- the signer's name (no checking) ---------------------------------------------------------------------------
class DERError(ValueError):
    pass


def _tlv(b, i, end):
    """(tag, content start, content end) of the DER element at b[i]; end is where the parent ends."""
    if i + 2 > end:
        raise DERError("cut short")
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        count = n & 0x7F
        if count == 0 or count > 4 or i + count > end:
            raise DERError("bad length")
        n = int.from_bytes(b[i:i + count], "big")
        i += count
    if i + n > end:
        raise DERError("runs past its parent")
    return tag, i, i + n


def _children(b, start, end):
    out, i = [], start
    while i < end:
        tag, cs, ce = _tlv(b, i, end)
        out.append((tag, cs, ce))
        i = ce
        if len(out) > 10000:
            raise DERError("too many parts")
    return out


OID_SIGNED_DATA = bytes.fromhex("2a864886f70d010702")
OID_CN, OID_O = bytes.fromhex("550403"), bytes.fromhex("55040a")
OID_O_TEXT = b"2.5.4.10"  # the organization name, for Windows


def _name(b, start, end):
    """{'CN': ..., 'O': ...} from an X.509 Name."""
    out = {}
    for _t, ss, se in _children(b, start, end):  # SET
        for _t2, as_, ae in _children(b, ss, se):  # SEQUENCE {OID, value}
            parts = _children(b, as_, ae)
            if len(parts) != 2 or parts[0][0] != 0x06:
                continue
            oid = bytes(b[parts[0][1]:parts[0][2]])
            key = "CN" if oid == OID_CN else "O" if oid == OID_O else None
            if key and key not in out:
                tag, vs, ve = parts[1]
                raw = bytes(b[vs:ve][:MAX_NAME * 4])
                text = raw.decode("utf-16-be", "replace") if tag == 0x1E else raw.decode("utf-8", "replace")
                out[key] = text[:MAX_NAME]
    return out


def signer(blob):
    """{'subject': name, 'organization': name, 'issuer': name} of the first signer in a WIN_CERTIFICATE blob (the
    certificate table's bytes), {'ambiguous': True} when more than one different certificate fits the signer, or
    None when it can't be read. Names are what the certificate says; nothing is checked."""
    try:
        if len(blob) < 8:
            return None
        length = int.from_bytes(blob[0:4], "little")
        ctype = int.from_bytes(blob[6:8], "little")
        if ctype != 2 or length < 8:  # 2: WIN_CERT_TYPE_PKCS_SIGNED_DATA
            return None
        b = bytes(blob[8:min(length, len(blob))])
        _t, cs, ce = _tlv(b, 0, len(b))  # ContentInfo
        parts = _children(b, cs, ce)
        if len(parts) < 2 or bytes(b[parts[0][1]:parts[0][2]]) != OID_SIGNED_DATA:
            return None
        _t, sds, sde = _tlv(b, parts[1][1], parts[1][2])  # [0] EXPLICIT SignedData
        sd = _children(b, sds, sde)
        certs = [c for c in sd if c[0] == 0xA0]
        signer_infos = [c for c in sd if c[0] == 0x31]
        if not certs or not signer_infos:
            return None
        infos = _children(b, signer_infos[-1][1], signer_infos[-1][2])
        if not infos:
            return None
        si = _children(b, infos[0][1], infos[0][2])
        if len(si) < 2 or si[1][0] != 0x30:
            return None
        ias = _children(b, si[1][1], si[1][2])  # IssuerAndSerialNumber
        if len(ias) != 2:
            return None
        want_issuer, want_serial = bytes(b[ias[0][1]:ias[0][2]]), bytes(b[ias[1][1]:ias[1][2]])
        # The certificate set isn't covered by the signature, so anyone can add certificates to it. Windows picks
        # the signer's certificate by issuer AND serial number; do the same, and name no one when more than one
        # certificate fits (an added look-alike).
        found, copies = [], set()
        for _t, cs2, ce2 in _children(b, certs[0][1], certs[0][2]):
            if bytes(b[cs2:ce2]) in copies:  # the same certificate listed twice is one certificate
                continue
            copies.add(bytes(b[cs2:ce2]))
            tbs_t, tbs_s, tbs_e = _children(b, cs2, ce2)[0]
            tbs = _children(b, tbs_s, tbs_e)
            k = 1 if tbs and tbs[0][0] == 0xA0 else 0  # optional [0] version
            if len(tbs) < k + 6:
                continue
            if bytes(b[tbs[k][1]:tbs[k][2]]) == want_serial and bytes(b[tbs[k + 2][1]:tbs[k + 2][2]]) == want_issuer:
                found.append((_name(b, tbs[k + 2][1], tbs[k + 2][2]), _name(b, tbs[k + 4][1], tbs[k + 4][2])))
        if len(found) > 1:
            log.info("sign", f"{len(found)} different certificates fit the signer, so none is named")
            return {"ambiguous": True}
        if not found:
            return None
        issuer, subject = found[0]
        return {"subject": subject.get("CN") or subject.get("O"), "organization": subject.get("O"),
                "issuer": issuer.get("CN") or issuer.get("O")}
    except (DERError, IndexError, ValueError) as e:
        log.info("sign", f"certificate table can't be read: {e}")
        return None


# ---- Windows' own check ----------------------------------------------------------------------------------------
def verify(path):
    """(status word, plain-language meaning, code, signer) from WinVerifyTrust for a file on disk, or None when this
    isn't Windows. Offline: no revocation check, certificate fetches from the local cache only. signer is
    {'subject', 'organization', 'issuer'} read by Windows from the certificate it checked, or None."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes

    class GUID(ctypes.Structure):
        _fields_ = [("Data1", wintypes.DWORD), ("Data2", wintypes.WORD), ("Data3", wintypes.WORD),
                    ("Data4", ctypes.c_ubyte * 8)]

    class WINTRUST_FILE_INFO(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pcwszFilePath", wintypes.LPCWSTR), ("hFile", wintypes.HANDLE),
                    ("pgKnownSubject", ctypes.POINTER(GUID))]

    class WINTRUST_DATA(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pPolicyCallbackData", ctypes.c_void_p),
                    ("pSIPClientData", ctypes.c_void_p), ("dwUIChoice", wintypes.DWORD),
                    ("fdwRevocationChecks", wintypes.DWORD), ("dwUnionChoice", wintypes.DWORD),
                    ("pFile", ctypes.POINTER(WINTRUST_FILE_INFO)), ("dwStateAction", wintypes.DWORD),
                    ("hWVTStateData", wintypes.HANDLE), ("pwszURLReference", wintypes.LPCWSTR),
                    ("dwProvFlags", wintypes.DWORD), ("dwUIContext", wintypes.DWORD),
                    ("pSignatureSettings", ctypes.c_void_p)]

    WTD_UI_NONE, WTD_REVOKE_NONE, WTD_CHOICE_FILE = 2, 0, 1
    WTD_STATEACTION_VERIFY, WTD_STATEACTION_CLOSE = 1, 2
    WTD_REVOCATION_CHECK_NONE, WTD_CACHE_ONLY_URL_RETRIEVAL = 0x10, 0x1000
    action = GUID(0x00AAC56B, 0xCD44, 0x11D0, (ctypes.c_ubyte * 8)(0x8C, 0xC2, 0x00, 0xC0, 0x4F, 0xC2, 0x95, 0xEE))

    wintrust = ctypes.WinDLL("wintrust", use_last_error=True)
    wvt = wintrust.WinVerifyTrust
    wvt.argtypes = [wintypes.HWND, ctypes.POINTER(GUID), ctypes.c_void_p]
    wvt.restype = ctypes.c_long

    fi = WINTRUST_FILE_INFO(ctypes.sizeof(WINTRUST_FILE_INFO), os.path.abspath(path), None, None)
    wd = WINTRUST_DATA()
    wd.cbStruct = ctypes.sizeof(WINTRUST_DATA)
    wd.dwUIChoice, wd.fdwRevocationChecks, wd.dwUnionChoice = WTD_UI_NONE, WTD_REVOKE_NONE, WTD_CHOICE_FILE
    wd.pFile = ctypes.pointer(fi)
    wd.dwStateAction = WTD_STATEACTION_VERIFY
    wd.dwProvFlags = WTD_REVOCATION_CHECK_NONE | WTD_CACHE_ONLY_URL_RETRIEVAL
    no_window = wintypes.HWND(-1)  # INVALID_HANDLE_VALUE: no interactive user, so no prompt can appear
    who = None
    try:
        code = wvt(no_window, ctypes.byref(action), ctypes.byref(wd)) & 0xFFFFFFFF
        if code == 0:
            who = _checked_signer(wintrust, wd.hWVTStateData)
    finally:
        wd.dwStateAction = WTD_STATEACTION_CLOSE
        wvt(no_window, ctypes.byref(action), ctypes.byref(wd))
    word, meaning = RESULTS.get(code, ("not trusted", f"Windows refused the signature (code {code:#010x})"))
    log.info("sign", f"WinVerifyTrust {path}: {code:#010x} ({word}); signer checked by Windows: {who}")
    return word, meaning, code, who


def _checked_signer(wintrust, state):
    """Names from the signer certificate WinVerifyTrust itself checked (its state data, before the close), so the
    name shown with 'valid' never comes from our own reading of the file's certificates."""
    import ctypes
    from ctypes import wintypes

    class CRYPT_PROVIDER_CERT(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("pCert", ctypes.c_void_p)]

    class CRYPT_PROVIDER_SGNR(ctypes.Structure):
        _fields_ = [("cbStruct", wintypes.DWORD), ("sftVerifyAsOf", wintypes.FILETIME),
                    ("csCertChain", wintypes.DWORD), ("pasCertChain", ctypes.POINTER(CRYPT_PROVIDER_CERT))]

    prov_data = wintrust.WTHelperProvDataFromStateData
    prov_data.argtypes, prov_data.restype = [wintypes.HANDLE], ctypes.c_void_p
    get_signer = wintrust.WTHelperGetProvSignerFromChain
    get_signer.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    get_signer.restype = ctypes.POINTER(CRYPT_PROVIDER_SGNR)
    crypt32 = ctypes.WinDLL("crypt32")
    name = crypt32.CertGetNameStringW
    name.argtypes = [ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p, wintypes.LPWSTR,
                     wintypes.DWORD]
    name.restype = wintypes.DWORD
    CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ATTR_TYPE, CERT_NAME_ISSUER_FLAG = 4, 3, 1

    def get(cert, kind, flags=0, para=None):
        buf = ctypes.create_unicode_buffer(MAX_NAME + 1)
        n = name(cert, kind, flags, para, buf, MAX_NAME + 1)
        return buf.value if n > 1 else None

    prov = prov_data(state) if state else None
    sgnr = get_signer(prov, 0, False, 0) if prov else None
    if not sgnr or not sgnr.contents.csCertChain or not sgnr.contents.pasCertChain:
        return None
    cert = sgnr.contents.pasCertChain[0].pCert
    if not cert:
        return None
    org_oid = ctypes.c_char_p(OID_O_TEXT)
    return {"subject": get(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE),
            "organization": get(cert, CERT_NAME_ATTR_TYPE, 0, ctypes.cast(org_oid, ctypes.c_void_p)),
            "issuer": get(cert, CERT_NAME_SIMPLE_DISPLAY_TYPE, CERT_NAME_ISSUER_FLAG)}
