#!/usr/bin/env python3
"""PE hardening/resource gate, debug-symbol manifest, Authenticode check, and MSI leak gate.

Stdlib-only Python 3 utility invoked by packages/vindex/windows/build-windows-msi.sh and
packages/vindex/windows/msi-builder/build-msi-in-container.sh.
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

WIX_NS = "{http://schemas.microsoft.com/wix/2006/wi}"
PE_SUFFIXES = {".exe", ".dll"}
PS1_SUFFIX = ".ps1"

RESOURCE_TYPE_NAMES = {
    3: "RT_ICON",
    14: "RT_GROUP_ICON",
    16: "RT_VERSION",
    24: "RT_MANIFEST",
}

CORE_OBJDUMP_TARGETS = {
    "src/win32/wazuh-agent-eventchannel.exe",
    "src/win32/wazuh-agent.exe",
    "src/libwazuhext.dll",
    "src/libwazuhshared.dll",
    "src/shared_modules/dbsync/build/bin/dbsync.dll",
    "src/shared_modules/rsync/build/bin/rsync.dll",
    "src/data_provider/build/bin/sysinfo.dll",
    "src/wazuh_modules/syscollector/build/bin/syscollector.dll",
    "src/syscheckd/build/bin/libfimdb.dll",
}

MUST_HAVE_RESOURCES = {
    "src/win32/wazuh-agent-eventchannel.exe": {"RT_VERSION", "RT_MANIFEST", "RT_GROUP_ICON"},
    "src/win32/wazuh-agent.exe": {"RT_VERSION", "RT_MANIFEST", "RT_GROUP_ICON"},
}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def sha512_file(path: Path) -> str:
    h = hashlib.sha512()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def shipped_files_from_wxs(src_root: Path) -> tuple[list[Path], list[Path]]:
    """Return sorted (pe_paths, ps1_paths) referenced by src/win32/wazuh-installer.wxs."""
    wxs_dir = src_root / "src" / "win32"
    wxs_path = wxs_dir / "wazuh-installer.wxs"
    tree = ET.parse(wxs_path)
    pe_paths: set[Path] = set()
    ps1_paths: set[Path] = set()
    for elem in tree.iter(WIX_NS + "File"):
        src_attr = elem.get("Source")
        if not src_attr:
            continue
        resolved = Path(os.path.normpath(os.path.join(str(wxs_dir), src_attr.replace("\\", "/"))))
        low = resolved.suffix.lower()
        if low in PE_SUFFIXES:
            pe_paths.add(resolved)
        elif low == PS1_SUFFIX:
            ps1_paths.add(resolved)
    return sorted(pe_paths), sorted(ps1_paths)


def parse_pe_metadata(path: Path) -> dict:
    """Parse PE32/PE32+ Optional Header (DllCharacteristics, Security dir) and .rsrc root types."""
    data = path.read_bytes()
    if len(data) < 0x40 or data[:2] != b"MZ":
        raise ValueError(f"{path}: not a valid MZ/PE file")
    pe_off = struct.unpack_from("<I", data, 0x3C)[0]
    if pe_off + 24 > len(data) or data[pe_off : pe_off + 4] != b"PE\x00\x00":
        raise ValueError(f"{path}: missing PE signature")

    machine, num_sections, _, _, _, opt_size, _ = struct.unpack_from("<HHIIIHH", data, pe_off + 4)
    opt_off = pe_off + 24
    if opt_off + opt_size > len(data) or opt_size < 96:
        raise ValueError(f"{path}: truncated PE Optional Header")

    magic = struct.unpack_from("<H", data, opt_off)[0]
    if magic == 0x10B:  # PE32
        dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
        num_rva = struct.unpack_from("<I", data, opt_off + 92)[0]
        dd_off = opt_off + 96
    elif magic == 0x20B:  # PE32+
        dll_chars = struct.unpack_from("<H", data, opt_off + 70)[0]
        num_rva = struct.unpack_from("<I", data, opt_off + 108)[0]
        dd_off = opt_off + 112
    else:
        raise ValueError(f"{path}: unknown PE Optional Header magic 0x{magic:x}")

    export_rva, export_size = (0, 0)
    if num_rva > 0 and dd_off + 8 <= opt_off + opt_size:
        export_rva, export_size = struct.unpack_from("<II", data, dd_off)

    sec_rva, sec_size = (0, 0)
    if num_rva > 4 and dd_off + 5 * 8 <= opt_off + opt_size:
        sec_rva, sec_size = struct.unpack_from("<II", data, dd_off + 4 * 8)

    rsrc_rva, rsrc_size = (0, 0)
    if num_rva > 2 and dd_off + 3 * 8 <= opt_off + opt_size:
        rsrc_rva, rsrc_size = struct.unpack_from("<II", data, dd_off + 2 * 8)

    sec_table_off = opt_off + opt_size
    rsrc_file_off = None
    section_names: list[str] = []
    for i in range(num_sections):
        entry_off = sec_table_off + i * 40
        if entry_off + 40 > len(data):
            break
        raw_name = data[entry_off : entry_off + 8].split(b"\x00", 1)[0].decode("ascii", "replace")
        section_names.append(raw_name)
        vsize, vrva, raw_sz, raw_ptr = struct.unpack_from("<IIII", data, entry_off + 8)
        span = max(vsize, raw_sz)
        if rsrc_rva and vrva <= rsrc_rva < vrva + span:
            rsrc_file_off = raw_ptr + (rsrc_rva - vrva)

    non_debug_sections = [
        s for s in section_names
        if not s.startswith(".debug") and not re.fullmatch(r"/\d+", s)
    ]

    resource_types: list[str] = []
    if rsrc_file_off is not None and rsrc_file_off + 16 <= len(data):
        _, _, _, _, num_named, num_id = struct.unpack_from("<IIHHHH", data, rsrc_file_off)
        cursor = rsrc_file_off + 16
        for _ in range(num_named + num_id):
            if cursor + 8 > len(data):
                break
            name_or_id, _ = struct.unpack_from("<II", data, cursor)
            cursor += 8
            if (name_or_id & 0x80000000) == 0:
                resource_types.append(RESOURCE_TYPE_NAMES.get(name_or_id, f"RT_{name_or_id}"))
            else:
                resource_types.append("RT_NAMED")

    return {
        "machine": f"0x{machine:04x}",
        "dll_characteristics": dll_chars,
        "dll_characteristics_hex": f"0x{dll_chars:04x}",
        "dynamic_base": bool(dll_chars & 0x0040),
        "nx_compat": bool(dll_chars & 0x0100),
        "export_rva": export_rva,
        "export_size": export_size,
        "authenticode_present": bool(sec_rva and sec_size),
        "authenticode_size": sec_size,
        "rsrc_size": rsrc_size,
        "resource_types": sorted(set(resource_types)),
        "sections": section_names,
        "non_debug_sections": non_debug_sections,
    }


def objdump_dll_characteristics(path: Path) -> int | None:
    """Cross-check DllCharacteristics via objdump -p if a PE-capable objdump is available."""
    tool = shutil.which("i686-w64-mingw32-objdump") or shutil.which("objdump")
    if not tool:
        return None
    proc = subprocess.run([tool, "-p", str(path)], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return None
    m = re.search(r"DllCharacteristics\s+([0-9a-fA-F]+)", proc.stdout)
    if not m:
        return None
    return int(m.group(1), 16)


def cmd_pe_snapshot(args: argparse.Namespace) -> int:
    src_root = Path(args.src_root).resolve()
    pe_paths, _ = shipped_files_from_wxs(src_root)
    if not pe_paths:
        sys.exit("error: no PE files found in src/win32/wazuh-installer.wxs")

    records = {}
    for p in pe_paths:
        if not p.is_file():
            sys.exit(f"error: shipped PE missing before strip: {p}")
        rel = p.relative_to(src_root).as_posix()
        meta = parse_pe_metadata(p)
        if rel in CORE_OBJDUMP_TARGETS:
            od = objdump_dll_characteristics(p)
            if od is not None and od != meta["dll_characteristics"]:
                sys.exit(
                    f"error: objdump -p DllCharacteristics (0x{od:04x}) != PE header "
                    f"(0x{meta['dll_characteristics']:04x}) for {rel}"
                )
            meta["objdump_dll_characteristics"] = od
        meta["unstripped_size"] = p.stat().st_size
        meta["unstripped_sha256"] = sha256_file(p)
        records[rel] = meta

    Path(args.out_json).write_text(json.dumps(records, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    total = sum(r["unstripped_size"] for r in records.values())
    print(f"pe-snapshot: recorded {len(records)} shipped PEs ({total:,} bytes unstripped)")
    return 0


def cmd_pe_verify_post_strip(args: argparse.Namespace) -> int:
    src_root = Path(args.src_root).resolve()
    pre = json.loads(Path(args.pre_json).read_text(encoding="utf-8"))
    debug_stage = Path(args.debug_stage).resolve()

    by_stripped_sha256 = {}
    total_before = 0
    total_after = 0
    failures: list[str] = []

    for rel, before in sorted(pre.items()):
        p = src_root / rel
        if not p.is_file():
            failures.append(f"missing after strip: {rel}")
            continue
        after = parse_pe_metadata(p)
        if rel in CORE_OBJDUMP_TARGETS:
            od = objdump_dll_characteristics(p)
            if od is not None and od != after["dll_characteristics"]:
                failures.append(
                    f"{rel}: post-strip objdump -p (0x{od:04x}) != PE header (0x{after['dll_characteristics']:04x})"
                )
            if before.get("objdump_dll_characteristics") is not None and od != before["objdump_dll_characteristics"]:
                failures.append(
                    f"{rel}: objdump -p DllCharacteristics changed: "
                    f"0x{before['objdump_dll_characteristics']:04x} -> {od}"
                )
        if after["dll_characteristics"] != before["dll_characteristics"]:
            failures.append(
                f"{rel}: DllCharacteristics changed: {before['dll_characteristics_hex']} -> "
                f"{after['dll_characteristics_hex']}"
            )
        if after["resource_types"] != before["resource_types"]:
            failures.append(
                f"{rel}: PE resource types changed: {before['resource_types']} -> {after['resource_types']}"
            )
        if before["rsrc_size"] > 0 and after["rsrc_size"] == 0:
            failures.append(f"{rel}: .rsrc section lost during strip")
        if after["export_size"] != before["export_size"]:
            failures.append(
                f"{rel}: PE Export Directory size changed: {before['export_size']} -> {after['export_size']}"
            )
        missing_sections = set(before["non_debug_sections"]) - set(after["sections"])
        if missing_sections:
            failures.append(f"{rel}: non-debug PE sections lost during strip: {sorted(missing_sections)}")
        required_res = MUST_HAVE_RESOURCES.get(rel, set())
        missing_res = required_res - set(after["resource_types"])
        if missing_res:
            failures.append(f"{rel}: missing required PE resources: {sorted(missing_res)}")

        unstripped_sz = before["unstripped_size"]
        stripped_sz = p.stat().st_size
        total_before += unstripped_sz
        total_after += stripped_sz
        if stripped_sz > unstripped_sz:
            failures.append(f"{rel}: stripped size ({stripped_sz}) > unstripped size ({unstripped_sz})")

        stripped_sha = sha256_file(p)
        debug_rel = f"unstripped/{rel}"
        debug_file = debug_stage / debug_rel
        if not debug_file.is_file():
            failures.append(f"{rel}: unstripped debug copy missing at {debug_rel}")
        else:
            dbg_sha = sha256_file(debug_file)
            if dbg_sha != before["unstripped_sha256"]:
                failures.append(f"{rel}: unstripped debug copy SHA-256 mismatch")

        entry = {
            "relpath": rel,
            "debug_file": debug_rel,
            "unstripped_sha256": before["unstripped_sha256"],
            "unstripped_size": unstripped_sz,
            "stripped_sha256": stripped_sha,
            "stripped_size": stripped_sz,
            "dll_characteristics": after["dll_characteristics_hex"],
            "dynamic_base": after["dynamic_base"],
            "nx_compat": after["nx_compat"],
            "resource_types": after["resource_types"],
        }
        # Index by stripped SHA-256 (handle rare identical binaries as list if ever duplicated)
        if stripped_sha in by_stripped_sha256:
            existing = by_stripped_sha256[stripped_sha]
            if isinstance(existing, list):
                existing.append(entry)
            else:
                by_stripped_sha256[stripped_sha] = [existing, entry]
        else:
            by_stripped_sha256[stripped_sha] = entry

    if failures:
        for f in failures:
            print(f"FAIL: {f}", file=sys.stderr)
        return 1

    manifest = {
        "schema": "vindex-win-debug-symbols/1",
        "total_unstripped_bytes": total_before,
        "total_stripped_bytes": total_after,
        "by_stripped_sha256": by_stripped_sha256,
    }
    Path(args.debug_manifest).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    saved_mb = (total_before - total_after) / (1024 * 1024)
    print(
        f"pe-verify-post-strip: OK ({len(pre)} PEs; "
        f"{total_before / (1024 * 1024):.2f} MiB -> {total_after / (1024 * 1024):.2f} MiB, "
        f"saved {saved_mb:.2f} MiB; DllCharacteristics & .rsrc intact)"
    )
    return 0


def export_msi_table(msi_path: str, table: str) -> tuple[list[str], list[list[str]]]:
    proc = subprocess.run(["msiinfo", "export", msi_path, table], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"msiinfo export {table} failed: {proc.stderr.strip()}")
    rows = list(csv.reader(proc.stdout.splitlines(), delimiter="\t", quoting=csv.QUOTE_NONE))
    if len(rows) < 3:
        return [], []
    return rows[0], rows[3:]


def cmd_verify_msi_tables(args: argparse.Namespace) -> int:
    msi = args.msi_path
    expected_version = args.expected_version
    failures: list[str] = []

    # 1. Property table checks
    p_cols, p_rows = export_msi_table(msi, "Property")
    props = {r[p_cols.index("Property")]: r[p_cols.index("Value")] for r in p_rows if len(r) >= 2}
    if props.get("ProductVersion") != expected_version:
        failures.append(f"Property.ProductVersion={props.get('ProductVersion')!r} != {expected_version!r}")
    if props.get("UpgradeCode", "").strip("{}").upper() != "F495AC57-7BDE-4C4B-92D8-DBE40A9AA5A0":
        failures.append(f"Property.UpgradeCode={props.get('UpgradeCode')!r} unexpected")
    if props.get("ProductName") != "Vindex Agent":
        failures.append(f"Property.ProductName={props.get('ProductName')!r} != 'Vindex Agent'")

    # 2. ServiceInstall table: zero WazuhSvc, must install VindexSvc ("Vindex Agent")
    si_cols, si_rows = export_msi_table(msi, "ServiceInstall")
    si_names = set()
    for r in si_rows:
        name = r[si_cols.index("Name")]
        disp = r[si_cols.index("DisplayName")]
        si_names.add(name)
        if "wazuhsvc" in name.lower():
            failures.append(f"ServiceInstall leak: Name={name!r}")
        if name == "VindexSvc" and disp != "Vindex Agent":
            failures.append(f"ServiceInstall VindexSvc DisplayName={disp!r} != 'Vindex Agent'")
    if "VindexSvc" not in si_names:
        failures.append(f"ServiceInstall missing VindexSvc (found {sorted(si_names)})")

    # 3. ServiceControl table: WazuhSvc allowed ONLY in MIGRATE_LEGACY_WAZUH_SVC
    sc_cols, sc_rows = export_msi_table(msi, "ServiceControl")
    saw_legacy_migrate = False
    saw_vindex_ctrl = False
    for r in sc_rows:
        name = r[sc_cols.index("Name")]
        comp = r[sc_cols.index("Component_")]
        if name.lower() == "wazuhsvc":
            if comp != "MIGRATE_LEGACY_WAZUH_SVC":
                failures.append(f"ServiceControl leak: WazuhSvc owned by {comp!r} (expected MIGRATE_LEGACY_WAZUH_SVC)")
            else:
                saw_legacy_migrate = True
        elif name == "VindexSvc":
            saw_vindex_ctrl = True
    if not saw_legacy_migrate:
        failures.append("ServiceControl missing MIGRATE_LEGACY_WAZUH_SVC cleanup row for WazuhSvc")
    if not saw_vindex_ctrl:
        failures.append("ServiceControl missing VindexSvc row")

    # 4. File table: zero wazuh-agent.exe, must contain vindex-agent.exe
    f_cols, f_rows = export_msi_table(msi, "File")
    saw_vindex_exe = False
    for r in f_rows:
        fid = r[f_cols.index("File")]
        fname = r[f_cols.index("FileName")]
        low_pair = f"{fid} {fname}".lower()
        if "wazuh-agent.exe" in low_pair or "wazuh_agent" in fid.lower():
            failures.append(f"File table leak: File={fid!r} FileName={fname!r}")
        if "vindex-agent.exe" in fname.lower():
            saw_vindex_exe = True
    if not saw_vindex_exe:
        failures.append("File table missing vindex-agent.exe")

    # 5. Shortcut table: zero WazuhSvc / wazuh-agent.exe
    sh_cols, sh_rows = export_msi_table(msi, "Shortcut")
    for r in sh_rows:
        joined = " ".join(r).lower()
        if "wazuhsvc" in joined or "wazuh-agent.exe" in joined:
            failures.append(f"Shortcut table leak: {r!r}")

    # 6. InstallExecuteSequence checks: CloseGUI < InstallValidate, RemoveExistingProducts in a Windows-legal slot (error 2613),
    #    CheckSvcRunning < AppSearch, StartVindexSvc < InstallFinalize, zero StartWazuhSvc
    seq_cols, seq_rows = export_msi_table(msi, "InstallExecuteSequence")
    seq_map: dict[str, int] = {}
    for r in seq_rows:
        act = r[seq_cols.index("Action")]
        seq_val = r[seq_cols.index("Sequence")]
        if seq_val:
            seq_map[act] = int(seq_val)
        if "startwazuhsvc" in act.lower():
            failures.append(f"InstallExecuteSequence still references legacy {act!r}")
    for req_act in (
        "CloseGUI",
        "InstallInitialize",
        "InstallValidate",
        "RemoveExistingProducts",
        "InstallFinalize",
        "CheckSvcRunning",
        "AppSearch",
        "StartVindexSvc",
        "StartVindexSvcFirstInstall",
        "RemoveDumpRegistryKey",
    ):
        if req_act not in seq_map:
            failures.append(f"InstallExecuteSequence missing required action {req_act!r}")
    if "CloseGUI" in seq_map and "InstallValidate" in seq_map:
        if seq_map["CloseGUI"] >= seq_map["InstallValidate"]:
            failures.append(
                f"CloseGUI (seq {seq_map['CloseGUI']}) must run before InstallValidate (seq {seq_map['InstallValidate']})"
            )
    # Regression gate for the 4.14.9-2 incident: a deferred CloseGUI scheduled Before=RemoveExistingProducts landed
    # between InstallInitialize and RemoveExistingProducts, so every install failed with Windows Installer error 2613
    # ("RemoveExistingProducts action sequenced incorrectly", exit 1603).
    if "CloseGUIDeferred" in seq_map:
        failures.append("InstallExecuteSequence still schedules CloseGUIDeferred (caused error 2613 in 4.14.9-2)")
    rep = seq_map.get("RemoveExistingProducts")
    if rep is not None:
        iv, ii = seq_map.get("InstallValidate"), seq_map.get("InstallInitialize")
        ie = max((seq_map[a] for a in ("InstallExecute", "InstallExecuteAgain") if a in seq_map), default=None)
        fin = seq_map.get("InstallFinalize")
        between_ii = sorted(a for a, n in seq_map.items() if ii is not None and ii < n < rep)
        if iv is not None and ii is not None and iv < rep < ii:
            pass  # legal: after InstallValidate, before InstallInitialize (MajorUpgrade afterInstallValidate)
        elif ii is not None and rep > ii and not between_ii:
            pass  # legal: immediately after InstallInitialize (MajorUpgrade afterInstallInitialize)
        elif ie is not None and fin is not None and ie < rep < fin:
            pass  # legal: between InstallExecute/InstallExecuteAgain and InstallFinalize
        else:
            failures.append(
                f"RemoveExistingProducts (seq {rep}) is not in a legal position (Windows Installer error 2613): "
                f"InstallValidate={iv}, InstallInitialize={ii}, actions between InstallInitialize and "
                f"RemoveExistingProducts={between_ii}"
            )
    if "StartVindexSvc" in seq_map and "InstallFinalize" in seq_map:
        if seq_map["StartVindexSvc"] >= seq_map["InstallFinalize"]:
            failures.append(
                f"StartVindexSvc (seq {seq_map['StartVindexSvc']}) must run as commit Before InstallFinalize "
                f"(seq {seq_map['InstallFinalize']})"
            )
    if "CheckSvcRunning" in seq_map and "AppSearch" in seq_map:
        if seq_map["CheckSvcRunning"] >= seq_map["AppSearch"]:
            failures.append(
                f"CheckSvcRunning (seq {seq_map['CheckSvcRunning']}) must run before AppSearch (seq {seq_map['AppSearch']})"
            )

    if failures:
        for f in failures:
            print(f"MSI GATE FAIL: {f}", file=sys.stderr)
        return 1

    print(
        f"verify-msi-tables: OK ({msi}; ProductVersion={props.get('ProductVersion')}, "
        f"ServiceInstall={sorted(si_names)}, CloseGUI@{seq_map['CloseGUI']} < InstallValidate@{seq_map['InstallValidate']}, InstallInitialize@{seq_map['InstallInitialize']}, RemoveExistingProducts@{seq_map['RemoveExistingProducts']})"
    )
    return 0


def msi_has_digital_signature(msi_path: Path) -> bool:
    """Detect Authenticode \\x05DigitalSignature stream inside an MSI (OLE compound file)."""
    if shutil.which("osslsigncode"):
        proc = subprocess.run(["osslsigncode", "verify", "-in", str(msi_path)], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            return True
    if shutil.which("msiinfo"):
        proc = subprocess.run(["msiinfo", "streams", str(msi_path)], capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            for line in proc.stdout.splitlines():
                if "DigitalSignature" in line:
                    return True
    # Always run UTF-16LE OLE directory entry check as fallback (msiinfo streams reads _Streams
    # and may omit \\x05DigitalSignature on some msitools versions).
    needle = "\x05DigitalSignature".encode("utf-16le")
    with msi_path.open("rb") as fh:
        data = fh.read()
    return needle in data


def ps1_has_authenticode(ps1_path: Path) -> bool:
    text = ps1_path.read_text(encoding="utf-8", errors="replace")
    return "# SIG # Begin signature block" in text and "# SIG # End signature block" in text


def cmd_check_signatures(args: argparse.Namespace) -> int:
    src_root = Path(args.src_root).resolve()
    msi_path = Path(args.msi_path).resolve()
    pe_paths, ps1_paths = shipped_files_from_wxs(src_root)

    items = []
    unsigned = []

    for p in pe_paths:
        rel = p.relative_to(src_root).as_posix()
        meta = parse_pe_metadata(p)
        signed = bool(meta["authenticode_present"])
        items.append({"path": rel, "kind": "pe", "signed": signed, "sig_bytes": meta["authenticode_size"]})
        if not signed:
            unsigned.append(rel)

    for p in ps1_paths:
        rel = p.relative_to(src_root).as_posix()
        signed = ps1_has_authenticode(p)
        items.append({"path": rel, "kind": "ps1", "signed": signed})
        if not signed:
            unsigned.append(rel)

    msi_signed = msi_has_digital_signature(msi_path)
    items.append({"path": msi_path.name, "kind": "msi", "signed": msi_signed})
    if not msi_signed:
        unsigned.append(msi_path.name)

    state = "SIGNED" if not unsigned else "UNSIGNED"
    summary = {
        "state": state,
        "total_artifacts": len(items),
        "signed_count": len(items) - len(unsigned),
        "unsigned_count": len(unsigned),
        "unsigned_artifacts": unsigned,
        "items": items,
    }
    if args.out_json:
        Path(args.out_json).write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")

    print(
        f"check-signatures: {state} ({summary['signed_count']}/{summary['total_artifacts']} signed; "
        f"msi={'SIGNED' if msi_signed else 'UNSIGNED'})"
    )
    if unsigned and args.require_signed:
        print(f"FAIL: --require-signed set, unsigned artifacts: {unsigned}", file=sys.stderr)
        return 1
    return 0


def _index_shipped_entries(src_root: Path, debug_manifest: dict) -> tuple[dict, int]:
    """Recompute final post-signing SHA-256 on every PE in src_root and index debug_file by shipped_sha256."""
    by_shipped: dict[str, object] = {}
    total_shipped = 0

    def iter_entries():
        for v in debug_manifest["by_stripped_sha256"].values():
            if isinstance(v, list):
                yield from v
            else:
                yield v

    for entry in iter_entries():
        p = src_root / entry["relpath"]
        if not p.is_file():
            sys.exit(f"error: shipped PE missing when indexing post-signing SHA-256: {p}")
        shipped_sha = sha256_file(p)
        shipped_sz = p.stat().st_size
        meta = parse_pe_metadata(p)
        total_shipped += shipped_sz
        enriched = dict(entry)
        enriched["shipped_sha256"] = shipped_sha
        enriched["shipped_size"] = shipped_sz
        enriched["authenticode_present"] = bool(meta["authenticode_present"])
        if shipped_sha in by_shipped:
            existing = by_shipped[shipped_sha]
            if isinstance(existing, list):
                existing.append(enriched)
            else:
                by_shipped[shipped_sha] = [existing, enriched]
        else:
            by_shipped[shipped_sha] = enriched

    return by_shipped, total_shipped


def cmd_pe_index_shipped(args: argparse.Namespace) -> int:
    src_root = Path(args.src_root).resolve()
    manifest_path = Path(args.debug_manifest)
    debug_manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    by_shipped, total_shipped = _index_shipped_entries(src_root, debug_manifest)
    debug_manifest["total_shipped_bytes"] = total_shipped
    debug_manifest["by_shipped_sha256"] = by_shipped
    manifest_path.write_text(json.dumps(debug_manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"pe-index-shipped: indexed {len(by_shipped)} final PE SHA-256 keys ({total_shipped:,} bytes)")
    return 0


def cmd_emit_manifest(args: argparse.Namespace) -> int:
    msi_path = Path(args.msi_path).resolve()
    debug_tar = Path(args.debug_tar).resolve()
    debug_manifest = json.loads(Path(args.debug_manifest).read_text(encoding="utf-8"))
    sig_info = json.loads(Path(args.sig_json).read_text(encoding="utf-8"))

    by_shipped = debug_manifest.get("by_shipped_sha256")
    total_shipped = debug_manifest.get("total_shipped_bytes", debug_manifest["total_stripped_bytes"])
    if args.src_root:
        by_shipped, total_shipped = _index_shipped_entries(Path(args.src_root).resolve(), debug_manifest)

    manifest = {
        "schema": "vindex-windows-release-manifest/1",
        "product": "Vindex Agent",
        "version": args.version,
        "revision": args.revision,
        "msi_product_version": f"{args.version}.{args.revision}",
        "git_commit": args.commit,
        "authenticode": {
            "state": sig_info["state"],
            "signed_count": sig_info["signed_count"],
            "total_artifacts": sig_info["total_artifacts"],
            "unsigned_artifacts": sig_info["unsigned_artifacts"],
        },
        "artifacts": {
            msi_path.name: {
                "size_bytes": msi_path.stat().st_size,
                "sha256": sha256_file(msi_path),
                "sha512": sha512_file(msi_path),
            },
            debug_tar.name: {
                "size_bytes": debug_tar.stat().st_size,
                "sha256": sha256_file(debug_tar),
                "sha512": sha512_file(debug_tar),
            },
        },
        "pe_payload": {
            "total_unstripped_bytes": debug_manifest["total_unstripped_bytes"],
            "total_stripped_bytes": debug_manifest["total_stripped_bytes"],
            "total_shipped_bytes": total_shipped,
            "by_shipped_sha256": by_shipped or debug_manifest["by_stripped_sha256"],
            "by_stripped_sha256": debug_manifest["by_stripped_sha256"],
        },
    }
    out = Path(args.out_manifest)
    out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"emit-manifest: wrote {out} ({msi_path.name}: {msi_path.stat().st_size:,} bytes, {sig_info['state']})")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Vindex Windows PE/MSI verification & manifest helper")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_snap = sub.add_parser("pe-snapshot")
    p_snap.add_argument("src_root")
    p_snap.add_argument("out_json")
    p_snap.set_defaults(func=cmd_pe_snapshot)

    p_post = sub.add_parser("pe-verify-post-strip")
    p_post.add_argument("src_root")
    p_post.add_argument("pre_json")
    p_post.add_argument("debug_stage")
    p_post.add_argument("debug_manifest")
    p_post.set_defaults(func=cmd_pe_verify_post_strip)

    p_idx = sub.add_parser("pe-index-shipped")
    p_idx.add_argument("src_root")
    p_idx.add_argument("debug_manifest")
    p_idx.set_defaults(func=cmd_pe_index_shipped)

    p_msi = sub.add_parser("verify-msi-tables")
    p_msi.add_argument("msi_path")
    p_msi.add_argument("expected_version")
    p_msi.set_defaults(func=cmd_verify_msi_tables)

    p_sig = sub.add_parser("check-signatures")
    p_sig.add_argument("src_root")
    p_sig.add_argument("msi_path")
    p_sig.add_argument("--require-signed", action="store_true")
    p_sig.add_argument("--out-json", default="")
    p_sig.set_defaults(func=cmd_check_signatures)

    p_man = sub.add_parser("emit-manifest")
    p_man.add_argument("msi_path")
    p_man.add_argument("debug_tar")
    p_man.add_argument("debug_manifest")
    p_man.add_argument("sig_json")
    p_man.add_argument("commit")
    p_man.add_argument("version")
    p_man.add_argument("revision")
    p_man.add_argument("out_manifest")
    p_man.add_argument("--src-root", default="")
    p_man.set_defaults(func=cmd_emit_manifest)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
