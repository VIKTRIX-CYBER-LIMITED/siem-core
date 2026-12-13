#!/usr/bin/env python3
"""Vindex WPK packaging, verification, root-store validation, manager version-ceiling
preflight, and HKDF-SHA256 update-receipt verification.

Copyright (C) Viktrix Cyber Limited.
"""
from __future__ import annotations

import argparse
import base64
import datetime as dt
import gzip
import hashlib
import hmac
import json
import os
import re
import ssl
import subprocess
import sys
import tempfile
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.x509.oid import NameOID

WPK_MAGIC = b"WPK256\x00"
WPK_SIGN_LEN = 256  # signature.c: #define SIGNLEN 2048 / 8
BUFLEN = 4096
MAX_PEM_BYTES = 262_144
MAX_RECEIPT_BYTES = 16_384
RECEIPT_HKDF_INFO = b"vindex-update-receipt-v1"
SEMVER_RE = re.compile(r"^v?(\d+)\.(\d+)\.(\d+)(?:[-.](\d+))?$")
FILENAME_VER_RE = re.compile(r"(?:^|[-_])v?(\d+\.\d+\.\d+)(?:[-.](\d+))?(?:[-_.]|$)")
BANNED_SUBJECT_CN = {"wazuh ca"}
PRIVATE_KEY_MARKER = b"PRIVATE KEY"


def parse_base_semver(raw: str) -> tuple[int, int, int]:
    """Parse a Wazuh/Vindex version string (e.g. 'v4.14.11', '4.14.9-9', '4.14.9.9') -> (4, 14, 9)."""
    text = raw.strip()
    if text.lower().startswith("wazuh "):
        text = text[6:].strip()
    m = SEMVER_RE.fullmatch(text)
    if not m:
        raise ValueError(f"invalid version string: {raw!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3))


def extract_version_from_filename(name: str) -> tuple[str, str]:
    """Return (base_version, product_version) from a Vindex package/WPK filename."""
    m = FILENAME_VER_RE.search(name)
    if not m:
        raise ValueError(f"cannot extract base version from filename: {name!r}")
    base = m.group(1)
    rev = m.group(2)
    return base, (f"{base}.{rev}" if rev else base)


def load_pem_certs(pem_path: Path) -> list[x509.Certificate]:
    """Load all PEM X.509 certificates from a file, refusing private keys and oversize files."""
    if not pem_path.is_file() or pem_path.is_symlink():
        raise ValueError(f"PEM path missing or symlink: {pem_path}")
    raw = pem_path.read_bytes()
    if len(raw) > MAX_PEM_BYTES:
        raise ValueError(f"PEM file exceeds {MAX_PEM_BYTES} bytes: {pem_path}")
    if PRIVATE_KEY_MARKER in raw:
        raise ValueError(f"refusing PEM file containing a private key block: {pem_path}")
    blocks = re.findall(
        rb"-----BEGIN CERTIFICATE-----\s+[\sA-Za-z0-9+/=]+-----END CERTIFICATE-----",
        raw,
    )
    if not blocks:
        raise ValueError(f"no PEM X.509 certificates found in {pem_path}")
    return [x509.load_pem_x509_certificate(b) for b in blocks]


def validate_wpk_root_bundle(pem_path: Path, *, require_dual: bool = False) -> list[dict[str, Any]]:
    """Validate a Vindex WPK Root CA bundle (fail closed on Wazuh CA, non-CA, or weak keys)."""
    certs = load_pem_certs(pem_path)
    if require_dual and len(certs) < 2:
        raise ValueError(f"dual-root policy requires >=2 Root CA certs, found {len(certs)} in {pem_path}")
    now = dt.datetime.now(dt.timezone.utc)
    records: list[dict[str, Any]] = []
    seen_fp: set[str] = set()
    for idx, cert in enumerate(certs, 1):
        cns = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
        if any(str(cn).strip().lower() in BANNED_SUBJECT_CN for cn in cns):
            raise ValueError(f"refusing banned upstream Wazuh CA certificate in {pem_path} (cert #{idx})")
        try:
            bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
            if not bc.ca:
                raise ValueError(f"cert #{idx} in {pem_path} does not have BasicConstraints CA:TRUE")
        except x509.ExtensionNotFound as exc:
            raise ValueError(f"cert #{idx} in {pem_path} is missing BasicConstraints extension") from exc
        pub = cert.public_key()
        if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size < 2048:
            raise ValueError(f"cert #{idx} in {pem_path} must be RSA >= 2048 bits")
        if cert.not_valid_after_utc <= now or cert.not_valid_before_utc > now:
            raise ValueError(f"cert #{idx} in {pem_path} is expired or not yet valid")
        fp = cert.fingerprint(hashes.SHA256()).hex()
        if fp in seen_fp:
            raise ValueError(f"duplicate Root CA certificate in {pem_path}: {fp}")
        seen_fp.add(fp)
        records.append({
            "subject": cert.subject.rfc4514_string(),
            "key_bits": pub.key_size,
            "not_after_utc": cert.not_valid_after_utc.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "sha256": fp,
        })
    return records


def verify_leaf_against_roots(leaf_pem_bytes: bytes, root_ca_path: Path) -> x509.Certificate:
    """Verify leaf X.509 cert is RSA-2048, valid now, and chains strictly to root_ca_path."""
    cert = x509.load_pem_x509_certificate(leaf_pem_bytes)
    pub = cert.public_key()
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size != 2048:
        bits = pub.key_size if isinstance(pub, rsa.RSAPublicKey) else type(pub).__name__
        raise ValueError(
            f"WPK leaf cert MUST be RSA-2048 (signature.c hardcodes SIGNLEN=256); got {bits}"
        )
    cns = [a.value for a in cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)]
    if any(str(cn).strip().lower() in BANNED_SUBJECT_CN for cn in cns):
        raise ValueError("refusing leaf certificate with banned CN=Wazuh CA")
    validate_wpk_root_bundle(root_ca_path)
    with tempfile.NamedTemporaryFile(prefix="vindex-leaf-", suffix=".pem", delete=False) as tf:
        tf.write(leaf_pem_bytes)
        tmp_leaf = Path(tf.name)
    try:
        proc = subprocess.run(
            ["openssl", "verify", "-CAfile", str(root_ca_path), "-no-CApath", "-no-CAstore", str(tmp_leaf)],
            capture_output=True,
            text=True,
            check=False,
        )
        if proc.returncode != 0:
            raise ValueError(f"OpenSSL X.509 chain verification failed: {(proc.stderr or proc.stdout).strip()}")
    finally:
        tmp_leaf.unlink(missing_ok=True)
    return cert


def _merge_files(merged_path: Path, tag: str, files: list[Path]) -> None:
    with merged_path.open("wb") as out:
        out.write(f"#{tag}\n".encode("ascii"))
        for src in files:
            if not src.is_file() or src.is_symlink():
                raise ValueError(f"refusing missing or symlink WPK member: {src}")
            if "/" in src.name or "\\" in src.name or ".." in src.name:
                raise ValueError(f"invalid member filename: {src.name}")
            size = src.stat().st_size
            out.write(f"!{size} {src.name}\n".encode("ascii"))
            with src.open("rb") as inp:
                while chunk := inp.read(BUFLEN):
                    out.write(chunk)


def _sha_file(path: Path, alg: str) -> str:
    h = hashlib.new(alg)
    with path.open("rb") as fh:
        while chunk := fh.read(1 << 20):
            h.update(chunk)
    return h.hexdigest()


def build_wpk(
    *,
    output_wpk: Path,
    package_file: Path,
    extra_files: list[Path],
    cert_path: Path,
    key_path: Path,
    root_ca_path: Path | None,
    platform: str,
    base_version: str,
    product_version: str,
    manifest_out: Path | None,
) -> dict[str, Any]:
    """Pack and sign a Vindex WPK256 archive and optionally write its JSON manifest."""
    parse_base_semver(base_version)
    cert_bytes = cert_path.read_bytes()
    if PRIVATE_KEY_MARKER in cert_bytes:
        raise ValueError(f"leaf cert file contains private key material: {cert_path}")
    leaf_cert = x509.load_pem_x509_certificate(cert_bytes)
    pub = leaf_cert.public_key()
    if not isinstance(pub, rsa.RSAPublicKey) or pub.key_size != 2048:
        raise ValueError("WPK leaf certificate must use an RSA-2048 key (signature.c SIGNLEN=256)")
    root_records: list[dict[str, Any]] = []
    if root_ca_path is not None:
        root_records = validate_wpk_root_bundle(root_ca_path)
        verify_leaf_against_roots(cert_bytes, root_ca_path)

    priv_key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
    if not isinstance(priv_key, rsa.RSAPrivateKey) or priv_key.key_size != 2048:
        raise ValueError("WPK leaf private key must be RSA-2048")
    if priv_key.public_key().public_numbers() != pub.public_numbers():
        raise ValueError("WPK leaf private key does not match leaf certificate public key")

    members = [package_file, *extra_files]
    output_wpk.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vindex-wpk-build-") as tmpdir:
        merged = Path(tmpdir) / "merged.mg"
        zipped = Path(tmpdir) / "merged.mg.gz"
        _merge_files(merged, output_wpk.name, members)
        with merged.open("rb") as fin, zipped.open("wb") as raw_gz, gzip.GzipFile(
            filename="", mode="wb", fileobj=raw_gz, mtime=0
        ) as fout:
            while chunk := fin.read(BUFLEN):
                fout.write(chunk)
        hasher = hashes.Hash(hashes.SHA256())
        with zipped.open("rb") as fin:
            while chunk := fin.read(BUFLEN):
                hasher.update(chunk)
        digest = hasher.finalize()
        signature = priv_key.sign(digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))
        if len(signature) != WPK_SIGN_LEN:
            raise ValueError(f"unexpected WPK signature length {len(signature)} != {WPK_SIGN_LEN}")
        with output_wpk.open("wb") as fout, zipped.open("rb") as fin:
            fout.write(WPK_MAGIC)
            fout.write(cert_bytes)
            fout.write(b"\x00")
            fout.write(signature)
            while chunk := fin.read(BUFLEN):
                fout.write(chunk)

    manifest = {
        "schema": "vindex-wpk-manifest/1",
        "platform": platform,
        "target_base_version": base_version,
        "product_version": product_version,
        "wpk_file": output_wpk.name,
        "wpk_size_bytes": output_wpk.stat().st_size,
        "wpk_sha256": _sha_file(output_wpk, "sha256"),
        "wpk_sha1": _sha_file(output_wpk, "sha1"),
        "members": [m.name for m in members],
        "leaf_subject": leaf_cert.subject.rfc4514_string(),
        "leaf_sha256": leaf_cert.fingerprint(hashes.SHA256()).hex(),
        "root_ca_sha256": [r["sha256"] for r in root_records],
        "built_at_utc": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    if manifest_out is not None:
        manifest_out.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return manifest


def verify_wpk(wpk_path: Path, root_ca_path: Path) -> dict[str, Any]:
    """Verify a WPK256 file identically to src/os_crypto/signature/signature.c:w_wpk_unsign."""
    if not wpk_path.is_file() or wpk_path.is_symlink():
        raise ValueError(f"WPK missing or symlink: {wpk_path}")
    data = wpk_path.read_bytes()
    if len(data) < len(WPK_MAGIC) + WPK_SIGN_LEN + 64 or not data.startswith(WPK_MAGIC):
        raise ValueError(f"invalid WPK256 magic header: {wpk_path}")
    nul_idx = data.find(b"\x00", len(WPK_MAGIC))
    if nul_idx < 0 or nul_idx - len(WPK_MAGIC) > MAX_PEM_BYTES:
        raise ValueError("unterminated or oversized WPK certificate block")
    cert_bytes = data[len(WPK_MAGIC):nul_idx]
    sig_start = nul_idx + 1
    sig_end = sig_start + WPK_SIGN_LEN
    if sig_end >= len(data):
        raise ValueError("truncated WPK signature or payload")
    signature = data[sig_start:sig_end]
    payload_gz = data[sig_end:]

    leaf_cert = verify_leaf_against_roots(cert_bytes, root_ca_path)
    pub = leaf_cert.public_key()
    assert isinstance(pub, rsa.RSAPublicKey)
    digest = hashlib.sha256(payload_gz).digest()
    pub.verify(signature, digest, padding.PKCS1v15(), utils.Prehashed(hashes.SHA256()))

    merged_bytes = gzip.decompress(payload_gz)
    members: list[str] = []
    pos = 0
    if merged_bytes.startswith(b"#"):
        nl = merged_bytes.find(b"\n")
        if nl < 0:
            raise ValueError("malformed merged WPK tag line")
        pos = nl + 1
    while pos < len(merged_bytes):
        nl = merged_bytes.find(b"\n", pos)
        if nl < 0 or not merged_bytes[pos:pos + 1] == b"!":
            raise ValueError(f"malformed merged header at offset {pos}")
        hdr = merged_bytes[pos + 1:nl].decode("ascii")
        size_s, name = hdr.split(" ", 1)
        size = int(size_s)
        pos = nl + 1 + size
        if pos > len(merged_bytes):
            raise ValueError(f"truncated merged member {name}")
        members.append(name)

    return {
        "valid": True,
        "wpk_file": wpk_path.name,
        "wpk_sha256": hashlib.sha256(data).hexdigest(),
        "wpk_sha1": hashlib.sha1(data).hexdigest(),
        "leaf_subject": leaf_cert.subject.rfc4514_string(),
        "leaf_sha256": leaf_cert.fingerprint(hashes.SHA256()).hex(),
        "members": members,
    }


def query_live_manager_version(
    *,
    manager_url: str,
    ca_file: Path,
    username: str,
    password: str,
    timeout: float = 15.0,
) -> str:
    """Query GET /manager/info using HTTPS with strict CA verification."""
    ctx = ssl.create_default_context(cafile=str(ca_file))
    # Python 3.13+ enables VERIFY_X509_STRICT by default, which rejects Wazuh's
    # generated manager root-ca.pem (missing keyUsage extension) while CA pinning
    # and hostname verification remain strictly enforced.
    ctx.verify_flags &= ~getattr(ssl, "VERIFY_X509_STRICT", 0)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    base = manager_url.rstrip("/")
    basic = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    auth_req = urllib.request.Request(
        f"{base}/security/user/authenticate",
        headers={"Authorization": f"Basic {basic}"},
        method="POST",
    )
    with urllib.request.urlopen(auth_req, context=ctx, timeout=timeout) as resp:
        token = json.loads(resp.read().decode("utf-8"))["data"]["token"]
    info_req = urllib.request.Request(
        f"{base}/manager/info",
        headers={"Authorization": f"Bearer {token}"},
        method="GET",
    )
    with urllib.request.urlopen(info_req, context=ctx, timeout=timeout) as resp:
        items = json.loads(resp.read().decode("utf-8"))["data"]["affected_items"]
    if not items or not isinstance(items[0].get("version"), str):
        raise ValueError("GET /manager/info returned no manager version")
    return str(items[0]["version"])


def check_manager_version_ceiling(target_base_version: str, manager_version: str) -> dict[str, Any]:
    """Fail-closed ceiling check: target WPK base version must be <= live manager version."""
    target_t = parse_base_semver(target_base_version)
    manager_t = parse_base_semver(manager_version)
    allowed = target_t <= manager_t
    return {
        "allowed": allowed,
        "target_base_version": ".".join(str(x) for x in target_t),
        "manager_version": ".".join(str(x) for x in manager_t),
        "reason": "ok" if allowed else "target_exceeds_manager_version_ceiling",
    }


def verify_update_receipt_hmac(receipt_line: str, *, agent_id: str, raw_key: str) -> dict[str, Any]:
    """Verify HKDF-SHA256 receipt_hmac on a vindex_update_v=1 JSON line."""
    if len(receipt_line.encode("utf-8")) > MAX_RECEIPT_BYTES:
        raise ValueError("receipt exceeds 16 KiB cap")
    obj = json.loads(receipt_line)
    if not isinstance(obj, dict) or obj.get("vindex_update_v") != 1:
        raise ValueError("not a vindex_update_v=1 receipt")
    got_hmac = obj.get("receipt_hmac")
    if not isinstance(got_hmac, str) or len(got_hmac) != 64:
        raise ValueError("missing or malformed receipt_hmac")
    body = {k: v for k, v in obj.items() if k != "receipt_hmac"}
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")
    prk = hmac.new(agent_id.encode("utf-8"), raw_key.encode("utf-8"), hashlib.sha256).digest()
    okm = hmac.new(prk, RECEIPT_HKDF_INFO + b"\x01", hashlib.sha256).digest()
    expected = hmac.new(okm, canonical, hashlib.sha256).hexdigest()
    valid = hmac.compare_digest(expected, got_hmac.lower())
    return {"valid": valid, "agent_id": obj.get("agent_id"), "outcome": obj.get("outcome")}


def _cmd_verify_wpk_roots(args: argparse.Namespace) -> int:
    try:
        roots = validate_wpk_root_bundle(Path(args.pem), require_dual=args.require_dual)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2
    print(json.dumps({"valid": True, "root_count": len(roots), "roots": roots}, indent=2))
    return 0


def _cmd_build(args: argparse.Namespace) -> int:
    pkg = Path(args.package).resolve()
    base_v = args.base_version
    prod_v = args.product_version
    if not base_v or not prod_v:
        eb, ep = extract_version_from_filename(pkg.name)
        base_v = base_v or eb
        prod_v = prod_v or ep
    try:
        manifest = build_wpk(
            output_wpk=Path(args.output).resolve(),
            package_file=pkg,
            extra_files=[Path(p).resolve() for p in args.extra],
            cert_path=Path(args.cert).resolve(),
            key_path=Path(args.key).resolve(),
            root_ca_path=Path(args.root_ca).resolve() if args.root_ca else None,
            platform=args.platform,
            base_version=base_v,
            product_version=prod_v,
            manifest_out=Path(args.manifest_out).resolve() if args.manifest_out else None,
        )
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(manifest, indent=2))
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    try:
        res = verify_wpk(Path(args.wpk).resolve(), Path(args.root_ca).resolve())
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2))
    return 0


def _cmd_preflight(args: argparse.Namespace) -> int:
    try:
        target_v = args.target_version
        if args.wpk_manifest:
            m = json.loads(Path(args.wpk_manifest).read_text(encoding="utf-8"))
            target_v = target_v or str(m.get("target_base_version") or "")
        if not target_v and args.wpk:
            target_v, _ = extract_version_from_filename(Path(args.wpk).name)
        if not target_v:
            raise ValueError("provide --target-version, --wpk-manifest, or a versioned --wpk filename")

        mgr_v = args.manager_version
        if not mgr_v:
            user = os.environ.get(args.user_env, "")
            pwd = os.environ.get(args.pass_env, "")
            if not args.manager_url or not args.ca_file or not user or not pwd:
                raise ValueError(
                    "provide --manager-version or (--manager-url, --ca-file, and credential env vars)"
                )
            mgr_v = query_live_manager_version(
                manager_url=args.manager_url,
                ca_file=Path(args.ca_file),
                username=user,
                password=pwd,
            )

        ceiling = check_manager_version_ceiling(target_v, mgr_v)
        wpk_check = None
        if args.wpk and args.root_ca:
            wpk_check = verify_wpk(Path(args.wpk).resolve(), Path(args.root_ca).resolve())
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2

    out = {"ceiling": ceiling, "wpk_signature": wpk_check}
    print(json.dumps(out, indent=2))
    return 0 if ceiling["allowed"] else 2


def _cmd_verify_receipt(args: argparse.Namespace) -> int:
    try:
        if args.agent_key_b64:
            decoded = base64.b64decode(args.agent_key_b64.strip()).decode("utf-8").strip()
            parts = decoded.split(" ")
            if len(parts) != 4:
                raise ValueError("decoded agent key must have 4 space-separated fields")
            agent_id, raw_key = parts[0], parts[3]
        elif args.client_keys_file:
            agent_id = raw_key = ""
            for line in Path(args.client_keys_file).read_text(encoding="utf-8").splitlines():
                s = line.strip()
                if not s or s.startswith("#"):
                    continue
                parts = s.split(" ")
                if len(parts) == 4 and not parts[1].startswith(("#", "!")):
                    agent_id, raw_key = parts[0], parts[3]
                    break
            if not raw_key:
                raise ValueError("no active agent entry found in client.keys")
        else:
            raise ValueError("provide --agent-key-b64 or --client-keys-file")
        res = verify_update_receipt_hmac(args.receipt_json, agent_id=agent_id, raw_key=raw_key)
    except Exception as exc:  # noqa: BLE001
        print(f"FAIL: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(res, indent=2))
    return 0 if res["valid"] else 2


def main() -> int:
    parser = argparse.ArgumentParser(description="Vindex WPK packaging, verification & preflight tool")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_roots = sub.add_parser("verify-wpk-roots", help="Validate Vindex WPK Root CA PEM bundle")
    p_roots.add_argument("pem")
    p_roots.add_argument("--require-dual", action="store_true")
    p_roots.set_defaults(func=_cmd_verify_wpk_roots)

    p_build = sub.add_parser("build", help="Pack and sign a Vindex WPK256 archive")
    p_build.add_argument("--output", required=True)
    p_build.add_argument("--package", required=True, help="MSI/DEB/RPM/PKG installer file")
    p_build.add_argument("--extra", nargs="+", required=True, help="Helper scripts (e.g. upgrade.bat do_upgrade.ps1)")
    p_build.add_argument("--cert", required=True, help="RSA-2048 leaf certificate PEM")
    p_build.add_argument("--key", required=True, help="RSA-2048 leaf private key PEM")
    p_build.add_argument("--root-ca", default="", help="Optional Vindex wpk_root.pem to verify chain at build time")
    p_build.add_argument("--platform", choices=("windows", "linux", "macos"), default="windows")
    p_build.add_argument("--base-version", default="")
    p_build.add_argument("--product-version", default="")
    p_build.add_argument("--manifest-out", default="")
    p_build.set_defaults(func=_cmd_build)

    p_ver = sub.add_parser("verify", help="Verify WPK256 signature and chain against wpk_root.pem")
    p_ver.add_argument("--wpk", required=True)
    p_ver.add_argument("--root-ca", required=True)
    p_ver.set_defaults(func=_cmd_verify)

    p_pre = sub.add_parser("preflight", help="Enforce manager version-ceiling (target <= live manager)")
    p_pre.add_argument("--target-version", default="")
    p_pre.add_argument("--wpk-manifest", default="")
    p_pre.add_argument("--wpk", default="")
    p_pre.add_argument("--root-ca", default="")
    p_pre.add_argument("--manager-version", default="")
    p_pre.add_argument("--manager-url", default="")
    p_pre.add_argument("--ca-file", default="")
    p_pre.add_argument("--user-env", default="WAZUH_ESTATE_API_USER")
    p_pre.add_argument("--pass-env", default="WAZUH_ESTATE_API_PASSWORD")
    p_pre.set_defaults(func=_cmd_preflight)

    p_rec = sub.add_parser("verify-receipt", help="Verify vindex_update_v=1 HKDF-SHA256 receipt_hmac")
    p_rec.add_argument("--receipt-json", required=True)
    p_rec.add_argument("--agent-key-b64", default="")
    p_rec.add_argument("--client-keys-file", default="")
    p_rec.set_defaults(func=_cmd_verify_receipt)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
