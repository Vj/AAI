"""Offline checksummed & optionally authenticated-encrypted backup/restore for Staarken AAI."""

from __future__ import annotations

import argparse
import hashlib
import hmac
import os
import secrets
import shutil
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
_MAGIC = b"AAIBKP1\x00"


def _derive_keys(password: str, salt: bytes) -> tuple[bytes, bytes]:
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000, dklen=64)
    return dk[:32], dk[32:]


def _xor_keystream(enc_key: bytes, nonce: bytes, data: bytes) -> bytes:
    out = bytearray(len(data))
    pos = 0
    counter = 0
    while pos < len(data):
        block = hashlib.sha256(enc_key + nonce + counter.to_bytes(8, "big")).digest()
        take = min(len(block), len(data) - pos)
        for i in range(take):
            out[pos + i] = data[pos + i] ^ block[i]
        pos += take
        counter += 1
    return bytes(out)


def encrypt_bytes(data: bytes, password: str) -> bytes:
    salt = secrets.token_bytes(16)
    nonce = secrets.token_bytes(16)
    enc_key, mac_key = _derive_keys(password, salt)
    ct = _xor_keystream(enc_key, nonce, data)
    tag = hmac.new(mac_key, _MAGIC + salt + nonce + ct, hashlib.sha256).digest()
    return _MAGIC + salt + nonce + tag + ct


def decrypt_bytes(blob: bytes, password: str) -> bytes:
    if len(blob) < 8 + 16 + 16 + 32 or not blob.startswith(_MAGIC):
        raise ValueError("Invalid encrypted backup header")
    salt = blob[8:24]
    nonce = blob[24:40]
    tag = blob[40:72]
    ct = blob[72:]
    enc_key, mac_key = _derive_keys(password, salt)
    expected = hmac.new(mac_key, _MAGIC + salt + nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expected):
        raise ValueError("Backup authentication failed (wrong password or corrupted file)")
    return _xor_keystream(enc_key, nonce, ct)


def create_backup(
    out_path: str | Path,
    base_dir: Path = ROOT,
    password: str | None = None,
    include_dirs: tuple[str, ...] = ("data", "configs", "templates"),
) -> Path:
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp_zip = Path(tmp.name)
    try:
        manifest_lines: list[str] = []
        with zipfile.ZipFile(tmp_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for sub in include_dirs:
                src = base_dir / sub
                if not src.exists():
                    continue
                for f in sorted(src.rglob("*")):
                    if not f.is_file():
                        continue
                    rel = f.relative_to(base_dir).as_posix()
                    raw = f.read_bytes()
                    manifest_lines.append(f"{hashlib.sha256(raw).hexdigest()}  {rel}")
                    zf.writestr(rel, raw)
            zf.writestr("manifest.sha256", "\n".join(manifest_lines) + "\n")

        if password:
            out.write_bytes(encrypt_bytes(tmp_zip.read_bytes(), password))
        else:
            shutil.copyfile(tmp_zip, out)
    finally:
        tmp_zip.unlink(missing_ok=True)
    return out


def restore_backup(
    backup_path: str | Path,
    target_dir: str | Path,
    password: str | None = None,
) -> list[str]:
    src = Path(backup_path)
    dst = Path(target_dir).resolve()
    dst.mkdir(parents=True, exist_ok=True)
    raw = src.read_bytes()
    if raw.startswith(_MAGIC):
        if not password:
            raise ValueError("Backup is encrypted; provide password")
        raw = decrypt_bytes(raw, password)

    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp_zip = Path(tmp.name)
    try:
        tmp_zip.write_bytes(raw)
        restored: list[str] = []
        with zipfile.ZipFile(tmp_zip) as zf:
            if "manifest.sha256" not in zf.namelist():
                raise ValueError("Backup missing manifest.sha256")
            expected: dict[str, str] = {}
            for ln in zf.read("manifest.sha256").decode("utf-8").splitlines():
                if ln.strip():
                    digest, rel = ln.split(None, 1)
                    expected[rel.strip()] = digest.strip()

            for info in zf.infolist():
                if info.filename == "manifest.sha256":
                    continue
                target_file = (dst / info.filename).resolve()
                if not target_file.is_relative_to(dst):
                    raise ValueError(f"Unsafe path in backup: {info.filename}")
                payload = zf.read(info.filename)
                exp_hash = expected.get(info.filename)
                if not exp_hash or hashlib.sha256(payload).hexdigest() != exp_hash:
                    raise ValueError(f"SHA-256 verification failed for {info.filename}")
                target_file.parent.mkdir(parents=True, exist_ok=True)
                target_file.write_bytes(payload)
                restored.append(info.filename)
        return restored
    finally:
        tmp_zip.unlink(missing_ok=True)


def verify_backup(
    backup_path: str | Path,
    password: str | None = None,
) -> dict:
    """Decrypt (if encrypted) and verify archive manifest.sha256 integrity without writing extracted files."""
    src = Path(backup_path)
    raw = src.read_bytes()
    encrypted = raw.startswith(_MAGIC)
    if encrypted:
        if not password:
            raise ValueError("Backup is encrypted; provide password")
        raw = decrypt_bytes(raw, password)

    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        tmp_zip = Path(tmp.name)
    try:
        tmp_zip.write_bytes(raw)
        verified_files: list[str] = []
        with zipfile.ZipFile(tmp_zip) as zf:
            if "manifest.sha256" not in zf.namelist():
                raise ValueError("Backup missing manifest.sha256")
            expected: dict[str, str] = {}
            for ln in zf.read("manifest.sha256").decode("utf-8").splitlines():
                if ln.strip():
                    digest, rel = ln.split(None, 1)
                    expected[rel.strip()] = digest.strip()

            for info in zf.infolist():
                if info.filename == "manifest.sha256":
                    continue
                if info.filename.startswith(("/", "\\")) or ".." in Path(info.filename).parts:
                    raise ValueError(f"Unsafe path in backup: {info.filename}")
                payload = zf.read(info.filename)
                exp_hash = expected.get(info.filename)
                if not exp_hash or hashlib.sha256(payload).hexdigest() != exp_hash:
                    raise ValueError(f"SHA-256 verification failed for {info.filename}")
                verified_files.append(info.filename)
        return {
            "valid": True,
            "encrypted": encrypted,
            "file_count": len(verified_files),
            "files": verified_files,
        }
    finally:
        tmp_zip.unlink(missing_ok=True)


if __name__ == "__main__":
    ap = argparse.ArgumentParser(description="Staarken AAI offline backup & restore")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("backup")
    b.add_argument("--out", required=True, type=Path)
    b.add_argument("--password-env", default="")
    r = sub.add_parser("restore")
    r.add_argument("backup_file", type=Path)
    r.add_argument("--target", required=True, type=Path)
    r.add_argument("--password-env", default="")
    v = sub.add_parser("verify")
    v.add_argument("backup_file", type=Path)
    v.add_argument("--password-env", default="")
    args = ap.parse_args()
    pw = os.environ.get(args.password_env) if args.password_env else None
    if args.cmd == "backup":
        p = create_backup(args.out, password=pw)
        print(f"Backup written: {p}")
    elif args.cmd == "verify":
        res = verify_backup(args.backup_file, password=pw)
        print(f"Verified backup {args.backup_file}: files={res['file_count']} encrypted={res['encrypted']}")
    else:
        files = restore_backup(args.backup_file, args.target, password=pw)
        print(f"Restored and verified {len(files)} file(s) to {args.target}")
