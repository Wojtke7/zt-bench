from __future__ import annotations

import hashlib
import tarfile
from pathlib import Path


def export_session(session_dir: Path) -> tuple[Path, str]:
    """Write <session>.tar.gz and a sha256sum-compatible <session>.tar.gz.sha256."""
    session_dir = session_dir.resolve()
    if not (session_dir / "session.json").exists():
        raise FileNotFoundError(f"{session_dir}: no session.json")
    archive = session_dir.with_name(session_dir.name + ".tar.gz")
    with tarfile.open(archive, "w:gz") as tar:
        tar.add(session_dir, arcname=session_dir.name)
    digest = hashlib.sha256()
    with open(archive, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    checksum = digest.hexdigest()
    Path(f"{archive}.sha256").write_text(f"{checksum}  {archive.name}\n")
    return archive, checksum
