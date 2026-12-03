"""Scan a container image by unpacking its filesystem (no container is run).

Uses docker or podman to pull and export the image, then scans the unpacked
root in filesystem mode. Pin images by digest (name@sha256:...) for
reproducible measurements.
"""

from __future__ import annotations

import shutil
import subprocess
import tarfile
import tempfile
from contextlib import contextmanager


class ImageError(RuntimeError):
    pass


def _engine() -> str:
    for name in ("podman", "docker"):
        if shutil.which(name):
            return name
    raise ImageError("scanning images needs podman or docker on PATH")


def _run(argv: list[str]) -> str:
    proc = subprocess.run(argv, capture_output=True, text=True)
    if proc.returncode != 0:
        raise ImageError(f"{' '.join(argv)} failed: {proc.stderr.strip()}")
    return proc.stdout.strip()


def _safe_members(tar: tarfile.TarFile):
    for m in tar.getmembers():
        name = m.name.lstrip("/")
        if name.startswith("..") or "/../" in name or m.isdev():
            continue
        if m.issym() or m.islnk():
            # keep links (configs often are), they are resolved inside root by Host.path
            pass
        m.name = name
        m.mode = (m.mode | 0o600) & 0o777
        yield m


@contextmanager
def unpacked(ref: str, platform: str | None = None):
    """Yield (rootfs_path, image_info)."""
    eng = _engine()
    pull = [eng, "pull", "-q"] + (["--platform", platform] if platform else []) + [ref]
    _run(pull)
    digests = _run([eng, "image", "inspect", "--format", "{{json .RepoDigests}}", ref])
    image_id = _run([eng, "image", "inspect", "--format", "{{.Id}}", ref])
    cid = _run(
        [eng, "create"] + (["--platform", platform] if platform else []) + [ref, "/bin/true"]
    )
    tmp = tempfile.mkdtemp(prefix="qdaycheck-img-")
    try:
        tar_path = f"{tmp}/fs.tar"
        _run([eng, "export", "-o", tar_path, cid])
        root = f"{tmp}/root"
        with tarfile.open(tar_path) as tar:
            kwargs = {"filter": "fully_trusted"} if hasattr(tarfile, "data_filter") else {}
            tar.extractall(root, members=_safe_members(tar), **kwargs)  # noqa: S202
        yield (
            root,
            {
                "ref": ref,
                "id": image_id,
                "repo_digests": digests,
                "engine": eng,
                "platform": platform,
            },
        )
    finally:
        subprocess.run([eng, "rm", "-f", cid], capture_output=True)
        shutil.rmtree(tmp, ignore_errors=True)
