"""Bound archive work before tools or extraction can consume disk and memory."""
import os
from pathlib import Path, PurePosixPath
import stat
import zipfile


def validate_members(archive):
    max_files = int(os.environ.get("AEGIS_ARCHIVE_MAX_FILES", "100000"))
    max_total = int(os.environ.get("AEGIS_ARCHIVE_MAX_BYTES", str(2 * 1024**3)))
    max_member = int(os.environ.get("AEGIS_ARCHIVE_MAX_MEMBER_BYTES", str(512 * 1024**2)))
    if min(max_files, max_total, max_member) <= 0:
        raise ValueError("Archive limits must be positive")
    members = archive.infolist()
    if len(members) > max_files:
        raise ValueError("Archive exceeds file-count limit")
    total = 0
    for member in members:
        name = member.orig_filename
        parts = PurePosixPath(name).parts
        if (not parts or name.startswith(("/", "\\")) or "\\" in name
                or "\x00" in name or ".." in parts or any(":" in part for part in parts)
                or stat.S_ISLNK(member.external_attr >> 16)):
            raise ValueError("Invalid archive path or symbolic link")
        total += member.file_size
        if member.file_size > max_member or total > max_total:
            raise ValueError("Archive exceeds expanded-size limit")
    return members


def validate_archive(path):
    with zipfile.ZipFile(path) as archive:
        validate_members(archive)


def copy_member(archive, member, target):
    """Copy in chunks; ZipFile also checks declared size and CRC while reading."""
    target = Path(target)
    target.parent.mkdir(parents=True, exist_ok=True)
    with archive.open(member) as source, target.open("wb") as destination:
        remaining = member.file_size
        while chunk := source.read(min(1024**2, remaining + 1)):
            remaining -= len(chunk)
            if remaining < 0:
                raise ValueError("Archive member exceeds declared size")
            destination.write(chunk)


def extract_archive(path, destination):
    root = Path(destination).resolve()
    with zipfile.ZipFile(path) as archive:
        members = validate_members(archive)
        for member in members:
            target = (root / member.filename).resolve()
            if not target.is_relative_to(root):
                raise ValueError("Archive path escaped extraction directory")
            if member.is_dir():
                target.mkdir(parents=True, exist_ok=True)
            else:
                copy_member(archive, member, target)
