"""Bounded upload storage, independent of application startup."""
from pathlib import Path

from fastapi import HTTPException, UploadFile


async def _save_upload(file: UploadFile, destination: Path, limit: int) -> int:
    size = 0
    try:
        with destination.open("wb") as output:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(400, detail=f"File exceeds {limit // (1024 * 1024)}MB limit")
                output.write(chunk)
        if not size:
            raise HTTPException(400, detail="Empty file uploaded")
        return size
    except Exception:
        destination.unlink(missing_ok=True)
        raise
