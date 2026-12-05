"""Bounded, non-executing metadata extraction from explicitly supplied files."""

from __future__ import annotations

import hashlib
import mimetypes
import stat
import warnings
import zipfile
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

from umbrasint.core.exceptions import ValidationError
from umbrasint.core.models import DataOrigin, Evidence, Issue, VerificationStatus
from umbrasint.evidence import EvidenceFactory
from umbrasint.utils.text import truncate

MAX_FILE_BYTES = {"lite": 25_000_000, "balanced": 100_000_000, "performance": 250_000_000}


def validate_file(path: str | Path, profile: str = "balanced") -> Path:
    try:
        resolved = Path(path).expanduser().resolve(strict=True)
        info = resolved.stat()
    except OSError as exc:
        raise ValidationError(f"Cannot access supplied file: {type(exc).__name__}") from exc
    if not stat.S_ISREG(info.st_mode):
        raise ValidationError("Only regular files can be analyzed")
    if info.st_size > MAX_FILE_BYTES[profile]:
        raise ValidationError(
            f"File exceeds the {profile} profile limit of {MAX_FILE_BYTES[profile]} bytes"
        )
    return resolved


def _safe_value(value: Any, limit: int = 1000) -> Any:
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, bytes):
        return {"bytes_length": len(value), "hex_preview": value[:64].hex()}
    if isinstance(value, (list, tuple)):
        return [_safe_value(item, limit) for item in value[:100]]
    if isinstance(value, dict):
        return {str(key): _safe_value(item, limit) for key, item in list(value.items())[:100]}
    return truncate(str(value).replace("\x00", ""), limit)


def detect_mime(path: Path, header: bytes) -> str:
    signatures = (
        (b"%PDF-", "application/pdf"),
        (b"\x89PNG\r\n\x1a\n", "image/png"),
        (b"\xff\xd8\xff", "image/jpeg"),
        (b"GIF87a", "image/gif"),
        (b"GIF89a", "image/gif"),
        (b"PK\x03\x04", "application/zip"),
        (b"\x1f\x8b", "application/gzip"),
    )
    for signature, mime in signatures:
        if header.startswith(signature):
            if mime == "application/zip":
                suffix_mime = mimetypes.guess_type(path.name)[0]
                if suffix_mime and "officedocument" in suffix_mime:
                    return suffix_mime
            return mime
    return mimetypes.guess_type(path.name)[0] or "application/octet-stream"


def analyze_file(path: Path, profile: str) -> tuple[list[Evidence], list[Issue], list[str]]:
    path = validate_file(path, profile)
    factory = EvidenceFactory()
    entity = path.name
    evidence: list[Evidence] = []
    issues: list[Issue] = []
    limitations = [
        "Analysis is local and non-executing. Files are never uploaded automatically.",
        "Filesystem timestamps describe the supplied copy and are not proof of original authorship or creation time.",
    ]
    sha256 = hashlib.sha256()
    sha1 = hashlib.sha1()
    with path.open("rb") as handle:
        header = handle.read(64)
        sha256.update(header)
        sha1.update(header)
        while chunk := handle.read(1024 * 1024):
            sha256.update(chunk)
            sha1.update(chunk)
    info = path.stat()
    evidence.extend(
        [
            factory.create(
                entity_type="file",
                entity_value=entity,
                data_type="file_hashes",
                value={"sha256": sha256.hexdigest(), "sha1": sha1.hexdigest()},
                source="user_supplied_file",
                provider="local_metadata",
                confidence_rule="local_file",
                verification_status=VerificationStatus.USER_PROVIDED,
                data_origin=DataOrigin.USER_PROVIDED,
            ),
            factory.create(
                entity_type="file",
                entity_value=entity,
                data_type="file_properties",
                value={
                    "filename": entity,
                    "size_bytes": info.st_size,
                    "modified_at": datetime.fromtimestamp(info.st_mtime, UTC).isoformat(),
                    "metadata_changed_at": datetime.fromtimestamp(info.st_ctime, UTC).isoformat(),
                    "mime": detect_mime(path, header),
                    "mime_detection": "magic bytes and filename mapping; no libmagic dependency",
                },
                source="user_supplied_file",
                provider="local_metadata",
                confidence_rule="local_file",
                verification_status=VerificationStatus.USER_PROVIDED,
                data_origin=DataOrigin.USER_PROVIDED,
            ),
        ]
    )
    mime = detect_mime(path, header)
    if mime.startswith("image/"):
        try:
            from PIL import ExifTags, Image

            with warnings.catch_warnings():
                warnings.simplefilter("error", Image.DecompressionBombWarning)
                with Image.open(path) as image:
                    exif = image.getexif()
                    image_data = {
                        "format": image.format,
                        "mode": image.mode,
                        "width": image.width,
                        "height": image.height,
                        "exif": {
                            str(ExifTags.TAGS.get(tag, tag)): _safe_value(value)
                            for tag, value in list(exif.items())[:200]
                        },
                    }
            evidence.append(_user_metadata(factory, entity, "image_metadata", image_data, "pillow"))
        except ImportError:
            limitations.append(
                "Pillow is not installed; EXIF extraction was skipped. Install umbrasint[metadata]."
            )
        except Exception as exc:
            issues.append(
                Issue(
                    source="pillow",
                    message=f"Image metadata could not be parsed: {type(exc).__name__}",
                    code="metadata_parse_error",
                )
            )
    if mime == "application/pdf":
        try:
            from pypdf import PdfReader

            reader = PdfReader(path, strict=False)
            metadata = reader.metadata
            pdf_data = {
                "encrypted": reader.is_encrypted,
                "pages": len(reader.pages) if not reader.is_encrypted else None,
                "metadata": {
                    str(key): _safe_value(value)
                    for key, value in list((metadata or {}).items())[:200]
                },
            }
            evidence.append(_user_metadata(factory, entity, "pdf_metadata", pdf_data, "pypdf"))
        except ImportError:
            limitations.append(
                "pypdf is not installed; PDF metadata extraction was skipped. Install umbrasint[metadata]."
            )
        except Exception as exc:
            issues.append(
                Issue(
                    source="pypdf",
                    message=f"PDF metadata could not be parsed: {type(exc).__name__}",
                    code="metadata_parse_error",
                )
            )
    if mime == "application/zip" or "officedocument" in mime:
        try:
            document = _office_metadata(path)
            if document:
                evidence.append(
                    _user_metadata(factory, entity, "document_metadata", document, "zip_ooxml")
                )
        except (OSError, zipfile.BadZipFile, ElementTree.ParseError, ValueError) as exc:
            issues.append(
                Issue(
                    source="zip_ooxml",
                    message=f"Document metadata could not be parsed: {type(exc).__name__}",
                    code="metadata_parse_error",
                )
            )
    return evidence, issues, limitations


def _user_metadata(
    factory: EvidenceFactory, entity: str, data_type: str, value: Any, parser: str
) -> Evidence:
    return factory.create(
        entity_type="file",
        entity_value=entity,
        data_type=data_type,
        value=value,
        source="user_supplied_file",
        provider="local_metadata",
        confidence_rule="local_file",
        verification_status=VerificationStatus.USER_PROVIDED,
        data_origin=DataOrigin.USER_PROVIDED,
        metadata={"parser": parser, "file_executed": False, "external_upload": False},
    )


def _office_metadata(path: Path) -> dict[str, Any]:
    result: dict[str, Any] = {}
    with zipfile.ZipFile(path) as archive:
        names = set(archive.namelist())
        for member in ("docProps/core.xml", "docProps/app.xml"):
            if member not in names:
                continue
            info = archive.getinfo(member)
            if info.file_size > 1_000_000:
                raise ValueError("OOXML metadata member is too large")
            content = archive.read(member)
            if b"<!DOCTYPE" in content.upper() or b"<!ENTITY" in content.upper():
                raise ValueError("DTD/entity declarations are not accepted in document metadata")
            root = ElementTree.fromstring(content)
            result[member] = {
                element.tag.rsplit("}", 1)[-1]: _safe_value(element.text)
                for element in root.iter()
                if element is not root and element.text and element.text.strip()
            }
    return result
