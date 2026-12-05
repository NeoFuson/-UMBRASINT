import hashlib
import zipfile
from pathlib import Path

from umbrasint.modules.metadata.extractor import analyze_file


def test_local_file_hashes_and_ooxml_metadata(tmp_path: Path) -> None:
    document = tmp_path / "document.docx"
    with zipfile.ZipFile(document, "w") as archive:
        archive.writestr(
            "docProps/core.xml",
            "<?xml version='1.0'?><cp:coreProperties xmlns:cp='urn:p' xmlns:dc='urn:dc'><dc:creator>Example Author</dc:creator></cp:coreProperties>",
        )
    evidence, issues, limitations = analyze_file(document, "lite")
    hashes = next(item for item in evidence if item.data_type == "file_hashes")
    assert hashes.value["sha256"] == hashlib.sha256(document.read_bytes()).hexdigest()
    metadata = next(item for item in evidence if item.data_type == "document_metadata")
    assert metadata.value["docProps/core.xml"]["creator"] == "Example Author"
    assert str(tmp_path) not in str([item.value for item in evidence])
    assert not issues
    assert any("never uploaded" in item for item in limitations)


def test_ooxml_entities_are_rejected_without_entity_expansion(tmp_path: Path) -> None:
    document = tmp_path / "malicious.docx"
    with zipfile.ZipFile(document, "w") as archive:
        archive.writestr(
            "docProps/core.xml",
            "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><root>&xxe;</root>",
        )
    evidence, issues, _ = analyze_file(document, "lite")
    assert any(issue.code == "metadata_parse_error" for issue in issues)
    assert not any(item.data_type == "document_metadata" for item in evidence)
