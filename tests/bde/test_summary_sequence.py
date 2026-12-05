from __future__ import annotations

import contextlib
import gzip
import io
import json
import struct
from typing import TYPE_CHECKING, BinaryIO

import pytest

from dissect.fve.bde import BDE, DatumSummarySequence
from dissect.fve.bde.c_bde import FVE_DATUM_ROLE, FVE_DATUM_TYPE, FVE_KEY_TYPE, c_bde
from dissect.fve.bde.information import Dataset, Datum
from dissect.fve.tools.info import main as fve_info_main
from tests._util import absolute_path, open_file_gz

if TYPE_CHECKING:
    from pathlib import Path

BDE_DATA_DIR = absolute_path("_data/bde")
BDE_IMAGES = sorted(BDE_DATA_DIR.glob("*.bin.gz"))

# Distinctive markers used to prove that serialized summaries never contain payloads.
SECRET_TOP_ONE = b"SYNTHETIC-SECRET-TOP-ONE-aaaaaaaaaaaaaaaa"
SECRET_TOP_TWO = b"SYNTHETIC-SECRET-TOP-TWO-bbbbbbbbbbbbbbbb"
SECRET_NESTED_ONE = b"SYNTHETIC-SECRET-NESTED-ONE-cccccccccccc"
SECRET_NESTED_TWO = b"SYNTHETIC-SECRET-NESTED-TWO-dddddddddddd"


def _datum(role: int, type_: int, payload: bytes = b"", flags: int = 1) -> bytes:
    """Build a well-formed FVE_DATUM frame with the given header fields and payload."""
    return struct.pack("<HHHH", 8 + len(payload), role, type_, flags) + payload


def _dataset_buffer(area: bytes, *, start_offset: int = 48) -> bytes:
    """Wrap datum area bytes in a minimal FVE_DATASET header."""
    total_size = start_offset + len(area)
    header = struct.pack("<IIII", total_size, 2, start_offset, total_size)
    header += b"\x00" * 16  # Identification
    header += struct.pack("<IHH", 0, 0, 0)  # NonceCounter, FvekType, FvekPrefType
    header += struct.pack("<Q", 0)  # CreationTime
    assert len(header) == 48
    return header + area


def _synthetic_dataset() -> Dataset:
    """Build a Dataset containing unknown records, nesting and duplicate types.

    Layout:
        0: unknown top-level role/type (0x0042/0x00FF) with secret payload
        1: known DESCRIPTION/UNICODE
        2: VMK_INFO complex with five children:
             2.0: unknown type 0x00FE (first duplicate)
             2.1: UNICODE label
             2.2: unknown type 0x00FE (second duplicate, same type)
             2.3: AES_CCM_ENCRYPTED_KEY with secret payload
             2.4: STRETCH_KEY complex with one AES_CCM grandchild
        3: known FVEK AES_CCM record after the nested subtree
        4: second unknown top-level 0x0042/0x00FF (duplicate of record 0)
    """
    vmk_fixed = b"\x01" * 16 + struct.pack("<Q", 0) + struct.pack("<HH", 0, 0x0800)
    stretch_fixed = struct.pack("<HH", FVE_KEY_TYPE.STRETCH_KEY, 0x40) + b"\x55" * 16

    children = b""
    children += _datum(0x0000, 0x00FE, b"unknown-nested-one:" + SECRET_NESTED_ONE)
    children += _datum(
        FVE_DATUM_ROLE.PROPERTY,
        FVE_DATUM_TYPE.UNICODE,
        "VMK Label".encode("utf-16-le") + b"\x00\x00",
    )
    children += _datum(0x0000, 0x00FE, b"unknown-nested-two:" + SECRET_NESTED_TWO)
    children += _datum(
        FVE_DATUM_ROLE.PROPERTY,
        FVE_DATUM_TYPE.AES_CCM_ENCRYPTED_KEY,
        b"\x11" * len(c_bde.FVE_DATUM_AESCCM_ENC) + SECRET_NESTED_ONE,
    )
    grandchild = _datum(
        FVE_DATUM_ROLE.PROPERTY,
        FVE_DATUM_TYPE.AES_CCM_ENCRYPTED_KEY,
        b"\x22" * len(c_bde.FVE_DATUM_AESCCM_ENC) + SECRET_NESTED_TWO,
    )
    children += _datum(
        FVE_DATUM_ROLE.PROPERTY,
        FVE_DATUM_TYPE.STRETCH_KEY,
        stretch_fixed + grandchild,
    )

    area = b""
    area += _datum(0x0042, 0x00FF, b"unknown-top-one:" + SECRET_TOP_ONE)
    area += _datum(
        FVE_DATUM_ROLE.DESCRIPTION,
        FVE_DATUM_TYPE.UNICODE,
        "Synthetic Description".encode("utf-16-le") + b"\x00\x00",
    )
    area += _datum(
        FVE_DATUM_ROLE.VOLUME_MASTER_KEY_INFO,
        FVE_DATUM_TYPE.VOLUME_MASTER_KEY_INFO,
        vmk_fixed + children,
    )
    area += _datum(
        FVE_DATUM_ROLE.FULL_VOLUME_ENCRYPTION_KEY,
        FVE_DATUM_TYPE.AES_CCM_ENCRYPTED_KEY,
        b"\x33" * len(c_bde.FVE_DATUM_AESCCM_ENC) + SECRET_TOP_TWO,
    )
    area += _datum(0x0042, 0x00FF, b"unknown-top-two-payload")

    return Dataset(io.BytesIO(_dataset_buffer(area)))


def test_summary_sequence_real_aes128(bde_aes_128: BinaryIO) -> None:
    bde_obj = BDE(bde_aes_128)
    dataset = bde_obj.information.dataset

    sequence = bde_obj.summary_sequence()
    assert isinstance(sequence, DatumSummarySequence)
    assert bde_obj.summary() is sequence
    assert dataset.summary() is sequence
    assert dataset.summary_sequence() is sequence
    assert len(sequence) == 7
    assert [summary.path for summary in sequence] == [
        (0,),
        (1,),
        (1, 0),
        (1, 0, 0),
        (1, 1),
        (2,),
        (3,),
    ]
    assert [summary.depth for summary in sequence] == [0, 0, 1, 2, 1, 0, 0]
    assert [summary.sequence for summary in sequence] == list(range(7))

    first = sequence[0]
    assert first.type == FVE_DATUM_TYPE.UNICODE
    assert first.type_name == "UNICODE"
    assert first.role == FVE_DATUM_ROLE.DESCRIPTION
    assert first.role_name == "DESCRIPTION"
    assert first.size == 0x52
    assert first.known is True
    assert first.unknown is False
    assert first.record_sha256 is not None
    assert len(first.record_sha256) == 64
    assert first.offset == dataset.offset + first.dataset_offset
    assert first.dataset_offset == dataset.header.StartOffset

    vmk_summary = sequence[1]
    assert vmk_summary.datum_class == "VmkInfoDatum"
    assert vmk_summary.complex is True
    assert vmk_summary.child_count == 2

    assert sequence.unknown_records() == []
    assert dataset.summaries is dataset.summaries
    assert len(dataset.summaries) == 7

    # A single parsed datum can also produce its own summary.
    datum_summary = dataset.data[0].summary()
    assert datum_summary.type == FVE_DATUM_TYPE.UNICODE
    assert datum_summary.size == dataset.data[0].size
    assert datum_summary.record_sha256 == first.record_sha256


@pytest.mark.parametrize("image_path", BDE_IMAGES, ids=lambda path: path.name)
def test_summary_sequence_all_fixtures(image_path: Path) -> None:
    with gzip.open(image_path, "rb") as fh:
        bde_obj = BDE(fh)
        dataset = bde_obj.information.dataset
        sequence = dataset.summary_sequence()

    assert len(sequence) >= 1
    for summary in sequence:
        # Every shipped fixture must frame cleanly after the nesting fixes.
        assert not summary.truncated
        assert summary.parse_error is None
        assert summary.offset == dataset.offset + summary.dataset_offset

        size, role, type_, flags = struct.unpack_from("<HHHH", dataset._buf, summary.dataset_offset)
        assert (size, role, type_, flags) == (
            summary.size,
            summary.role,
            summary.type,
            summary.flags,
        )

    assert len(sequence.filter(depth=0)) == len(dataset.data)
    # The sequence must serialize as plain JSON with no bytes payloads.
    parsed = json.loads(sequence.to_json())
    assert len(parsed) == len(sequence)
    for item in parsed:
        assert all(not isinstance(value, bytes) for value in item.values())


def test_summary_preserves_unknowns_nesting_duplicates_and_continuation() -> None:
    dataset = _synthetic_dataset()

    # The existing parsing path still works and continues past unknown records.
    assert dataset.find_description() == "Synthetic Description"
    top_classes = [type(datum).__name__ for datum in dataset.data]
    assert top_classes == [
        "Datum",
        "UnicodeDatum",
        "VmkInfoDatum",
        "AesCcmEncryptedDatum",
        "Datum",
    ]

    # The unknown evidence bytes remain accessible on the parsed generic datum.
    unknown_top = dataset.data[0]
    assert isinstance(unknown_top, Datum)
    assert unknown_top.data_segment == b"unknown-top-one:" + SECRET_TOP_ONE

    sequence = dataset.summary_sequence()
    assert len(sequence) == 11
    assert [summary.path for summary in sequence] == [
        (0,),
        (1,),
        (2,),
        (2, 0),
        (2, 1),
        (2, 2),
        (2, 3),
        (2, 4),
        (2, 4, 0),
        (3,),
        (4,),
    ]
    assert [summary.depth for summary in sequence] == [0, 0, 0, 1, 1, 1, 1, 1, 2, 0, 0]

    # Unknown items retain raw type/role values, names, length and position.
    unknowns = sequence.unknown_records()
    assert [(summary.sequence, summary.role, summary.type) for summary in unknowns] == [
        (0, 0x0042, 0x00FF),
        (3, 0x0000, 0x00FE),
        (5, 0x0000, 0x00FE),
        (10, 0x0042, 0x00FF),
    ]
    assert all(summary.role_name is None or summary.type_name is None for summary in unknowns)
    assert sequence[0].type_label == "UNKNOWN_TYPE_0x00FF"
    assert sequence[0].role_label == "UNKNOWN_ROLE_0x0042"

    # Same type multiple records are distinct sequence entries with distinct locations.
    top_unknowns = sequence.by_type(0x00FF)
    assert [summary.path for summary in top_unknowns] == [(0,), (4,)]
    assert len({summary.offset for summary in top_unknowns}) == 2
    nested_unknowns = sequence.by_type(FVE_DATUM_TYPE(0x00FE))
    assert [summary.path for summary in nested_unknowns] == [(2, 0), (2, 2)]
    assert [summary.sequence for summary in nested_unknowns] == [3, 5]

    # Known entries after unknown/nested subtrees are still present and correctly typed.
    description = sequence.by_type(FVE_DATUM_TYPE.UNICODE)
    assert [summary.path for summary in description] == [(1,), (2, 1)]
    fvek = sequence.by_role(FVE_DATUM_ROLE.FULL_VOLUME_ENCRYPTION_KEY)
    assert len(fvek) == 1
    assert fvek[0].path == (3,)
    assert fvek[0].type_name == "AES_CCM_ENCRYPTED_KEY"

    # Nesting offsets follow the fixed struct prefixes exactly.
    vmk_summary = sequence[2]
    first_child = sequence[3]
    assert first_child.dataset_offset == vmk_summary.dataset_offset + 8 + len(c_bde.FVE_DATUM_VMK_INFO)
    stretch_summary = sequence[7]
    grandchild = sequence[8]
    assert stretch_summary.type_name == "STRETCH_KEY"
    assert stretch_summary.child_count == 1
    assert grandchild.depth == 2
    assert grandchild.dataset_offset == stretch_summary.dataset_offset + 8 + len(c_bde.FVE_DATUM_STRETCH_KEY)

    # Offsets point at headers whose raw fields match the summary.
    buf = dataset._buf
    for summary in sequence:
        raw = struct.unpack_from("<HHHH", buf, summary.dataset_offset)
        assert raw == (summary.size, summary.role, summary.type, summary.flags)
        assert summary.offset == summary.dataset_offset

    # Sequence API behaves like an ordered collection with filtering/serialization.
    assert sequence[0].sequence == 0
    assert len(sequence[0:3]) == 3
    assert isinstance(sequence[0:2], DatumSummarySequence)
    assert len(sequence.filter(known=True)) == 7
    assert len(sequence.filter(known=False)) == 4
    assert len(sequence.filter(depth=2)) == 1
    assert json.loads(sequence.to_json())[-1]["path"] == [4]
    assert "unknown=4" in repr(sequence)


def test_summary_sequence_never_contains_key_material() -> None:
    dataset = _synthetic_dataset()
    sequence = dataset.summary_sequence()
    serialized = sequence.to_json() + "\n" + sequence.render()

    for secret in (SECRET_TOP_ONE, SECRET_TOP_TWO, SECRET_NESTED_ONE, SECRET_NESTED_TWO):
        assert secret.decode("latin-1") not in serialized
        assert secret.hex() not in serialized

    for item in sequence.to_list():
        for value in item.values():
            assert not isinstance(value, bytes)
        assert "data" not in item
        assert "payload" not in item


def test_summary_on_unlocked_real_volume_has_no_plaintext_keys(bde_aes_128: BinaryIO) -> None:
    bde_obj = BDE(bde_aes_128)
    bde_obj.unlock_with_passphrase("password12!@")
    assert bde_obj.unlocked
    assert isinstance(bde_obj._fvek, bytes)
    assert isinstance(bde_obj._vmk, bytes)

    serialized = bde_obj.summary_sequence().to_json() + "\n" + bde_obj.summary_sequence().render()
    assert bde_obj._fvek.hex() not in serialized
    assert bde_obj._vmk.hex() not in serialized


def test_summary_malformed_nested_frame_is_isolated() -> None:
    vmk_fixed = b"\x01" * 16 + struct.pack("<Q", 0) + struct.pack("<HH", 0, 0)
    # Child header declares 0x200 bytes but only a handful of bytes follow.
    bad_child = struct.pack("<HHHH", 0x0200, 0x0000, 0x00FE, 1) + b"\xaa" * 16
    vmk = _datum(FVE_DATUM_ROLE.VOLUME_MASTER_KEY_INFO, FVE_DATUM_TYPE.VOLUME_MASTER_KEY_INFO, vmk_fixed + bad_child)
    after = _datum(
        FVE_DATUM_ROLE.DESCRIPTION,
        FVE_DATUM_TYPE.UNICODE,
        "After".encode("utf-16-le") + b"\x00\x00",
    )

    dataset = Dataset(io.BytesIO(_dataset_buffer(vmk + after)))
    sequence = dataset.summary_sequence()

    truncated = [summary for summary in sequence if summary.truncated]
    assert len(truncated) == 1
    assert truncated[0].type == 0x00FE
    assert truncated[0].parse_error

    # The valid top-level record after the damaged subtree is still handed over.
    assert any(summary.path == (1,) and summary.type_name == "UNICODE" for summary in sequence)


def test_summary_surfaces_genuine_unknown_roles_in_recovery_password() -> None:
    with contextlib.contextmanager(open_file_gz)("_data/bde/recovery_password.bin.gz") as fh:
        bde_obj = BDE(fh)
        sequence = bde_obj.summary_sequence()

    unknown = sequence.unknown_records()
    aes_ccm_type = int(FVE_DATUM_TYPE.AES_CCM_ENCRYPTED_KEY)
    assert {(summary.role, summary.type) for summary in unknown} == {
        (0x0012, aes_ccm_type),
        (0x0013, aes_ccm_type),
    }
    assert all(not summary.truncated and summary.parse_error is None for summary in unknown)
    assert all(summary.type_name == "AES_CCM_ENCRYPTED_KEY" for summary in unknown)
    assert all(summary.depth == 2 for summary in unknown)


def test_fve_info_cli_json(capsys: pytest.CaptureFixture[str]) -> None:
    image = BDE_DATA_DIR / "aes_128.bin.gz"
    rc = fve_info_main(["--json", str(image)])
    assert rc == 0

    records = json.loads(capsys.readouterr().out)
    assert len(records) == 7
    assert records[0]["type_label"] == "UNICODE"
    assert records[0]["role_label"] == "DESCRIPTION"
    assert records[0]["offset_hex"] == "0x21f0070"


def test_fve_info_cli_text_report_and_unknown_only(capsys: pytest.CaptureFixture[str]) -> None:
    image = BDE_DATA_DIR / "recovery_password.bin.gz"

    assert fve_info_main([str(image)]) == 0
    report = capsys.readouterr().out
    assert "BitLocker datum summary sequence" in report
    assert "UNKNOWN_ROLE_0x0012" in report
    assert "Unrecognized evidence" in report

    assert fve_info_main(["--json", "--unknown-only", str(image)]) == 0
    records = json.loads(capsys.readouterr().out)
    assert len(records) == 2
    assert {record["role"] for record in records} == {0x0012, 0x0013}


def test_fve_info_cli_missing_file(capsys: pytest.CaptureFixture[str], tmp_path: Path) -> None:
    rc = fve_info_main([str(tmp_path / "does-not-exist.img")])
    assert rc == 1
    captured = capsys.readouterr()
    assert "doesn't exist" in captured.err
