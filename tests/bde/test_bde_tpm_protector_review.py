"""Integration tests for reviewing BitLocker TPM protectors without a TPM or an unlocked volume.

These tests build fully synthetic, on-disk-format BitLocker information blocks in memory. The
material never contains real keys: the public/private areas of the TPM blobs and every encrypted
key payload are fixed dummy bytes that exist only so the on-disk structures have the declared
lengths. The tests exercise the complete review path:

* protector discovery from volume metadata (boot sector -> information block -> dataset -> VMK),
* nested TPM information parsing (the big-endian TPM datum nested in a little-endian datum),
* non-sensitive review results (PCR selection and digest algorithm only),
* evidence gaps when material is missing or cannot be interpreted.

A PCR selection always stays attached to its own protector. A protector whose material is missing
or unparseable keeps an explicit gap and never borrows PCR or digest information from another
protector to complete its conclusion.
"""

from __future__ import annotations

from binascii import crc32
from io import BytesIO
from typing import TYPE_CHECKING, Any
from uuid import UUID

import pytest

from dissect.fve.bde import bde, is_bde_volume
from dissect.fve.bde.c_bde import (
    BITLOCKER_SIGNATURE,
    FVE_DATUM_ROLE,
    FVE_DATUM_TYPE,
    FVE_KEY_PROTECTOR,
    FVE_KEY_TYPE,
    FVE_STATE,
    INFORMATION_OFFSET_GUID,
    c_bde,
)
from dissect.fve.bde.c_tpm import c_tpm
from dissect.fve.bde.information import Datum, TpmEncryptedBlobDatum, VmkInfoDatum

if TYPE_CHECKING:
    from collections.abc import Sequence

# Fixed dummy material. These values are not keys: they only give the on-disk length-prefixed
# structures parseable content.
DUMMY_PUBLIC = b"SYNTHETIC-TPM-PUBLIC-AREA"
DUMMY_PRIVATE = b"SYNTHETIC-TPM-PRIVATE-AREA"
DUMMY_FVEK_PAYLOAD = b"\x55" * 48
DUMMY_SALT = b"\x33" * 16
DUMMY_MAC = b"\x44" * 16
DUMMY_VMK_PAYLOAD = b"\x66" * 32

# A fixed point in time (2024-01-01 UTC) so the material is deterministic.
DUMMY_WIN_TIMESTAMP = 133483968000000000

DATASET_IDENTIFICATION = UUID("11111111-2222-3333-4444-555555555555")
SECTOR_SIZE = 512
INFORMATION_OFFSETS = (0x600, 0x1600, 0x2600)

# Digest length -> algorithm name as exposed by TpmEncryptedBlobDatum.pcr_digest_algo.
DIGEST_ALGO_BY_SIZE = {
    c_tpm.TPM2_SHA1_DIGEST_SIZE: "sha1",
    c_tpm.TPM2_SHA256_DIGEST_SIZE: "sha256",
    c_tpm.TPM2_SHA384_DIGEST_SIZE: "sha384",
    c_tpm.TPM2_SHA512_DIGEST_SIZE: "sha512",
}

# Deterministic, distinct digest stand-ins per protector so sources cannot be confused. The
# digest itself is a policy digest of the PCR state, not a key, but it is still asserted on only
# through length/algorithm so the review output stays non-sensitive.
PROTECTOR_TPM_PCR7 = UUID("aaaaaaaa-0000-4000-8000-000000000001")
PROTECTOR_TPM_PIN_MULTI = UUID("bbbbbbbb-0000-4000-8000-000000000002")
PROTECTOR_PASSPHRASE = UUID("cccccccc-0000-4000-8000-000000000003")
PROTECTOR_TPM_UNKNOWN_ALGO = UUID("dddddddd-0000-4000-8000-000000000004")
PROTECTOR_TPM_EMPTY_SELECTION = UUID("eeeeeeee-0000-4000-8000-000000000005")
PROTECTOR_TPM_MISSING_BLOB = UUID("ffffffff-0000-4000-8000-000000000006")


# ---------------------------------------------------------------------------
# On-disk material builders (little-endian FVE datums wrapping big-endian TPM)
# ---------------------------------------------------------------------------


def _datum(role: FVE_DATUM_ROLE, type_: FVE_DATUM_TYPE, payload: bytes) -> bytes:
    """Serialize one outer FVE datum. Outer datum headers are little-endian."""
    return c_bde.FVE_DATUM(Size=len(c_bde.FVE_DATUM) + len(payload), Role=role, Type=type_, Flags=0).dumps() + payload


def _tpm_blob_datum(
    legacy_pcr_bitmap: int,
    pcr_selection: int,
    pcr_selection_size: int,
    digest: bytes,
    *,
    public: bytes = DUMMY_PUBLIC,
    private: bytes = DUMMY_PRIVATE,
    truncate: int = 0,
) -> bytes:
    """Serialize a nested TPM encrypted blob datum.

    The inner TPM structure is big-endian (TPM wire format), including the PCR selection bitmap.
    ``truncate`` drops bytes from the end of the serialized inner structure to create material
    that cannot be interpreted.
    """
    inner = c_tpm.FVE_DATUM_TPM_ENC_BLOB(
        PcrBitmap=legacy_pcr_bitmap,
        PublicSize=len(public),
        Public=public,
        PrivateSize=len(private),
        Private=private,
        PcrDigestSize=len(digest),
        PcrDigest=digest,
        PcrBitmapSize=pcr_selection_size,
        PcrBitmap2=pcr_selection.to_bytes(pcr_selection_size, "big"),
    ).dumps()
    if truncate:
        inner = inner[:-truncate]
    return _datum(FVE_DATUM_ROLE.PROPERTY, FVE_DATUM_TYPE.TPM_ENCRYPTED_BLOB, inner)


def _stretch_key_datum() -> bytes:
    payload = c_bde.FVE_DATUM_STRETCH_KEY(
        KeyType=FVE_KEY_TYPE.STRETCH_KEY,
        KeyFlags=0,
        Salt=DUMMY_SALT,
    ).dumps()
    return _datum(FVE_DATUM_ROLE.PROPERTY, FVE_DATUM_TYPE.STRETCH_KEY, payload)


def _aes_ccm_key_datum(counter: int, payload: bytes = DUMMY_VMK_PAYLOAD) -> bytes:
    payload = (
        c_bde.FVE_DATUM_AESCCM_ENC(
            Nonce=c_bde.FVE_NONCE(DateTime=DUMMY_WIN_TIMESTAMP, Counter=counter),
            MAC=DUMMY_MAC,
        ).dumps()
        + payload
    )
    return _datum(FVE_DATUM_ROLE.PROPERTY, FVE_DATUM_TYPE.AES_CCM_ENCRYPTED_KEY, payload)


def _vmk_datum(identifier: UUID, priority: FVE_KEY_PROTECTOR, properties: Sequence[bytes]) -> bytes:
    head = c_bde.FVE_DATUM_VMK_INFO(
        Identifier=identifier.bytes_le,
        DateTime=DUMMY_WIN_TIMESTAMP,
        VmkHints=0,
        Priority=int(priority),
    ).dumps()
    return _datum(
        FVE_DATUM_ROLE.VOLUME_MASTER_KEY_INFO,
        FVE_DATUM_TYPE.VOLUME_MASTER_KEY_INFO,
        head + b"".join(properties),
    )


def _fvek_datum() -> bytes:
    payload = (
        c_bde.FVE_DATUM_AESCCM_ENC(
            Nonce=c_bde.FVE_NONCE(DateTime=DUMMY_WIN_TIMESTAMP, Counter=9),
            MAC=DUMMY_MAC,
        ).dumps()
        + DUMMY_FVEK_PAYLOAD
    )
    return _datum(FVE_DATUM_ROLE.FULL_VOLUME_ENCRYPTION_KEY, FVE_DATUM_TYPE.AES_CCM_ENCRYPTED_KEY, payload)


def _information_block(datums: Sequence[bytes]) -> bytes:
    """Serialize a version 2 information block, including dataset and CRC validation."""
    datum_area = b"".join(datums)
    start_offset = len(c_bde.FVE_DATASET)
    end_offset = start_offset + len(datum_area)

    # Information size is reconstructed as HeaderSize << 4: align the full block to 16 bytes.
    # EndOffset stops the datum parser before the alignment padding.
    raw_size = len(c_bde.FVE_INFORMATION) + end_offset
    information_size = (raw_size + 15) & ~15
    dataset_size = information_size - len(c_bde.FVE_INFORMATION)

    dataset_header = c_bde.FVE_DATASET(
        Size=dataset_size,
        Version=1,
        StartOffset=start_offset,
        EndOffset=end_offset,
        Identification=DATASET_IDENTIFICATION.bytes_le,
        NonceCounter=1,
        FvekType=FVE_KEY_TYPE.AES_XTS_256,
        FvekPrefType=FVE_KEY_TYPE.AES_XTS_256,
        CreationTime=DUMMY_WIN_TIMESTAMP,
    ).dumps()
    dataset = dataset_header + datum_area + b"\x00" * (dataset_size - end_offset)

    information_header = c_bde.FVE_INFORMATION(
        Signature=BITLOCKER_SIGNATURE,
        HeaderSize=information_size >> 4,
        Version=2,
        CurrentState=FVE_STATE.ENCRYPTED,
        NextState=FVE_STATE.ENCRYPTED,
        StateOffset=0,
        StateSize=0,
        VirtualizedSectors=0,
        InformationOffset=[*INFORMATION_OFFSETS, 0][:3],
    ).dumps()

    buffer = information_header + dataset
    validation = c_bde.FVE_VALIDATION(Size=len(c_bde.FVE_VALIDATION), Version=2, Crc32=crc32(buffer)).dumps()
    # Version 2 information blocks carry an integrity check datum after the CRC validation. A
    # review never unlocks the volume, so the encrypted datum content is irrelevant; an empty
    # property datum keeps the layout parseable without embedding any key.
    integrity_check = _datum(FVE_DATUM_ROLE.PROPERTY, FVE_DATUM_TYPE.ERASED, b"")
    return buffer + validation + integrity_check


def _boot_sector() -> bytes:
    boot = bytearray(c_bde.BOOT_SECTOR(b"\x00" * SECTOR_SIZE).dumps())
    boot[0:3] = b"\xeb\x52\x90"
    recognition = c_bde.FVE_GUID_RECOGNITION(
        Guid=INFORMATION_OFFSET_GUID.bytes_le,
        InformationOffset=[*INFORMATION_OFFSETS, 0][:3],
    ).dumps()
    recognition_offset = 0x1A0
    boot[recognition_offset : recognition_offset + len(recognition)] = recognition
    return bytes(boot)


def _synthetic_volume(protectors: Sequence[bytes]) -> BytesIO:
    """Lay out boot sector and replicated information blocks as an on-disk volume image.

    The same protector set is serialized into every information block, matching the on-disk
    replication of BitLocker metadata.
    """
    volume = bytearray(0x3600)
    volume[0:SECTOR_SIZE] = _boot_sector()

    block = _information_block([*protectors, _fvek_datum()])
    for offset in INFORMATION_OFFSETS:
        assert offset + len(block) <= len(volume)
        volume[offset : offset + len(block)] = block

    return BytesIO(bytes(volume))


# ---------------------------------------------------------------------------
# Fixture material
# ---------------------------------------------------------------------------


def _tpm_only_vmk(identifier: UUID, priority: FVE_KEY_PROTECTOR, blob: bytes) -> bytes:
    return _vmk_datum(identifier, priority, [_stretch_key_datum(), blob])


def _well_formed_protectors() -> list[bytes]:
    # TPM protector: PCR 7 only, SHA-256 policy digest. The legacy bitmap mirrors the selection.
    tpm_pcr7 = _tpm_only_vmk(
        PROTECTOR_TPM_PCR7,
        FVE_KEY_PROTECTOR.TPM,
        _tpm_blob_datum(0x80, 0x80, 4, b"\xa1" * c_tpm.TPM2_SHA256_DIGEST_SIZE),
    )
    # TPM+PIN protector: a different, multi-PCR selection (0, 7, 11) and a different digest
    # algorithm (SHA-1), proving each protector keeps its own PCR source.
    tpm_pin_multi = _tpm_only_vmk(
        PROTECTOR_TPM_PIN_MULTI,
        FVE_KEY_PROTECTOR.TPM_PIN,
        _tpm_blob_datum(0x881, 0x881, 3, b"\xb2" * c_tpm.TPM2_SHA1_DIGEST_SIZE),
    )
    # A non-TPM protector must not contribute any PCR information.
    passphrase = _vmk_datum(
        PROTECTOR_PASSPHRASE,
        FVE_KEY_PROTECTOR.PASSPHRASE,
        [_stretch_key_datum(), _aes_ccm_key_datum(1)],
    )
    return [tpm_pcr7, tpm_pin_multi, passphrase]


def _gap_protectors() -> list[bytes]:
    # Interpretable TPM protector with an unrecognized digest length: the PCR selection is
    # reviewable, but the digest algorithm is an evidence gap (pcr_digest_algo is None).
    unknown_algo = _tpm_only_vmk(
        PROTECTOR_TPM_UNKNOWN_ALGO,
        FVE_KEY_PROTECTOR.TPM,
        _tpm_blob_datum(0x04, 0x04, 1, b"\xc3" * 7),
    )
    # Interpretable TPM structure with an empty PCR selection: explicitly no measured PCRs.
    empty_selection = _tpm_only_vmk(
        PROTECTOR_TPM_EMPTY_SELECTION,
        FVE_KEY_PROTECTOR.TPM,
        _tpm_blob_datum(0x00, 0x00, 0, b"\xd4" * c_tpm.TPM2_SHA384_DIGEST_SIZE),
    )
    # A TPM-typed protector whose nested TPM blob is missing entirely.
    missing_blob = _vmk_datum(
        PROTECTOR_TPM_MISSING_BLOB,
        FVE_KEY_PROTECTOR.TPM,
        [_stretch_key_datum(), _aes_ccm_key_datum(2)],
    )
    return [unknown_algo, empty_selection, missing_blob]


@pytest.fixture
def review_volume() -> BytesIO:
    # The protector set is replicated into every information block like on-disk metadata.
    return _synthetic_volume(_well_formed_protectors())


@pytest.fixture
def gap_volume() -> BytesIO:
    return _synthetic_volume(_gap_protectors())


# ---------------------------------------------------------------------------
# Non-sensitive review helper (test-side reviewer; no TPM, no unlock)
# ---------------------------------------------------------------------------


def _on_disk_pcr_selection(blob: TpmEncryptedBlobDatum) -> list[int]:
    """Read the PCR selection as TPM wire format defines it: a big-endian bitmap.

    The on-disk TPM structure is parsed independently rather than reusing the library's
    ``pcr_policy`` view, so the test pins its expectation to the documented big-endian format of
    the wire bitmap and keeps the measurement policy tied to this specific blob.
    """
    on_disk = c_tpm.FVE_DATUM_TPM_ENC_BLOB(blob._data)
    bitmap = int.from_bytes(bytes(on_disk.PcrBitmap2), "big")
    return [index for index in range(bitmap.bit_length()) if (bitmap >> index) & 1]


def review_protectors(volume: BytesIO) -> list[dict[str, Any]]:
    """Produce a non-sensitive, per-protector review of the volume metadata.

    Each result is fully self-contained: PCR selection and digest algorithm information is read
    from that protector's own nested TPM datum. Missing or uninterpretable material yields an
    explicit gap, never information borrowed from another protector.
    """
    volume.seek(0)
    bde_obj = bde.BDE(volume)

    review: list[dict[str, Any]] = []
    for vmk in bde_obj.information.dataset.find_vmk():
        record: dict[str, Any] = {
            "identifier": str(vmk.identifier),
            "protector": vmk.priority,
            "tpm_present": False,
            "pcr_selection": None,
            "digest_algorithm": None,
            "digest_size": None,
            "evidence_gap": None,
        }

        blob = vmk.tpm_encrypted_blob()
        if blob is None:
            record["evidence_gap"] = "missing_tpm_blob"
            review.append(record)
            continue

        record["tpm_present"] = True
        record["pcr_selection"] = _on_disk_pcr_selection(blob)
        record["digest_algorithm"] = blob.pcr_digest_algo
        record["digest_size"] = len(blob.pcr_digest)
        if blob.pcr_digest_algo is None:
            record["evidence_gap"] = "unrecognized_digest_algorithm"
        review.append(record)

    return review


# ---------------------------------------------------------------------------
# Tests: discovery from volume metadata
# ---------------------------------------------------------------------------


def test_volume_is_discoverable_from_boot_sector(review_volume: BytesIO) -> None:
    assert is_bde_volume(review_volume)

    review_volume.seek(0)
    bde_obj = bde.BDE(review_volume)

    # The boot sector GUID recognition structure points at every replicated information block.
    assert bde_obj.boot_sector.information_offsets == list(INFORMATION_OFFSETS)
    assert [info.offset for info in bde_obj._available_information] == list(INFORMATION_OFFSETS)
    # CRC validation succeeds for every copy, using only on-disk metadata.
    assert [info.offset for info in bde_obj._valid_information] == list(INFORMATION_OFFSETS)
    assert bde_obj.information.is_valid()
    assert bde_obj.information.version == 2
    assert bde_obj.information.current_state == FVE_STATE.ENCRYPTED


def test_protector_discovery_returns_each_vmk_with_its_priority(review_volume: BytesIO) -> None:
    review_volume.seek(0)
    bde_obj = bde.BDE(review_volume)

    vmks = list(bde_obj.information.dataset.find_vmk())
    assert [(vmk.identifier, vmk.priority) for vmk in vmks] == [
        (PROTECTOR_TPM_PCR7, FVE_KEY_PROTECTOR.TPM),
        (PROTECTOR_TPM_PIN_MULTI, FVE_KEY_PROTECTOR.TPM_PIN),
        (PROTECTOR_PASSPHRASE, FVE_KEY_PROTECTOR.PASSPHRASE),
    ]

    # The discovery view and the convenience enumerator agree on the protector set.
    assert bde_obj.vmk_types == [
        FVE_KEY_PROTECTOR.TPM,
        FVE_KEY_PROTECTOR.TPM_PIN,
        FVE_KEY_PROTECTOR.PASSPHRASE,
    ]
    assert bde_obj.identifiers == [
        PROTECTOR_TPM_PCR7,
        PROTECTOR_TPM_PIN_MULTI,
        PROTECTOR_PASSPHRASE,
    ]


def test_tpm_discovery_is_scoped_to_tpm_protectors(review_volume: BytesIO) -> None:
    review_volume.seek(0)
    dataset = bde.BDE(review_volume).information.dataset

    # The priority mask distinguishes the TPM family members instead of collapsing them.
    tpm_vmks = list(dataset.find_vmk(FVE_KEY_PROTECTOR.TPM))
    tpm_pin_vmks = list(dataset.find_vmk(FVE_KEY_PROTECTOR.TPM_PIN))

    assert [vmk.identifier for vmk in tpm_vmks] == [PROTECTOR_TPM_PCR7]
    assert [vmk.identifier for vmk in tpm_pin_vmks] == [PROTECTOR_TPM_PIN_MULTI]

    # Every TPM-family VMK owns a nested TPM blob; the non-TPM protector owns none.
    assert all(vmk.tpm_encrypted_blob() is not None for vmk in [*tpm_vmks, *tpm_pin_vmks])
    passphrase_vmk = next(dataset.find_vmk(FVE_KEY_PROTECTOR.PASSPHRASE))
    assert passphrase_vmk.tpm_encrypted_blob() is None


# ---------------------------------------------------------------------------
# Tests: nested TPM information parsing and on-disk format
# ---------------------------------------------------------------------------


def test_nested_tpm_blob_is_parsed_from_its_own_vmk(review_volume: BytesIO) -> None:
    review_volume.seek(0)
    dataset = bde.BDE(review_volume).information.dataset
    vmks = {vmk.identifier: vmk for vmk in dataset.find_vmk()}

    pcr7_blob = vmks[PROTECTOR_TPM_PCR7].tpm_encrypted_blob()
    pin_blob = vmks[PROTECTOR_TPM_PIN_MULTI].tpm_encrypted_blob()

    assert isinstance(pcr7_blob, TpmEncryptedBlobDatum)
    assert isinstance(pin_blob, TpmEncryptedBlobDatum)
    # Nested datums are properties of their containing VMK, not top-level dataset datums.
    assert all(isinstance(vmk, VmkInfoDatum) for vmk in vmks.values())
    assert pcr7_blob is not pin_blob


def test_on_disk_format_mixes_outer_little_endian_and_inner_big_endian(review_volume: BytesIO) -> None:
    review_volume.seek(0)
    dataset = bde.BDE(review_volume).information.dataset
    blob = next(dataset.find_vmk(FVE_KEY_PROTECTOR.TPM)).tpm_encrypted_blob()

    # The outer FVE datum header is little-endian: size 8 + inner payload, role PROPERTY,
    # type TPM_ENCRYPTED_BLOB.
    assert blob.header.Size == 8 + len(blob._data)
    assert blob.header.Role == FVE_DATUM_ROLE.PROPERTY
    assert blob.header.Type == FVE_DATUM_TYPE.TPM_ENCRYPTED_BLOB

    # The nested TPM structure is big-endian wire format, re-parsed independently from the raw
    # on-disk bytes rather than trusting any derived view.
    on_disk = c_tpm.FVE_DATUM_TPM_ENC_BLOB(blob._data)
    assert on_disk.PcrBitmap == 0x80
    assert bytes(on_disk.PcrBitmap2) == (0x80).to_bytes(4, "big")
    assert int.from_bytes(bytes(on_disk.PcrBitmap2), "big") == 0x80


def test_pcr_selection_and_digest_algorithm_stay_per_protector(review_volume: BytesIO) -> None:
    records = {record["identifier"]: record for record in review_protectors(review_volume)}

    pcr7 = records[str(PROTECTOR_TPM_PCR7)]
    pin = records[str(PROTECTOR_TPM_PIN_MULTI)]

    # Each protector reports the selection serialized in its own blob.
    assert pcr7["pcr_selection"] == [7]
    assert pin["pcr_selection"] == [0, 7, 11]

    # The digest algorithm information comes from the protector's own digest length.
    assert pcr7["digest_algorithm"] == "sha256"
    assert pcr7["digest_size"] == c_tpm.TPM2_SHA256_DIGEST_SIZE
    assert pin["digest_algorithm"] == "sha1"
    assert pin["digest_size"] == c_tpm.TPM2_SHA1_DIGEST_SIZE
    assert pcr7["evidence_gap"] is None
    assert pin["evidence_gap"] is None

    # The two blobs remain independently sourced: one cannot supply the other's selection.
    assert pcr7["pcr_selection"] != pin["pcr_selection"]
    assert pcr7["digest_algorithm"] != pin["digest_algorithm"]


def test_all_standard_digest_sizes_map_to_their_own_algorithm() -> None:
    # Each digest length identifies exactly one algorithm name, evaluated per protector datum.
    for size, algorithm in DIGEST_ALGO_BY_SIZE.items():
        blob = Datum.from_bytes(_tpm_blob_datum(0x01, 0x01, 1, b"\xee" * size))
        assert isinstance(blob, TpmEncryptedBlobDatum)
        assert blob.pcr_digest_algo == algorithm
        assert len(blob.pcr_digest) == size
        assert _on_disk_pcr_selection(blob) == [0]


# ---------------------------------------------------------------------------
# Tests: evidence gaps must not be completed from another protector
# ---------------------------------------------------------------------------


def test_missing_tpm_material_records_gap_without_borrowing(gap_volume: BytesIO) -> None:
    records = {record["identifier"]: record for record in review_protectors(gap_volume)}

    missing = records[str(PROTECTOR_TPM_MISSING_BLOB)]
    assert missing["tpm_present"] is False
    assert missing["evidence_gap"] == "missing_tpm_blob"
    # No PCR conclusion may be fabricated for this protector.
    assert missing["pcr_selection"] is None
    assert missing["digest_algorithm"] is None
    assert missing["digest_size"] is None

    # Interpretable protectors in the same volume still report their own, unrelated results.
    empty = records[str(PROTECTOR_TPM_EMPTY_SELECTION)]
    assert empty["tpm_present"] is True
    assert empty["pcr_selection"] == []
    assert empty["digest_algorithm"] == "sha384"
    assert empty["evidence_gap"] is None

    unknown = records[str(PROTECTOR_TPM_UNKNOWN_ALGO)]
    assert unknown["pcr_selection"] == [2]
    # The selection is known but the algorithm gap is preserved.
    assert unknown["digest_algorithm"] is None
    assert unknown["evidence_gap"] == "unrecognized_digest_algorithm"


def test_unparseable_blob_raises_and_yields_no_policy() -> None:
    # A datum whose declared TPM content is truncated cannot be interpreted. The failure must
    # surface as a parse error on that datum; it must never silently inherit another protector's
    # PCR policy.
    truncated = _tpm_blob_datum(
        0x80,
        0x80,
        4,
        b"\xa1" * c_tpm.TPM2_SHA256_DIGEST_SIZE,
        truncate=10,
    )
    with pytest.raises(EOFError, match="expected"):
        Datum.from_bytes(truncated)

    # The same volume still reviews its well-formed protector independently.
    good = _tpm_only_vmk(
        PROTECTOR_TPM_PCR7,
        FVE_KEY_PROTECTOR.TPM,
        _tpm_blob_datum(0x80, 0x80, 4, b"\xa1" * c_tpm.TPM2_SHA256_DIGEST_SIZE),
    )
    volume = _synthetic_volume([good])
    records = review_protectors(volume)
    assert len(records) == 1
    assert records[0]["identifier"] == str(PROTECTOR_TPM_PCR7)
    assert records[0]["pcr_selection"] == [7]
    assert records[0]["evidence_gap"] is None


def test_empty_pcr_selection_is_a_distinct_answer_not_a_gap(gap_volume: BytesIO) -> None:
    records = {record["identifier"]: record for record in review_protectors(gap_volume)}
    empty = records[str(PROTECTOR_TPM_EMPTY_SELECTION)]

    # An explicit, parseable empty bitmap means "no PCRs measured" and must not be confused with
    # missing material.
    assert empty["tpm_present"] is True
    assert empty["pcr_selection"] == []
    assert empty["evidence_gap"] is None


def test_a_measurement_policy_is_not_completed_platform_attestation(review_volume: BytesIO) -> None:
    # A PCR selection plus a digest algorithm describes what the protector is *configured* to
    # measure. It is metadata about the policy, not evidence that the platform was actually
    # measured and matched. The review must not expose any attestation verdict.
    records = review_protectors(review_volume)
    for record in records:
        assert "attested" not in record
        assert "attestation" not in record
        assert "verified" not in record
        assert "pcr_value" not in record

    # The strongest TPM result available here remains a configuration-only description.
    tpm_record = next(record for record in records if record["identifier"] == str(PROTECTOR_TPM_PCR7))
    assert tpm_record["pcr_selection"] == [7]
    assert tpm_record["digest_algorithm"] == "sha256"
    assert tpm_record["evidence_gap"] is None


# ---------------------------------------------------------------------------
# Tests: non-sensitive results, no keys, no TPM, no unlock
# ---------------------------------------------------------------------------


def test_review_never_unlocks_and_needs_no_tpm(review_volume: BytesIO) -> None:
    review_volume.seek(0)
    bde_obj = bde.BDE(review_volume)
    assert bde_obj.unlocked is False

    records = review_protectors(review_volume)
    assert len(records) == 3

    # Reviewing metadata leaves the volume locked: no FVEK/VMK key material is derived.
    review_volume.seek(0)
    same = bde.BDE(review_volume)
    assert same.unlocked is False
    assert same._fvek is None
    assert same._vmk is None
    with pytest.raises(ValueError, match="Volume is locked"):
        same.open()


def test_review_results_contain_no_key_or_encrypted_payload(review_volume: BytesIO) -> None:
    records = review_protectors(review_volume)
    serialized = repr(records)

    # Dummy sensitive stand-ins and encrypted payload markers never appear in the review output.
    assert DUMMY_PRIVATE.decode() not in serialized
    assert DUMMY_PUBLIC.decode() not in serialized
    assert DUMMY_MAC.hex() not in serialized
    assert DUMMY_VMK_PAYLOAD.hex() not in serialized
    assert DUMMY_FVEK_PAYLOAD.hex() not in serialized

    # The review exposes only identifiers, protector type, PCR selection and digest metadata.
    for record in records:
        assert set(record) == {
            "identifier",
            "protector",
            "tpm_present",
            "pcr_selection",
            "digest_algorithm",
            "digest_size",
            "evidence_gap",
        }
        assert record["protector"] in set(FVE_KEY_PROTECTOR)


def test_tpm_blob_key_areas_are_not_part_of_the_review(review_volume: BytesIO) -> None:
    review_volume.seek(0)
    dataset = bde.BDE(review_volume).information.dataset
    blob = next(dataset.find_vmk(FVE_KEY_PROTECTOR.TPM)).tpm_encrypted_blob()

    # The on-disk TPM areas exist in the material...
    on_disk = c_tpm.FVE_DATUM_TPM_ENC_BLOB(blob._data)
    assert bytes(on_disk.Public) == DUMMY_PUBLIC
    assert bytes(on_disk.Private) == DUMMY_PRIVATE

    # ...but the reviewer's key set has no field capable of carrying them.
    record = next(iter(review_protectors(review_volume)))
    assert "public" not in record
    assert "private" not in record
    assert "pcr_digest" not in record
