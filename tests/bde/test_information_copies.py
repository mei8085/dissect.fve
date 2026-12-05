"""Integration tests for BitLocker information copy selection and integrity scoping.

A BitLocker volume carries multiple redundant Information blocks (three on version 2 volumes). Each copy is
independently readable and carries its own integrity guarantees, so a forensic conclusion may never combine the
state of one copy with the key material of another:

* the ``FVE_VALIDATION`` CRC32 covers only the Information buffer of its own copy and is the gate used while
  selecting a readable copy;
* the keyed AES-CCM integrity datum (version 2 and later) is bound to the VMK and proves the same copy's buffer
  was not altered after the CRC was (re)computed. A CRC that validates while the keyed check fails therefore
  stays within the CRC guarantee only.

These tests chain volume initialization, per-copy validation and the subsequent property reads (volume state and
protector/key information) into a source-selection regression. The expected behavior is the format constraints
above plus the library rule that the first CRC-valid copy, in boot-sector offset order, is the single source for
all reported state and protector information. Only offline, in-memory mutations of the shipped test images are
used; no library code is modified.
"""

from __future__ import annotations

import gzip
import io
import struct
from binascii import crc32
from typing import TYPE_CHECKING

import pytest

from dissect.fve.bde import bde, c_bde
from dissect.fve.bde.c_bde import c_bde as cstruct_bde
from dissect.fve.exception import InvalidHeaderError
from tests._util import absolute_path, open_file_gz

if TYPE_CHECKING:
    from dissect.fve.bde.information import Information

IMAGE_PATH = "_data/bde/aes_128.bin.gz"
PASSPHRASE = "password12!@"

# FVE_INFORMATION field offset (the cstruct layout is Signature(8), HeaderSize(2), Version(2), ...).
CURRENT_STATE_OFFSET = cstruct_bde.FVE_INFORMATION.fields["CurrentState"].offset

# FVE_VALIDATION is Size(2) + Version(2) followed by the stored Crc32.
CRC_FIELD_OFFSET = 4


def _load_image_bytes(path: str = IMAGE_PATH) -> bytes:
    """Decompress an offline test image into an in-memory buffer."""
    with gzip.open(absolute_path(path), "rb") as fh:
        return fh.read()


@pytest.fixture
def image_bytes() -> bytes:
    """The unmodified, three-copy BitLocker image as an in-memory byte string."""
    return _load_image_bytes()


@pytest.fixture
def healthy_bde(image_bytes: bytes) -> bde.BDE:
    """A BDE object opened on the unmodified image."""
    return bde.BDE(io.BytesIO(image_bytes))


@pytest.fixture
def vmk(healthy_bde: bde.BDE) -> bytes:
    """The VMK of the unmodified image, needed to exercise the keyed integrity check."""
    healthy_bde.unlock_with_passphrase(PASSPHRASE)
    return healthy_bde._vmk


class CopyMutator:
    """Helper that mutates individual Information copies of an in-memory BitLocker image.

    The Information block size and copy offsets are derived from a parse of the pristine image, so no layout
    constants are hard-coded. Mutations stay inside the Information buffer (CRC-covered region) or target the
    validation structures directly.
    """

    def __init__(self, image: bytes):
        reference = bde.BDE(io.BytesIO(image))
        self._image = bytearray(image)
        self.offsets: list[int] = reference.boot_sector.information_offsets
        self.size: int = reference.information.size
        self.crc_offset = self.size + CRC_FIELD_OFFSET

    @property
    def buffer(self) -> bytearray:
        return self._image

    def open(self) -> bde.BDE:
        return bde.BDE(io.BytesIO(bytes(self._image)))

    def flip_buffer_byte(self, copy_index: int, relative_offset: int) -> None:
        """Flip a byte inside the CRC-covered Information buffer of one copy."""
        absolute = self.offsets[copy_index] + relative_offset
        self._image[absolute] ^= 0xFF

    def set_current_state(self, copy_index: int, state: c_bde.FVE_STATE) -> None:
        """Overwrite the CurrentState header field of one copy."""
        self._image[self.offsets[copy_index] + CURRENT_STATE_OFFSET] = int(state)

    def repair_crc(self, copy_index: int) -> None:
        """Recompute and store the CRC32 so the copy passes the format-level CRC gate again."""
        offset = self.offsets[copy_index]
        recomputed = crc32(bytes(self._image[offset : offset + self.size]))
        struct.pack_into("<I", self._image, offset + self.crc_offset, recomputed)

    def corrupt_stored_crc(self, copy_index: int) -> None:
        """Corrupt the stored CRC32 without touching the Information buffer."""
        offset = self.offsets[copy_index] + self.crc_offset
        self._image[offset] ^= 0xFF

    def corrupt_integrity_datum(self, copy_index: int) -> None:
        """Flip the first byte of the keyed integrity datum, which lives outside the CRC-covered buffer."""
        # FVE_VALIDATION (8 bytes) sits between the Information buffer and the integrity datum.
        integrity_datum_offset = self.offsets[copy_index] + self.size + 8
        self._image[integrity_datum_offset] ^= 0x01


@pytest.fixture
def mutator(image_bytes: bytes) -> CopyMutator:
    return CopyMutator(image_bytes)


def _assert_copy_backs_all_properties(bde_obj: bde.BDE, expected_offset: int) -> None:
    """Assert that one, and only one, Information copy backs every reported volume property.

    This is the anti-mixing guard: the selected copy must supply both the volume state and the dataset holding
    the protector/key information, instead of attributes being assembled from different copies.
    """
    selected: Information = bde_obj.information
    assert selected.offset == expected_offset
    assert selected is bde_obj._valid_information[0]
    assert selected.dataset is bde_obj.information.dataset

    # State properties resolve through the selected Information block.
    assert bde_obj.version == selected.version
    assert bde_obj.paused == (selected.current_state == c_bde.FVE_STATE.PAUSED)
    assert bde_obj.decrypted == (selected.current_state == c_bde.FVE_STATE.DECRYPTED)

    # Protector information resolves through the selected copy's dataset.
    assert bde_obj.has_passphrase() == (len(list(selected.dataset.find_passphrase_vmk())) != 0)
    assert bde_obj.has_recovery_password() == (len(list(selected.dataset.find_recovery_vmk())) != 0)
    assert bde_obj.has_bek() == (len(list(selected.dataset.find_external_vmk())) != 0)
    assert bde_obj.vmk_types == [datum.priority for datum in selected.dataset.find_vmk()]
    assert bde_obj.identifiers == [
        datum.identifier
        for datum in selected.dataset.find_datum(
            c_bde.FVE_DATUM_ROLE.VOLUME_MASTER_KEY_INFO,
            c_bde.FVE_DATUM_TYPE.VOLUME_MASTER_KEY_INFO,
        )
    ]


def test_three_copies_present_and_all_crc_valid(healthy_bde: bde.BDE) -> None:
    """A healthy version 2 volume exposes three parseable, CRC-valid copies in boot-sector offset order."""
    assert len(healthy_bde._available_information) == 3
    assert len(healthy_bde._valid_information) == 3

    assert [info.offset for info in healthy_bde._available_information] == healthy_bde.boot_sector.information_offsets
    assert all(info.is_valid() for info in healthy_bde._available_information)
    assert all(info.validation.integrity_check is not None for info in healthy_bde._available_information)


def test_primary_copy_is_selected_and_backs_state_and_protectors(healthy_bde: bde.BDE) -> None:
    """On a healthy volume the first offset is selected and alone supports the reported state and protectors."""
    primary_offset = healthy_bde.boot_sector.information_offsets[0]
    _assert_copy_backs_all_properties(healthy_bde, primary_offset)

    assert healthy_bde.information.current_state == c_bde.FVE_STATE.ENCRYPTED
    assert healthy_bde.encrypted
    assert healthy_bde.has_passphrase()


def test_unrepaired_primary_corruption_falls_back_to_secondary(mutator: CopyMutator) -> None:
    """A CRC-invalid primary copy is skipped; the next CRC-valid copy is selected as a full replacement."""
    mutator.flip_buffer_byte(0, 0x100)
    bde_obj = mutator.open()

    assert len(bde_obj._available_information) == 3
    assert len(bde_obj._valid_information) == 2
    assert not bde_obj._available_information[0].is_valid()

    secondary_offset = mutator.offsets[1]
    _assert_copy_backs_all_properties(bde_obj, secondary_offset)

    # The replacement copy must completely support state, protector enumeration and key derivation.
    assert bde_obj.information.current_state == c_bde.FVE_STATE.ENCRYPTED
    assert bde_obj.has_passphrase()
    bde_obj.unlock_with_passphrase(PASSPHRASE)
    assert bde_obj.unlocked
    assert isinstance(bde_obj._vmk, bytes)
    assert isinstance(bde_obj._fvek, bytes)
    bde_obj.open().close()


def test_fallback_walks_every_copy_in_offset_order(mutator: CopyMutator) -> None:
    """Copy priority is strictly the boot-sector offset order: corrupting copies 1 and 2 lands on copy 3."""
    mutator.flip_buffer_byte(0, 0x100)
    mutator.flip_buffer_byte(1, 0x100)
    bde_obj = mutator.open()

    assert len(bde_obj._valid_information) == 1
    _assert_copy_backs_all_properties(bde_obj, mutator.offsets[2])


def test_unparseable_copies_are_skipped(image_bytes: bytes) -> None:
    """Copies whose signature no longer parses never reach the valid list; remaining copies stay usable."""
    corrupted = bytearray(image_bytes)
    reference = bde.BDE(io.BytesIO(image_bytes))
    for offset in reference.boot_sector.information_offsets[:2]:
        corrupted[offset : offset + 8] = b"BADSIGNA"

    bde_obj = bde.BDE(io.BytesIO(bytes(corrupted)))
    assert len(bde_obj._available_information) == 1
    _assert_copy_backs_all_properties(bde_obj, reference.boot_sector.information_offsets[2])


def test_all_copies_crc_invalid_rejects_volume(mutator: CopyMutator) -> None:
    """When no copy passes the CRC gate, initialization fails instead of exposing an untrusted volume."""
    for copy_index in range(len(mutator.offsets)):
        mutator.flip_buffer_byte(copy_index, 0x100)

    with pytest.raises(InvalidHeaderError, match="No valid BDE information found"):
        mutator.open()


def test_corrupt_stored_crc_is_a_crc_failure_only(mutator: CopyMutator) -> None:
    """Damaging the stored CRC value itself invalidates the copy even though the buffer is untouched."""
    mutator.corrupt_stored_crc(0)
    bde_obj = mutator.open()

    assert not bde_obj._available_information[0].is_valid()
    _assert_copy_backs_all_properties(bde_obj, mutator.offsets[1])


def test_crc_repaired_copy_passes_crc_gate_but_fails_keyed_integrity(mutator: CopyMutator, vmk: bytes) -> None:
    """The two guarantees keep separate scope: a fresh CRC cannot repair a keyed-integrity failure.

    The primary copy's description datum is altered and its CRC32 recomputed, so the format-level CRC gate
    accepts the copy and it remains the selected source. The VMK-bound AES-CCM integrity datum still describes
    the original buffer, hence the keyed check must reject it while ``is_valid`` keeps accepting it.
    """
    primary = mutator.offsets[0]
    description_offset = bytes(mutator.buffer[primary : primary + mutator.size]).find(b"D\x00E\x00S\x00K\x00")
    assert description_offset >= 0

    mutator.buffer[primary + description_offset] = ord("Z")
    mutator.repair_crc(0)

    bde_obj = mutator.open()
    selected = bde_obj.information

    # CRC guarantee: the repaired copy is accepted and remains the single selected source.
    assert selected.offset == primary
    assert selected.is_valid()
    _assert_copy_backs_all_properties(bde_obj, primary)
    assert bde_obj.description() == "ZESKTOP-QNI1MMF TestVolume 10/8/2021"

    # Keyed guarantee: the VMK-bound check still detects the alteration, with its own failure modes.
    assert selected.check_integrity(vmk) is False
    with pytest.raises(ValueError, match="MAC check failed"):
        selected.check_integrity(b"\x00" * len(vmk))

    # Untouched secondary copies remain fully keyed-valid, proving the failure is scoped to one copy.
    for secondary in bde_obj._valid_information[1:]:
        assert secondary.check_integrity(vmk) is True


def test_crc_valid_copy_with_tampered_integrity_datum_mac_fails(mutator: CopyMutator, vmk: bytes) -> None:
    """A tampered integrity datum stays outside CRC scope: CRC passes, but the keyed check raises on the MAC."""
    mutator.corrupt_integrity_datum(0)
    bde_obj = mutator.open()
    selected = bde_obj.information

    assert selected.offset == mutator.offsets[0]
    assert selected.is_valid()
    with pytest.raises(ValueError, match="MAC check failed"):
        selected.check_integrity(vmk)

    # The other copies are unaffected.
    assert all(info.check_integrity(vmk) for info in bde_obj._valid_information[1:])


def test_keyed_integrity_failure_does_not_mix_in_secondary_trust(mutator: CopyMutator, vmk: bytes) -> None:
    """A CRC-valid but keyed-invalid primary stays the selected source; no secondary trust is spliced in."""
    primary = mutator.offsets[0]
    description_offset = bytes(mutator.buffer[primary : primary + mutator.size]).find(b"D\x00E\x00S\x00K\x00")
    mutator.buffer[primary + description_offset] = ord("Z")
    mutator.repair_crc(0)

    bde_obj = mutator.open()

    # The altered primary, not a trustworthy secondary, remains the object backing every property read.
    assert bde_obj.information.offset == primary
    assert bde_obj.description() == "ZESKTOP-QNI1MMF TestVolume 10/8/2021"
    assert all(
        info.dataset.find_description() == "DESKTOP-QNI1MMF TestVolume 10/8/2021"
        for info in bde_obj._valid_information[1:]
    )
    assert bde_obj.information.check_integrity(vmk) is False

    # Unlocking derives VMK/FVEK from the same selected copy's dataset; it never borrows another copy's keys.
    bde_obj.unlock_with_passphrase(PASSPHRASE)
    assert bde_obj.unlocked
    assert bde_obj._vmk_datum is not None
    assert bde_obj._fvek_datum is not None
    # The selected copy remains keyed-invalid after unlock as well.
    assert bde_obj.information.check_integrity(vmk) is False


def test_state_divergence_is_reported_from_the_selected_copy_only(mutator: CopyMutator) -> None:
    """Conflicting per-copy states must not be reconciled across copies.

    The primary copy is rewritten to claim DECRYPTED and its CRC repaired. Even though both secondary copies
    still claim ENCRYPTED, every state read must follow the selected primary copy.
    """
    mutator.set_current_state(0, c_bde.FVE_STATE.DECRYPTED)
    mutator.repair_crc(0)

    bde_obj = mutator.open()
    assert bde_obj.information.offset == mutator.offsets[0]
    assert bde_obj.information.current_state == c_bde.FVE_STATE.DECRYPTED
    assert bde_obj.decrypted
    assert bde_obj.unlocked

    assert [info.current_state for info in bde_obj._valid_information[1:]] == [
        c_bde.FVE_STATE.ENCRYPTED,
        c_bde.FVE_STATE.ENCRYPTED,
    ]

    # A DECRYPTED selected copy yields a plaintext stream regardless of the encrypted secondary copies.
    stream = bde_obj.open()
    assert not stream.encrypted
    stream.close()


def test_v1_volume_crc_is_the_only_integrity_gate(image_bytes: bytes) -> None:
    """On a version 1 (Vista) volume there is no keyed integrity datum, so CRC validity alone authorizes use."""
    vista_bytes = _load_image_bytes("_data/bde/vista.bin.gz")
    bde_obj = bde.BDE(io.BytesIO(vista_bytes))

    assert bde_obj.version == 1
    assert len(bde_obj._valid_information) == 1
    information = bde_obj.information
    assert information.is_valid()
    assert information.validation.integrity_check is None

    # check_integrity must stay within the CRC guarantee when no keyed datum exists.
    assert information.check_integrity(b"")
    _assert_copy_backs_all_properties(bde_obj, bde_obj.boot_sector.information_offsets[0])


@pytest.mark.parametrize(
    "image_path",
    [
        "_data/bde/aes_128.bin.gz",
        "_data/bde/aes_256.bin.gz",
        "_data/bde/aes-xts_128.bin.gz",
        "_data/bde/aes-xts_256.bin.gz",
        "_data/bde/decrypted.bin.gz",
        "_data/bde/suspended.bin.gz",
        "_data/bde/recovery_password.bin.gz",
    ],
)
def test_healthy_images_keep_compatible_primary_and_secondary_reads(image_path: str) -> None:
    """Unmodified shipped images keep the compatible behavior: primary selected, secondaries readable."""
    bde_obj = bde.BDE(io.BytesIO(_load_image_bytes(image_path)))

    offsets = bde_obj.boot_sector.information_offsets
    assert [info.offset for info in bde_obj._available_information] == offsets
    assert len(bde_obj._valid_information) == len(offsets)
    assert all(info.is_valid() for info in bde_obj._available_information)
    _assert_copy_backs_all_properties(bde_obj, offsets[0])

    # Every redundant copy independently parses a dataset with the same protector roles.
    primary_priorities = [datum.priority for datum in bde_obj.information.dataset.find_vmk()]
    for information in bde_obj._available_information[1:]:
        assert information.current_state == bde_obj.information.current_state
        assert [datum.priority for datum in information.dataset.find_vmk()] == primary_priorities


def test_native_filehandle_pipeline_matches_inmemory_pipeline() -> None:
    """The chained init -> validation -> property pipeline behaves identically on a real file handle."""
    for fh in open_file_gz(IMAGE_PATH):
        bde_obj = bde.BDE(fh)
        _assert_copy_backs_all_properties(bde_obj, bde_obj.boot_sector.information_offsets[0])
        assert bde_obj.has_passphrase()
        bde_obj.unlock_with_passphrase(PASSPHRASE)
        assert bde_obj.unlocked
