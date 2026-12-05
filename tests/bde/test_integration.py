"""Integration tests for the BitLocker (BDE) protector -> unlock -> read chain.

A forensic parser that can read plaintext from a BitLocker volume still has to
keep three independent state concepts separate; one successful read must not be
allowed to substitute for any of them:

1. **On-disk conversion (encryption) state** -- the ``FVE_STATE`` value stored
   in the ``FVE_INFORMATION`` header (see ``dissect.fve.bde.c_bde``):
   ``DECRYPTED = 1`` (conversion finished, protection removed),
   ``SWITCHING_DIRTY = 2``, ``PAUSED = 3`` (conversion paused mid-way),
   ``ENCRYPTED = 4`` (fully encrypted, the common state), ``SWITCHING = 5``.
   The library exposes this through the public ``BDE.decrypted`` /
   ``BDE.paused`` / ``BDE.encrypted`` / ``BDE.switching`` properties. It is a
   property of the offline volume material and a read-only parse must never
   rewrite it.

2. **Protector / protection-suspension configuration** -- the VMK datum
   priorities (``FVE_KEY_PROTECTOR``: ``CLEAR = 0x0000`` (obfuscated/clear
   key, used when protection is suspended), ``EXTERNAL = 0x0200`` (BEK/startup
   key), ``RECOVERY_PASSWORD = 0x0800``, ``PASSPHRASE = 0x2000``). Discovery
   is exposed via ``BDE.identifiers`` / ``BDE.vmk_types`` and the
   ``BDE.has_clear_key`` / ``BDE.has_recovery_password`` /
   ``BDE.has_passphrase`` / ``BDE.has_bek`` predicates. An offline
   *protection-suspended* volume keeps ``FVE_STATE.ENCRYPTED`` while carrying a
   CLEAR VMK: it stays readable through the clear key, but the data at rest is
   still encrypted and encryption protection has not been removed.

3. **Per-parse session unlock state** -- ``BDE.unlocked``, backed by the
   decrypted FVEK held in ``BDE._fvek``. This is instance-local: a failed
   unlock must leave the session locked (so ``BDE.open()`` keeps raising and no
   decrypted stream can be mistaken for success), and a fresh parse of the same
   unchanged material starts locked again unless the disk state itself is
   ``DECRYPTED``.

All tests run entirely against the offline volume materials in
``tests/_data/bde``; no live disk, TPM or network access is involved.
"""

from __future__ import annotations

import contextlib
import hashlib
import shutil
from typing import TYPE_CHECKING, BinaryIO
from uuid import UUID

import pytest

from dissect.fve.bde import BDE, c_bde, is_bde_volume
from tests._util import open_file, open_file_gz

if TYPE_CHECKING:
    from pathlib import Path

# Offline volume materials (relative to the ``tests/`` directory, see tests/_util.py).
AES_128_IMAGE = "_data/bde/aes_128.bin.gz"
SUSPENDED_IMAGE = "_data/bde/suspended.bin.gz"
DECRYPTED_IMAGE = "_data/bde/decrypted.bin.gz"
RECOVERY_PASSWORD_IMAGE = "_data/bde/recovery_password.bin.gz"
RECOVERY_KEY_IMAGE = "_data/bde/recovery_key.bin.gz"
STARTUP_KEY_IMAGE = "_data/bde/startup_key.bin.gz"
EOW_PARTIAL_IMAGE = "_data/bde/eow_partial.bin.gz"
WIN7_PARTIAL_IMAGE = "_data/bde/win7_partial.bin.gz"

# Credentials and key material for the offline fixtures (also used by test_bde.py).
PASSPHRASE = "password12!@"
RECOVERY_PASSWORD = "284867-596541-514998-422114-660297-261613-215424-199408"
# Checksum-valid but wrong recovery password (every block is 0, which passes the
# block divisibility and digit checksum rules in dissect.fve.bde.key).
WRONG_RECOVERY_PASSWORD = "000000-000000-000000-000000-000000-000000-000000-000000"
RECOVERY_KEY_BEK = "_data/bde/recovery_key.bek"
STARTUP_KEY_BEK = "_data/bde/startup_key.bek"
RECOVERY_KEY_EXTERNAL_KEY = "48a608e5cd6f2112e4b390e38a086a5ec62a1a014afaf092c9117630deecd805"
AES_128_FVEK = "84c3a3157e5f21dee140005220bc940e"

# Format-level protector priority values (FVE_KEY_PROTECTOR in c_bde.py).
PRIORITY_CLEAR = 0x0000
PRIORITY_EXTERNAL = 0x0200
PRIORITY_RECOVERY_PASSWORD = 0x0800
PRIORITY_PASSPHRASE = 0x2000

open_gz = contextlib.contextmanager(open_file_gz)
open_bek = contextlib.contextmanager(open_file)


def _sha256_file(path: Path) -> str:
    """Return the SHA-256 digest of a file without loading it all into memory."""
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _assert_ntfs_view(stream: BinaryIO) -> None:
    """Assert the decrypted/patched stream presents the original NTFS volume view."""
    stream.seek(0)
    assert stream.read(512)[3:11] == b"NTFS    "

    # Logical sector 16 (0x2000) holds the first MFT record ("FILE0").
    stream.seek(0x2000)
    assert stream.read(512)[:8] == b"FILE0\x00\x03\x00"


def _assert_session_is_locked(bde_obj: BDE) -> None:
    """Assert that no unlock state remains on a session after a failed unlock."""
    assert bde_obj.unlocked is False
    assert bde_obj._fvek is None
    assert bde_obj._fvek_datum is None
    assert bde_obj._vmk is None
    assert bde_obj._vmk_datum is None

    # The public read entry point must refuse a locked session.
    with pytest.raises(ValueError, match="Volume is locked"):
        bde_obj.open()


# ---------------------------------------------------------------------------
# Protector discovery: the public predicates/projections must match the VMK
# datum priorities stored in the format metadata.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    (
        "image",
        "expected_priorities",
        "expect_clear",
        "expect_recovery",
        "expect_passphrase",
        "expect_bek",
    ),
    [
        (
            AES_128_IMAGE,
            {PRIORITY_PASSPHRASE},
            False,
            False,
            True,
            False,
        ),
        (
            RECOVERY_PASSWORD_IMAGE,
            {PRIORITY_RECOVERY_PASSWORD, PRIORITY_PASSPHRASE},
            False,
            True,
            True,
            False,
        ),
        (
            RECOVERY_KEY_IMAGE,
            {PRIORITY_EXTERNAL, PRIORITY_PASSPHRASE},
            False,
            False,
            True,
            True,
        ),
        (
            STARTUP_KEY_IMAGE,
            {PRIORITY_EXTERNAL, PRIORITY_PASSPHRASE},
            False,
            False,
            True,
            True,
        ),
        (
            SUSPENDED_IMAGE,
            {PRIORITY_CLEAR},
            True,
            False,
            False,
            False,
        ),
        (
            DECRYPTED_IMAGE,
            set(),
            False,
            False,
            False,
            False,
        ),
    ],
    ids=[
        "aes128-passphrase",
        "recovery-password-plus-passphrase",
        "recovery-key-bek-plus-passphrase",
        "startup-key-bek-plus-passphrase",
        "protection-suspended-clear-key",
        "decrypted-no-protectors",
    ],
)
def test_protector_discovery_matches_format_vmk_metadata(
    image: str,
    expected_priorities: set[int],
    expect_clear: bool,
    expect_recovery: bool,
    expect_passphrase: bool,
    expect_bek: bool,
) -> None:
    with open_gz(image) as fh:
        bde_obj = BDE(fh)

        # The public projection of discovered VMK protectors...
        public_priorities = {int(priority) for priority in bde_obj.vmk_types}
        assert public_priorities == expected_priorities

        # ...must be exactly the priority values of the VMK_INFO datums on disk.
        raw_priorities = {
            int(datum.priority)
            for datum in bde_obj.information.dataset.find_datum(
                role=c_bde.FVE_DATUM_ROLE.VOLUME_MASTER_KEY_INFO,
                type_=c_bde.FVE_DATUM_TYPE.VOLUME_MASTER_KEY_INFO,
            )
        }
        assert raw_priorities == expected_priorities

        # One VMK identifier per discovered protector, all valid UUIDs.
        assert len(bde_obj.identifiers) == len(expected_priorities)
        assert all(isinstance(identifier, UUID) for identifier in bde_obj.identifiers)

        assert bde_obj.has_clear_key() is expect_clear
        assert bde_obj.has_recovery_password() is expect_recovery
        assert bde_obj.has_passphrase() is expect_passphrase
        assert bde_obj.has_bek() is expect_bek


@pytest.mark.parametrize("image", [AES_128_IMAGE, SUSPENDED_IMAGE, DECRYPTED_IMAGE, WIN7_PARTIAL_IMAGE])
def test_is_bde_volume_recognizes_all_offline_materials(image: str) -> None:
    with open_gz(image) as fh:
        assert is_bde_volume(fh) is True


# ---------------------------------------------------------------------------
# Volume state conventions: the public properties must track the raw FVE_STATE
# enum exactly, and the three state axes must stay distinguishable.
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("image", "current_state", "next_state", "encrypted", "decrypted", "paused", "switching"),
    [
        (AES_128_IMAGE, c_bde.FVE_STATE.ENCRYPTED, c_bde.FVE_STATE.ENCRYPTED, True, False, False, False),
        # Protection-suspended fixture: clear VMK, but conversion state stays ENCRYPTED.
        (SUSPENDED_IMAGE, c_bde.FVE_STATE.ENCRYPTED, c_bde.FVE_STATE.ENCRYPTED, True, False, False, False),
        (EOW_PARTIAL_IMAGE, c_bde.FVE_STATE.ENCRYPTED, c_bde.FVE_STATE.ENCRYPTED, True, False, False, False),
        # Fully decrypted material: protection is genuinely removed.
        (DECRYPTED_IMAGE, c_bde.FVE_STATE.DECRYPTED, c_bde.FVE_STATE.DECRYPTED, False, True, False, False),
    ],
    ids=["aes128-encrypted", "suspended-clear-key-still-encrypted", "eow-encrypted", "decrypted"],
)
def test_public_state_properties_follow_format_state(
    image: str,
    current_state: c_bde.FVE_STATE,
    next_state: c_bde.FVE_STATE,
    encrypted: bool,
    decrypted: bool,
    paused: bool,
    switching: bool,
) -> None:
    with open_gz(image) as fh:
        bde_obj = BDE(fh)

        # Expectations are anchored to the format header, not to the properties themselves.
        assert bde_obj.information.header.CurrentState == current_state.value
        assert bde_obj.information.header.NextState == next_state.value
        assert bde_obj.information.current_state == current_state
        assert bde_obj.information.next_state == next_state

        assert bde_obj.encrypted is encrypted
        assert bde_obj.decrypted is decrypted
        assert bde_obj.paused is paused
        assert bde_obj.switching is switching

        # The library convention is derived directly from the raw state.
        assert bde_obj.decrypted == (current_state == c_bde.FVE_STATE.DECRYPTED)
        assert bde_obj.paused == (current_state == c_bde.FVE_STATE.PAUSED)
        assert bde_obj.encrypted == (not bde_obj.decrypted)
        assert bde_obj.switching == (current_state not in (c_bde.FVE_STATE.DECRYPTED, c_bde.FVE_STATE.ENCRYPTED))


def test_paused_conversion_volume_remains_paused_after_clear_key_read() -> None:
    """win7_partial is a conversion paused mid-decryption (PAUSED -> DECRYPTED).

    This is distinct from the protection-suspended ``suspended.bin.gz`` fixture,
    whose header state is still ENCRYPTED.
    """
    with open_gz(WIN7_PARTIAL_IMAGE) as fh:
        bde_obj = BDE(fh)

        assert bde_obj.information.header.CurrentState == c_bde.FVE_STATE.PAUSED.value
        assert bde_obj.information.header.NextState == c_bde.FVE_STATE.DECRYPTED.value
        assert bde_obj.paused is True
        assert bde_obj.switching is True
        assert bde_obj.decrypted is False
        assert bde_obj.encrypted is True

        # The offline paused volume still offers a clear key and other protectors.
        assert bde_obj.has_clear_key() is True
        assert bde_obj.has_recovery_password() is True
        assert bde_obj.has_bek() is True
        assert bde_obj.unlocked is False

        bde_obj.unlock_with_clear_key()
        assert bde_obj.unlocked is True
        assert bde_obj._fvek_type == c_bde.FVE_KEY_TYPE.AES_256

        stream = bde_obj.open()
        assert stream.encrypted is True
        _assert_ntfs_view(stream)

        # Reading plaintext must not advance or rewrite the paused conversion state.
        assert bde_obj.information.header.CurrentState == c_bde.FVE_STATE.PAUSED.value
        assert bde_obj.information.next_state == c_bde.FVE_STATE.DECRYPTED
        assert bde_obj.paused is True
        assert bde_obj.decrypted is False


# ---------------------------------------------------------------------------
# Failed unlock hygiene: every unlock channel must fail closed and leave no
# state that could be interpreted as a successful read session.
# ---------------------------------------------------------------------------


def test_failed_passphrase_unlock_leaves_locked_session_and_allows_retry() -> None:
    with open_gz(AES_128_IMAGE) as fh:
        bde_obj = BDE(fh)

        with pytest.raises(ValueError, match="Unable to unlock with given passphrase"):
            bde_obj.unlock_with_passphrase("this-passphrase-is-wrong")
        _assert_session_is_locked(bde_obj)

        # A correct credential on the same parsed volume still completes the chain.
        bde_obj.unlock_with_passphrase(PASSPHRASE)
        assert bde_obj.unlocked is True
        assert bde_obj._fvek_type == c_bde.FVE_KEY_TYPE.AES_128
        _assert_ntfs_view(bde_obj.open())


def test_failed_recovery_password_unlock_leaves_locked_session_and_allows_retry() -> None:
    with open_gz(RECOVERY_PASSWORD_IMAGE) as fh:
        bde_obj = BDE(fh)

        with pytest.raises(ValueError, match="Unable to unlock with given recovery password"):
            bde_obj.unlock_with_recovery_password(WRONG_RECOVERY_PASSWORD)
        _assert_session_is_locked(bde_obj)

        bde_obj.unlock_with_recovery_password(RECOVERY_PASSWORD)
        assert bde_obj.unlocked is True
        _assert_ntfs_view(bde_obj.open())


def test_failed_bek_unlock_leaves_locked_session_and_allows_retry() -> None:
    with (
        open_gz(RECOVERY_KEY_IMAGE) as fh,
        open_bek(STARTUP_KEY_BEK) as wrong_bek,
        open_bek(RECOVERY_KEY_BEK) as correct_bek,
    ):
        bde_obj = BDE(fh)

        # The startup key BEK belongs to a different volume identifier.
        with pytest.raises(ValueError, match="Unable to unlock with BEK, no matching VMK found"):
            bde_obj.unlock_with_bek(wrong_bek)
        _assert_session_is_locked(bde_obj)

        bde_obj.unlock_with_bek(correct_bek)
        assert bde_obj.unlocked is True
        _assert_ntfs_view(bde_obj.open())


def test_failed_external_key_unlock_leaves_locked_session_and_allows_retry() -> None:
    with open_gz(RECOVERY_KEY_IMAGE) as fh:
        bde_obj = BDE(fh)

        with pytest.raises(ValueError, match="Unable to unlock with external key"):
            bde_obj.unlock_with_external_key(b"\x00" * 32)
        _assert_session_is_locked(bde_obj)

        bde_obj.unlock_with_external_key(bytes.fromhex(RECOVERY_KEY_EXTERNAL_KEY))
        assert bde_obj.unlocked is True
        _assert_ntfs_view(bde_obj.open())


def test_failed_fvek_unlock_resets_session_and_allows_retry() -> None:
    with open_gz(AES_128_IMAGE) as fh:
        bde_obj = BDE(fh)

        # A raw FVEK is validated against a plaintext filesystem signature; the
        # failed attempt must roll the tentative key back.
        with pytest.raises(ValueError, match="Unable to unlock with FVEK, no plaintext filesystem found"):
            bde_obj.unlock_with_fvek(b"\x00" * 16)
        _assert_session_is_locked(bde_obj)
        assert bde_obj._fvek_type is None

        bde_obj.unlock_with_fvek(bytes.fromhex(AES_128_FVEK))
        assert bde_obj.unlocked is True
        assert bde_obj._fvek_type == c_bde.FVE_KEY_TYPE.AES_128
        _assert_ntfs_view(bde_obj.open())


def test_locked_session_cannot_open_decrypted_stream() -> None:
    """Before any successful unlock, ``open()`` must fail rather than return a stream."""
    with open_gz(AES_128_IMAGE) as fh:
        bde_obj = BDE(fh)
        assert bde_obj.unlocked is False
        with pytest.raises(ValueError, match="Volume is locked"):
            bde_obj.open()


# ---------------------------------------------------------------------------
# The suspended / decrypted contrast: usability is not protection removal.
# ---------------------------------------------------------------------------


def test_offline_suspended_volume_is_usable_but_protection_remains() -> None:
    with open_gz(SUSPENDED_IMAGE) as fh:
        bde_obj = BDE(fh)

        # Axis 1: conversion state is ENCRYPTED (4) on all information copies.
        assert bde_obj.information.header.CurrentState == c_bde.FVE_STATE.ENCRYPTED.value
        assert bde_obj.information.header.NextState == c_bde.FVE_STATE.ENCRYPTED.value
        assert bde_obj.encrypted is True
        assert bde_obj.decrypted is False
        assert bde_obj.paused is False
        assert bde_obj.switching is False

        # Axis 2: the only protector is the CLEAR/obfuscated VMK (protection suspended).
        clear_vmk = bde_obj.information.dataset.find_clear_vmk()
        assert clear_vmk is not None
        assert int(clear_vmk.priority) == PRIORITY_CLEAR
        assert [int(priority) for priority in bde_obj.vmk_types] == [PRIORITY_CLEAR]
        assert bde_obj.has_clear_key() is True
        assert bde_obj.has_passphrase() is False
        assert bde_obj.has_recovery_password() is False
        assert bde_obj.has_bek() is False

        # Axis 3: this parsing session is locked until the clear key is used.
        assert bde_obj.unlocked is False
        with pytest.raises(ValueError, match="Volume is locked"):
            bde_obj.open()

        # The offline suspended volume stays fully usable via the clear key.
        bde_obj.unlock_with_clear_key()
        assert bde_obj.unlocked is True
        assert bde_obj._fvek is not None
        # AES-XTS-128 uses a 32-byte FVEK (two 16-byte AES keys).
        assert len(bde_obj._fvek) == 32
        assert bde_obj._fvek_type == c_bde.FVE_KEY_TYPE.AES_XTS_128

        stream = bde_obj.open()
        # The transparent stream still decrypts sectors: data at rest is encrypted.
        assert stream.encrypted is True
        _assert_ntfs_view(stream)

        # Successful plaintext reads must not be reported as a decrypted volume.
        assert bde_obj.information.header.CurrentState == c_bde.FVE_STATE.ENCRYPTED.value
        assert bde_obj.decrypted is False
        assert bde_obj.encrypted is True
        assert bde_obj.unlocked is True  # session state, distinct from disk state

    # A fresh parse of the same unchanged offline material starts locked and
    # still reports the suspended-but-encrypted configuration.
    with open_gz(SUSPENDED_IMAGE) as fh:
        reparsed = BDE(fh)
        assert reparsed.information.current_state == c_bde.FVE_STATE.ENCRYPTED
        assert reparsed.has_clear_key() is True
        assert reparsed.decrypted is False
        assert reparsed.unlocked is False


def test_decrypted_material_is_the_protection_removed_reference() -> None:
    """The DECRYPTED fixture is the positive reference for removed protection."""
    with open_gz(DECRYPTED_IMAGE) as fh:
        bde_obj = BDE(fh)

        assert bde_obj.information.header.CurrentState == c_bde.FVE_STATE.DECRYPTED.value
        assert bde_obj.decrypted is True
        assert bde_obj.encrypted is False
        assert bde_obj.paused is False
        assert bde_obj.vmk_types == []
        assert bde_obj.identifiers == []
        assert bde_obj.has_clear_key() is False
        assert bde_obj.has_recovery_password() is False
        assert bde_obj.has_passphrase() is False
        assert bde_obj.has_bek() is False

        # Disk state DECRYPTED makes the session view available without any key.
        assert bde_obj.unlocked is True
        stream = bde_obj.open()
        assert stream.encrypted is False
        _assert_ntfs_view(stream)


# ---------------------------------------------------------------------------
# End-to-end read chain: protector paths converge on the same volume view,
# EOW bitmap semantics work, and reads respect the original volume layout.
# ---------------------------------------------------------------------------


def test_recovery_and_passphrase_protectors_converge_to_same_plaintext_view() -> None:
    with (
        open_gz(RECOVERY_PASSWORD_IMAGE) as recovery_fh,
        open_gz(RECOVERY_PASSWORD_IMAGE) as passphrase_fh,
    ):
        recovery_bde = BDE(recovery_fh)
        passphrase_bde = BDE(passphrase_fh)

        assert recovery_bde.has_recovery_password() is True
        assert passphrase_bde.has_passphrase() is True

        recovery_bde.unlock_with_recovery_password(RECOVERY_PASSWORD)
        passphrase_bde.unlock_with_passphrase(PASSPHRASE)

        # Both protectors unwrap the very same volume master/FVE key chain.
        assert recovery_bde._fvek == passphrase_bde._fvek

        recovery_stream = recovery_bde.open()
        passphrase_stream = passphrase_bde.open()

        # Sampled sectors span the NTFS boot area, MFT, encrypted middle and tail.
        for offset, length in (
            (0x000000, 512),
            (0x002000, 512),
            (0x100000, 4096),
            (0x1000000, 4096),
            (0x30A9000, 4096),
        ):
            recovery_stream.seek(offset)
            passphrase_stream.seek(offset)
            assert recovery_stream.read(length) == passphrase_stream.read(length)

        _assert_ntfs_view(recovery_stream)
        _assert_ntfs_view(passphrase_stream)


def test_eow_partial_volume_discovery_unlock_and_decrypted_read() -> None:
    with open_gz(EOW_PARTIAL_IMAGE) as fh:
        bde_obj = BDE(fh)

        assert bde_obj.eow_information is not None
        assert bde_obj.has_passphrase() is True
        assert bde_obj.information.current_state == c_bde.FVE_STATE.ENCRYPTED
        assert bde_obj.unlocked is False

        bde_obj.unlock_with_passphrase(PASSPHRASE)
        assert bde_obj.unlocked is True

        stream = bde_obj.open()
        assert stream.is_eow is True
        assert stream.encrypted is True
        _assert_ntfs_view(stream)

        # The EOW bitmap-driven read path must not change the conversion state.
        assert bde_obj.information.current_state == c_bde.FVE_STATE.ENCRYPTED


# ---------------------------------------------------------------------------
# Forensic invariance: the complete chain (failed unlocks, valid unlock,
# decrypted reads, reserved-region reads) leaves the offline material byte
# for byte identical and the conversion state unchanged.
# ---------------------------------------------------------------------------


def test_reading_plaintext_never_modifies_offline_conversion_state(tmp_path: Path) -> None:
    material = tmp_path / "aes_128-offline-volume.bin"

    # Materialize the compressed offline volume as a real, writable regular file
    # so a parser that attempted writes could not hide behind a read-only gzip.
    with open_gz(AES_128_IMAGE) as source, material.open("wb") as destination:
        shutil.copyfileobj(source, destination)

    digest_before = _sha256_file(material)

    with material.open("r+b") as disk_fh:
        bde_obj = BDE(disk_fh)
        sector_size = bde_obj.sector_size

        disk_fh.seek(0)
        boot_sector_before = disk_fh.read(sector_size)

        information = bde_obj.information
        state_before = (int(information.header.CurrentState), int(information.header.NextState))
        information_buffer_before = information._buf

        # Failed unlock attempts first: they must fail closed on this material.
        with pytest.raises(ValueError, match="Unable to unlock with given passphrase"):
            bde_obj.unlock_with_passphrase("wrong-passphrase")
        _assert_session_is_locked(bde_obj)

        with pytest.raises(ValueError, match="Unable to unlock with given recovery password"):
            bde_obj.unlock_with_recovery_password(WRONG_RECOVERY_PASSWORD)
        _assert_session_is_locked(bde_obj)

        # Legitimate unlock and decrypted-stream reads.
        bde_obj.unlock_with_passphrase(PASSPHRASE)
        stream = bde_obj.open()
        assert stream.size == material.stat().st_size
        _assert_ntfs_view(stream)

        # A normal encrypted run returns plaintext that differs from the raw ciphertext.
        stream.seek(0x100000)
        decrypted_chunk = stream.read(512)
        disk_fh.seek(0x100000)
        raw_chunk = disk_fh.read(512)
        assert decrypted_chunk != raw_chunk

        # The original volume view fakes all reserved metadata/virtualization
        # regions as zero-filled sectors through the decrypted stream.
        for start_sector, region_sectors in bde_obj.reserved_regions():
            stream.seek(start_sector * sector_size)
            assert stream.read(region_sectors * sector_size) == b"\x00" * (region_sectors * sector_size)

        # The backing material still contains the untouched FVE information blocks.
        for information_offset in information.information_offset:
            disk_fh.seek(information_offset)
            assert disk_fh.read(len(c_bde.BITLOCKER_SIGNATURE)) == c_bde.BITLOCKER_SIGNATURE

        # Boot sector and parsed state are exactly as they were before the chain.
        disk_fh.seek(0)
        assert disk_fh.read(sector_size) == boot_sector_before
        assert (int(information.header.CurrentState), int(information.header.NextState)) == state_before
        assert information._buf == information_buffer_before

        disk_fh.flush()

    # The offline volume material itself is byte-identical after the whole chain.
    assert _sha256_file(material) == digest_before

    # A brand-new parse of the untouched material reports the same disk state and
    # starts a new, locked session -- unlock state is not persisted by reading.
    with material.open("rb") as fresh_fh:
        reparsed = BDE(fresh_fh)
        assert (
            reparsed.information.header.CurrentState,
            reparsed.information.header.NextState,
        ) == state_before
        assert reparsed.information._buf == information_buffer_before
        assert reparsed.encrypted is True
        assert reparsed.decrypted is False
        assert reparsed.paused is False
        assert reparsed.unlocked is False
        with pytest.raises(ValueError, match="Volume is locked"):
            reparsed.open()
