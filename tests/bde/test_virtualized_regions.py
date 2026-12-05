from __future__ import annotations

import contextlib
from typing import TYPE_CHECKING, BinaryIO

import pytest

from dissect.fve.bde import bde, c_bde
from tests._util import open_file_gz

if TYPE_CHECKING:
    from collections.abc import Iterator

# Run type constants of BitlockerStream, mirrored under a short local name for readability.
RUN_PLAIN = bde.BitlockerStream.RUN_PLAIN
RUN_VISTA_HEADER = bde.BitlockerStream.RUN_VISTA_HEADER

# All BDE sample images shipped with the repository. The samples cover the two supported information
# block versions: the legacy Vista information block (version 1) and the version 2 information block,
# including volumes carrying a version 5 extended information structure.
ALL_BDE_SAMPLES = [
    pytest.param("_data/bde/vista.bin.gz", 1, id="vista-v1"),
    pytest.param("_data/bde/aes_128.bin.gz", 2, id="aes_128-v2"),
    pytest.param("_data/bde/aes_256.bin.gz", 2, id="aes_256-v2"),
    pytest.param("_data/bde/aes_128_diffuser.bin.gz", 2, id="aes_128_diffuser-v2"),
    pytest.param("_data/bde/aes_256_diffuser.bin.gz", 2, id="aes_256_diffuser-v2"),
    pytest.param("_data/bde/aes-xts_128.bin.gz", 2, id="aes-xts_128-v2"),
    pytest.param("_data/bde/aes-xts_256.bin.gz", 2, id="aes-xts_256-v2"),
    pytest.param("_data/bde/decrypted.bin.gz", 2, id="decrypted-v2"),
    pytest.param("_data/bde/suspended.bin.gz", 2, id="suspended-v2"),
    pytest.param("_data/bde/win7_partial.bin.gz", 2, id="win7_partial-v2"),
    pytest.param("_data/bde/recovery_password.bin.gz", 2, id="recovery_password-v2"),
    pytest.param("_data/bde/recovery_key.bin.gz", 2, id="recovery_key-v2"),
    pytest.param("_data/bde/startup_key.bin.gz", 2, id="startup_key-v2"),
    pytest.param("_data/bde/eow_partial.bin.gz", 2, id="eow_partial-v2"),
]

# Evidence boundaries of representative samples. These pin the stable on-disk location of the
# virtualized boot region so a parser change can no longer silently relocate the mapping.
# Each entry is (logical_offset, physical_offset, length), all in bytes.
EXPECTED_REGIONS = {
    "_data/bde/vista.bin.gz": [(0x0, 0x0, 0x2000)],
    "_data/bde/aes_128.bin.gz": [(0x0, 0x2200000, 0x2000)],
    "_data/bde/aes_128_diffuser.bin.gz": [(0x0, 0x298A000, 0x2000)],
    "_data/bde/win7_partial.bin.gz": [(0x0, 0x1FFA8000, 0x2000)],
    "_data/bde/eow_partial.bin.gz": [(0x0, 0x2200000, 0x2000)],
}


@contextlib.contextmanager
def _open_sample(test_file: str) -> Iterator[BinaryIO]:
    with contextlib.contextmanager(open_file_gz)(test_file) as fh:
        yield fh


def _decompressed_size(fh: BinaryIO) -> int:
    """Return the size of the decompressed image.

    A GzipFile reports the size of the compressed stream on ``seek(0, SEEK_END)``, so the only reliable
    way to determine the size of the underlying evidence is to read it fully.
    """
    original_position = fh.tell()
    fh.seek(0)
    while fh.read(1024 * 1024):
        pass
    size = fh.tell()
    fh.seek(original_position)
    return size


def _expected_virtualized_length(bde_obj: bde.BDE) -> int:
    if bde_obj.version == 1:
        return 0x2000
    return bde_obj.information.virtualized_sectors * bde_obj.sector_size


def _assert_interval_metadata(regions: list[tuple[int, int, int]]) -> None:
    """The inspector must only expose interval metadata: plain integer tuples of fixed arity."""
    assert all(isinstance(region, tuple) and len(region) == 3 for region in regions)
    assert all(all(isinstance(value, int) for value in region) for region in regions)
    # Offsets and lengths describe byte ranges, so they must be non-negative and the length positive.
    assert all(logical >= 0 and physical >= 0 and length > 0 for logical, physical, length in regions)


def _assert_contiguous_coverage(regions: list[tuple[int, int, int]], expected_length: int) -> None:
    """The intervals must be sorted, non-overlapping and together cover exactly the virtualized region."""
    assert regions == sorted(regions, key=lambda region: region[0])

    covered_length = 0
    previous_logical_end = 0
    for logical_offset, _physical_offset, length in regions:
        assert logical_offset == previous_logical_end
        covered_length += length
        previous_logical_end = logical_offset + length

    assert covered_length == expected_length


def _assert_runs_within_interval(
    stream: bde.BitlockerStream, region: tuple[int, int, int]
) -> list[tuple[int, int, int]]:
    """Assert that every run produced for a logical interval reads from its mapped physical interval."""
    logical_offset, physical_offset, length = region
    sector_size = stream.sector_size

    # Zero-count bookkeeping runs are emitted by _iter_runs and carry no evidence.
    runs = [run for run in stream._iter_runs(logical_offset, length) if run[2] > 0]
    assert runs

    for _run_type, read_sector, sector_count in runs:
        run_start = read_sector * sector_size
        run_end = run_start + sector_count * sector_size
        assert physical_offset <= run_start < run_end <= physical_offset + length

    return runs


@pytest.mark.parametrize(("test_file", "version"), ALL_BDE_SAMPLES)
def test_virtualized_regions_cover_supported_versions(test_file: str, version: int) -> None:
    with _open_sample(test_file) as fh:
        bde_obj = bde.BDE(fh)

        assert bde_obj.version == version
        regions = bde_obj.virtualized_regions()

        _assert_interval_metadata(regions)
        _assert_contiguous_coverage(regions, _expected_virtualized_length(bde_obj))


@pytest.mark.parametrize("test_file", list(EXPECTED_REGIONS))
def test_virtualized_regions_match_sample_evidence(test_file: str) -> None:
    with _open_sample(test_file) as fh:
        bde_obj = bde.BDE(fh)

        assert bde_obj.virtualized_regions() == EXPECTED_REGIONS[test_file]


@pytest.mark.parametrize(("test_file", "version"), ALL_BDE_SAMPLES)
def test_virtualized_region_bounds_within_disk(test_file: str, version: int) -> None:
    with _open_sample(test_file) as fh:
        disk_size = _decompressed_size(fh)

        bde_obj = bde.BDE(fh)
        for _logical_offset, physical_offset, length in bde_obj.virtualized_regions():
            assert physical_offset + length <= disk_size


def test_v1_virtualized_region_is_identity_mapped(bde_vista: BinaryIO) -> None:
    bde_obj = bde.BDE(bde_vista)

    assert bde_obj.version == 1
    # The legacy Vista information block carries no relocation metadata.
    assert bde_obj.information.virtualized_sectors == 0
    assert bde_obj.information.dataset.find_virtualization_info() is None

    regions = bde_obj.virtualized_regions()
    assert regions == [(0, 0, 0x2000)]

    # The in-place boot region must not collide with any reserved (sparse) region.
    reserved = bde_obj.reserved_regions()
    boot_end_sector = 0x2000 // bde_obj.sector_size
    assert all(region_start >= boot_end_sector for region_start, _region_size in reserved)


def test_v2_virtualized_region_matches_information_and_datum(bde_aes_128: BinaryIO) -> None:
    bde_obj = bde.BDE(bde_aes_128)
    information = bde_obj.information

    assert bde_obj.version == 2
    virtualization_datum = information.dataset.find_virtualization_info()
    assert virtualization_datum is not None

    logical_offset, physical_offset, length = bde_obj.virtualized_regions()[0]

    # The logical boot region always starts at the beginning of the volume.
    assert logical_offset == 0
    # The header field and the virtualization info datum describe the same on-disk evidence.
    assert physical_offset == information.virtualized_block_offset
    assert physical_offset == virtualization_datum.virtualized_block_offset
    assert length == information.virtualized_sectors * bde_obj.sector_size
    assert length == virtualization_datum.virtualized_block_size

    # The relocated block is itself a reserved (sparse) region in the sector-level representation.
    physical_sector = physical_offset // bde_obj.sector_size
    sector_count = length // bde_obj.sector_size
    assert (physical_sector, sector_count) in bde_obj.reserved_regions()


@pytest.mark.parametrize(
    "test_file",
    [
        "_data/bde/aes_128.bin.gz",
        "_data/bde/aes_256.bin.gz",
        "_data/bde/aes-xts_128.bin.gz",
        "_data/bde/aes-xts_256.bin.gz",
        "_data/bde/decrypted.bin.gz",
        "_data/bde/suspended.bin.gz",
    ],
)
def test_v2_stream_run_mapping_uses_virtualized_offset(test_file: str) -> None:
    with _open_sample(test_file) as fh:
        bde_obj = bde.BDE(fh)
        if bde_obj.decrypted:
            # A fully decrypted volume is unlocked straight away and has no key protectors to use.
            assert bde_obj.unlocked
        elif bde_obj.has_clear_key():
            bde_obj.unlock_with_clear_key()
        else:
            bde_obj.unlock_with_passphrase("password12!@")

        stream = bde_obj.open()
        region = bde_obj.virtualized_regions()[0]

        runs = _assert_runs_within_interval(stream, region)

        # The whole logical boot region is redirected: no run reads from the logical location itself.
        assert all(read_sector >= region[1] // stream.sector_size for _t, read_sector, _c in runs)


def test_v1_stream_run_mapping_is_identity_mapped(bde_vista: BinaryIO) -> None:
    bde_obj = bde.BDE(bde_vista)
    bde_obj.unlock_with_recovery_password("517506-503998-044583-576191-587004-635965-501270-087802")

    stream = bde_obj.open()
    region = bde_obj.virtualized_regions()[0]

    runs = _assert_runs_within_interval(stream, region)
    assert [run_type for run_type, _sector, _count in runs] == [RUN_VISTA_HEADER, RUN_PLAIN]


def test_virtualized_regions_are_stable_across_information_blocks(bde_aes_128: BinaryIO) -> None:
    bde_obj = bde.BDE(bde_aes_128)

    # The volume carries three redundant, individually CRC-valid information blocks; every valid
    # block must describe the identical virtualized region.
    valid_information = [info for info in bde_obj._available_information if info.is_valid()]
    assert len(valid_information) == 3

    reference = bde_obj.virtualized_regions()
    for information in valid_information:
        assert information.virtualized_block_offset == reference[0][1]
        assert information.virtualized_sectors * bde_obj.sector_size == reference[0][2]


def test_decrypted_volume_keeps_region_metadata_without_unlock(bde_decrypted: BinaryIO) -> None:
    bde_obj = bde.BDE(bde_decrypted)
    assert bde_obj.information.current_state == c_bde.FVE_STATE.DECRYPTED

    # The interval mapping is purely positional metadata and must not depend on the encryption state
    # or an unlocked FVEK; the constructor result is enough to produce the mapping.
    assert bde_obj.virtualized_regions() == [(0, 0x2200000, 0x2000)]
