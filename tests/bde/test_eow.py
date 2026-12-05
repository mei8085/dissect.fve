from __future__ import annotations

from typing import TYPE_CHECKING

import pytest

from dissect.fve.bde.eow import _iter_bitmap

if TYPE_CHECKING:
    from collections.abc import Iterator

# Geometry taken from a real BitLocker EOW volume (tests/_data/bde/eow_partial.bin.gz):
# every bitmap chunk represents ChunkSize bytes and the volume is addressed in 512-byte
# physical sectors. These constants are used to translate the (bit, count) run intervals
# into absolute volume offsets.
SECTOR_SIZE = 512
CHUNK_SIZE = 0x800000
REGION_OFFSET = 0x2202000


def _runs_as_volume_offsets(runs: Iterator[tuple[int, int]], start_chunk: int) -> list[tuple[int, int, int]]:
    """Translate bitmap ``(bit, count)`` intervals into ``(bit, offset, length)`` volume ranges.

    The translation mirrors ``BitlockerStream._iter_run_state``: a chunk maps to a physical
    range starting at ``region_offset + chunk_index * chunk_size`` and spanning
    ``count * chunk_size`` bytes.
    """
    result = []
    current_chunk = start_chunk
    for bit_set, chunk_count in runs:
        offset = REGION_OFFSET + current_chunk * CHUNK_SIZE
        length = chunk_count * CHUNK_SIZE
        result.append((bit_set, offset, length))
        current_chunk += chunk_count

    return result


@pytest.mark.parametrize(
    ("test_input", "expected"),
    [
        ((b"\xff", 8, 0, 8), [(1, 8)]),
        ((b"\xff", 8, 4, 4), [(1, 4)]),
        ((b"\x00", 8, 0, 8), [(0, 8)]),
        ((b"\x00", 8, 4, 4), [(0, 4)]),
        ((b"\xff\x00", 16, 0, 8), [(1, 8)]),
        ((b"\xff\x00", 16, 4, 8), [(1, 4), (0, 4)]),
        ((b"\x00\x00", 16, 0, 12), [(0, 12)]),
        ((b"\x00\xff", 16, 4, 8), [(0, 4), (1, 4)]),
        ((b"\xf0\xf0", 16, 0, 16), [(0, 4), (1, 4), (0, 4), (1, 4)]),
        ((b"\x0f\x0f", 16, 0, 16), [(1, 4), (0, 4), (1, 4), (0, 4)]),
        ((b"\x00", 8, 0, 6), [(0, 6)]),
        ((b"\x00", 8, 1, 6), [(0, 6)]),
        ((b"\xff", 4, 0, 8), [(1, 4)]),
        ((b"\xff", 4, 4, 8), []),
    ],
)
def test_bde_eow_bitmap_runs(test_input: tuple[bytes, int, int, int], expected: list[tuple[int, int]]) -> None:
    assert list(_iter_bitmap(*test_input)) == expected


def test_bde_eow_bitmap_runs_unaligned_start_and_end() -> None:
    # Both the first and the last requested chunk are mid-byte: start at bit 3 and request 6
    # chunks, so neither boundary lands on a whole byte. The first byte 0x18 = 0b00011000
    # contains two converted chunks, while the uniformly clear second byte covers the
    # unconverted tail up to the unaligned end of the window.
    start_chunk = 3
    requested_chunks = 6
    runs = list(_iter_bitmap(b"\x18\x00", 16, start_chunk, requested_chunks))

    assert runs == [(1, 2), (0, 4)]

    volume_ranges = _runs_as_volume_offsets(iter(runs), start_chunk)

    # The run intervals must start exactly at the requested chunk and end right after the last
    # requested chunk, even though both boundaries are unaligned within their bitmap bytes.
    assert volume_ranges == [
        (1, REGION_OFFSET + 3 * CHUNK_SIZE, 2 * CHUNK_SIZE),
        (0, REGION_OFFSET + 5 * CHUNK_SIZE, 4 * CHUNK_SIZE),
    ]

    # Every emitted range has to start and end on a physical sector boundary.
    assert all(offset % SECTOR_SIZE == 0 and length % SECTOR_SIZE == 0 for _, offset, length in volume_ranges)

    covered_end = volume_ranges[-1][1] + volume_ranges[-1][2]
    assert covered_end == REGION_OFFSET + (start_chunk + requested_chunks) * CHUNK_SIZE


def test_bde_eow_bitmap_runs_adjacent_ranges_are_merged() -> None:
    # Converted chunks on both sides of a byte boundary (0xe0 ends with five set bits and the
    # next byte 0xff is fully set) must be coalesced into a single converted interval instead
    # of being reported as one run per bitmap byte.
    start_chunk = 0
    runs = list(_iter_bitmap(b"\xe0\xff", 16, start_chunk, 16))

    assert runs == [(0, 5), (1, 11)]

    volume_ranges = _runs_as_volume_offsets(iter(runs), start_chunk)
    assert volume_ranges == [
        (0, REGION_OFFSET + 0 * CHUNK_SIZE, 5 * CHUNK_SIZE),
        (1, REGION_OFFSET + 5 * CHUNK_SIZE, 11 * CHUNK_SIZE),
    ]
    assert all(offset % SECTOR_SIZE == 0 and length % SECTOR_SIZE == 0 for _, offset, length in volume_ranges)
    assert volume_ranges[-1][1] + volume_ranges[-1][2] == REGION_OFFSET + 16 * CHUNK_SIZE

    # The merge must also hold when the request itself starts mid-byte: the four set bits at
    # the end of 0xf0 together with the fully set 0xff form one 8-chunk converted interval.
    mid_start_chunk = 4
    mid_requested_chunks = 8
    mid_runs = list(_iter_bitmap(b"\xf0\xff", 16, mid_start_chunk, mid_requested_chunks))

    assert mid_runs == [(1, 8)]

    mid_volume_ranges = _runs_as_volume_offsets(iter(mid_runs), mid_start_chunk)
    assert mid_volume_ranges == [
        (1, REGION_OFFSET + 4 * CHUNK_SIZE, 8 * CHUNK_SIZE),
    ]
    assert all(offset % SECTOR_SIZE == 0 and length % SECTOR_SIZE == 0 for _, offset, length in mid_volume_ranges)
    assert (
        mid_volume_ranges[-1][1] + mid_volume_ranges[-1][2]
        == REGION_OFFSET + (mid_start_chunk + mid_requested_chunks) * CHUNK_SIZE
    )


def test_bde_eow_bitmap_runs_without_convertible_sectors() -> None:
    # When no chunks fall inside the requested window the bitmap has no progress to report and
    # therefore no volume offsets may be produced.
    start_chunk = 6
    assert list(_iter_bitmap(b"\xff", 6, start_chunk, 8)) == []
    assert _runs_as_volume_offsets(_iter_bitmap(b"\xff", 6, start_chunk, 8), start_chunk) == []

    # A zero-length window, even at the start of a bitmap, yields no intervals.
    assert list(_iter_bitmap(b"\x00", 8, 0, 0)) == []
    assert _runs_as_volume_offsets(_iter_bitmap(b"\x00", 8, 0, 0), 0) == []

    # A window starting at or beyond the bitmap size is entirely outside the converted region.
    assert list(_iter_bitmap(b"\xff", 4, 4, 8)) == []
    assert _runs_as_volume_offsets(_iter_bitmap(b"\xff", 4, 4, 8), 4) == []
