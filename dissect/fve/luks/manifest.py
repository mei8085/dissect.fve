"""Non-sensitive reference manifest for LUKS metadata.

This module builds a manifest describing only the *relationships* between
keyslots, digests, segments and tokens. It is intended for forensic
reporting interfaces that need to show how keyslots are used, without
carrying any key material (salts, digests, KDF parameters or key areas)
into the report.
"""

from __future__ import annotations

from dataclasses import asdict, dataclass
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from dissect.fve.luks.metadata import Metadata


@dataclass
class KeyslotReference:
    """Non-sensitive reference information for a single keyslot."""

    id: int
    type: str
    digests: list[int]
    tokens: list[int]
    segments: list[int]
    bound: bool


@dataclass
class DigestReference:
    """Non-sensitive reference information for a single digest."""

    id: int
    type: str
    keyslots: list[int]
    segments: list[int]
    dangling_keyslots: list[int]
    dangling_segments: list[int]


@dataclass
class SegmentReference:
    """Non-sensitive reference information for a single segment."""

    id: int
    type: str
    digests: list[int]
    bound: bool


@dataclass
class TokenReference:
    """Non-sensitive reference information for a single token."""

    id: int
    type: str
    keyslots: list[int]
    dangling_keyslots: list[int]
    bound: bool


@dataclass
class ReferenceManifest:
    """A non-sensitive view of the relations between LUKS metadata objects.

    Contains only object identifiers, type names and reference relations.
    Entries that reference non-existent objects are reported as *dangling*;
    entries that are not referenced by anything are reported as *unbound*.
    """

    keyslots: dict[int, KeyslotReference]
    digests: dict[int, DigestReference]
    segments: dict[int, SegmentReference]
    tokens: dict[int, TokenReference]
    unbound_keyslots: list[int]
    unbound_segments: list[int]
    unbound_tokens: list[int]

    def to_dict(self) -> dict:
        """Return a JSON-serializable representation of this manifest."""
        return asdict(self)


def build_reference_manifest(metadata: Metadata) -> ReferenceManifest:
    """Build a non-sensitive reference manifest from parsed LUKS metadata.

    Args:
        metadata: The parsed :class:`Metadata` to describe.
    """
    keyslot_ids = set(metadata.keyslots)
    segment_ids = set(metadata.segments)

    keyslot_digests: dict[int, list[int]] = {idx: [] for idx in keyslot_ids}
    keyslot_segments: dict[int, set[int]] = {idx: set() for idx in keyslot_ids}
    segment_digests: dict[int, list[int]] = {idx: [] for idx in segment_ids}

    digests = {}
    for idx, digest in metadata.digests.items():
        dangling_keyslots = [ks for ks in digest.keyslots if ks not in keyslot_ids]
        dangling_segments = [seg for seg in digest.segments if seg not in segment_ids]
        digests[idx] = DigestReference(
            id=idx,
            type=digest.type,
            keyslots=sorted(digest.keyslots),
            segments=sorted(digest.segments),
            dangling_keyslots=sorted(dangling_keyslots),
            dangling_segments=sorted(dangling_segments),
        )
        for ks in digest.keyslots:
            if ks in keyslot_ids:
                keyslot_digests[ks].append(idx)
        for seg in digest.segments:
            if seg in segment_ids:
                segment_digests[seg].append(idx)
                for ks in digest.keyslots:
                    if ks in keyslot_ids:
                        keyslot_segments[ks].add(seg)

    keyslot_tokens: dict[int, list[int]] = {idx: [] for idx in keyslot_ids}
    tokens = {}
    for idx, token in metadata.tokens.items():
        dangling_keyslots = [ks for ks in token.keyslots if ks not in keyslot_ids]
        bound_keyslots = [ks for ks in token.keyslots if ks in keyslot_ids]
        tokens[idx] = TokenReference(
            id=idx,
            type=token.type,
            keyslots=sorted(token.keyslots),
            dangling_keyslots=sorted(dangling_keyslots),
            bound=bool(bound_keyslots),
        )
        for ks in bound_keyslots:
            keyslot_tokens[ks].append(idx)

    keyslots = {}
    for idx, keyslot in metadata.keyslots.items():
        keyslots[idx] = KeyslotReference(
            id=idx,
            type=keyslot.type,
            digests=sorted(keyslot_digests[idx]),
            tokens=sorted(keyslot_tokens[idx]),
            segments=sorted(keyslot_segments[idx]),
            bound=bool(keyslot_digests[idx] or keyslot_tokens[idx]),
        )

    segments = {}
    for idx, segment in metadata.segments.items():
        segments[idx] = SegmentReference(
            id=idx,
            type=segment.type,
            digests=sorted(segment_digests[idx]),
            bound=bool(segment_digests[idx]),
        )

    return ReferenceManifest(
        keyslots=keyslots,
        digests=digests,
        segments=segments,
        tokens=tokens,
        unbound_keyslots=sorted(idx for idx, ref in keyslots.items() if not ref.bound),
        unbound_segments=sorted(idx for idx, ref in segments.items() if not ref.bound),
        unbound_tokens=sorted(idx for idx, ref in tokens.items() if not ref.bound),
    )
