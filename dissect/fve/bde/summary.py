from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from dissect.fve.bde.c_bde import FVE_DATUM_ROLE, FVE_DATUM_TYPE

if TYPE_CHECKING:
    from collections.abc import Iterator, Sequence

DATUM_HEADER_SIZE = 8


def enum_name(enum_type: type[Any], value: int) -> str | None:
    """Return the canonical name of a cstruct enum value.

    cstruct enums tolerate values that were not part of the original definition by
    returning an unnamed member (``name is None``). This helper turns that into an
    explicit ``None`` so callers can distinguish a known role/type from an unknown
    one without risking an exception on a new BitLocker revision.
    """
    try:
        member = enum_type(value)
    except (ValueError, TypeError):
        return None

    name = getattr(member, "name", None)
    return name if isinstance(name, str) and name else None


def enum_value(value: int | Any | None) -> int | None:
    """Normalize an enum member or plain integer to its raw integer value."""
    if value is None:
        return None
    return getattr(value, "value", value)


@dataclass(frozen=True, slots=True)
class DatumSummary:
    """Forensic summary of a single FVE datum record.

    A summary is the evidence hand-off unit for a datum: it records *where* a record
    lives on disk, how large it is and which role/type the parser understood it as.

    Only structural metadata is stored. Datum payloads (which may contain encrypted
    keys, salts, MACs or even decrypted key material after unboxing) are never kept on
    a summary, so a serialized summary sequence can be handed to a reviewer without
    leaking key material.
    """

    sequence: int
    """Zero-based position of this record in the depth-first summary sequence."""

    depth: int
    """Nesting depth. ``0`` for a direct child of the Dataset, ``1`` for a nested property, ..."""

    path: tuple[int, ...]
    """Index path from the Dataset root, e.g. ``(1, 0, 2)`` for the third child of the first record."""

    offset: int
    """Absolute byte offset of the datum header on the source stream (usually the volume)."""

    dataset_offset: int
    """Byte offset of the datum header relative to the start of the Dataset buffer."""

    size: int
    """Total datum size as declared in the ``FVE_DATUM.Size`` field, including the 8-byte header."""

    role: int
    """Raw ``FVE_DATUM.Role`` value as found on disk."""

    type: int
    """Raw ``FVE_DATUM.Type`` value as found on disk."""

    flags: int = 0
    """Raw ``FVE_DATUM.Flags`` value."""

    role_name: str | None = None
    """Canonical ``FVE_DATUM_ROLE`` name, or ``None`` when the role is unknown to this parser."""

    type_name: str | None = None
    """Canonical ``FVE_DATUM_TYPE`` name, or ``None`` when the type is unknown to this parser."""

    datum_class: str = "Datum"
    """Name of the parser class selected for this type (``Datum`` for unknown types)."""

    complex: bool = False
    """Whether the datum type is expected to contain nested property datums."""

    child_count: int = 0
    """Number of direct nested datum records framed inside this datum."""

    record_sha256: str | None = None
    """SHA-256 hex digest of the exact on-disk record bytes, for evidence correlation."""

    truncated: bool = False
    """Whether the declared record frame does not fit inside its enclosing buffer."""

    parse_error: str | None = None
    """Short error description if the richer datum parser failed on this record."""

    @property
    def known_role(self) -> bool:
        """Whether the role value is a recognized ``FVE_DATUM_ROLE`` member."""
        return self.role_name is not None

    @property
    def known_type(self) -> bool:
        """Whether the type value is a recognized ``FVE_DATUM_TYPE`` member."""
        return self.type_name is not None

    @property
    def known(self) -> bool:
        """Whether both role and type are recognized."""
        return self.known_role and self.known_type

    @property
    def unknown(self) -> bool:
        """Whether at least one of role or type is unrecognized."""
        return not self.known

    @property
    def data_size(self) -> int:
        """Number of bytes following the 8-byte datum header."""
        return max(0, self.size - DATUM_HEADER_SIZE)

    @property
    def role_label(self) -> str:
        """Human-readable role label, falling back to the raw hex value for unknown roles."""
        return self.role_name or f"UNKNOWN_ROLE_0x{self.role:04X}"

    @property
    def type_label(self) -> str:
        """Human-readable type label, falling back to the raw hex value for unknown types."""
        return self.type_name or f"UNKNOWN_TYPE_0x{self.type:04X}"

    def to_dict(self) -> dict[str, Any]:
        """Return a JSON-serializable representation containing no key material."""
        return {
            "sequence": self.sequence,
            "depth": self.depth,
            "path": list(self.path),
            "offset": self.offset,
            "offset_hex": f"0x{self.offset:x}",
            "dataset_offset": self.dataset_offset,
            "dataset_offset_hex": f"0x{self.dataset_offset:x}",
            "size": self.size,
            "size_hex": f"0x{self.size:x}",
            "data_size": self.data_size,
            "role": self.role,
            "role_hex": f"0x{self.role:04x}",
            "role_name": self.role_name,
            "role_label": self.role_label,
            "type": self.type,
            "type_hex": f"0x{self.type:04x}",
            "type_name": self.type_name,
            "type_label": self.type_label,
            "flags": self.flags,
            "flags_hex": f"0x{self.flags:04x}",
            "datum_class": self.datum_class,
            "complex": self.complex,
            "child_count": self.child_count,
            "record_sha256": self.record_sha256,
            "truncated": self.truncated,
            "parse_error": self.parse_error,
            "known_role": self.known_role,
            "known_type": self.known_type,
        }

    def to_json(self, indent: int | None = 2) -> str:
        """Serialize this summary to JSON."""
        return json.dumps(self.to_dict(), indent=indent, ensure_ascii=False)

    def __str__(self) -> str:
        flags = "" if self.flags == 0 else f" flags=0x{self.flags:04x}"
        extra = f" children={self.child_count}" if self.complex else ""
        if self.truncated:
            extra += " TRUNCATED"
        if self.parse_error:
            extra += f" error={self.parse_error}"
        return (
            f"#{self.sequence:03d} d{self.depth} "
            f"path={'.'.join(str(i) for i in self.path) or '-'} "
            f"{self.type_label}[{self.role_label}] "
            f"size=0x{self.size:x} (data=0x{self.data_size:x}) "
            f"offset=0x{self.offset:x} (dataset+0x{self.dataset_offset:x})"
            f"{flags}{extra}"
        )


class DatumSummarySequence:
    """Ordered, depth-first sequence of :class:`DatumSummary` records.

    The sequence preserves every framed datum — including records with unknown roles
    or types and repeated records sharing the same ``(role, type)`` — while carrying
    stable sequence numbers and tree paths so each evidence item can be located again
    on disk.

    Instances behave like a read-only list of :class:`DatumSummary` and additionally
    provide filtering and safe serialization helpers.
    """

    def __init__(self, summaries: Iterator[DatumSummary] | Sequence[DatumSummary]):
        self._summaries: tuple[DatumSummary, ...] = tuple(summaries)

    def __iter__(self) -> Iterator[DatumSummary]:
        return iter(self._summaries)

    def __len__(self) -> int:
        return len(self._summaries)

    def __getitem__(self, index: int | slice) -> DatumSummary | DatumSummarySequence:
        if isinstance(index, slice):
            return DatumSummarySequence(self._summaries[index])
        return self._summaries[index]

    def __contains__(self, item: object) -> bool:
        return item in self._summaries

    def __bool__(self) -> bool:
        return bool(self._summaries)

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} records={len(self._summaries)} unknown={len(self.unknown_records())}>"

    @property
    def summaries(self) -> tuple[DatumSummary, ...]:
        """Return the underlying tuple of summaries in sequence order."""
        return self._summaries

    def filter(
        self,
        *,
        role: int | Any | None = None,
        type_: int | Any | None = None,
        known: bool | None = None,
        depth: int | None = None,
    ) -> DatumSummarySequence:
        """Return a new sequence containing only records matching all given filters.

        ``role`` and ``type_`` accept either raw integer values or cstruct enum members.
        ``known=True`` keeps only records whose role and type are both recognized;
        ``known=False`` keeps only records with at least one unknown value.
        """
        role_value = enum_value(role)
        type_value = enum_value(type_)

        result = []
        for summary in self._summaries:
            if role_value is not None and summary.role != role_value:
                continue
            if type_value is not None and summary.type != type_value:
                continue
            if known is True and not summary.known:
                continue
            if known is False and summary.known:
                continue
            if depth is not None and summary.depth != depth:
                continue
            result.append(summary)

        return DatumSummarySequence(result)

    def by_role(self, role: int | Any) -> list[DatumSummary]:
        """Return all summaries with the given raw role or role enum member."""
        return list(self.filter(role=role))

    def by_type(self, type_: int | Any) -> list[DatumSummary]:
        """Return all summaries with the given raw type or type enum member."""
        return list(self.filter(type_=type_))

    def unknown_records(self) -> list[DatumSummary]:
        """Return all summaries whose role or type is not recognized."""
        return [summary for summary in self._summaries if summary.unknown]

    def to_list(self) -> list[dict[str, Any]]:
        """Return the sequence as a list of JSON-serializable summary dictionaries."""
        return [summary.to_dict() for summary in self._summaries]

    def to_json(self, indent: int | None = 2) -> str:
        """Serialize the whole sequence to a JSON array."""
        return json.dumps(self.to_list(), indent=indent, ensure_ascii=False)

    def render(self) -> str:
        """Render a human-readable review report of the sequence."""
        unknown = self.unknown_records()
        known_roles = {summary.role_name for summary in self._summaries if summary.role_name}
        known_types = {summary.type_name for summary in self._summaries if summary.type_name}

        lines = [
            f"BitLocker datum summary sequence: {len(self._summaries)} record(s) "
            f"({len(known_roles)} known role(s), {len(known_types)} known type(s), "
            f"{len(unknown)} unknown record(s))"
        ]
        lines.extend(f"  {summary}" for summary in self._summaries)

        if unknown:
            lines.append("")
            lines.append("Unrecognized evidence (review required; record bytes remain on disk):")
            lines.extend(
                f"  - sequence #{summary.sequence} at offset 0x{summary.offset:x} "
                f"(dataset+0x{summary.dataset_offset:x}), length {summary.size} bytes: "
                f"role=0x{summary.role:04x} type=0x{summary.type:04x} "
                f"path={'.'.join(str(i) for i in summary.path) or '-'}"
                for summary in unknown
            )

        return "\n".join(lines)


# Re-exported for convenient ``from dissect.fve.bde.summary import ...`` usage.
__all__ = [
    "DATUM_HEADER_SIZE",
    "FVE_DATUM_ROLE",
    "FVE_DATUM_TYPE",
    "DatumSummary",
    "DatumSummarySequence",
    "enum_name",
    "enum_value",
]
