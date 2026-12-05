from __future__ import annotations

import hashlib
import struct
from binascii import crc32
from functools import cached_property
from io import BytesIO
from typing import TYPE_CHECKING, BinaryIO
from uuid import UUID

from Crypto.Cipher import AES
from dissect.util import ts

from dissect.fve.bde.c_bde import (
    BITLOCKER_SIGNATURE,
    FVE_DATUM_ROLE,
    FVE_DATUM_TYPE,
    FVE_KEY_FLAG,
    FVE_KEY_PROTECTOR,
    FVE_KEY_TYPE,
    FVE_STATE,
    c_bde,
)
from dissect.fve.bde.c_tpm import c_tpm
from dissect.fve.bde.summary import DATUM_HEADER_SIZE, DatumSummary, DatumSummarySequence, enum_name
from dissect.fve.exception import InvalidHeaderError

if TYPE_CHECKING:
    import datetime
    from collections.abc import Iterator


class Information:
    """Bitlocker Information.

    Parses Bitlocker Information and Dataset at a specified offset.

    Bitlocker Information consists of a small header, a Dataset and at least a CRC32 validation check.
    The CRC32 Validation information is positioned after the Information buffer.

    The ``StateOffset`` field contains the offset to a conversion log, but it also doubles as a "watermark",
    containing the offset up until where the Bitlocker encryption is active.
    The conversion log as pointed to by the ``StateOffset`` seems to only be used by older Bitlocker
    implementations. It looks like more modern implementations (Windows 10+) seem to prefer EOW.
    """

    def __init__(self, fh: BinaryIO, offset: int):
        self.offset = offset
        fh.seek(offset)

        self.header = c_bde.FVE_INFORMATION(fh)
        if self.header.Signature != BITLOCKER_SIGNATURE:
            raise InvalidHeaderError("Invalid BDE information signature")

        # Datums are lazily parsed so we can safely parse the dataset header
        self.dataset = Dataset(fh)

        fh.seek(offset)
        self._buf = fh.read(self.size)

        self.validation = Validation(fh)
        self._valid_checksum = crc32(self._buf) == self.validation.crc32

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} "
            f"offset=0x{self.offset:x} current_state={self.current_state} next_state={self.next_state}>"
        )

    def is_valid(self) -> bool:
        """Validate the integrity of this Information block."""
        # TODO add sha256 check
        return self._valid_checksum

    def check_integrity(self, key: KeyDatum | bytes) -> bool:
        """Check the integrity of this Information block."""
        if self.validation.integrity_check:
            datum = self.validation.integrity_check.unbox(key)
            return hashlib.sha256(self._buf).digest() == datum.data
        return self.is_valid()

    @property
    def size(self) -> int:
        stored_size = self.header.HeaderSize
        if self.version >= 2:
            stored_size <<= 4
        return stored_size

    @property
    def version(self) -> int:
        return self.header.Version

    @property
    def current_state(self) -> FVE_STATE:
        return FVE_STATE(self.header.CurrentState)

    @property
    def next_state(self) -> FVE_STATE:
        return FVE_STATE(self.header.NextState)

    @property
    def state_offset(self) -> int:
        return self.header.StateOffset

    @property
    def state_size(self) -> int:
        return self.header.StateSize

    @property
    def virtualized_sectors(self) -> int:
        return self.header.VirtualizedSectors

    @property
    def virtualized_block_offset(self) -> int:
        return self.header.VirtualizedBlockOffset

    @property
    def information_offset(self) -> list[int]:
        return self.header.InformationOffset

    def summary_sequence(self) -> DatumSummarySequence:
        """Return the safe datum summary sequence of this Information's Dataset."""
        return self.dataset.summary_sequence()

    def summary(self) -> DatumSummarySequence:
        """Alias for :meth:`summary_sequence`."""
        return self.dataset.summary()


class Validation:
    """Bitlocker Information Validation.

    The Validation structure is a small piece of data positioned after the Information buffer.
    It contains a CRC32 value of the entire Information buffer. It also contains an integrity check
    datum, which is a AES-CCM encrypted datum, encrypted with the same key that decrypts the FVEK.
    Decrypting the integrity check yields you a SHA256 digest, which must match the entire Information buffer.
    """

    def __init__(self, fh: BinaryIO):
        self.validation = c_bde.FVE_VALIDATION(fh)
        self.integrity_check = None
        if self.version >= 2:  # I think
            self.integrity_check = Datum.from_fh(fh)

    @property
    def version(self) -> int:
        return self.validation.Version

    @property
    def crc32(self) -> int:
        return self.validation.Crc32


class Dataset:
    """Bitlocker Information Dataset.

    The dataset is a simple data structure, consisting of a small header and one or more "datum".
    Each datum has a role and type, and you can query the dataset for datums with a specific role or type.
    Querying the dataset means iterating the datum array until you found the datum you're looking for.
    """

    def __init__(self, fh: BinaryIO):
        # Position of the Dataset buffer on the source stream. For a BDE volume this is
        # the absolute volume offset of the Dataset (immediately after FVE_INFORMATION).
        offset = fh.tell()
        self.offset = offset

        self.header = c_bde.FVE_DATASET(fh)
        self.identifier = UUID(bytes_le=self.header.Identification)
        self.creation_time = ts.wintimestamp(self.header.CreationTime)

        fh.seek(offset)
        self._buf = fh.read(self.header.Size)

    def __iter__(self) -> Iterator[Datum]:
        yield from self.data

    @cached_property
    def data(self) -> list[Datum]:
        """Return the list of Datum in this Dataset."""
        result = []

        buf = BytesIO(memoryview(self._buf)[self.header.StartOffset :])
        remaining = self.header.EndOffset - self.header.StartOffset
        while remaining >= Datum.MINIMAL_SIZE:
            datum = Datum.from_fh(buf)
            result.append(datum)

            remaining -= datum.size

        return result

    @cached_property
    def summaries(self) -> DatumSummarySequence:
        """Return the ordered :class:`DatumSummarySequence` for this Dataset.

        The sequence is a depth-first walk of every datum frame, including datums with
        unknown roles/types and repeated records of the same type. Each summary records
        the raw role/type values, the declared length and the on-disk position, but no
        datum payload or key material.
        """
        return DatumSummarySequence(_iter_datum_summaries(self))

    def summary_sequence(self) -> DatumSummarySequence:
        """Return the ordered :class:`DatumSummarySequence` for this Dataset."""
        return self.summaries

    def summary(self) -> DatumSummarySequence:
        """Alias for :meth:`summary_sequence`."""
        return self.summaries

    def iter_summaries(self) -> Iterator[DatumSummary]:
        """Yield :class:`DatumSummary` records in depth-first sequence order."""
        yield from _iter_datum_summaries(self)

    @property
    def fvek_type(self) -> FVE_KEY_TYPE:
        return FVE_KEY_TYPE(self.header.FvekType)

    def find_datum(self, role: FVE_DATUM_ROLE, type_: FVE_DATUM_TYPE) -> Iterator[Datum]:
        """Find one or more datum specified by role and type."""
        for datum in self:
            if (datum.role == role or role is None) and (datum.type == type_ or type_ is None):
                yield datum

    def find_description(self) -> str | None:
        """Find the description datum."""
        for datum in self.find_datum(FVE_DATUM_ROLE.DESCRIPTION, FVE_DATUM_TYPE.UNICODE):
            return datum.text
        return None

    def find_virtualization_info(self) -> VirtualizationInfoDatum | None:
        """Find the virtualization info datum."""
        for datum in self.find_datum(FVE_DATUM_ROLE.VIRTUALIZATION_INFO, FVE_DATUM_TYPE.VIRTUALIZATION_INFO):
            return datum
        return None

    def find_extended_information(
        self,
    ) -> (
        c_bde.FVE_EXTENDED_INFORMATION_V1
        | c_bde.FVE_EXTENDED_INFORMATION_V2
        | c_bde.FVE_EXTENDED_INFORMATION_V3
        | c_bde.FVE_EXTENDED_INFORMATION_V4
        | c_bde.FVE_EXTENDED_INFORMATION_V5
        | None
    ):
        """Find the extended information structure from the virtualization info datum."""
        virtualization_info = self.find_virtualization_info()
        if virtualization_info:
            return virtualization_info.extended_information
        return None

    def find_startup_key(self) -> ExternalInfoDatum | None:
        """Find the external startup/recovery key information."""
        for datum in self.find_datum(FVE_DATUM_ROLE.STARTUP_KEY, FVE_DATUM_TYPE.EXTERNAL_INFO):
            return datum
        return None

    def find_fvek(self) -> AesCcmEncryptedDatum | None:
        """Find the encrypted FVEK."""
        for datum in self.find_datum(FVE_DATUM_ROLE.FULL_VOLUME_ENCRYPTION_KEY, FVE_DATUM_TYPE.AES_CCM_ENCRYPTED_KEY):
            return datum
        return None

    def find_vmk(
        self,
        protector_type: FVE_KEY_PROTECTOR | None = None,
        min_priority: int = 0x0000,
        max_priority: int = 0x7FFF,
        mask: int = 0xFF00,
    ) -> Iterator[VmkInfoDatum]:
        """Find one or more VMK datum specified by key priority."""
        for datum in self.find_datum(FVE_DATUM_ROLE.VOLUME_MASTER_KEY_INFO, FVE_DATUM_TYPE.VOLUME_MASTER_KEY_INFO):
            if datum.priority.value < min_priority or datum.priority.value > max_priority:
                continue

            if protector_type is None or datum.priority & mask == protector_type:
                yield datum

    def find_clear_vmk(self) -> VmkInfoDatum | None:
        """Find the clear key VMK (for paused volumes)."""
        for vmk in self.find_vmk(FVE_KEY_PROTECTOR.CLEAR, max_priority=0xFF, mask=0x0000):
            return vmk
        return None

    def find_external_vmk(self) -> Iterator[VmkInfoDatum]:
        """Find the external VMK."""
        yield from self.find_vmk(FVE_KEY_PROTECTOR.EXTERNAL)

    def find_recovery_vmk(self) -> Iterator[VmkInfoDatum]:
        """Find the recovery VMK."""
        yield from self.find_vmk(FVE_KEY_PROTECTOR.RECOVERY_PASSWORD)

    def find_passphrase_vmk(self) -> Iterator[VmkInfoDatum]:
        """Find the passphrase VMK."""
        yield from self.find_vmk(FVE_KEY_PROTECTOR.PASSPHRASE)


class Datum:
    """Bitlocker Dataset Datum.

    A Datum is the main metadata structure in Bitlocker. It's a small data structure, specifying a
    size, role and type, followed by the necessary data to interpret that datum type.

    Datums can be "complex", in which case they can contain nested datums. These nested datums always
    have the PROPERTY role.

    Datums can also have a data segment. A data segment is present if a datum is not complex, but contains
    data beyond the size of that datums' type structure.

    Originally, this information is stored in a table, also containing a type's minimal size. This implementation
    doesn't currently do that, instead relying on the reading from a file handle with cstruct. Whatever is left
    on the file handle is the data segment.
    """

    __struct__ = None
    __complex__ = False

    MINIMAL_SIZE = len(c_bde.FVE_DATUM)

    def __init__(self, fh: BinaryIO):
        # Position of this datum header in the source stream the datum was read from.
        self.offset = fh.tell()

        self.header = c_bde.FVE_DATUM(fh)
        self._data = fh.read(self.data_size)

        buf = BytesIO(self._data)
        self._datum = self.__struct__(buf) if self.__struct__ else None
        self.data_segment = buf.read() if not self.__complex__ else None

    def __repr__(self) -> str:
        role = self.role.name or f"UNKNOWN_0x{self.header.Role:04x}"
        type_ = self.type.name or f"UNKNOWN_0x{self.header.Type:04x}"
        return f"<{self.__class__.__name__} role={role} type={type_}>"

    def summary(self) -> DatumSummary:
        """Return a non-sensitive :class:`DatumSummary` for this datum.

        This summarizes the datum as parsed from its own source stream (so ``offset``
        is relative to that stream). For the full ordered, nested and disk-position
        aware sequence use :meth:`Dataset.summary_sequence`.
        """
        record_bytes = self.header.dumps() + self._data
        return DatumSummary(
            sequence=0,
            depth=0,
            path=(),
            offset=self.offset,
            dataset_offset=self.offset,
            size=self.size,
            role=self.header.Role,
            type=self.header.Type,
            flags=self.header.Flags,
            role_name=enum_name(FVE_DATUM_ROLE, self.header.Role),
            type_name=enum_name(FVE_DATUM_TYPE, self.header.Type),
            datum_class=type(self).__name__,
            complex=self.__complex__,
            child_count=len(self.properties) if self.__complex__ else 0,
            record_sha256=hashlib.sha256(record_bytes).hexdigest(),
        )

    @property
    def role(self) -> FVE_DATUM_ROLE:
        return FVE_DATUM_ROLE(self.header.Role)

    @property
    def type(self) -> FVE_DATUM_TYPE:
        return FVE_DATUM_TYPE(self.header.Type)

    @property
    def size(self) -> int:
        return self.header.Size

    @property
    def data_size(self) -> int:
        return self.size - self.MINIMAL_SIZE

    @cached_property
    def properties(self) -> list[Datum]:
        """Return a list of property datum if this datum is complex."""
        result = []

        if self.__complex__:
            remaining = self.data_size - len(self.__struct__)
            buf = BytesIO(memoryview(self._data)[len(self.__struct__) :])
            while remaining >= self.MINIMAL_SIZE:
                nested = Datum.from_fh(buf)
                result.append(nested)

                remaining -= nested.size

        return result

    @classmethod
    def from_fh(cls, fh: BinaryIO) -> Datum:
        """Read a datum from a file handle."""
        offset = fh.tell()
        header = c_bde.FVE_DATUM(fh)
        fh.seek(offset)

        return DATUM_TYPE_MAP.get(FVE_DATUM_TYPE(header.Type), Datum)(fh)

    @classmethod
    def from_bytes(cls, buf: bytes) -> Datum:
        """Read a datum from raw bytes."""
        return cls.from_fh(BytesIO(buf))

    def find_property(self, type_: FVE_DATUM_TYPE | None) -> Iterator[Datum]:
        """Find one or more datum with a specified type within the properties."""
        for datum in self.properties:
            if datum.type == type_ or type_ is None:
                yield datum


class SimpleDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_SIMPLE

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name} data={self.data}>"

    @property
    def data(self) -> int:
        return self._datum.Data


class SimpleLargeDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_SIMPLE_LARGE

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name} data={self.data}>"

    @property
    def data(self) -> int:
        return self._datum.Data


class GuidDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_GUID

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name} guid={self.guid}>"

    @property
    def guid(self) -> UUID:
        return UUID(bytes_le=self._datum.Guid)


class KeyDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_KEY

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name} key_type={self.key_type} key_flags={self.key_flags}>"

    @property
    def key_type(self) -> FVE_KEY_TYPE:
        return FVE_KEY_TYPE(self._datum.KeyType)

    @property
    def key_flags(self) -> FVE_KEY_FLAG:
        return FVE_KEY_FLAG(self._datum.KeyFlags)

    @property
    def data(self) -> bytes:
        return self._data[len(KeyDatum.__struct__) :]


class UnicodeDatum(Datum):
    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name} text={self.text}>"

    @property
    def text(self) -> str:
        return self._data.decode("utf-16-le").rstrip("\x00")


class StretchKeyDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_STRETCH_KEY
    __complex__ = True

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name} key_type={self.key_type} key_flags={self.key_flags}>"

    @property
    def key_type(self) -> FVE_KEY_TYPE:
        return FVE_KEY_TYPE(self._datum.KeyType)

    @property
    def key_flags(self) -> FVE_KEY_FLAG:
        return FVE_KEY_FLAG(self._datum.KeyFlags)

    @property
    def salt(self) -> bytes:
        return self._datum.Salt


class UseKeyDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_USE_KEY
    __complex__ = True

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name} key_type={self.key_type} key_flags={self.key_flags}>"

    @property
    def key_type(self) -> FVE_KEY_TYPE:
        return FVE_KEY_TYPE(self._datum.KeyType)

    @property
    def key_flags(self) -> FVE_KEY_FLAG:
        return FVE_KEY_FLAG(self._datum.KeyFlags)


class AesCcmEncryptedDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_AESCCM_ENC

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} role={self.role.name} "
            f"nonce_time={self.nonce_time} nonce_counter={self.nonce_counter}>"
        )

    @property
    def nonce(self) -> bytes:
        return self._data[: len(c_bde.FVE_NONCE)]

    @property
    def nonce_time(self) -> datetime.datetime | int:
        try:
            return ts.wintimestamp(self._datum.Nonce.DateTime)
        except ValueError:
            return self._datum.Nonce.DateTime

    @property
    def nonce_counter(self) -> int:
        return self._datum.Nonce.Counter

    @property
    def mac(self) -> bytes:
        return self._datum.MAC

    @property
    def data(self) -> bytes:
        return self._data[len(self.__struct__) :]

    def unbox(self, key: KeyDatum | bytes) -> Datum:
        key = key.data if isinstance(key, KeyDatum) else key
        cipher = AES.new(key, AES.MODE_CCM, nonce=self.nonce)
        decrypted_data = cipher.decrypt_and_verify(self.data, self.mac)
        return Datum.from_bytes(decrypted_data)


class TpmEncryptedBlobDatum(Datum):
    __struct__ = c_tpm.FVE_DATUM_TPM_ENC_BLOB

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} "
            f"role={self.role.name} "
            f"pcr_bitmap={self.pcr_bitmap:x} "
            f"pcr_policy={self.pcr_policy} "
            f"pcr_digest={self.pcr_digest_algo:x} "
            f"pcr_digest_algo={self.pcr_digest_algo}>"
        )

    @property
    def pcr_bitmap(self) -> bytes:
        return self._datum.PcrBitmap

    @property
    def pcr_digest(self) -> bytes:
        return self._datum.PcrDigest

    @property
    def pcr_digest_algo(self) -> str | None:
        size = len(self.pcr_digest)
        if size == c_tpm.TPM2_SHA1_DIGEST_SIZE:
            return "sha1"
        if size == c_tpm.TPM2_SHA256_DIGEST_SIZE:
            return "sha256"
        if size == c_tpm.TPM2_SHA384_DIGEST_SIZE:
            return "sha384"
        if size == c_tpm.TPM2_SHA512_DIGEST_SIZE:
            return "sha512"
        return None

    @property
    def pcr_policy(self) -> list[int]:
        """Calculate the PCR validation profile from the PCR bitmap."""
        bitmap = int.from_bytes(self._datum.PcrBitmap2, "little")
        return [c_tpm.PCR_BITMAP(i) for i in range(bitmap.bit_length()) if (bitmap >> i) & 1]

    @property
    def data(self) -> bytes:
        return self._data[len(self.__struct__) :]


class ValidationEntry:
    def __init__(self, fh: BinaryIO):
        self._entry = c_bde.FVE_DATUM_VALIDATION_ENTRY(fh)

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} entry_type={self.entry_type} entry_policy={self.entry_policy}"
            f"bcd_type={self.bcd_type} hash={self.hash}>"
        )

    @property
    def entry_type(self) -> int:
        return self._entry.EntryType

    @property
    def entry_policy(self) -> int:
        return self._entry.EntryPolicy

    @property
    def bcd_type(self) -> int:
        return self._entry.BcdType

    @property
    def hash(self) -> bytes:
        return self._entry.Hash


class ValidationInfoDatum(Datum):
    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name} allow_list={self.allow_list}>"

    @property
    def allow_list(self) -> list[ValidationEntry]:
        fh = BytesIO(self._data)
        return [ValidationEntry(fh) for _ in range(len(self._data) // len(c_bde.FVE_DATUM_VALIDATION_ENTRY))]


class VmkInfoDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_VMK_INFO
    __complex__ = True

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} role={self.role.name} identifier={self.identifier} "
            f"datetime={self.datetime} priority={self.priority}>"
        )

    @property
    def identifier(self) -> UUID:
        return UUID(bytes_le=self._datum.Identifier)

    @property
    def datetime(self) -> datetime.datetime:
        return ts.wintimestamp(self._datum.DateTime)

    @property
    def vmk_hints(self) -> int:
        return self._datum.VmkHints

    @property
    def priority(self) -> FVE_KEY_PROTECTOR:
        return FVE_KEY_PROTECTOR(self._datum.Priority)

    def decrypt(self, key: KeyDatum | bytes) -> KeyDatum:
        encrypted_key = self.aes_ccm_encrypted_key()
        return encrypted_key.unbox(key)

    def label(self) -> str | None:
        for datum in self.find_property(FVE_DATUM_TYPE.UNICODE):
            return datum.text
        return None

    def asymmetric_encrypted_key(self) -> AsymmetricEncryptedDatum | None:
        for datum in self.find_property(FVE_DATUM_TYPE.ASYMMETRIC_ENCRYPTED_KEY):
            return datum
        return None

    def exported_key(self) -> ExportedPublicKeyDatum | None:
        for datum in self.find_property(FVE_DATUM_TYPE.EXPORTED_KEY):
            return datum
        return None

    def tpm_encrypted_blob(self) -> TpmEncryptedBlobDatum | None:
        for datum in self.find_property(FVE_DATUM_TYPE.TPM_ENCRYPTED_BLOB):
            return datum
        return None

    def aes_ccm_encrypted_key(self) -> AesCcmEncryptedDatum | None:
        for datum in self.find_property(FVE_DATUM_TYPE.AES_CCM_ENCRYPTED_KEY):
            return datum
        return None

    def public_key_info(self) -> PublicKeyInfoDatum | None:
        for datum in self.find_property(FVE_DATUM_TYPE.PUBLIC_KEY_INFO):
            return datum
        return None

    def use_keys(self) -> list[UseKeyDatum]:
        return list(self.find_property(FVE_DATUM_TYPE.USE_KEY))

    def use_key(self, key_type: FVE_KEY_TYPE) -> UseKeyDatum | None:
        for datum in self.use_keys():
            if key_type is None or datum.key_type == key_type:
                return datum
        return None

    def stretch_keys(self) -> list[StretchKeyDatum]:
        return list(self.find_property(FVE_DATUM_TYPE.STRETCH_KEY))

    def stretch_key(self, key_type: FVE_KEY_TYPE) -> StretchKeyDatum | None:
        for datum in self.stretch_keys():
            if key_type is None or datum.key_type == key_type:
                return datum
        return None

    def clear_key(self) -> KeyDatum | None:
        for datum in self.find_property(FVE_DATUM_TYPE.KEY):
            return datum
        return None

    def is_enhanced_pin(self) -> bool:
        for stretch_key in self.stretch_keys():
            if stretch_key.key_type == FVE_KEY_TYPE.AES_CCM_256_2 and stretch_key.key_flags & FVE_KEY_FLAG.ENHANCED_PIN:
                return True
        return False

    def is_enhanced_crypto(self) -> bool:
        for stretch_key in self.stretch_keys():
            if (
                stretch_key.key_type == FVE_KEY_TYPE.AES_CCM_256_2
                and stretch_key.key_flags & FVE_KEY_FLAG.ENHANCED_CRYPTO
            ):
                return True
        return False

    def uses_pbkdf2(self) -> bool:
        for stretch_key in self.stretch_keys():
            if (
                stretch_key.type in (FVE_KEY_TYPE.STRETCH_KEY, FVE_KEY_TYPE.STRETCH_KEY_1, FVE_KEY_TYPE.AES_CCM_256_2)
                and stretch_key.key_flags & FVE_KEY_FLAG.PBKDF2
            ):
                return True
        return False


class ExternalInfoDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_EXTERNAL_INFO
    __complex__ = True

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} role={self.role.name} identifier={self.identifier} datetime={self.datetime}>"
        )

    @property
    def identifier(self) -> UUID:
        return UUID(bytes_le=self._datum.Identifier)

    @property
    def datetime(self) -> datetime.datetime:
        return ts.wintimestamp(self._datum.DateTime)

    def label(self) -> str | None:
        for datum in self.find_property(FVE_DATUM_TYPE.UNICODE):
            return datum.text
        return None

    def external_key(self) -> KeyDatum | None:
        for datum in self.find_property(FVE_DATUM_TYPE.KEY):
            return datum
        return None


class UpdateDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_UPDATE
    __complex__ = True

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name} update_flags={self.update_flags}>"

    @property
    def update_flags(self) -> int:
        return self._datum.UpdateFlags

    @property
    def rmw_signature(self) -> int:
        return self._datum.RmwSignature


class ErrorLogDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_ERROR_LOG

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} role={self.role.name} "
            f"error_code={self.error_code} status={self.status} flags={self.flags}>"
        )

    @property
    def error_code(self) -> int:
        return self._datum.ErrorCode

    @property
    def status(self) -> int:
        return self._datum.Status

    @property
    def volume_id(self) -> bytes:
        return self._datum.VolumeId

    @property
    def optional_id(self) -> bytes:
        return self._datum.OptionalId

    @property
    def flags(self) -> int:
        return self._datum.Flags


class AsymmetricEncryptedDatum(Datum):
    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name}>"

    @property
    def data(self) -> bytes:
        return self._data


class ExportedPublicKeyDatum(Datum):
    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name}>"

    @property
    def data(self) -> bytes:
        return self._data


class PublicKeyInfoDatum(Datum):
    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name}>"

    @property
    def data(self) -> bytes:
        return self._data


class VirtualizationInfoDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_VIRTUALIZATION_INFO

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} role={self.role.name} "
            f"virtualized_block_offset=0x{self.virtualized_block_offset:x} "
            f"virtualized_block_size=0x{self.virtualized_block_size:x}>"
        )

    @property
    def virtualized_block_offset(self) -> int:
        return self._datum.VirtualizedBlockOffset

    @property
    def virtualized_block_size(self) -> int:
        return self._datum.VirtualizedBlockSize

    @property
    def extended_information(
        self,
    ) -> (
        c_bde.FVE_EXTENDED_INFORMATION_V1
        | c_bde.FVE_EXTENDED_INFORMATION_V2
        | c_bde.FVE_EXTENDED_INFORMATION_V3
        | c_bde.FVE_EXTENDED_INFORMATION_V4
        | c_bde.FVE_EXTENDED_INFORMATION_V5
        | None
    ):
        if not self.data_segment:
            return None

        struct_versions = {
            1: c_bde.FVE_EXTENDED_INFORMATION_V1,
            2: c_bde.FVE_EXTENDED_INFORMATION_V2,
            3: c_bde.FVE_EXTENDED_INFORMATION_V3,
            4: c_bde.FVE_EXTENDED_INFORMATION_V4,
            5: c_bde.FVE_EXTENDED_INFORMATION_V5,
        }

        version = c_bde.uint16(self.data_segment[:2])
        if version not in struct_versions:
            raise NotImplementedError(f"Unknown FVE_EXTENDED_INFORMATION version: {version}")

        return struct_versions[version](self.data_segment)


class ConcatHashKeyDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_CONCAT_HASH_KEY

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name}>"

    @property
    def concat_hash_buffer(self) -> bytes:
        return self._datum.ConcatHashBuffer


class BackupInfoDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_BACKUP_INFO

    def __repr__(self) -> str:
        return (
            f"<{self.__class__.__name__} role={self.role.name} create_datetime={self.create_datetime} "
            f"backup_datetime={self.backup_datetime} backup_type={self.backup_datetime} "
            f"backup_flags={self.backup_flags}>"
        )

    @property
    def create_datetime(self) -> datetime.datetime:
        return ts.wintimestamp(self._datum.CreateDateTime)

    @property
    def backup_datetime(self) -> datetime.datetime:
        return ts.wintimestamp(self._datum.BackupDateTime)

    @property
    def backup_type(self) -> int:
        return self._datum.Type

    @property
    def backup_flags(self) -> int:
        return self._datum.Flags


class AesCbc256HmacSha512EncryptedDatum(Datum):
    __struct__ = c_bde.FVE_DATUM_AESCBC256_HMAC_SHA512_ENC

    def __repr__(self) -> str:
        return f"<{self.__class__.__name__} role={self.role.name}>"

    @property
    def iv(self) -> bytes:
        return self._datum.Iv

    @property
    def mac(self) -> bytes:
        return self._datum.Mac

    @property
    def data(self) -> bytes:
        return self._data[len(self.__struct__) :]


DATUM_TYPE_MAP = {
    FVE_DATUM_TYPE.KEY: KeyDatum,
    FVE_DATUM_TYPE.UNICODE: UnicodeDatum,
    FVE_DATUM_TYPE.STRETCH_KEY: StretchKeyDatum,
    FVE_DATUM_TYPE.USE_KEY: UseKeyDatum,
    FVE_DATUM_TYPE.AES_CCM_ENCRYPTED_KEY: AesCcmEncryptedDatum,
    FVE_DATUM_TYPE.TPM_ENCRYPTED_BLOB: TpmEncryptedBlobDatum,
    FVE_DATUM_TYPE.VALIDATION_INFO: ValidationInfoDatum,
    FVE_DATUM_TYPE.VOLUME_MASTER_KEY_INFO: VmkInfoDatum,
    FVE_DATUM_TYPE.EXTERNAL_INFO: ExternalInfoDatum,
    FVE_DATUM_TYPE.UPDATE: UpdateDatum,
    FVE_DATUM_TYPE.ERROR_LOG: ErrorLogDatum,
    FVE_DATUM_TYPE.ASYMMETRIC_ENCRYPTED_KEY: AsymmetricEncryptedDatum,
    FVE_DATUM_TYPE.EXPORTED_KEY: ExportedPublicKeyDatum,
    FVE_DATUM_TYPE.PUBLIC_KEY_INFO: PublicKeyInfoDatum,
    FVE_DATUM_TYPE.VIRTUALIZATION_INFO: VirtualizationInfoDatum,
    FVE_DATUM_TYPE.SIMPLE_1: SimpleDatum,
    FVE_DATUM_TYPE.SIMPLE_2: SimpleDatum,
    FVE_DATUM_TYPE.CONCAT_HASH_KEY: ConcatHashKeyDatum,
    FVE_DATUM_TYPE.SIMPLE_3: SimpleDatum,
    FVE_DATUM_TYPE.SIMPLE_LARGE: SimpleLargeDatum,
    FVE_DATUM_TYPE.BACKUP_INFO: BackupInfoDatum,
}


def _safe_parse_error(exc: BaseException) -> str:
    """Return a short, payload-free description of a parse failure."""
    message = f"{type(exc).__name__}: {exc}"
    # Exception messages from the struct layer never contain datum payloads, but keep
    # the field bounded and strip control characters as a defensive measure.
    return "".join(ch for ch in message if ch.isprintable())[:200] or type(exc).__name__


def _count_direct_children(buf: bytes, start: int, end: int) -> int:
    """Count valid Size-framed datum records in a nested region."""
    count = 0
    pos = start
    while pos + DATUM_HEADER_SIZE <= end:
        size = struct.unpack_from("<H", buf, pos)[0]
        if size < Datum.MINIMAL_SIZE or pos + size > end:
            break
        count += 1
        pos += size
    return count


def _iter_datum_summaries(dataset: Dataset) -> Iterator[DatumSummary]:
    """Build the depth-first :class:`DatumSummary` sequence for a Dataset.

    The walk is driven purely by the on-disk ``Size`` framing, so an unknown role or
    type (or even a failure of the richer datum parser) can never abort the sequence:
    the offending record is still summarized with its raw type, length and position,
    and traversal continues with the following record.

    Nesting follows the same rules as :attr:`Datum.properties`: a complex datum's
    nested records begin after its fixed type-specific struct. Records with an unknown
    type fall back to the base :class:`Datum` parser, which has no fixed struct and is
    treated as a leaf — its bytes are preserved via the summary's location/hash rather
    than being speculatively reinterpreted.
    """
    buf = dataset._buf
    base_offset = dataset.offset
    top_start = dataset.header.StartOffset
    top_end = dataset.header.EndOffset

    sequence = 0

    def walk_region(start: int, end: int, depth: int, parent_path: tuple[int, ...]) -> Iterator[DatumSummary]:
        nonlocal sequence

        pos = start
        index = 0

        while pos + DATUM_HEADER_SIZE <= end:
            size, role_value, type_value, flags = struct.unpack_from("<HHHH", buf, pos)
            path = (*parent_path, index)
            offset = base_offset + pos
            record_end = pos + size

            # A frame with an impossible size or one that crosses its region boundary
            # cannot be used to locate subsequent records in this region. Emit the
            # evidence we do have and stop walking this region; sibling regions (e.g.
            # the Dataset top level after a malformed nested block) are unaffected.
            if size < Datum.MINIMAL_SIZE or record_end > end or record_end > len(buf):
                yield DatumSummary(
                    sequence=sequence,
                    depth=depth,
                    path=path,
                    offset=offset,
                    dataset_offset=pos,
                    size=size,
                    role=role_value,
                    type=type_value,
                    flags=flags,
                    role_name=enum_name(FVE_DATUM_ROLE, role_value),
                    type_name=enum_name(FVE_DATUM_TYPE, type_value),
                    datum_class=Datum.__name__,
                    truncated=True,
                    parse_error="Datum frame size is invalid or exceeds its enclosing region",
                    record_sha256=hashlib.sha256(buf[pos : min(record_end, len(buf))]).hexdigest(),
                )
                sequence += 1
                return

            type_enum = FVE_DATUM_TYPE(type_value)
            datum_cls = DATUM_TYPE_MAP.get(type_enum, Datum)
            role_name = enum_name(FVE_DATUM_ROLE, role_value)
            type_name = enum_name(FVE_DATUM_TYPE, type_value)

            child_start: int | None = None
            child_end = record_end
            child_count = 0
            parse_error = None

            # Attempt the rich parser solely to surface parser failures. Framing and
            # summary metadata above do not depend on it.
            try:
                datum_cls.from_bytes(buf[pos:record_end])
            except Exception as exc:  # Evidence collection must never abort the sequence.
                parse_error = _safe_parse_error(exc)

            if datum_cls.__complex__ and datum_cls.__struct__ is not None:
                child_start = pos + Datum.MINIMAL_SIZE + len(datum_cls.__struct__)
                if child_start < record_end:
                    child_count = _count_direct_children(buf, child_start, record_end)
                else:
                    child_start = None

            yield DatumSummary(
                sequence=sequence,
                depth=depth,
                path=path,
                offset=offset,
                dataset_offset=pos,
                size=size,
                role=role_value,
                type=type_value,
                flags=flags,
                role_name=role_name,
                type_name=type_name,
                datum_class=datum_cls.__name__,
                complex=bool(datum_cls.__complex__),
                child_count=child_count,
                record_sha256=hashlib.sha256(buf[pos:record_end]).hexdigest(),
                parse_error=parse_error,
            )
            sequence += 1

            if child_start is not None:
                yield from walk_region(child_start, child_end, depth + 1, path)

            pos = record_end
            index += 1

    yield from walk_region(top_start, top_end, 0, ())
