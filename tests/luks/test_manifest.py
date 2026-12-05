from __future__ import annotations

import json

from dissect.fve.luks.manifest import build_reference_manifest
from dissect.fve.luks.metadata import Metadata

OBJ = {
    "keyslots": {
        "0": {
            "type": "luks2",
            "key_size": 32,
            "af": {"type": "luks1", "stripes": 4000, "hash": "sha256"},
            "area": {"type": "raw", "offset": "32768", "size": "131072", "encryption": "aes-ecb", "key_size": 32},
            "kdf": {
                "type": "argon2id",
                "time": 5,
                "memory": 1048576,
                "cpus": 4,
                "salt": "yssVZKHcjdSON4vM096WRyzZBWfz5Pf+a08cRzPdcZg=",
            },
        },
        "1": {
            "type": "luks2",
            "key_size": 32,
            "af": {"type": "luks1", "stripes": 4000, "hash": "sha256"},
            "area": {"type": "raw", "offset": "163840", "size": "131072", "encryption": "aes-ecb", "key_size": 32},
            "kdf": {
                "type": "pbkdf2",
                "hash": "sha256",
                "iterations": 1000,
                "salt": "uvTVgMNRd82F6+o5onDIqPtlqNb7N2Ah8ygqPUiK7k0=",
            },
        },
        # keyslot 2 is not referenced by any digest or token
        "2": {
            "type": "luks2",
            "key_size": 32,
            "af": {"type": "luks1", "stripes": 4000, "hash": "sha256"},
            "area": {"type": "raw", "offset": "294912", "size": "131072", "encryption": "aes-ecb", "key_size": 32},
            "kdf": {
                "type": "pbkdf2",
                "hash": "sha256",
                "iterations": 1000,
                "salt": "uvTVgMNRd82F6+o5onDIqPtlqNb7N2Ah8ygqPUiK7k0=",
            },
        },
    },
    "tokens": {
        # token 0 references keyslots 0 and 1
        "0": {"type": "example", "keyslots": ["0", "1"]},
        # token 1 references a non-existent keyslot (dangling) and nothing else
        "1": {"type": "example", "keyslots": ["9"]},
    },
    "segments": {
        "0": {
            "type": "crypt",
            "offset": "16777216",
            "size": "dynamic",
            "iv_tweak": "0",
            "encryption": "aes-ecb",
            "sector_size": 512,
        },
        # segment 1 is not referenced by any digest
        "1": {
            "type": "crypt",
            "offset": "33554432",
            "size": "dynamic",
            "iv_tweak": "0",
            "encryption": "aes-ecb",
            "sector_size": 512,
        },
    },
    "digests": {
        # digest 0 is shared between keyslots 0 and 1, and references a dangling segment 7
        "0": {
            "type": "pbkdf2",
            "keyslots": ["0", "1"],
            "segments": ["0", "7"],
            "hash": "sha256",
            "iterations": 217366,
            "salt": "uvTVgMNRd82F6+o5onDIqPtlqNb7N2Ah8ygqPUiK7k0=",
            "digest": "DChjy4pamOC06wmGlIJFzZk2hZgocGQ+BXumiMRTlRU=",
        },
        # digest 1 references a dangling keyslot 8
        "1": {
            "type": "pbkdf2",
            "keyslots": ["8"],
            "segments": ["0"],
            "hash": "sha256",
            "iterations": 217366,
            "salt": "uvTVgMNRd82F6+o5onDIqPtlqNb7N2Ah8ygqPUiK7k0=",
            "digest": "DChjy4pamOC06wmGlIJFzZk2hZgocGQ+BXumiMRTlRU=",
        },
    },
    "config": {"json_size": "12288", "keyslots_size": "16744448"},
}


def test_reference_manifest_shared_relations() -> None:
    manifest = build_reference_manifest(Metadata.from_dict(OBJ))

    # Keyslots 0 and 1 share digest 0 and token 0, and reach segment 0 through digest 0
    for idx in (0, 1):
        ref = manifest.keyslots[idx]
        assert ref.digests == [0]
        assert ref.tokens == [0]
        assert ref.segments == [0]
        assert ref.bound

    # Digest 0 is shared between keyslots 0 and 1
    assert manifest.digests[0].keyslots == [0, 1]
    assert manifest.digests[0].segments == [0, 7]

    # Segment 0 is referenced by digests 0 and 1
    assert manifest.segments[0].digests == [0, 1]
    assert manifest.segments[0].bound

    # Token 0 binds keyslots 0 and 1
    assert manifest.tokens[0].keyslots == [0, 1]
    assert manifest.tokens[0].bound


def test_reference_manifest_dangling_references() -> None:
    manifest = build_reference_manifest(Metadata.from_dict(OBJ))

    # Digest 0 references non-existent segment 7
    assert manifest.digests[0].dangling_segments == [7]
    assert manifest.digests[0].dangling_keyslots == []

    # Digest 1 references non-existent keyslot 8
    assert manifest.digests[1].dangling_keyslots == [8]
    assert manifest.digests[1].dangling_segments == []

    # Token 1 references non-existent keyslot 9
    assert manifest.tokens[1].dangling_keyslots == [9]


def test_reference_manifest_unbound_items() -> None:
    manifest = build_reference_manifest(Metadata.from_dict(OBJ))

    # Keyslot 2 is not referenced by any digest or token
    assert not manifest.keyslots[2].bound
    assert manifest.unbound_keyslots == [2]

    # Segment 1 is not referenced by any digest
    assert not manifest.segments[1].bound
    assert manifest.unbound_segments == [1]

    # Token 1 only has dangling keyslot references
    assert not manifest.tokens[1].bound
    assert manifest.unbound_tokens == [1]


def test_reference_manifest_contains_no_key_material() -> None:
    manifest = build_reference_manifest(Metadata.from_dict(OBJ))

    serialized = json.dumps(manifest.to_dict())

    # The manifest must not carry any key material or KDF secrets
    for sensitive in (
        "salt",
        "DChjy4pamOC06wmGlIJFzZk2hZgocGQ+BXumiMRTlRU=",  # digest value
        "uvTVgMNRd82F6+o5onDIqPtlqNb7N2Ah8ygqPUiK7k0=",  # salt value
        "yssVZKHcjdSON4vM096WRyzZBWfz5Pf+a08cRzPdcZg=",  # salt value
    ):
        assert sensitive not in serialized


def test_reference_manifest_luks1() -> None:
    # LUKS1 metadata mapped to the Metadata structure has no tokens and a single digest/segment
    metadata = Metadata.from_dict(
        {
            "keyslots": {
                "0": {
                    "type": "luks1",
                    "key_size": 32,
                    "af": {"type": "luks1", "stripes": 4000, "hash": "sha1"},
                    "area": {"type": "raw", "offset": "4096", "size": "131072"},
                }
            },
            "tokens": {},
            "segments": {"0": {"type": "crypt", "offset": "2097152", "size": "dynamic"}},
            "digests": {
                "0": {
                    "type": "pbkdf2",
                    "keyslots": ["0"],
                    "segments": ["0"],
                    "salt": "uvTVgMNRd82F6+o5onDIqPtlqNb7N2Ah8ygqPUiK7k0=",
                    "digest": "DChjy4pamOC06wmGlIJFzZk2hZgocGQ+BXumiMRTlRU=",
                }
            },
            "config": {"json_size": "0"},
        }
    )

    manifest = build_reference_manifest(metadata)
    assert manifest.keyslots[0].digests == [0]
    assert manifest.keyslots[0].segments == [0]
    assert manifest.keyslots[0].bound
    assert manifest.unbound_keyslots == []
    assert manifest.unbound_segments == []
    assert manifest.unbound_tokens == []
