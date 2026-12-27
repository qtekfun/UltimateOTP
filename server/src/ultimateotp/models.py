# SPDX-FileCopyrightText: 2026 UltimateOTP contributors
# SPDX-License-Identifier: GPL-3.0-or-later
"""Request bodies of `contracts/openapi.yaml`. Responses are plain dicts built by the service.

Shapes only: lengths after decoding (blob, wrap) are checked by the service against the
settings, and nothing here ever looks inside a blob.
"""

from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, StringConstraints

B64_PATTERN = r"^[A-Za-z0-9_-]+$"
# Contract caps (64 KiB blob, 4 KiB wrap, in base64url characters); settings may lower them.
BLOB_MAX_CHARS = 87382
WRAP_MAX_CHARS = 5462

Ed25519Key = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]
# X-Wing public key: 1216 bytes.
KemKey = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{1622}$")]
Signature = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{86}$")]
DeviceId = Annotated[str, StringConstraints(pattern=r"^dev_[A-Za-z0-9_-]{22}$")]
ItemId = Annotated[
    str,
    StringConstraints(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
ItemBlob = Annotated[str, StringConstraints(pattern=B64_PATTERN, max_length=BLOB_MAX_CHARS)]
WrapBlob = Annotated[str, StringConstraints(pattern=B64_PATTERN, max_length=WRAP_MAX_CHARS)]
# Printable, no control characters (it ends up in a terminal through the admin CLI).
Label = Annotated[str, StringConstraints(pattern=r"^[^\x00-\x1f\x7f]{1,64}$")]

# The SRP verifier is PAD(v) for the 4096-bit group: 512 bytes, 683 base64url characters.
SrpVerifier = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{683}$")]
SrpSalt = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{22,86}$")]
SrpPublic = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{683}$")]
SrpProof = Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9_-]{43}$")]
SrpUserId = Annotated[
    str,
    StringConstraints(pattern=r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"),
]
Email = Annotated[
    str,
    StringConstraints(
        strip_whitespace=True,
        to_lower=True,
        max_length=254,
        pattern=r"^[^@\s\x00-\x1f\x7f]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,63}$",
    ),
]
EmailCode = Annotated[str, StringConstraints(pattern=r"^[0-9]{6}$")]
AppVersion = Annotated[str, StringConstraints(pattern=r"^[\x21-\x7e]{1,64}$")]
Lang = Annotated[
    str, StringConstraints(pattern=r"^[A-Za-z]{2,3}([-_][A-Za-z0-9]{2,8})*$", max_length=35)
]
SrpSessionId = Annotated[str, StringConstraints(pattern=r"^srp_[A-Za-z0-9_-]{22}$")]

MAX_CHANGES = 2000


class _Body(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class SrpSetup(_Body):
    """The SRP-6a login record (decision 6), made by the client from its login subkey."""

    srp_user_id: SrpUserId
    srp_salt: SrpSalt
    srp_verifier: SrpVerifier


class KeyBundle(_Body):
    """The vault key under the recovery key, and the password login record. The server is never
    given the vault key under the password (decision 26)."""

    recovery_wrap: WrapBlob
    password_kdf: WrapBlob | None = None
    srp: SrpSetup | None = None


class EnrollRequest(_Body):
    ed25519_public_key: Ed25519Key
    kem_public_key: KemKey
    label: Label
    keys: KeyBundle | None = None
    app_version: AppVersion | None = None
    # Bootstrap of an account whose email is not verified yet (decision 13).
    email_code: EmailCode | None = None


class NewDevice(_Body):
    ed25519_public_key: Ed25519Key
    kem_public_key: KemKey
    label: Label
    app_version: AppVersion | None = None


class EmailCodeRequest(_Body):
    email: Email
    lang: Lang | None = None
    # `signup`: the app is about to create an account; refuse early (no email) when it cannot.
    purpose: Literal["login", "signup"] = "login"


class SrpAttributesRequest(_Body):
    email: Email


class SrpSessionRequest(_Body):
    email: Email
    srp_a: SrpPublic
    email_code: EmailCode | None = None


class SrpVerifyRequest(_Body):
    session_id: Annotated[str, StringConstraints(pattern=r"^srp_[A-Za-z0-9_-]{22}$")]
    srp_m1: SrpProof
    device: NewDevice


class SignupRequest(_Body):
    email: Email
    email_code: EmailCode | None = None
    device: NewDevice
    keys: KeyBundle
    lang: Lang | None = None


class JoinRequest(_Body):
    ed25519_public_key: Ed25519Key
    kem_public_key: KemKey
    label: Label


class ApproveRequest(_Body):
    device_id: DeviceId
    device_signature: Signature
    sealed_vault_key: WrapBlob
    seal_signature: Signature


class HeadInput(_Body):
    version: int = Field(ge=1)
    signature: Signature


class Upsert(_Body):
    item_id: ItemId
    blob: ItemBlob


class CommitRequest(_Body):
    base_version: int = Field(ge=0)
    key_epoch: int = Field(ge=1)
    head: HeadInput
    upserts: list[Upsert] = Field(default_factory=list, max_length=MAX_CHANGES)
    deletes: list[ItemId] = Field(default_factory=list, max_length=MAX_CHANGES)


class DeviceKeyInput(_Body):
    device_id: DeviceId
    sealed_vault_key: WrapBlob
    seal_signature: Signature


class ReauthSrp(_Body):
    session_id: SrpSessionId
    srp_m1: SrpProof


class Reauth(_Body):
    """Exactly one proof: the emailed code or the SRP proof of a re-authentication handshake."""

    email_code: EmailCode | None = None
    srp: ReauthSrp | None = None


class RotateRequest(_Body):
    base_version: int = Field(ge=0)
    new_key_epoch: int = Field(ge=2)
    head: HeadInput
    upserts: list[Upsert] = Field(default_factory=list, max_length=MAX_CHANGES)
    deletes: list[ItemId] = Field(default_factory=list, max_length=MAX_CHANGES)
    keys: KeyBundle
    device_keys: list[DeviceKeyInput] = Field(min_length=1, max_length=MAX_CHANGES)
    roster_signature: Signature
    reauth: Reauth | None = None


class PutKeysRequest(_Body):
    """A new recovery wrap, a new password record, or both. What is left out stays."""

    base_revision: int = Field(ge=1)
    key_epoch: int = Field(ge=1)
    recovery_wrap: WrapBlob | None = None
    password_kdf: WrapBlob | None = None
    srp: SrpSetup | None = None
    reauth: Reauth | None = None


class ReauthSrpRequest(_Body):
    srp_a: SrpPublic


class DeleteAccountRequest(_Body):
    reauth: Reauth


class ChangeEmailRequest(_Body):
    new_email: Email
    lang: Lang | None = None
    reauth: Reauth


class ConfirmEmailRequest(_Body):
    code: EmailCode
