use crate::canonical::{CanonicalBody, ContractError, Decoder, Encoder};
use crate::{
    CanonicalContract, RecipientKeyIdentityV1, RecipientPublicKeyBytesV1,
    MAX_TRUST_ATTESTATION_BYTES_V1,
};

/// How the buyer's local playback decrypt provider is isolated (#776 / #467).
/// `HardwareAttested` is reserved for future TEE verification and refused
/// fail-closed until `#467` verifier support lands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum PlaybackIsolationTierV1 {
    NativeSandboxed = 1,
    MicroVmIsolated = 2,
    HardwareAttested = 3,
}

impl PlaybackIsolationTierV1 {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: u8) -> Result<Self, ContractError> {
        match code {
            1 => Ok(Self::NativeSandboxed),
            2 => Ok(Self::MicroVmIsolated),
            3 => Ok(Self::HardwareAttested),
            _ => Err(ContractError::InvalidField("isolation_tier")),
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NativeSandboxed => "native_sandboxed",
            Self::MicroVmIsolated => "micro_vm_isolated",
            Self::HardwareAttested => "hardware_attested",
        }
    }
}

/// Where content-key reconstruction and decryption execute for a minted item.
/// Historical items without an explicit policy always decode as `PoolServedV2`
/// and refuse `LocalProviderV1` fail-closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum ProtectionExecutionPolicyV1 {
    PoolServedV2 = 1,
    LocalProviderV1 = 2,
}

impl ProtectionExecutionPolicyV1 {
    pub const fn code(self) -> u8 {
        self as u8
    }

    pub fn from_code(code: u8) -> Result<Self, ContractError> {
        match code {
            1 => Ok(Self::PoolServedV2),
            2 => Ok(Self::LocalProviderV1),
            _ => Err(ContractError::InvalidField("execution_policy")),
        }
    }

    /// Refuses downgrading a `PoolServedV2` share to `LocalProviderV1`, while
    /// permitting `LocalProviderV1` shares to open under `PoolServedV2` if needed.
    pub const fn admits_operation_policy(self, requested: Self) -> bool {
        match (self, requested) {
            (Self::PoolServedV2, Self::LocalProviderV1) => false,
            (Self::PoolServedV2, Self::PoolServedV2)
            | (Self::LocalProviderV1, Self::PoolServedV2)
            | (Self::LocalProviderV1, Self::LocalProviderV1) => true,
        }
    }
}

/// The buyer's local sandboxed decrypt provider recipient bound into a
/// `LocalProviderV1` direct dKMS release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalPlaybackRecipientV1 {
    public_key: RecipientPublicKeyBytesV1,
    identity: RecipientKeyIdentityV1,
    isolation_tier: PlaybackIsolationTierV1,
    attestation_evidence: Vec<u8>,
}

impl LocalPlaybackRecipientV1 {
    pub fn new(
        public_key: RecipientPublicKeyBytesV1,
        identity: RecipientKeyIdentityV1,
        isolation_tier: PlaybackIsolationTierV1,
        attestation_evidence: Vec<u8>,
    ) -> Result<Self, ContractError> {
        let value = Self {
            public_key,
            identity,
            isolation_tier,
            attestation_evidence,
        };
        value.validate()?;
        Ok(value)
    }

    pub const fn public_key(&self) -> RecipientPublicKeyBytesV1 {
        self.public_key
    }

    pub fn identity(&self) -> &RecipientKeyIdentityV1 {
        &self.identity
    }

    pub const fn isolation_tier(&self) -> PlaybackIsolationTierV1 {
        self.isolation_tier
    }

    pub fn attestation_evidence(&self) -> &[u8] {
        &self.attestation_evidence
    }
}

impl CanonicalBody for LocalPlaybackRecipientV1 {
    const DOMAIN: &'static str = "elastos.protected-content.local-playback-recipient/v1";

    fn validate(&self) -> Result<(), ContractError> {
        RecipientPublicKeyBytesV1::new(*self.public_key.as_bytes())?;
        self.identity.canonical_bytes()?;
        if self.attestation_evidence.len() > MAX_TRUST_ATTESTATION_BYTES_V1 {
            return Err(ContractError::FieldTooLong(
                "local_recipient.attestation_evidence",
            ));
        }
        match self.isolation_tier {
            PlaybackIsolationTierV1::NativeSandboxed | PlaybackIsolationTierV1::MicroVmIsolated => {
                if !self.attestation_evidence.is_empty() {
                    return Err(ContractError::InvalidField(
                        "local_recipient.attestation_evidence",
                    ));
                }
            }
            PlaybackIsolationTierV1::HardwareAttested => {
                return Err(ContractError::InvalidField(
                    "local_recipient.isolation_tier",
                ));
            }
        }
        if self
            .public_key
            .key_identity(self.identity.encryption_suite_id())?
            != self.identity
        {
            return Err(ContractError::InvalidField("local_recipient.identity"));
        }
        Ok(())
    }

    fn encode_fields(&self, encoder: &mut Encoder) -> Result<(), ContractError> {
        encoder.fixed(self.public_key.as_bytes());
        encoder.nested(&self.identity)?;
        encoder.u8(self.isolation_tier.code());
        encoder.bytes(&self.attestation_evidence)
    }

    fn decode_fields(decoder: &mut Decoder<'_>) -> Result<Self, ContractError> {
        Self::new(
            RecipientPublicKeyBytesV1::new(decoder.fixed()?)?,
            decoder.nested("local_recipient.identity")?,
            PlaybackIsolationTierV1::from_code(decoder.u8()?)?,
            decoder.bytes(
                "local_recipient.attestation_evidence",
                MAX_TRUST_ATTESTATION_BYTES_V1,
            )?,
        )
    }
}
