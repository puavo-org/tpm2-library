// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use crate::VtpmError;
use tpm2_crypto::TpmHash;
use tpm2_protocol::{
    TpmError, TpmMarshal, TpmSized, TpmUnmarshal, TpmWriter,
    basic::{Tpm2b, TpmHandle, TpmInt32, TpmUint32},
    constant::MAX_DIGEST_SIZE,
    data::{
        Tpm2bDigest, Tpm2bName, Tpm2bPublic, TpmAlgId, TpmCc, TpmlDigest, TpmlPcrSelection,
        TpmtSignature,
    },
    frame::{
        TpmCommand, TpmCommandValue, TpmCommandView, TpmPolicyAuthValueCommand,
        TpmPolicyCommandCodeCommand, TpmPolicyCounterTimerCommand, TpmPolicyCpHashCommand,
        TpmPolicyGetDigestCommand, TpmPolicyLocalityCommand, TpmPolicyNameHashCommand,
        TpmPolicyNvWrittenCommand, TpmPolicyOrCommand, TpmPolicyPasswordCommand,
        TpmPolicyPcrCommand, TpmPolicyPhysicalPresenceCommand, TpmPolicySecretCommand,
        TpmPolicyTemplateCommand, TpmUnmarshalBody,
    },
};

const ZERO_HANDLE: TpmHandle = TpmUint32::new(0);
const POLICY_HEADER_SIZE: usize = TpmCc::SIZE + TpmUint32::SIZE;

/// Maximum number of policy commands in a cached replay sequence.
pub const MAX_POLICY_COMMANDS: usize = 24;

/// One TPM policy command in a cache record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum VtpmPolicyCommand {
    /// `TPM2_PolicyAuthorize` with the signing key and its signature.
    Authorize(Box<VtpmPolicyAuthorizeCommand>),
    /// `TPM2_PolicySecret` with the Name of the authorizing object.
    Secret(VtpmPolicySecretCommand),
    /// Another policy command stored in `CommandPolicy` order.
    Parameters(VtpmPolicyParameters),
}

impl VtpmPolicyCommand {
    /// Decodes a `CommandPolicy` body using the object's Name algorithm.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidCc`](crate::VtpmError::InvalidCc) when `cc` is not
    /// supported. Returns [`InvalidPolicy`](crate::VtpmError::InvalidPolicy)
    /// or [`Unmarshal`](crate::VtpmError::Unmarshal) when `body` is malformed.
    pub fn from_parts(cc: TpmCc, body: &[u8], alg: TpmAlgId) -> Result<Self, VtpmError> {
        match cc {
            TpmCc::PolicyAuthorize => {
                unmarshal_exact(cc, body).map(|auth| Self::Authorize(Box::new(auth)))
            }
            TpmCc::PolicySecret => unmarshal_exact(cc, body).map(Self::Secret),
            _ => {
                VtpmPolicyParameters::validate(cc, body, alg)?;
                Ok(Self::Parameters(VtpmPolicyParameters {
                    cc,
                    alg,
                    body: body.to_vec(),
                }))
            }
        }
    }

    /// Converts a TPM command using the object's Name algorithm.
    /// `object_name` is recorded for `TPM2_PolicySecret`.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidCc`](crate::VtpmError::InvalidCc) when the command is
    /// not supported, [`Unmarshal`](crate::VtpmError::Unmarshal) when the frame
    /// is malformed, or [`VtpmError::UnsupportedPolicySecretParameters`] when
    /// the cache format cannot preserve the `PolicySecret` parameters.
    pub fn from_command(
        command: &TpmCommand,
        object_name: &Tpm2bName,
        alg: TpmAlgId,
    ) -> Result<Self, VtpmError> {
        let view = TpmCommandView::cast(command).map_err(VtpmError::Unmarshal)?;
        let cc = view.cc();
        let parameters = || command.parameters().map_err(VtpmError::Unmarshal);
        let body = match view {
            TpmCommandView::PolicyPcr(_)
            | TpmCommandView::PolicyCpHash(_)
            | TpmCommandView::PolicyNameHash(_)
            | TpmCommandView::PolicyTemplate(_) => {
                let (digest, rest) = Tpm2b::<MAX_DIGEST_SIZE>::cast_prefix(parameters()?)
                    .map_err(VtpmError::Unmarshal)?;
                let digest = digest.data();
                VtpmPolicyParameters::check_digest(cc, digest, alg)?;
                if cc == TpmCc::PolicyPcr {
                    unmarshal_exact::<TpmlPcrSelection>(cc, rest)?;
                } else if !rest.is_empty() {
                    return Err(VtpmError::InvalidPolicy(cc));
                }
                [rest, digest].concat()
            }
            TpmCommandView::PolicyOr(_) => {
                let digests: &[Tpm2bDigest] = &unmarshal_exact::<TpmlDigest>(cc, parameters()?)?;
                let size = TpmHash::try_from(alg)?.size();
                if digests.len() < 2 || digests.iter().any(|d| d.as_ref().len() != size) {
                    return Err(VtpmError::InvalidPolicy(cc));
                }
                let mut body = Vec::with_capacity(digests.len() * size);
                for digest in digests {
                    body.extend_from_slice(digest);
                }
                body
            }
            TpmCommandView::PolicyCounterTimer(_)
            | TpmCommandView::PolicyCommandCode(_)
            | TpmCommandView::PolicyLocality(_)
            | TpmCommandView::PolicyNvWritten(_)
            | TpmCommandView::PolicyAuthValue(_)
            | TpmCommandView::PolicyPassword(_)
            | TpmCommandView::PolicyGetDigest(_)
            | TpmCommandView::PolicyPhysicalPresence(_) => {
                return Self::from_parts(cc, parameters()?, alg);
            }
            TpmCommandView::PolicySecret(_) => {
                let inner = command
                    .unmarshal::<TpmPolicySecretCommand>()
                    .map_err(VtpmError::Unmarshal)?;
                if !inner.nonce_tpm.as_ref().is_empty()
                    || !inner.cp_hash_a.as_ref().is_empty()
                    || inner.expiration.value() != 0
                {
                    return Err(VtpmError::UnsupportedPolicySecretParameters);
                }
                let [object_handle_hint, _] = inner.handles;
                return Ok(Self::Secret(VtpmPolicySecretCommand {
                    object_handle_hint,
                    object_name: *object_name,
                    policy_ref: inner.policy_ref,
                }));
            }
            _ => return Err(VtpmError::InvalidCc(cc)),
        };
        Ok(Self::Parameters(VtpmPolicyParameters { cc, alg, body }))
    }

    /// Returns the TPM command code.
    #[must_use]
    pub fn cc(&self) -> TpmCc {
        match self {
            Self::Authorize(_) => TpmCc::PolicyAuthorize,
            Self::Secret(_) => TpmCc::PolicySecret,
            Self::Parameters(parameters) => parameters.cc,
        }
    }

    /// Consumes the command and returns its cache record body.
    ///
    /// # Errors
    ///
    /// Returns [`Marshal`](crate::VtpmError::Marshal) if encoding fails.
    pub fn into_body(self) -> Result<Vec<u8>, VtpmError> {
        if let Self::Parameters(parameters) = self {
            return Ok(parameters.body);
        }
        let mut body = vec![0; self.body_len()];
        let mut writer = TpmWriter::new(&mut body);
        self.marshal_body(&mut writer).map_err(VtpmError::Marshal)?;
        Ok(body)
    }

    /// Converts the command into a TPM command with a zero policy session
    /// handle.
    ///
    /// # Errors
    ///
    /// Returns [`InvalidPolicy`](crate::VtpmError::InvalidPolicy) for
    /// `TPM2_PolicyAuthorize`, which requires a verification ticket, or when
    /// the stored parameters are malformed.
    pub fn to_command(&self) -> Result<TpmCommandValue, VtpmError> {
        match self {
            Self::Authorize(_) => Err(VtpmError::InvalidPolicy(TpmCc::PolicyAuthorize)),
            Self::Secret(secret) => Ok(TpmCommandValue::PolicySecret(TpmPolicySecretCommand {
                nonce_tpm: Tpm2bDigest::default(),
                cp_hash_a: Tpm2bDigest::default(),
                policy_ref: secret.policy_ref,
                expiration: TpmInt32::new(0),
                handles: [secret.object_handle_hint, ZERO_HANDLE],
            })),
            Self::Parameters(params) => {
                VtpmPolicyParameters::decode(params.cc, &params.body, params.alg)
            }
        }
    }

    /// Returns the length of the command code, body size and body.
    pub(crate) fn wire_len(&self) -> usize {
        POLICY_HEADER_SIZE + self.body_len()
    }

    fn body_len(&self) -> usize {
        match self {
            Self::Authorize(command) => TpmSized::len(&**command),
            Self::Secret(command) => TpmSized::len(command),
            Self::Parameters(parameters) => parameters.body.len(),
        }
    }

    fn marshal_body(&self, writer: &mut TpmWriter) -> Result<(), TpmError> {
        match self {
            Self::Authorize(command) => command.marshal(writer),
            Self::Secret(command) => command.marshal(writer),
            Self::Parameters(parameters) => writer.write_bytes(&parameters.body),
        }
    }
}

/// A policy command stored in `CommandPolicy` order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtpmPolicyParameters {
    cc: TpmCc,
    pub(super) alg: TpmAlgId,
    body: Vec<u8>,
}

impl VtpmPolicyParameters {
    /// Returns the TPM command code.
    #[must_use]
    pub fn cc(&self) -> TpmCc {
        self.cc
    }

    /// Borrows the parameter area in cache record order.
    #[must_use]
    pub fn body(&self) -> &[u8] {
        &self.body
    }

    /// Borrows the ordered branch digests from a `PolicyOR` body.
    ///
    /// # Errors
    ///
    /// Returns [`VtpmError::InvalidPolicy`] unless there are 2–8 complete digests.
    pub fn or_digests(
        body: &[u8],
        hash: TpmHash,
    ) -> Result<impl ExactSizeIterator<Item = &[u8]>, VtpmError> {
        let digests = body.chunks_exact(hash.size());
        if !digests.remainder().is_empty() || !(2..=TpmlDigest::CAPACITY).contains(&digests.len()) {
            return Err(VtpmError::InvalidPolicy(TpmCc::PolicyOr));
        }
        Ok(digests)
    }

    fn validate(cc: TpmCc, body: &[u8], alg: TpmAlgId) -> Result<(), VtpmError> {
        match cc {
            TpmCc::PolicyPcr => {
                let (_, digest) =
                    TpmlPcrSelection::unmarshal(body).map_err(VtpmError::Unmarshal)?;
                Self::check_digest(cc, digest, alg)
            }
            TpmCc::PolicyCpHash | TpmCc::PolicyNameHash | TpmCc::PolicyTemplate => {
                Self::check_digest(cc, body, alg)
            }
            TpmCc::PolicyOr => Self::or_digests(body, TpmHash::try_from(alg)?).map(drop),
            _ => Self::decode(cc, body, alg).map(drop),
        }
    }

    fn check_digest(cc: TpmCc, digest: &[u8], alg: TpmAlgId) -> Result<(), VtpmError> {
        if digest.len() != TpmHash::try_from(alg)?.size() {
            return Err(VtpmError::InvalidPolicy(cc));
        }
        Ok(())
    }

    fn decode(cc: TpmCc, body: &[u8], alg: TpmAlgId) -> Result<TpmCommandValue, VtpmError> {
        let handles = [ZERO_HANDLE];
        let to_digest =
            |bytes: &[u8]| Tpm2bDigest::try_from(bytes).map_err(|_| VtpmError::InvalidPolicy(cc));
        let empty = || {
            if body.is_empty() {
                Ok(())
            } else {
                Err(VtpmError::InvalidPolicy(cc))
            }
        };
        Ok(match cc {
            TpmCc::PolicyAuthValue => {
                empty()?;
                TpmCommandValue::PolicyAuthValue(TpmPolicyAuthValueCommand { handles })
            }
            TpmCc::PolicyGetDigest => {
                empty()?;
                TpmCommandValue::PolicyGetDigest(TpmPolicyGetDigestCommand { handles })
            }
            TpmCc::PolicyPassword => {
                empty()?;
                TpmCommandValue::PolicyPassword(TpmPolicyPasswordCommand { handles })
            }
            TpmCc::PolicyPhysicalPresence => {
                empty()?;
                TpmCommandValue::PolicyPhysicalPresence(TpmPolicyPhysicalPresenceCommand {
                    handles,
                })
            }
            TpmCc::PolicyPcr => {
                let (pcrs, pcr_digest) =
                    TpmlPcrSelection::unmarshal(body).map_err(VtpmError::Unmarshal)?;
                TpmCommandValue::PolicyPcr(TpmPolicyPcrCommand {
                    pcr_digest: to_digest(pcr_digest)?,
                    pcrs,
                    handles,
                })
            }
            TpmCc::PolicyOr => {
                let mut p_hash_list = TpmlDigest::new();
                for bytes in Self::or_digests(body, TpmHash::try_from(alg)?)? {
                    p_hash_list
                        .try_push(to_digest(bytes)?)
                        .map_err(VtpmError::Unmarshal)?;
                }
                TpmCommandValue::PolicyOr(TpmPolicyOrCommand {
                    handles,
                    p_hash_list,
                })
            }
            TpmCc::PolicyCommandCode => {
                TpmCommandValue::PolicyCommandCode(TpmPolicyCommandCodeCommand {
                    handles,
                    code: unmarshal_exact(cc, body)?,
                })
            }
            TpmCc::PolicyCpHash => TpmCommandValue::PolicyCpHash(TpmPolicyCpHashCommand {
                handles,
                cp_hash_a: to_digest(body)?,
            }),
            TpmCc::PolicyNameHash => TpmCommandValue::PolicyNameHash(TpmPolicyNameHashCommand {
                handles,
                name_hash: to_digest(body)?,
            }),
            TpmCc::PolicyTemplate => TpmCommandValue::PolicyTemplate(TpmPolicyTemplateCommand {
                handles,
                template_hash: to_digest(body)?,
            }),
            TpmCc::PolicyLocality => {
                let cmd = TpmPolicyLocalityCommand::unmarshal_body(ZERO_HANDLE.as_bytes(), body)
                    .map_err(VtpmError::Unmarshal)?;
                if cmd.locality.bits() == 0 {
                    return Err(VtpmError::InvalidPolicy(cc));
                }
                TpmCommandValue::PolicyLocality(cmd)
            }
            TpmCc::PolicyNvWritten => TpmCommandValue::PolicyNvWritten(TpmPolicyNvWrittenCommand {
                handles,
                written_set: unmarshal_exact(cc, body)?,
            }),
            TpmCc::PolicyCounterTimer => TpmCommandValue::PolicyCounterTimer(
                TpmPolicyCounterTimerCommand::unmarshal_body(ZERO_HANDLE.as_bytes(), body)
                    .map_err(VtpmError::Unmarshal)?,
            ),
            other => return Err(VtpmError::InvalidCc(other)),
        })
    }
}

/// Unmarshals a value that must span `body` exactly.
fn unmarshal_exact<T: TpmUnmarshal>(cc: TpmCc, body: &[u8]) -> Result<T, VtpmError> {
    let (value, rest) = T::unmarshal(body).map_err(VtpmError::Unmarshal)?;
    if !rest.is_empty() {
        return Err(VtpmError::InvalidPolicy(cc));
    }
    Ok(value)
}

pub(crate) fn vtpm_marshal_policy_list(
    policies: &[VtpmPolicyCommand],
    writer: &mut TpmWriter,
) -> Result<(), VtpmError> {
    let count = TpmUint32::try_from(policies.len())
        .map_err(|_| VtpmError::TooManyPolicies(policies.len()))?;
    count.marshal(writer).map_err(VtpmError::Marshal)?;

    for command in policies {
        let len = command.body_len();
        let body_len = TpmUint32::try_from(len).map_err(|_| VtpmError::RecordTooLarge(len))?;
        command.cc().marshal(writer).map_err(VtpmError::Marshal)?;
        body_len.marshal(writer).map_err(VtpmError::Marshal)?;
        command.marshal_body(writer).map_err(VtpmError::Marshal)?;
    }
    Ok(())
}

pub(crate) fn vtpm_unmarshal_policy_list(
    buffer: &[u8],
    alg: TpmAlgId,
) -> Result<(Vec<VtpmPolicyCommand>, &[u8]), VtpmError> {
    let (count, mut tail) = TpmUint32::unmarshal(buffer).map_err(VtpmError::Unmarshal)?;
    let count = count.value() as usize;

    if count > MAX_POLICY_COMMANDS {
        return Err(VtpmError::TooManyPolicies(count));
    }

    let mut policy = Vec::with_capacity(count);

    for _ in 0..count {
        let (cc, tail_next) = TpmCc::unmarshal(tail).map_err(VtpmError::Unmarshal)?;
        let (len_u32, tail_next) = TpmUint32::unmarshal(tail_next).map_err(VtpmError::Unmarshal)?;
        let len = len_u32.value() as usize;

        if tail_next.len() < len {
            return Err(VtpmError::Unmarshal(TpmError::UnexpectedEnd {
                offset: buffer.len() - tail_next.len(),
                needed: len,
                available: tail_next.len(),
            }));
        }

        let (body, tail_next) = tail_next.split_at(len);
        tail = tail_next;

        policy.push(VtpmPolicyCommand::from_parts(cc, body, alg)?);
    }

    Ok((policy, tail))
}

/// The command structure for `TPM2_PolicyAuthorize`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtpmPolicyAuthorizeCommand {
    /// The public area of the key that signed the approved policy.
    pub key_sign: Tpm2bPublic,
    /// The `policyRef` included in the signed digest.
    pub policy_ref: Tpm2bDigest,
    /// The signature over the approved policy and `policy_ref`.
    pub policy_signature: TpmtSignature,
}

impl TpmSized for VtpmPolicyAuthorizeCommand {
    const SIZE: usize = Tpm2bPublic::SIZE + Tpm2bDigest::SIZE + TpmtSignature::SIZE;

    fn len(&self) -> usize {
        self.key_sign.len() + self.policy_ref.len() + self.policy_signature.len()
    }
}

impl TpmMarshal for VtpmPolicyAuthorizeCommand {
    fn marshal(&self, writer: &mut TpmWriter) -> Result<(), TpmError> {
        self.key_sign.marshal(writer)?;
        self.policy_ref.marshal(writer)?;
        self.policy_signature.marshal(writer)?;

        Ok(())
    }
}

impl TpmUnmarshal for VtpmPolicyAuthorizeCommand {
    fn unmarshal(buffer: &[u8]) -> Result<(Self, &[u8]), TpmError> {
        let (key_sign, remainder) = Tpm2bPublic::unmarshal(buffer)?;
        let (policy_ref, remainder) = Tpm2bDigest::unmarshal(remainder)?;
        let (policy_signature, remainder) = TpmtSignature::unmarshal(remainder)?;

        Ok((
            Self {
                key_sign,
                policy_ref,
                policy_signature,
            },
            remainder,
        ))
    }
}

/// The command structure for `TPM2_PolicySecret`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VtpmPolicySecretCommand {
    /// The handle of the authorizing entity when the policy was recorded.
    pub object_handle_hint: TpmHandle,
    /// The Name of the authorizing entity.
    pub object_name: Tpm2bName,
    /// The `policyRef` that qualifies the authorization.
    pub policy_ref: Tpm2bDigest,
}

impl TpmSized for VtpmPolicySecretCommand {
    const SIZE: usize = TpmHandle::SIZE + Tpm2bName::SIZE + Tpm2bDigest::SIZE;

    fn len(&self) -> usize {
        self.object_handle_hint.len() + self.object_name.len() + self.policy_ref.len()
    }
}

impl TpmMarshal for VtpmPolicySecretCommand {
    fn marshal(&self, writer: &mut TpmWriter) -> Result<(), TpmError> {
        self.object_handle_hint.marshal(writer)?;
        self.object_name.marshal(writer)?;
        self.policy_ref.marshal(writer)?;

        Ok(())
    }
}

impl TpmUnmarshal for VtpmPolicySecretCommand {
    fn unmarshal(buffer: &[u8]) -> Result<(Self, &[u8]), TpmError> {
        let (object_handle_hint, remainder) = TpmHandle::unmarshal(buffer)?;
        let (object_name, remainder) = Tpm2bName::unmarshal(remainder)?;
        let (policy_ref, remainder) = Tpm2bDigest::unmarshal(remainder)?;

        Ok((
            Self {
                object_handle_hint,
                object_name,
                policy_ref,
            },
            remainder,
        ))
    }
}
