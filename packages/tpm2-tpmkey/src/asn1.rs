// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

use rasn::{
    AsnType, Decode, Decoder, Encode, Encoder,
    types::{Constraints, Identifier, ObjectIdentifier, OctetString, Tag},
};

#[derive(Clone, Eq, PartialEq)]
pub(crate) struct Octets<Bytes>(pub Bytes);

impl<Bytes> AsnType for Octets<Bytes> {
    const TAG: Tag = OctetString::TAG;
    const IDENTIFIER: Identifier = OctetString::IDENTIFIER;
}

impl<Bytes: From<Vec<u8>>> Decode for Octets<Bytes> {
    fn decode_with_tag_and_constraints<D: Decoder>(
        decoder: &mut D,
        tag: Tag,
        constraints: &Constraints,
    ) -> Result<Self, D::Error> {
        let bytes: Vec<u8> = decoder.decode_octet_string(tag, constraints)?;
        Ok(Self(Bytes::from(bytes)))
    }
}

impl<Bytes: AsRef<[u8]>> Encode for Octets<Bytes> {
    fn encode_with_tag_and_constraints<'b, E: Encoder<'b>>(
        &self,
        encoder: &mut E,
        tag: Tag,
        constraints: &Constraints,
        identifier: Identifier,
    ) -> Result<(), E::Error> {
        encoder
            .encode_octet_string(
                tag,
                constraints,
                self.0.as_ref(),
                identifier.or(Self::IDENTIFIER),
            )
            .map(drop)
    }
}

/// A single policy command step, directly compatible with ASN.1.
#[derive(AsnType, Decode, Encode, Clone, Eq, PartialEq)]
pub(crate) struct TpmKeyCommandAsn1<Body> {
    #[rasn(tag(explicit(context, 0)))]
    pub command_code: u32,
    #[rasn(tag(explicit(context, 1)))]
    pub command_policy: Body,
}

/// A policy branch (`authPolicy` case) in ASN.1.
#[derive(AsnType, Decode, Encode, Clone, Eq, PartialEq)]
pub(crate) struct TpmAuthPolicyAsn1<Body, Text> {
    #[rasn(tag(explicit(context, 0)))]
    pub name: Option<Text>,
    #[rasn(tag(explicit(context, 1)))]
    pub policy: Vec<TpmKeyCommandAsn1<Body>>,
}

/// A TPM key struct directly compatible with ASN.1 DER encoding.
#[derive(AsnType, Decode, Encode, Clone, Eq, PartialEq)]
pub(crate) struct TpmKeyAsn1<Blob, Body, Text> {
    pub key_type: ObjectIdentifier,
    #[rasn(tag(explicit(context, 0)))]
    pub empty_auth: Option<bool>,
    #[rasn(tag(explicit(context, 1)))]
    pub policy: Option<Vec<TpmKeyCommandAsn1<Body>>>,
    #[rasn(tag(explicit(context, 2)))]
    pub secret: Option<Blob>,
    #[rasn(tag(explicit(context, 3)))]
    pub auth_policy: Option<Vec<TpmAuthPolicyAsn1<Body, Text>>>,
    #[rasn(tag(explicit(context, 4)))]
    pub description: Option<Text>,
    #[rasn(tag(explicit(context, 5)))]
    pub rsa_parent: Option<bool>,
    pub parent: u32,
    pub pubkey: Blob,
    pub privkey: Blob,
}
