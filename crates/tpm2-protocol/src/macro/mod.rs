// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

pub mod r#enum;
pub mod r#struct;

/// Generates the unchecked reinterpret casts shared by every
/// `repr(transparent)` wire view.
///
/// The bare form targets views backed by an unsized `[u8]` and also emits the
/// `AsRef`/`AsMut` byte-slice conversions. The `array` form targets views
/// backed by a fixed-size `[u8; N]` and emits only the unchecked casts.
#[doc(hidden)]
#[macro_export]
macro_rules! tpm_byte_view {
    ($name:ident) => {
        $crate::tpm_byte_view!(@emit { } { $name });
    };
    ($name:ident<const $param:ident: usize>) => {
        $crate::tpm_byte_view!(@emit { <const $param: usize> } { $name<$param> });
    };
    (array $name:ident) => {
        $crate::tpm_byte_view!(@emit_array { } { $name });
    };
    (array $name:ident<const $param:ident: usize>) => {
        $crate::tpm_byte_view!(@emit_array { <const $param: usize> } { $name<$param> });
    };
    (array $name:ident<$t:ident, const $param:ident: usize>) => {
        $crate::tpm_byte_view!(@emit_array { <$t, const $param: usize> } { $name<$t, $param> });
    };
    (@emit_array { $($generics:tt)* } { $($ty:tt)* }) => {
        impl $($generics)* $($ty)* {
            /// Casts a byte slice into this wire view without validation.
            ///
            /// # Safety
            ///
            /// The caller must ensure `buf` satisfies every invariant required by
            /// the checked constructors for this view.
            #[must_use]
            pub unsafe fn cast_unchecked(buf: &[u8]) -> &Self {
                let ptr = buf.as_ptr().cast::<Self>();

                // SAFETY: an array-backed `tpm_byte_view!` type is
                // `repr(transparent)` over `[u8; N]`, sharing its layout and
                // alignment; the caller guarantees the exact byte length.
                unsafe { &*ptr }
            }

            /// Casts a mutable byte slice into this wire view without validation.
            ///
            /// # Safety
            ///
            /// The caller must ensure `buf` satisfies every invariant required by
            /// the checked constructors for this view. The returned reference
            /// inherits the exclusive access represented by `buf`.
            #[must_use]
            pub unsafe fn cast_mut_unchecked(buf: &mut [u8]) -> &mut Self {
                let ptr = buf.as_mut_ptr().cast::<Self>();

                // SAFETY: an array-backed `tpm_byte_view!` type is
                // `repr(transparent)` over `[u8; N]`, sharing its layout and
                // alignment; the caller guarantees the exact byte length.
                unsafe { &mut *ptr }
            }
        }
    };
    (@emit { $($generics:tt)* } { $($ty:tt)* }) => {
        impl $($generics)* $($ty)* {
            /// Casts a byte slice into this wire view without validation.
            ///
            /// # Safety
            ///
            /// The caller must ensure `buf` satisfies every invariant required by
            /// the checked constructors for this view.
            #[must_use]
            pub unsafe fn cast_unchecked(buf: &[u8]) -> &Self {
                let ptr = core::ptr::from_ref(buf) as *const Self;

                // SAFETY: a `tpm_byte_view!` type is `repr(transparent)` over
                // `[u8]`, sharing the slice's layout, metadata, and alignment.
                unsafe { &*ptr }
            }

            /// Casts a mutable byte slice into this wire view without validation.
            ///
            /// # Safety
            ///
            /// The caller must ensure `buf` satisfies every invariant required by
            /// the checked constructors for this view. The returned reference
            /// inherits the exclusive access represented by `buf`.
            #[must_use]
            pub unsafe fn cast_mut_unchecked(buf: &mut [u8]) -> &mut Self {
                let ptr = core::ptr::from_mut(buf) as *mut Self;

                // SAFETY: a `tpm_byte_view!` type is `repr(transparent)` over
                // `[u8]`, sharing the slice's layout, metadata, and alignment.
                unsafe { &mut *ptr }
            }
        }

        impl $($generics)* AsRef<[u8]> for $($ty)* {
            fn as_ref(&self) -> &[u8] {
                self.as_bytes()
            }
        }

        impl $($generics)* AsMut<[u8]> for $($ty)* {
            fn as_mut(&mut self) -> &mut [u8] {
                self.as_bytes_mut()
            }
        }
    };
}

/// Generates the [`TpmCast`](crate::TpmCast) and
/// [`TpmCastMut`](crate::TpmCastMut) forwarding impls for a wire view.
///
/// `whole` forwards the infallible whole-buffer cast, `prefix` also forwards
/// the prefix casts, and `noprefix` leaves the default prefix methods.
#[doc(hidden)]
#[macro_export]
macro_rules! tpm_cast_impls {
    (whole { $($generics:tt)* } { $($ty:tt)* }) => {
        impl $($generics)* $crate::TpmCast for $($ty)* {
            fn cast(buf: &[u8]) -> $crate::TpmResult<&Self> {
                Ok(Self::cast(buf))
            }

            unsafe fn cast_unchecked(buf: &[u8]) -> &Self {
                // SAFETY: The caller upholds the unchecked cast contract.
                unsafe { Self::cast_unchecked(buf) }
            }
        }

        impl $($generics)* $crate::TpmCastMut for $($ty)* {
            fn cast_mut(buf: &mut [u8]) -> $crate::TpmResult<&mut Self> {
                Ok(Self::cast_mut(buf))
            }

            unsafe fn cast_mut_unchecked(buf: &mut [u8]) -> &mut Self {
                // SAFETY: The caller upholds the unchecked cast contract.
                unsafe { Self::cast_mut_unchecked(buf) }
            }
        }
    };
    (prefix { $($generics:tt)* } { $($ty:tt)* }) => {
        $crate::tpm_cast_impls!(@casts prefix { $($generics)* } { $($ty)* });
    };
    (noprefix { $($generics:tt)* } { $($ty:tt)* }) => {
        $crate::tpm_cast_impls!(@casts { $($generics)* } { $($ty)* });
    };
    (@casts prefix { $($generics:tt)* } { $($ty:tt)* }) => {
        impl $($generics)* $crate::TpmCast for $($ty)* {
            fn cast(buf: &[u8]) -> $crate::TpmResult<&Self> {
                Self::cast(buf)
            }

            fn cast_prefix(buf: &[u8]) -> $crate::TpmResult<(&Self, &[u8])> {
                Self::cast_prefix(buf)
            }

            unsafe fn cast_unchecked(buf: &[u8]) -> &Self {
                // SAFETY: The caller upholds the unchecked cast contract.
                unsafe { Self::cast_unchecked(buf) }
            }
        }

        impl $($generics)* $crate::TpmCastMut for $($ty)* {
            fn cast_mut(buf: &mut [u8]) -> $crate::TpmResult<&mut Self> {
                Self::cast_mut(buf)
            }

            fn cast_prefix_mut(buf: &mut [u8]) -> $crate::TpmResult<(&mut Self, &mut [u8])> {
                Self::cast_prefix_mut(buf)
            }

            unsafe fn cast_mut_unchecked(buf: &mut [u8]) -> &mut Self {
                // SAFETY: The caller upholds the unchecked cast contract.
                unsafe { Self::cast_mut_unchecked(buf) }
            }
        }
    };
    (@casts { $($generics:tt)* } { $($ty:tt)* }) => {
        impl $($generics)* $crate::TpmCast for $($ty)* {
            fn cast(buf: &[u8]) -> $crate::TpmResult<&Self> {
                Self::cast(buf)
            }

            unsafe fn cast_unchecked(buf: &[u8]) -> &Self {
                // SAFETY: The caller upholds the unchecked cast contract.
                unsafe { Self::cast_unchecked(buf) }
            }
        }

        impl $($generics)* $crate::TpmCastMut for $($ty)* {
            fn cast_mut(buf: &mut [u8]) -> $crate::TpmResult<&mut Self> {
                Self::cast_mut(buf)
            }

            unsafe fn cast_mut_unchecked(buf: &mut [u8]) -> &mut Self {
                // SAFETY: The caller upholds the unchecked cast contract.
                unsafe { Self::cast_mut_unchecked(buf) }
            }
        }
    };
}

/// Generates the header accessors shared by command and response wire views.
///
/// The caller's module must provide `validate_envelope`, `frame_prefix_size`,
/// `read_u16`, `read_u32`, `write_u16`, `TAG_OFFSET` and `SIZE_OFFSET`.
#[doc(hidden)]
#[macro_export]
macro_rules! tpm_frame_view {
    ($name:ident) => {
        impl $name {
            /// Casts a byte slice into a TPM frame wire view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when the frame envelope is malformed.
            pub fn cast(buf: &[u8]) -> $crate::TpmResult<&Self> {
                Self::validate_envelope(buf)?;

                // SAFETY: `validate_envelope` checked the frame bounds
                // required for this transparent wire view.
                Ok(unsafe { Self::cast_unchecked(buf) })
            }

            /// Casts the first TPM frame in a byte slice into a wire view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when the frame envelope is malformed or
            /// incomplete.
            pub fn cast_prefix(buf: &[u8]) -> $crate::TpmResult<(&Self, &[u8])> {
                let frame_len = frame_prefix_size(buf)?;
                let (frame, tail) = buf.split_at(frame_len);
                Ok((Self::cast(frame)?, tail))
            }

            /// Casts a mutable byte slice into a mutable TPM frame wire view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when the frame envelope is malformed.
            pub fn cast_mut(buf: &mut [u8]) -> $crate::TpmResult<&mut Self> {
                Self::validate_envelope(buf)?;

                // SAFETY: `validate_envelope` checked the frame bounds
                // required for this transparent wire view. The `&mut` input
                // provides exclusive access.
                Ok(unsafe { Self::cast_mut_unchecked(buf) })
            }

            /// Casts the first mutable TPM frame in a byte slice into a wire view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when the frame envelope is malformed or
            /// incomplete.
            pub fn cast_prefix_mut(buf: &mut [u8]) -> $crate::TpmResult<(&mut Self, &mut [u8])> {
                let frame_len = frame_prefix_size(buf)?;
                let (frame, tail) = buf.split_at_mut(frame_len);
                Ok((Self::cast_mut(frame)?, tail))
            }

            /// Returns the complete frame bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Returns the mutable frame bytes.
            #[must_use]
            pub fn as_bytes_mut(&mut self) -> &mut [u8] {
                &mut self.0
            }

            /// Returns the frame tag.
            ///
            /// # Errors
            ///
            /// Returns [`InvalidTag`](crate::TpmError::InvalidTag)
            /// when the tag value is not defined.
            pub fn tag(&self) -> $crate::TpmResult<$crate::data::TpmSt> {
                let raw = read_u16(&self.0, TAG_OFFSET);

                $crate::data::TpmSt::try_from(raw).map_err(|_| $crate::TpmError::InvalidTag {
                    offset: TAG_OFFSET,
                    value: u64::from(raw),
                })
            }

            /// Returns the frame size field.
            #[must_use]
            pub fn size(&self) -> u32 {
                read_u32(&self.0, SIZE_OFFSET)
            }

            /// Sets the frame tag without changing the frame shape.
            pub fn set_tag(&mut self, tag: $crate::data::TpmSt) {
                write_u16(&mut self.0, TAG_OFFSET, tag.value());
            }

            /// Returns `true` when the frame contains no bytes.
            #[must_use]
            pub const fn is_empty(&self) -> bool {
                self.0.is_empty()
            }

            /// Returns the frame length.
            #[must_use]
            pub const fn len(&self) -> usize {
                self.0.len()
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! tpm_bitflags {
    (@impl $(#[$outer:meta])* $vis:vis struct $name:ident($wrapper:ty, $repr:ty) {
        $(
            $(#[$inner:meta])*
            const $field:ident = $value:expr, $string_name:literal;
        )*
    }) => {
        $(#[$outer])*
        $vis struct $name($repr);

        impl $name {
            $(
                #[doc = concat!("The `", $string_name, "` bit.")]
                $(#[$inner])*
                pub const $field: Self = Self($value);
            )*

            /// Returns the raw bit mask.
            #[must_use]
            pub const fn bits(&self) -> $repr {
                self.0
            }

            /// Constructs a mask from the raw bits, including unnamed bits.
            #[must_use]
            pub const fn from_bits_truncate(bits: $repr) -> Self {
                Self(bits)
            }

            /// Replaces all bits with the supplied mask.
            pub const fn set_bits(&mut self, bits: $repr) {
                self.0 = bits;
            }

            /// Returns a mask with no bits set.
            #[must_use]
            pub const fn empty() -> Self {
                Self(0)
            }

            /// Returns `true` if every bit set in `other` is also set in `self`.
            #[must_use]
            pub const fn contains(&self, other: Self) -> bool {
                (self.0 & other.0) == other.0
            }

            /// Returns the bits set in either `self` or `other`.
            #[must_use]
            pub const fn union(self, other: Self) -> Self {
                Self(self.0 | other.0)
            }
        }

        impl core::ops::BitOr for $name {
            type Output = Self;
            fn bitor(self, rhs: Self) -> Self::Output {
                Self(self.0 | rhs.0)
            }
        }

        impl core::ops::BitOrAssign for $name {
            fn bitor_assign(&mut self, rhs: Self) {
                self.0 |= rhs.0;
            }
        }

        impl core::ops::BitAnd for $name {
            type Output = Self;
            fn bitand(self, rhs: Self) -> Self::Output {
                Self(self.0 & rhs.0)
            }
        }

        impl core::ops::BitAndAssign for $name {
            fn bitand_assign(&mut self, rhs: Self) {
                self.0 &= rhs.0;
            }
        }

        impl core::ops::BitXor for $name {
            type Output = Self;
            fn bitxor(self, rhs: Self) -> Self::Output {
                Self(self.0 ^ rhs.0)
            }
        }

        impl core::ops::BitXorAssign for $name {
            fn bitxor_assign(&mut self, rhs: Self) {
                self.0 ^= rhs.0;
            }
        }

        impl core::ops::Not for $name {
            type Output = Self;
            fn not(self) -> Self::Output {
                Self(!self.0)
            }
        }

        impl $crate::TpmMarshal for $name {
            fn marshal(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                let value = <$wrapper>::from(self.0);
                $crate::TpmMarshal::marshal(&value, writer)
            }
        }

        impl<'a> $crate::TpmField<'a> for $name {
            type View = Self;

            fn cast_prefix_field(buf: &'a [u8]) -> $crate::TpmResult<(Self::View, &'a [u8])> {
                let (value, buf) = <$wrapper as $crate::TpmCast>::cast_prefix(buf)?;

                Ok((Self(value.value()), buf))
            }
        }

        impl $crate::TpmSized for $name {
            const SIZE: usize = core::mem::size_of::<$repr>();
            fn len(&self) -> usize {
                Self::SIZE
            }
        }

        impl $crate::TpmUnmarshal for $name {
            fn unmarshal(buffer: &[u8]) -> $crate::TpmResult<(Self, &[u8])> {
                <Self as $crate::TpmField>::cast_prefix_field(buffer)
            }
        }
    };

    ($(#[$meta:meta])* $vis:vis struct $name:ident(TpmUint8) { $($rest:tt)* }) => {
        tpm_bitflags!(@impl $(#[$meta])* $vis struct $name($crate::basic::TpmUint8, u8) { $($rest)* });
    };
    ($(#[$meta:meta])* $vis:vis struct $name:ident(TpmUint16) { $($rest:tt)* }) => {
        tpm_bitflags!(@impl $(#[$meta])* $vis struct $name($crate::basic::TpmUint16, u16) { $($rest)* });
    };
    ($(#[$meta:meta])* $vis:vis struct $name:ident(TpmUint32) { $($rest:tt)* }) => {
        tpm_bitflags!(@impl $(#[$meta])* $vis struct $name($crate::basic::TpmUint32, u32) { $($rest)* });
    };
    ($(#[$meta:meta])* $vis:vis struct $name:ident(TpmUint64) { $($rest:tt)* }) => {
        tpm_bitflags!(@impl $(#[$meta])* $vis struct $name($crate::basic::TpmUint64, u64) { $($rest)* });
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! tpm_bool {
    (
        $(#[$outer:meta])*
        $vis:vis struct $name:ident(bool);
    ) => {
        $(#[$outer])*
        $vis struct $name(pub bool);

        impl From<bool> for $name {
            fn from(val: bool) -> Self {
                Self(val)
            }
        }

        impl From<$name> for bool {
            fn from(val: $name) -> Self {
                val.0
            }
        }

        impl $crate::TpmMarshal for $name {
            fn marshal(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                let value = if self.0 { 1 } else { 0 };
                $crate::basic::TpmUint8::from(value).marshal(writer)
            }
        }

        impl<'a> $crate::TpmField<'a> for $name {
            type View = Self;

            fn cast_prefix_field(buf: &'a [u8]) -> $crate::TpmResult<(Self::View, &'a [u8])> {
                let (value, buf) = <$crate::basic::TpmUint8 as $crate::TpmCast>::cast_prefix(buf)?;
                match value.value() {
                    0 => Ok((Self(false), buf)),
                    1 => Ok((Self(true), buf)),
                    raw => Err($crate::TpmError::InvalidBoolean { offset: 0, value: u64::from(raw) }),
                }
            }
        }

        impl $crate::TpmSized for $name {
            const SIZE: usize = core::mem::size_of::<$crate::basic::TpmUint8>();
            fn len(&self) -> usize {
                Self::SIZE
            }
        }

        impl $crate::TpmUnmarshal for $name {
            fn unmarshal(buffer: &[u8]) -> $crate::TpmResult<(Self, &[u8])> {
                <Self as $crate::TpmField>::cast_prefix_field(buffer)
            }
        }
    };
}

macro_rules! tpm_dispatch {
    ($(($variant:ident, $code:literal, $name:literal, $cmd:ident, $resp:ident)),+ $(,)?) => {
        use $crate::frame::{TpmHeader, $($cmd, $resp,)+};

        tpm_enum! {
            /// Command codes (`TPM_CC`).
            #[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Copy, Clone, Hash)]
            pub enum TpmCc(TpmUint32) {
                $(($variant, $code, $name),)+
            }
        }

        const _: () = {
            let codes = TpmCc::ALL;
            let mut i = 1;
            while i < codes.len() {
                assert!(codes[i - 1].value() < codes[i].value(), "TPM_CC values must increase");
                i += 1;
            }
            $(
                assert!(matches!($cmd::CC, TpmCc::$variant), stringify!($cmd));
                assert!(matches!($resp::CC, TpmCc::$variant), stringify!($resp));
                let _: fn(&[u8]) -> $crate::TpmResult<&$crate::frame::TpmCommand> =
                    $cmd::cast_frame;
                let _: fn(&[u8]) -> $crate::TpmResult<&$crate::frame::TpmResponse> =
                    $resp::cast_frame;
            )+
        };

        impl TpmCc {
            pub(crate) const fn command_handles(self) -> usize {
                match self {
                    $(Self::$variant => $cmd::HANDLES,)+
                }
            }

            pub(crate) const fn response_handles(self) -> usize {
                match self {
                    $(Self::$variant => $resp::HANDLES,)+
                }
            }
        }

        /// An owned TPM command body value.
        #[allow(clippy::large_enum_variant)]
        #[derive(Debug, PartialEq, Eq, Clone)]
        pub enum TpmCommandValue {
            $(
                #[doc = concat!("A [`", stringify!($cmd), "`].")]
                $variant($cmd),
            )*
        }

        impl $crate::TpmSized for TpmCommandValue {
            const SIZE: usize = $crate::constant::TPM_MAX_COMMAND_SIZE;
            fn len(&self) -> usize {
                match self {
                    $( Self::$variant(c) => $crate::TpmSized::len(c), )*
                }
            }
        }

        impl $crate::frame::TpmMarshalBody for TpmCommandValue {
             fn marshal_handles(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                 match self {
                     $( Self::$variant(c) => $crate::frame::TpmMarshalBody::marshal_handles(c, writer), )*
                 }
             }
             fn marshal_parameters(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                 match self {
                     $( Self::$variant(c) => $crate::frame::TpmMarshalBody::marshal_parameters(c, writer), )*
                 }
             }
        }

        impl $crate::TpmMarshal for TpmCommandValue {
             fn marshal(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                 match self {
                     $( Self::$variant(c) => $crate::TpmMarshal::marshal(c, writer), )*
                 }
             }
        }

        impl $crate::frame::TpmFrame for TpmCommandValue {
            fn cc(&self) -> TpmCc {
                match self {
                    $(Self::$variant(_) => TpmCc::$variant,)*
                }
            }
            fn handles(&self) -> usize {
                match self {
                    $( Self::$variant(c) => $crate::frame::TpmFrame::handles(c), )*
                }
            }
        }

        impl TpmCommandValue {
            /// Marshals a command body into a writer.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` on a marshal failure.
            pub fn marshal_frame(
                &self,
                tag: $crate::data::TpmSt,
                sessions: &$crate::frame::TpmAuthCommands,
                writer: &mut $crate::TpmWriter,
            ) -> $crate::TpmResult<()> {
                match self {
                    $( Self::$variant(c) => $crate::frame::tpm_marshal_command(c, tag, sessions, writer), )*
                }
            }
        }

        /// A borrowed TPM command frame selected by command code.
        pub enum TpmCommandView<'a> {
            $(
                #[doc = concat!("A frame validated as [`", stringify!($cmd), "`].")]
                $variant(&'a $crate::frame::TpmCommand),
            )*
        }

        impl<'a> TpmCommandView<'a> {
            /// Casts bytes into a borrowed command dispatch value.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` for a malformed frame or unknown command code.
            pub fn cast_frame(buf: &'a [u8]) -> $crate::TpmResult<Self> {
                let command = <$crate::frame::TpmCommand>::cast(buf)?;

                Self::cast(command)
            }

            /// Selects a borrowed command dispatch value from a command wire view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` for a malformed frame or unknown command code.
            pub fn cast(command: &'a $crate::frame::TpmCommand) -> $crate::TpmResult<Self> {
                command.validate()?;

                Ok(match command.cc()? {
                    $(TpmCc::$variant => Self::$variant(command),)*
                })
            }

            /// Returns the selected command frame.
            #[must_use]
            pub fn command(&self) -> &'a $crate::frame::TpmCommand {
                match self {
                    $( Self::$variant(command) => command, )*
                }
            }

            /// Returns the selected command code.
            #[must_use]
            pub fn cc(&self) -> TpmCc {
                match self {
                    $(Self::$variant(_) => TpmCc::$variant,)*
                }
            }
        }

        /// An owned TPM response body value.
        #[allow(clippy::large_enum_variant)]
        #[derive(Debug, PartialEq, Eq, Clone)]
        pub enum TpmResponseValue {
            $(
                #[doc = concat!("A [`", stringify!($resp), "`].")]
                $variant($resp),
            )*
        }

        impl $crate::TpmSized for TpmResponseValue {
            const SIZE: usize = $crate::constant::TPM_MAX_COMMAND_SIZE;
            fn len(&self) -> usize {
                match self {
                    $( Self::$variant(r) => $crate::TpmSized::len(r), )*
                }
            }
        }

        impl $crate::frame::TpmMarshalBody for TpmResponseValue {
             fn marshal_handles(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                 match self {
                     $( Self::$variant(r) => $crate::frame::TpmMarshalBody::marshal_handles(r, writer), )*
                 }
             }
             fn marshal_parameters(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                 match self {
                     $( Self::$variant(r) => $crate::frame::TpmMarshalBody::marshal_parameters(r, writer), )*
                 }
             }
        }

        impl $crate::TpmMarshal for TpmResponseValue {
             fn marshal(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                 match self {
                     $( Self::$variant(r) => $crate::TpmMarshal::marshal(r, writer), )*
                 }
             }
        }

        impl $crate::frame::TpmFrame for TpmResponseValue {
            fn cc(&self) -> TpmCc {
                match self {
                    $(Self::$variant(_) => TpmCc::$variant,)*
                }
            }
            fn handles(&self) -> usize {
                match self {
                    $( Self::$variant(r) => $crate::frame::TpmFrame::handles(r), )*
                }
            }
        }

        impl TpmResponseValue {
            /// Marshals a response body into a writer.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` on a marshal failure.
            pub fn marshal_frame(
                &self,
                rc: $crate::data::TpmRc,
                sessions: &$crate::frame::TpmAuthResponses,
                writer: &mut $crate::TpmWriter,
            ) -> $crate::TpmResult<()> {
                match self {
                    $( Self::$variant(r) => $crate::frame::tpm_marshal_response(r, rc, sessions, writer), )*
                }
            }
        }

        $(
            impl TryFrom<TpmResponseValue> for $resp {
                type Error = TpmResponseValue;

                #[allow(clippy::result_large_err)]
                fn try_from(value: TpmResponseValue) -> Result<Self, Self::Error> {
                    if let TpmResponseValue::$variant(response) = value {
                        Ok(response)
                    } else {
                        Err(value)
                    }
                }
            }
        )*

        /// A borrowed TPM response frame selected by command code.
        pub enum TpmResponseView<'a> {
            $(
                #[doc = concat!("A frame validated as [`", stringify!($resp), "`].")]
                $variant(&'a $crate::frame::TpmResponse),
            )*
        }

        /// The outcome of borrowed response dispatch.
        pub enum TpmResponseOutcome<'a> {
            /// A successful response, carrying the selected borrowed view.
            Dispatched(TpmResponseView<'a>),
            /// A well-formed response carrying a non-success response code.
            Rejected($crate::data::TpmRc),
        }

        impl<'a> TpmResponseView<'a> {
            /// Casts bytes into a borrowed response dispatch outcome.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when the response frame is malformed for `cc`.
            pub fn cast_frame(
                cc: TpmCc,
                buf: &'a [u8],
            ) -> $crate::TpmResult<TpmResponseOutcome<'a>> {
                let response = <$crate::frame::TpmResponse>::cast(buf)?;

                Self::cast(cc, response)
            }

            /// Selects a borrowed response dispatch outcome from a response wire view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when the response frame is malformed for `cc`.
            pub fn cast(
                cc: TpmCc,
                response: &'a $crate::frame::TpmResponse,
            ) -> $crate::TpmResult<TpmResponseOutcome<'a>> {
                response.validate(cc)?;
                let rc = response.rc()?;
                if !matches!(rc, $crate::data::TpmRc::Fmt0($crate::data::TpmRcBase::Success)) {
                    return Ok(TpmResponseOutcome::Rejected(rc));
                }

                Ok(TpmResponseOutcome::Dispatched(match cc {
                    $(TpmCc::$variant => Self::$variant(response),)*
                }))
            }

            /// Returns the selected response frame.
            #[must_use]
            pub fn response(&self) -> &'a $crate::frame::TpmResponse {
                match self {
                    $( Self::$variant(response) => response, )*
                }
            }

            /// Returns the command code used for response dispatch.
            #[must_use]
            pub fn cc(&self) -> TpmCc {
                match self {
                    $(Self::$variant(_) => TpmCc::$variant,)*
                }
            }
        }
    };
}
