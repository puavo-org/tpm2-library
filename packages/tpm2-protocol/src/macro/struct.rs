// SPDX-License-Identifier: MIT OR Apache-2.0
// Copyright (c) 2025 Opinsys Oy
// Copyright (c) 2024-2025 Jarkko Sakkinen

#[doc(hidden)]
#[macro_export]
macro_rules! tpm_struct {
    (@wire_field_methods [$($prev_type:ty,)*],) => {};

    (@unmarshal_body $name:ident, $count:literal { $(pub $param_field:ident: $param_type:ty),* $(,)? }) => {
        impl $crate::frame::TpmUnmarshalBody for $name
        where
            $($param_type: $crate::TpmUnmarshal,)*
        {
            #[allow(unused_variables)]
            fn unmarshal_body(
                handles: &[u8],
                parameters: &[u8],
            ) -> $crate::TpmResult<Self> {
                let handles = $crate::frame::unmarshal_handle_area::<$count>(handles)?;
                let start = parameters;
                $(
                    let offset = start.len() - parameters.len();
                    let ($param_field, parameters) =
                        <$param_type as $crate::TpmUnmarshal>::unmarshal(parameters)
                            .map_err(|e| e.rebase(offset))?;
                )*
                $crate::frame::ensure_consumed(start, parameters)?;
                Ok(Self {
                    handles,
                    $($param_field,)*
                })
            }
        }
    };

    (@frame_impls $name:ident, $cc:expr, $count:literal { $(pub $param_field:ident: $param_type:ty),* }) => {
        impl $crate::frame::TpmHeader for $name {
            const CC: $crate::data::TpmCc = $cc;
            const HANDLES: usize = $count;
        }

        impl $crate::frame::TpmFrame for $name {
            fn cc(&self) -> $crate::data::TpmCc {
                Self::CC
            }
            fn handles(&self) -> usize {
                Self::HANDLES
            }
        }

        impl $crate::TpmSized for $name {
            const SIZE: usize = (Self::HANDLES * <$crate::basic::TpmHandle>::SIZE) $(+ <$param_type>::SIZE)*;
            fn len(&self) -> usize {
                (self.handles.len() * <$crate::basic::TpmHandle>::SIZE) $(+ $crate::TpmSized::len(&self.$param_field))*
            }
        }

        impl $crate::TpmMarshal for $name {
            fn marshal(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                <Self as $crate::frame::TpmMarshalBody>::marshal_handles(self, writer)?;
                <Self as $crate::frame::TpmMarshalBody>::marshal_parameters(self, writer)
            }
        }

        impl $crate::frame::TpmMarshalBody for $name {
            #[allow(unused_variables)]
            fn marshal_handles(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                for handle in &self.handles {
                    $crate::TpmMarshal::marshal(handle, writer)?;
                }
                Ok(())
            }

            #[allow(unused_variables)]
            fn marshal_parameters(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                $($crate::TpmMarshal::marshal(&self.$param_field, writer)?;)*
                Ok(())
            }
        }

        $crate::tpm_struct!(@unmarshal_body $name, $count { $(pub $param_field: $param_type),* });
    };

    (@wire_field_methods [$($prev_type:ty,)*], pub $field_name:ident: $field_type:ty $(, pub $rest_field:ident: $rest_type:ty)* $(,)?) => {
        /// Returns a borrowed field view.
        ///
        /// # Errors
        ///
        /// Returns `Err(TpmError)` when preceding fields or this field are malformed.
        #[allow(unused_mut)]
        pub fn $field_name(&self) -> $crate::TpmResult<&$field_type>
        where
            $($prev_type: for<'a> $crate::TpmField<'a>,)*
            $field_type: for<'a> $crate::TpmField<'a, View = &'a $field_type>,
        {
            let mut cursor = &self.0;
            $(
                let (_, tail) = <$prev_type as $crate::TpmField>::cast_prefix_field(cursor)?;
                cursor = tail;
            )*

            let (value, _) = <$field_type as $crate::TpmField>::cast_prefix_field(cursor)?;

            Ok(value)
        }

        $crate::tpm_struct!(@wire_field_methods [$($prev_type,)* $field_type,], $(pub $rest_field: $rest_type),*);
    };

    (
        $(#[$meta:meta])*
        kind: Command,
        name: $name:ident,
        cc: $cc:expr,
        handles: $count:literal,
        parameters: {
            $(pub $param_field:ident: $param_type:ty),*
            $(,)?
        }
    ) => {
        #[doc = concat!("The command body of [`", stringify!($cc), "`].")]
        $(#[$meta])*
        pub struct $name {
            /// The command handle area in specification order.
            pub handles: [$crate::basic::TpmHandle; $count],
            $(
                #[doc = concat!("The `", stringify!($param_field), "` command parameter.")]
                pub $param_field: $param_type,
            )*
        }

        impl $name {
            /// Borrows a command after checking its envelope and command code.
            /// This does not decode parameters or check authorization entries.
            ///
            /// # Errors
            ///
            /// Returns an error for an invalid envelope or a different code.
            pub fn cast_frame(buf: &[u8]) -> $crate::TpmResult<&$crate::frame::TpmCommand> {
                let command = <$crate::frame::TpmCommand>::cast(buf)?;

                let cc = command.cc()?;
                if cc != Self::CC {
                    return Err($crate::TpmError::InvalidCc { offset: 6, value: u64::from(cc.value()) });
                }

                Ok(command)
            }

            /// Mutably borrows a command after checking its envelope and code.
            /// This does not decode parameters or check authorization entries.
            ///
            /// # Errors
            ///
            /// Returns an error for an invalid envelope or a different code.
            pub fn cast_frame_mut(
                buf: &mut [u8],
            ) -> $crate::TpmResult<&mut $crate::frame::TpmCommand> {
                let command = <$crate::frame::TpmCommand>::cast_mut(buf)?;

                let cc = command.cc()?;
                if cc != Self::CC {
                    return Err($crate::TpmError::InvalidCc { offset: 6, value: u64::from(cc.value()) });
                }

                Ok(command)
            }
        }

        impl AsRef<[$crate::basic::TpmHandle]> for $name {
            fn as_ref(&self) -> &[$crate::basic::TpmHandle] {
                &self.handles
            }
        }

        $crate::tpm_struct!(@frame_impls $name, $cc, $count { $(pub $param_field: $param_type),* });
    };

    (
        $(#[$meta:meta])*
        kind: Response,
        name: $name:ident,
        cc: $cc:expr,
        handles: $count:literal,
        parameters: {
            $(pub $param_field:ident: $param_type:ty),*
            $(,)?
        }
    ) => {
        #[doc = concat!("The response body of [`", stringify!($cc), "`].")]
        $(#[$meta])*
        pub struct $name {
            /// The response handle area in specification order.
            pub handles: [$crate::basic::TpmHandle; $count],
            $(
                #[doc = concat!("The `", stringify!($param_field), "` response parameter.")]
                pub $param_field: $param_type,
            )*
        }

        impl $name {
            /// Borrows a response after checking only its envelope. The reply
            /// does not identify the command. Use `TpmResponse::unmarshal` to
            /// decode a successful reply with the expected body type.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when the frame envelope is malformed.
            pub fn cast_frame(buf: &[u8]) -> $crate::TpmResult<&$crate::frame::TpmResponse> {
                <$crate::frame::TpmResponse>::cast(buf)
            }

            /// Mutably borrows a response after checking only its envelope.
            /// This does not check the body against the expected response type.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when the frame envelope is malformed.
            pub fn cast_frame_mut(
                buf: &mut [u8],
            ) -> $crate::TpmResult<&mut $crate::frame::TpmResponse> {
                <$crate::frame::TpmResponse>::cast_mut(buf)
            }
        }

        $crate::tpm_struct!(@frame_impls $name, $cc, $count { $(pub $param_field: $param_type),* });
    };

    (
        $(#[$meta:meta])*
        wire: $wire:ident,
        $vis:vis struct $name:ident {
            $($(#[$field_meta:meta])* pub $field_name:ident: $field_type:ty),*
            $(,)?
        }
    ) => {
        $(#[$meta])*
        $vis struct $name {
            $($(#[$field_meta])* pub $field_name: $field_type,)*
        }

        #[doc = concat!("A validated wire encoding of [`", stringify!($name), "`].")]
        #[repr(transparent)]
        $vis struct $wire([u8]);

        impl $wire {
            /// Casts bytes into a typed wire structure view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when `buf` is not exactly one valid wire
            /// structure.
            pub fn cast(buf: &[u8]) -> $crate::TpmResult<&Self>
            where
                $($field_type: for<'a> $crate::TpmField<'a>,)*
            {
                Self::validate(buf)?;

                // SAFETY: `validate` checked the complete wire structure.
                Ok(unsafe { Self::cast_unchecked(buf) })
            }

            /// Casts the first typed wire structure from `buf` and returns the remainder.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when `buf` does not start with a valid wire
            /// structure.
            pub fn cast_prefix(buf: &[u8]) -> $crate::TpmResult<(&Self, &[u8])>
            where
                $($field_type: for<'a> $crate::TpmField<'a>,)*
            {
                let wire_len = Self::validate_prefix(buf)?;
                let (head, tail) = buf.split_at_checked(wire_len).ok_or($crate::TpmError::UnexpectedEnd {
                    offset: 0,
                    needed: wire_len,
                    available: buf.len(),
                })?;

                // SAFETY: `validate_prefix` checked the complete wire structure.
                Ok((unsafe { Self::cast_unchecked(head) }, tail))
            }

            /// Casts bytes into a typed wire structure view without validation.
            ///
            /// # Safety
            ///
            /// The caller must ensure `buf` is exactly one valid wire structure.
            #[must_use]
            pub unsafe fn cast_unchecked(buf: &[u8]) -> &Self {
                let ptr = core::ptr::from_ref(buf) as *const Self;

                // SAFETY: `$wire` is `repr(transparent)` over `[u8]`, so it has
                // the same layout, metadata, and alignment as the referenced slice.
                unsafe { &*ptr }
            }

            /// Returns the complete wire structure bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Validates an exact typed wire structure view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when `buf` is not exactly one valid wire
            /// structure.
            pub fn validate(buf: &[u8]) -> $crate::TpmResult<()>
            where
                $($field_type: for<'a> $crate::TpmField<'a>,)*
            {
                let wire_len = Self::validate_prefix(buf)?;

                if buf.len() > wire_len {
                    return Err($crate::TpmError::TrailingData { offset: wire_len, actual: buf.len() - wire_len });
                }

                Ok(())
            }

            #[allow(unused_assignments, unused_mut, unused_variables)]
            /// Validates a typed wire structure prefix.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when `buf` does not start with a valid wire
            /// structure.
            pub fn validate_prefix(buf: &[u8]) -> $crate::TpmResult<usize>
            where
                $($field_type: for<'a> $crate::TpmField<'a>,)*
            {
                let mut cursor = buf;
                let mut consumed = 0usize;

                $(
                    let before = cursor.len();
                    let (_, tail) = <$field_type as $crate::TpmField>::cast_prefix_field(cursor)?;
                    let field_len = before.checked_sub(tail.len()).ok_or(
                        $crate::TpmError::IntegerTooLarge { offset: consumed, value: $crate::tpm_value(tail.len()) },
                    )?;
                    consumed = consumed.checked_add(field_len).ok_or(
                        $crate::TpmError::IntegerTooLarge { offset: consumed, value: $crate::tpm_value(before) },
                    )?;
                    cursor = tail;
                )*

                Ok(consumed)
            }

            $crate::tpm_struct!(@wire_field_methods [], $(pub $field_name: $field_type),*);
        }

        impl AsRef<[u8]> for $wire {
            fn as_ref(&self) -> &[u8] {
                self.as_bytes()
            }
        }

        impl<'a> $crate::TpmField<'a> for $name
        where
            $($field_type: for<'b> $crate::TpmField<'b>,)*
        {
            type View = &'a $wire;

            fn cast_prefix_field(buf: &'a [u8]) -> $crate::TpmResult<(Self::View, &'a [u8])> {
                $wire::cast_prefix(buf)
            }
        }

        impl $crate::TpmSized for $name {
            const SIZE: usize = 0 $(+ <$field_type>::SIZE)*;
            fn len(&self) -> usize {
                0 $(+ $crate::TpmSized::len(&self.$field_name))*
            }
        }

        impl $crate::TpmMarshal for $name {
            #[allow(unused_variables)]
            fn marshal(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                $( $crate::TpmMarshal::marshal(&self.$field_name, writer)?; )*
                Ok(())
            }
        }

        impl $crate::TpmUnmarshal for $name
        where
            $($field_type: $crate::TpmUnmarshal,)*
        {
            #[allow(unused_variables)]
            fn unmarshal(buffer: &[u8]) -> $crate::TpmResult<(Self, &[u8])> {
                let start = buffer;
                $(
                    let offset = start.len() - buffer.len();
                    let ($field_name, buffer) = <$field_type as $crate::TpmUnmarshal>::unmarshal(buffer)
                        .map_err(|e| e.rebase(offset))?;
                )*
                Ok((Self { $($field_name,)* }, buffer))
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! tpm2b {
    ($(#[$meta:meta])* $name:ident, $capacity:expr) => {
        $(#[$meta])*
        pub type $name = $crate::basic::TpmBuffer<$capacity>;
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! tpm2b_struct {
    (
        $(#[$meta:meta])*
        wire: $wire_ty:ident,
        $wrapper_ty:ident, $inner_ty:ty) => {
        $(#[$meta])*
        pub struct $wrapper_ty {
            /// The structure behind the size prefix.
            pub inner: $inner_ty,
        }

        #[doc = concat!("A validated wire encoding of [`", stringify!($wrapper_ty), "`].")]
        #[repr(transparent)]
        pub struct $wire_ty([u8]);

        impl $wire_ty {
            /// Casts bytes into a typed TPM2B wire view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when `buf` is not exactly one valid TPM2B
            /// wrapper for the inner type.
            pub fn cast(buf: &[u8]) -> $crate::TpmResult<&Self>
            where
                $inner_ty: for<'a> $crate::TpmField<'a>,
            {
                Self::validate(buf)?;

                // SAFETY: `validate` checked the complete TPM2B wrapper.
                Ok(unsafe { Self::cast_unchecked(buf) })
            }

            /// Casts the first TPM2B wire view from `buf` and returns the remainder.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when `buf` does not start with a valid TPM2B
            /// wrapper for the inner type.
            pub fn cast_prefix(buf: &[u8]) -> $crate::TpmResult<(&Self, &[u8])>
            where
                $inner_ty: for<'a> $crate::TpmField<'a>,
            {
                let wire_len = Self::validate_prefix(buf)?;
                let (head, tail) = buf.split_at(wire_len);

                // SAFETY: `validate_prefix` checked the complete TPM2B wrapper.
                Ok((unsafe { Self::cast_unchecked(head) }, tail))
            }

            /// Casts bytes into a typed TPM2B wire view without validation.
            ///
            /// # Safety
            ///
            /// The caller must ensure `buf` is exactly one valid TPM2B wrapper for
            /// the inner type.
            #[must_use]
            pub unsafe fn cast_unchecked(buf: &[u8]) -> &Self {
                let ptr = core::ptr::from_ref(buf) as *const Self;

                // SAFETY: `$wire_ty` is `repr(transparent)` over `[u8]`, so it has
                // the same layout, metadata, and alignment as the referenced slice.
                unsafe { &*ptr }
            }

            /// Returns the complete TPM2B wrapper bytes.
            #[must_use]
            pub const fn as_bytes(&self) -> &[u8] {
                &self.0
            }

            /// Returns the borrowed inner structure view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when the TPM2B payload is not exactly one
            /// valid inner structure.
            pub fn inner(&self) -> $crate::TpmResult<<$inner_ty as $crate::TpmField<'_>>::View>
            where
                $inner_ty: for<'a> $crate::TpmField<'a>,
            {
                let inner_bytes = &self.0[<$crate::basic::TpmUint16 as $crate::TpmSized>::SIZE..];
                let (inner, tail) = <$inner_ty as $crate::TpmField>::cast_prefix_field(inner_bytes)?;

                if !tail.is_empty() {
                    return Err($crate::TpmError::TrailingData { offset: $crate::tpm_offset(&self.0, tail), actual: tail.len() });
                }

                Ok(inner)
            }

            /// Validates an exact typed TPM2B wire view.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when `buf` is not exactly one valid TPM2B
            /// wrapper for the inner type.
            pub fn validate(buf: &[u8]) -> $crate::TpmResult<()>
            where
                $inner_ty: for<'a> $crate::TpmField<'a>,
            {
                let wire_len = Self::validate_prefix(buf)?;

                if buf.len() > wire_len {
                    return Err($crate::TpmError::TrailingData { offset: wire_len, actual: buf.len() - wire_len });
                }

                Ok(())
            }

            /// Validates a typed TPM2B wire view prefix.
            ///
            /// # Errors
            ///
            /// Returns `Err(TpmError)` when `buf` does not start with a valid TPM2B
            /// wrapper for the inner type.
            pub fn validate_prefix(buf: &[u8]) -> $crate::TpmResult<usize>
            where
                $inner_ty: for<'a> $crate::TpmField<'a> + $crate::TpmSized,
            {
                let (size_field, payload) = <$crate::basic::TpmUint16 as $crate::TpmCast>::cast_prefix(buf)?;
                let payload_len = size_field.value() as usize;

                if payload_len > <$inner_ty as $crate::TpmSized>::SIZE {
                    return Err($crate::TpmError::TooManyBytes {
                        offset: $crate::tpm_offset(buf, payload),
                        limit: <$inner_ty as $crate::TpmSized>::SIZE,
                        actual: payload_len,
                    });
                }

                let inner_bytes = payload.get(..payload_len).ok_or_else(|| $crate::TpmError::UnexpectedEnd {
                    offset: $crate::tpm_offset(buf, payload),
                    needed: payload_len,
                    available: payload.len(),
                })?;
                let (_, tail) = <$inner_ty as $crate::TpmField>::cast_prefix_field(inner_bytes)?;

                if !tail.is_empty() {
                    return Err($crate::TpmError::TrailingData { offset: $crate::tpm_offset(buf, tail), actual: tail.len() });
                }

                Ok(<$crate::basic::TpmUint16 as $crate::TpmSized>::SIZE + payload_len)
            }
        }

        impl AsRef<[u8]> for $wire_ty {
            fn as_ref(&self) -> &[u8] {
                self.as_bytes()
            }
        }

        impl<'a> $crate::TpmField<'a> for $wrapper_ty
        where
            $inner_ty: for<'b> $crate::TpmField<'b>,
        {
            type View = &'a $wire_ty;

            fn cast_prefix_field(buf: &'a [u8]) -> $crate::TpmResult<(Self::View, &'a [u8])> {
                $wire_ty::cast_prefix(buf)
            }
        }

        impl $crate::TpmSized for $wrapper_ty {
            const SIZE: usize = $crate::basic::TpmUint16::SIZE + <$inner_ty>::SIZE;
            fn len(&self) -> usize {
                $crate::basic::TpmUint16::SIZE + $crate::TpmSized::len(&self.inner)
            }
        }

        impl $crate::TpmMarshal for $wrapper_ty
        where
            $inner_ty: $crate::TpmSized,
        {
            fn marshal(&self, writer: &mut $crate::TpmWriter) -> $crate::TpmResult<()> {
                let inner_len = $crate::TpmSized::len(&self.inner);
                let len_field = <$crate::basic::TpmUint16>::try_from(inner_len)
                    .map_err(|_| $crate::TpmError::IntegerTooLarge { offset: writer.len(), value: $crate::tpm_value(inner_len) })?;
                len_field.marshal(writer)?;
                $crate::TpmMarshal::marshal(&self.inner, writer)
            }
        }

        impl $crate::TpmUnmarshal for $wrapper_ty
        where
            $inner_ty: $crate::TpmUnmarshal,
        {
            fn unmarshal(buffer: &[u8]) -> $crate::TpmResult<(Self, &[u8])> {
                let (size, buffer) =
                    <$crate::basic::TpmUint16 as $crate::TpmUnmarshal>::unmarshal(buffer)?;
                let size = usize::from(size.value());
                if size > <$inner_ty as $crate::TpmSized>::SIZE {
                    return Err($crate::TpmError::TooManyBytes {
                        offset: <$crate::basic::TpmUint16 as $crate::TpmSized>::SIZE,
                        limit: <$inner_ty as $crate::TpmSized>::SIZE,
                        actual: size,
                    });
                }

                let (inner_buffer, remainder) = buffer.split_at_checked(size).ok_or($crate::TpmError::UnexpectedEnd {
                    offset: <$crate::basic::TpmUint16 as $crate::TpmSized>::SIZE,
                    needed: size,
                    available: buffer.len(),
                })?;
                let (inner, tail) = <$inner_ty as $crate::TpmUnmarshal>::unmarshal(inner_buffer)
                    .map_err(|e| e.rebase(<$crate::basic::TpmUint16 as $crate::TpmSized>::SIZE))?;
                if !tail.is_empty() {
                    return Err($crate::TpmError::TrailingData {
                        offset: <$crate::basic::TpmUint16 as $crate::TpmSized>::SIZE
                            + size.saturating_sub(tail.len()),
                        actual: tail.len(),
                    });
                }

                Ok((Self { inner }, remainder))
            }
        }

        impl From<$inner_ty> for $wrapper_ty {
            fn from(inner: $inner_ty) -> Self {
                Self { inner }
            }
        }

        impl core::ops::Deref for $wrapper_ty {
            type Target = $inner_ty;
            fn deref(&self) -> &Self::Target {
                &self.inner
            }
        }

        impl core::ops::DerefMut for $wrapper_ty {
            fn deref_mut(&mut self) -> &mut Self::Target {
                &mut self.inner
            }
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! tpml {
    ($(#[$meta:meta])* $name:ident, $inner_ty:ty, $capacity:expr) => {
        $(#[$meta])*
        pub type $name = $crate::basic::TpmList<$inner_ty, $capacity>;
    };
}
