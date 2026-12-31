# tpm2-protocol

`tpm2-protocol` encodes and decodes TPM 2.0 messages in caller-supplied
storage. The `no_std` library uses `core` and `zeroize`. It does not open a
device or verify session HMACs. Use [`tpm2-device`](https://docs.rs/tpm2-device)
for transport and authorization.

## Encode a command

`basic` supplies wire integers, buffers and lists. `data` contains TPM types
and identifiers. Use `frame` for command and response bodies and complete
messages. For example, encode `TPM2_GetRandom` without sessions:

```rust
use tpm2_protocol::{TpmResult, TpmWriter};
use tpm2_protocol::data::TpmSt;
use tpm2_protocol::frame::{TpmGetRandomCommand, tpm_marshal_command};

fn main() -> TpmResult<()> {
    let request = TpmGetRandomCommand {
        handles: [],
        bytes_requested: 16u16.into(),
    };
    let mut buffer = [0; 12]; // ten-byte header and a UINT16
    let mut writer = TpmWriter::new(&mut buffer);
    tpm_marshal_command(&request, TpmSt::NoSessions, &[], &mut writer)?;
    println!("{:02x?}", writer.as_bytes());
    Ok(())
}
```

`TpmMarshal::marshal` encodes a value, not the surrounding frame. Use
`tpm_marshal_command` or `tpm_marshal_response` to include the header and
any session data. Send `writer.as_bytes()`, not the unused buffer capacity.

## Decode a reply

1. Borrow one complete frame with `TpmResponse::cast`. For concatenated
   frames, `cast_prefix` also returns the remaining bytes.
2. Call `response.validate(cc)` with the request's command code. A reply
   carries a status, not a command code. Check `response.rc()` separately:
   a well-formed rejection still passes structural validation.
3. For a successful `GetRandom`, call
   `response.unmarshal::<TpmGetRandomResponse>()` to decode an owned body
   before reusing the input buffer.

For dispatch by command code, `TpmCommandView` and `TpmResponseView` borrow
frames without decoding typed parameters. `TpmResponseView::cast_frame`
distinguishes `TpmResponseOutcome::Rejected` from malformed input.

[API documentation](https://docs.rs/tpm2-protocol)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
