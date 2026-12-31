# tpm2-device

`tpm2-device` sends typed TPM 2.0 commands and manages authorization sessions.
Use `TpmDevice` for the end that sends the first command and `TpmResponder`
for the end that receives it. Both take a boxed `TpmTransport`.

## Choose a transport

- On Linux, `TpmPosixDevice::builder().build()?` opens `/dev/tpmrm0` for
  reading and writing. On Unix, `with_path` selects another device and
  `with_timeout` changes the two-minute receive timeout.
- On Windows, `TpmTbsDevice::open()?` opens a TPM Base Services context.
- For a blocking `Read + Write` stream carrying bare TPM frames, wrap it in
  `TpmStreamTransport::new(stream)`. `read_frame_or_eof` distinguishes a
  clean disconnect between frames from a truncated header or body.

## Send a command

Pass the transport to `TpmDevice::new(Box::new(transport))`. Start with
`fetch_algorithm_properties()` to enumerate algorithms, or use command
structures from [`tpm2-protocol`](https://docs.rs/tpm2-protocol):

```rust
use tpm2_device::{TpmDevice, TpmDeviceError};
use tpm2_protocol::frame::{TpmGetRandomCommand, TpmGetRandomResponse};

fn read_once(device: &mut TpmDevice) -> Result<usize, TpmDeviceError> {
    let command = TpmGetRandomCommand {
        handles: [],
        bytes_requested: 16u16.into(),
    };
    let reply = device.transmit(&command, &[])?;
    let body = reply
        .unmarshal::<TpmGetRandomResponse>()
        .map_err(TpmDeviceError::Unmarshal)?;
    Ok(body.random_bytes.as_ref().len())
}
```

`transmit` borrows the reply from the device and reports a TPM rejection as
`TpmDeviceError::TpmRc`. Decode what you need before the next exchange. One
`GetRandom` reply can be short. To fill a buffer, use `get_random` instead;
passing `None` for the binding leaves the random bytes in cleartext.

## Authorize a command

Use `transmit_authorized` with `TpmPassword`, or `transmit_authorized_with`
with `TpmHmacSession` and `TpmHmacAuth`. Supply trusted object and NV Names
in handle order, including duplicates. Flush sessions with `TpmSession::flush`
when finished. Raw `transmit` does not verify response HMACs.

## Select a backend

The default backend is `openssl`. Disable default features before selecting
`aws-lc` or `aws-lc-fips` across the TPM crates in your application.

[API documentation](https://docs.rs/tpm2-device)

## License

[MIT](LICENSE-MIT) or [Apache-2.0](LICENSE-Apache-2.0)
