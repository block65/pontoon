//! Frames: a big-endian `u32` length, then that many bytes of one message.

use std::io::{self, Read, Write};

use prost::Message;

/// The largest frame either side sends or accepts.
pub const FRAME_MAX: usize = 1024 * 1024;

/// A frame that cannot be read or written.
#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    /// The connection failed, or ended inside a frame.
    #[error("connection failed: {0}")]
    Io(#[from] io::Error),
    /// A frame longer than [`FRAME_MAX`].
    #[error("a frame of {0} bytes exceeds the limit of {FRAME_MAX}")]
    TooLong(usize),
    /// Bytes that are not the expected message.
    #[error("not a message of this protocol: {0}")]
    Decode(#[from] prost::DecodeError),
}

/// `message` as one frame.
///
/// # Errors
/// The message is longer than [`FRAME_MAX`].
pub fn encode(message: &impl Message) -> Result<Vec<u8>, FrameError> {
    let length = message.encoded_len();
    let prefix = u32::try_from(length)
        .ok()
        .filter(|_| length <= FRAME_MAX)
        .ok_or(FrameError::TooLong(length))?;
    let mut frame = Vec::with_capacity(4 + length);
    frame.extend_from_slice(&prefix.to_be_bytes());
    message.encode_raw(&mut frame);
    Ok(frame)
}

/// The length a frame's four-byte prefix announces.
///
/// # Errors
/// It is longer than [`FRAME_MAX`].
pub fn decode(prefix: [u8; 4]) -> Result<usize, FrameError> {
    let length = u32::from_be_bytes(prefix) as usize;
    if length > FRAME_MAX {
        return Err(FrameError::TooLong(length));
    }
    Ok(length)
}

/// Write `message` to `stream` as one frame.
///
/// # Errors
/// The message is too long, or the stream fails.
pub fn write_frame(stream: &mut impl Write, message: &impl Message) -> Result<(), FrameError> {
    stream.write_all(&encode(message)?)?;
    stream.flush()?;
    Ok(())
}

/// Read one frame from `stream`; `None` when it ended before one began.
///
/// # Errors
/// The stream fails or ends inside a frame, the frame is too long, or it is not an `M`.
pub fn read_frame<M: Message + Default>(stream: &mut impl Read) -> Result<Option<M>, FrameError> {
    let mut prefix = [0_u8; 4];
    let mut filled = 0;
    while filled < prefix.len() {
        match stream.read(&mut prefix[filled..]) {
            Ok(0) if filled == 0 => return Ok(None),
            Ok(0) => return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into()),
            Ok(read) => filled += read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
    let mut payload = vec![0_u8; decode(prefix)?];
    stream.read_exact(&mut payload)?;
    Ok(Some(M::decode(payload.as_slice())?))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{BodyChunk, ServerMessage, response};

    #[test]
    fn a_frame_round_trips_and_a_stream_ends_cleanly_between_frames() -> Result<(), FrameError> {
        let message = ServerMessage::response(
            7,
            response::Answer::Body(BodyChunk {
                data: vec![0, 255, 13, 10],
                last: true,
            }),
        );
        let mut wire = Vec::new();
        write_frame(&mut wire, &message)?;
        write_frame(&mut wire, &message)?;
        let mut stream = wire.as_slice();
        assert_eq!(
            read_frame::<ServerMessage>(&mut stream)?,
            Some(message.clone())
        );
        assert_eq!(read_frame::<ServerMessage>(&mut stream)?, Some(message));
        assert_eq!(read_frame::<ServerMessage>(&mut stream)?, None);
        Ok(())
    }

    #[test]
    fn a_frame_cut_short_or_too_long_is_refused() {
        let message = ServerMessage::response(
            1,
            response::Answer::Body(BodyChunk {
                data: vec![1; 64],
                last: false,
            }),
        );
        let wire = encode(&message).expect("a small frame");
        let mut cut = &wire[..wire.len() - 1];
        assert!(matches!(
            read_frame::<ServerMessage>(&mut cut),
            Err(FrameError::Io(_))
        ));
        let long = u32::try_from(FRAME_MAX + 1).expect("fits").to_be_bytes();
        assert!(matches!(decode(long), Err(FrameError::TooLong(_))));
        let oversized = BodyChunk {
            data: vec![0; FRAME_MAX],
            last: true,
        };
        assert!(matches!(encode(&oversized), Err(FrameError::TooLong(_))));
    }
}
