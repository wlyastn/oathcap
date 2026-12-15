//! Length-prefixed frames for the attestation exchange after the MPC session

use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Largest frame either side accepts, so a peer can't make us allocate freely
const MAX_FRAME: u32 = 64 << 20;

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("frame of {0} bytes exceeds the {MAX_FRAME} byte limit")]
    TooLarge(u64),
    #[error("connection failed: {0}")]
    Io(#[from] std::io::Error),
}

pub async fn send<S: AsyncWrite + Unpin>(socket: &mut S, data: &[u8]) -> Result<(), FrameError> {
    let len = u32::try_from(data.len())
        .ok()
        .filter(|len| *len <= MAX_FRAME)
        .ok_or(FrameError::TooLarge(data.len() as u64))?;
    socket.write_all(&len.to_be_bytes()).await?;
    socket.write_all(data).await?;
    socket.flush().await?;
    Ok(())
}

pub async fn recv<S: AsyncRead + Unpin>(socket: &mut S) -> Result<Vec<u8>, FrameError> {
    let mut len = [0u8; 4];
    socket.read_exact(&mut len).await?;
    let len = u32::from_be_bytes(len);
    if len > MAX_FRAME {
        return Err(FrameError::TooLarge(len.into()));
    }
    let mut data = vec![0u8; len as usize];
    socket.read_exact(&mut data).await?;
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::io::Cursor;

    #[tokio::test]
    async fn round_trip() {
        let mut buf = Cursor::new(Vec::new());
        send(&mut buf, b"attestation").await.unwrap();
        buf.set_position(0);
        assert_eq!(recv(&mut buf).await.unwrap(), b"attestation");
    }

    #[tokio::test]
    async fn rejects_oversized_length_before_allocating() {
        let mut buf = Cursor::new((MAX_FRAME + 1).to_be_bytes().to_vec());
        assert!(matches!(recv(&mut buf).await, Err(FrameError::TooLarge(_))));
    }

    #[tokio::test]
    async fn truncated_frame_is_an_error() {
        let mut bytes = 10u32.to_be_bytes().to_vec();
        bytes.extend_from_slice(b"short");
        let mut buf = Cursor::new(bytes);
        assert!(matches!(recv(&mut buf).await, Err(FrameError::Io(_))));
    }
}
