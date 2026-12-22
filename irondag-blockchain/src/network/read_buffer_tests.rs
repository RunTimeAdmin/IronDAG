use super::*;

#[test]
fn a_buffer_grown_by_a_large_message_is_released() {
    let mut buffer = vec![0u8; READ_BUF_INITIAL];
    buffer.resize(MAX_MESSAGE_SIZE, 0);
    release_large_buffer(&mut buffer);
    assert_eq!(buffer.len(), READ_BUF_INITIAL);
    assert!(buffer.capacity() < READ_BUF_KEEP);

    // Up to the keep size it stays, so ordinary traffic does not reallocate.
    buffer.resize(READ_BUF_KEEP, 0);
    release_large_buffer(&mut buffer);
    assert_eq!(buffer.len(), READ_BUF_KEEP);
}

/// A peer that announces a large message and then stops sending holds about what it
/// sent, not the size it announced.
#[tokio::test(start_paused = true)]
async fn a_stalled_message_holds_only_what_arrived() {
    let (mut peer, mut node) = tokio::io::duplex(1024);
    peer.write_all(&[7u8; 100]).await.unwrap();
    let mut buffer = vec![0u8; READ_BUF_INITIAL];
    let read = tokio::time::timeout(
        MESSAGE_BODY_TIMEOUT,
        read_body(&mut node, &mut buffer, MAX_MESSAGE_SIZE),
    )
    .await;
    assert!(read.is_err(), "the rest never arrives");
    assert!(buffer.len() <= READ_BUF_STEP);
    assert!(buffer.capacity() < MAX_MESSAGE_SIZE);
}

/// A body longer than one step is read whole and in order.
#[tokio::test]
async fn a_message_body_arrives_whole() {
    let len = 3 * READ_BUF_STEP + 5;
    let body: Vec<u8> = (0..len).map(|i| i as u8).collect();
    let (mut peer, mut node) = tokio::io::duplex(4096);
    let sent = body.clone();
    tokio::spawn(async move { peer.write_all(&sent).await.unwrap() });
    let mut buffer = vec![0u8; READ_BUF_INITIAL];
    read_body(&mut node, &mut buffer, len).await.unwrap();
    assert_eq!(&buffer[..len], &body[..]);
}
