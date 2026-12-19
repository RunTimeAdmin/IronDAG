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
