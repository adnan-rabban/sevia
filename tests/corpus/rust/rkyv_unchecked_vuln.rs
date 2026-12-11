// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
pub fn decode_untrusted_event(payload: &[u8]) -> OrderEvent {
    unsafe { rkyv::from_bytes_unchecked::<OrderEvent>(payload) }
}
