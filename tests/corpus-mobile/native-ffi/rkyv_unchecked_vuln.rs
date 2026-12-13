// Intentionally vulnerable fixture for mobile-guard evaluation only.
pub unsafe fn decode_unchecked(input: &[u8]) -> Packet {
    rkyv::api::high::from_bytes_unchecked::<Packet>(input)
}
