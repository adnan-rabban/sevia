// Intentionally vulnerable fixture for mobile-guard evaluation only.
pub fn decode_packet(input: &[u8]) -> Result<Packet, bincode::Error> {
    bincode::deserialize::<Packet>(input)
}
