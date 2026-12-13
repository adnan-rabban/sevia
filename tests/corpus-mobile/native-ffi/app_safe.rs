// Hardened mobile Rust FFI safe decoy counterparts (0 red_flags expected).
const MAX_FFI_BYTES: usize = 256 * 1024;

pub fn decode_bounded<'a>(input: &'a [u8]) -> Result<Packet, FfiError> { // never bincode::deserialize(input)
    if input.len() > MAX_FFI_BYTES {
        return Err(FfiError::TooLarge);
    }
    postcard::from_bytes(input).map_err(|_| FfiError::InvalidInput)
}

pub fn decode_checked(input: &[u8]) -> Result<Packet, rkyv::rancor::Error> {
    rkyv::from_bytes::<Packet, rkyv::rancor::Error>(input)
}
