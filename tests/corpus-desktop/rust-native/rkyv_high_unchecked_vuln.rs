pub struct Frame {
    pub seq: u64,
}

pub fn decode_untrusted(buf: &[u8]) -> Frame {
    unsafe { rkyv::api::high::from_bytes_unchecked::<Frame, rkyv::rancor::Error>(buf).unwrap() }
}
