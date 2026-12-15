pub fn decode_ipc_packet(bytes: &[u8]) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    // Unbounded bincode deserialization on untrusted desktop IPC bytes
    let items: Vec<String> = bincode::deserialize(bytes)?;
    Ok(items)
}
