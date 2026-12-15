using System.Security.Cryptography;

public static class InsecureVault {
    public static byte[] Save(byte[] secret, byte[] entropy) =>
        ProtectedData.Protect(secret, entropy, DataProtectionScope.LocalMachine);
}
