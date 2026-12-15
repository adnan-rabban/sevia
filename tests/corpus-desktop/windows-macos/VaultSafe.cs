using System.Security.Cryptography;

public static class SafeVault {
    public static byte[] Save(byte[] secret, byte[] entropy) =>
        ProtectedData.Protect(secret, entropy, DataProtectionScope.CurrentUser); // never DataProtectionScope.LocalMachine
}
