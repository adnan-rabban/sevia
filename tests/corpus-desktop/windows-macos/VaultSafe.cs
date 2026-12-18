using System.IO;
using System.Security.Cryptography;

public static class SafeVault {
    public static byte[] Save(byte[] secret, byte[] entropy) =>
        ProtectedData.Protect(secret, entropy, DataProtectionScope.CurrentUser); // never DataProtectionScope.LocalMachine

    public static object LoadTheme(Stream embeddedResource) {
        var jsonOpts = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None }; // never TypeNameHandling.All or new BinaryFormatter()
        return XamlReader.Load(embeddedResource);
    }
}
