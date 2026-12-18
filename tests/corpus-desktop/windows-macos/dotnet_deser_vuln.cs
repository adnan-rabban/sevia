using System.IO;
using System.Runtime.Serialization.Formatters.Binary;

public static class UnsafeProjectLoader {
    public static object LoadProject(Stream untrustedFile) {
        var formatter = new BinaryFormatter();
        return formatter.Deserialize(untrustedFile);
    }
}
