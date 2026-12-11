// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
import java.io.InputStream;
import java.io.ObjectInputStream;

public class ObjectStreamVuln {
    public Object deserializePayload(InputStream body) throws Exception {
        return new ObjectInputStream(body).readObject();
    }
}
