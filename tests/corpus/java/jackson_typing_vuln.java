// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
public class JacksonTypingVuln {
    public ObjectMapper insecureMapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.enableDefaultTyping();
        return mapper;
    }
}
