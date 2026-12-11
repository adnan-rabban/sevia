// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
public class JpaSortVuln {
    public Sort buildUnsafeOrder(String sortParam) {
        return JpaSort.unsafe(Sort.Direction.ASC, sortParam);
    }
}
