// Intentionally vulnerable evaluation fixture (MIT). Do not deploy.
public class SpelEvalVuln {
    public Object evaluateUserFilter(String userExpression) {
        return new SpelExpressionParser().parseExpression(userExpression).getValue();
    }
}
