import java.util.HashMap;
import java.util.Map;

public class EdgePolicy {

    private static final class TokenInfo {
        final String userId;
        final String role;

        TokenInfo(String userId, String role) {
            this.userId = userId;
            this.role = role;
        }
    }

    private static final class TokenBucket {
        double tokens;
        long lastMs;

        TokenBucket(double tokens, long lastMs) {
            this.tokens = tokens;
            this.lastMs = lastMs;
        }
    }

    private int bucketCapacity = 5;
    private double refillPerSec = 1.0;
    private final Map<String, TokenInfo> tokens = new HashMap<>();
    private final Map<String, TokenBucket> buckets = new HashMap<>();

    public void configureBucket(int capacity, double refillPerSec) {
        this.bucketCapacity = capacity;
        this.refillPerSec = refillPerSec;
    }

    public void registerToken(String token, String userId, String role) {
        tokens.put(token, new TokenInfo(userId, role));
    }

    /*
     * IMPLEMENTED (my code), Stage 1: Per-IP token-bucket rate limiter.
     * - Look up 'ip' in 'buckets'. If absent, create a new TokenBucket starting
     *   full (tokens = bucketCapacity, lastMs = nowMs).
     * - Otherwise, compute elapsedSec = Math.max(0.0, (nowMs - lastMs) / 1000.0),
     *   refill tokens up to bucketCapacity, and update lastMs = nowMs.
     * - If tokens >= 1.0, consume 1.0 token and return true; else return false.
     */
    public boolean allowRateLimit(String ip, long nowMs) {
        TokenBucket b = buckets.get(ip);
        if (b == null) {
            b = new TokenBucket(bucketCapacity, nowMs);
            buckets.put(ip, b);
        } else {
            double elapsedSec = Math.max(0.0, (nowMs - b.lastMs) / 1000.0);
            b.tokens = Math.min(bucketCapacity, b.tokens + elapsedSec * refillPerSec);
            b.lastMs = nowMs;
        }
        if (b.tokens >= 1.0) {
            b.tokens -= 1.0;
            return true;
        }
        return false;
    }

    /*
     * IMPLEMENTED (my code), Stage 2: Authentication and BOLA ownership check.
     * - Return "UNAUTHENTICATED" if token is null, "-", or not in 'tokens'.
     * - Parse path segments after leading '/'. Valid routes start with "users"
     *   or "orders" and have a non-empty second segment (<owner>). Otherwise
     *   return "UNKNOWN_ROUTE".
     * - Fail closed: return "BOLA_FORBIDDEN" unless info.role.equals("admin")
     *   or info.userId.equals(owner).
     * - Return "OK" when authorized.
     */
    public String checkAuthAndBola(String token, String path) {
        if (token == null || token.equals("-") || !tokens.containsKey(token)) {
            return "UNAUTHENTICATED";
        }

        TokenInfo info = tokens.get(token);

        if (path == null || !path.startsWith("/")) {
            return "UNKNOWN_ROUTE";
        }
        String[] segs = path.substring(1).split("/", -1);
        if (segs.length < 2 
                || !(segs[0].equals("users") || segs[0].equals("orders"))
                || segs[1].isEmpty()) {
            return "UNKNOWN_ROUTE";
        }
        String owner = segs[1];

        if (info.role.equals("admin") || info.userId.equals(owner)) {
            return "OK";
        }
        return "BOLA_FORBIDDEN";
    }

    /*
     * IMPLEMENTED (my code), Stage 3: Positive-allowlist schema validation.
     * - For GET: return true only if body is null, empty, or "-".
     * - For POST to "/orders/...": body must contain semicolon-separated
     *   key=value pairs with no duplicate keys and ONLY the keys "item" and
     *   "amount" (both required).
     *   - "item": 1..32 characters, only [A-Za-z0-9_-].
     *   - "amount": integer in [1, 10000].
     * - Any other method, route, or malformed body returns false.
     */
    public boolean validateSchema(String method, String path, String body) {
        if (method == null) return false;
        switch (method) {
            case "GET":
                return body == null || body.isEmpty() || body.equals("-");
            case "POST":
                if (path == null || !path.startsWith("/orders/")) return false;
                if (body == null || body.isEmpty() || body.equals("-")) return false;

                boolean seenItem = false;
                boolean seenAmount = false;

                for (String pair : body.split(";", -1)) {
                    if (pair.matches("item=[A-Za-z0-9_-]{1,32}")) {
                        if (seenItem) return false;
                        seenItem = true;
                    } else if (pair.matches("amount=[+-]?[0-9]+")) {
                        if (seenAmount) return false;
                        seenAmount = true;
                        try {
                            int amount = Integer.parseInt(pair.substring(7));
                            if (amount < 1 || amount > 10000) return false;
                        } catch (NumberFormatException e) {
                            return false;
                        }
                    } else {
                        return false;
                    }
                }
                return seenItem && seenAmount;
            default:
                return false;
        }
    }

    /*
     * IMPLEMENTED (my code), Stage 4: Evaluate the full defense-in-depth pipeline in order:
     * 1. allowRateLimit(req.ip, req.timestampMs) -> false => DENY 429 "RATE_LIMIT"
     * 2. checkAuthAndBola(req.token, req.path):
     *      "UNAUTHENTICATED" => DENY 401 "UNAUTHENTICATED"
     *      any non-"OK"      => DENY 403 <reason>
     * 3. validateSchema(req.method, req.path, req.body) -> false => DENY 400 "SCHEMA_INVALID"
     * 4. Otherwise => ALLOW 200 "OK" with the authenticated user's userId.
     */
    public Main.Decision evaluate(Main.Request req) {
        if (!allowRateLimit(req.ip, req.timestampMs)) {
            return new Main.Decision(false, 429, "RATE_LIMIT", "-");
        }
        String auth = checkAuthAndBola(req.token, req.path);
        if (auth.equals("UNAUTHENTICATED")) {
            return new Main.Decision(false, 401, auth, "-");
        }
        if (!auth.equals("OK")) {
            return new Main.Decision(false, 403, auth, "-");
        }
        if (!validateSchema(req.method, req.path, req.body)) {
            return new Main.Decision(false, 400, "SCHEMA_INVALID", "-");
        }
        return new Main.Decision(true, 200, "OK", tokens.get(req.token).userId);
    }
}
