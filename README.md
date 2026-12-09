# Edge API Policy Engine

A request-filtering policy engine of the kind that runs at an API gateway's
edge, written in Java. Each request passes through four ordered checks, and
the first failing check decides the response:

| Stage | Check | Deny status |
|---|---|---|
| 1 | Per-client-IP **token-bucket rate limit** | `429 RATE_LIMIT` |
| 2a | **Authentication** (bearer token lookup) | `401 UNAUTHENTICATED` |
| 2b | **Route allowlist + object-level authorization** (BOLA: a user may only touch `/users/<self>/…` and `/orders/<self>/…`; admins may touch any) | `403 UNKNOWN_ROUTE` / `403 BOLA_FORBIDDEN` |
| 3 | **Positive-allowlist body schema** | `400 SCHEMA_INVALID` |
| – | All checks pass | `200 OK` |

Requests come from replayable trace files, so every decision is deterministic
and testable.

Written for CSC 138 (Computer Networks) at Sacramento State, Fall 2026.
Case study: <https://gtsetsegmaa.github.io/projects/edge-policy-engine.html>

## What I built vs. what was provided

| Code | Author |
|---|---|
| `EdgePolicy.java`: `allowRateLimit`, `checkAuthAndBola`, `validateSchema`, `evaluate` (labeled `IMPLEMENTED (my code)`) | **Me** |
| `EdgePolicy.java`: fields, `TokenInfo`/`TokenBucket` holders, `configureBucket`, `registerToken`; `Main.java` (trace parser and reporter); the five course traces | Instructor |
| `traces/edge-cases.trace`, `traces/clock-skew.trace`, `expected/*.out`, golden-diff `make test`, this README | Me (added when publishing) |

The instructor has given students explicit permission to publish course
scaffolding.

## Design notes

- **Rate limit first.** The bucket is checked before authentication, so a
  client spraying bad tokens or BOLA probes still spends its own budget; see
  `traces/mixed.trace`, where an attacker's third request is cut off with 429
  before it reaches the auth check. The cost is that clients behind one NAT
  address share a bucket.
- **Lazy refill.** Buckets store `(tokens, lastMs)` and refill on access:
  `tokens = min(capacity, tokens + elapsedSec × rate)`. No background timer,
  O(1) per request. New IPs start with a full bucket.
- **Fail closed.** Anything not explicitly allowed is denied: unknown routes
  are 403 even for an admin token; methods other than GET/POST are 400; a GET
  must have no body.
- **Positive allowlist, not a blocklist.** An order body must be exactly the
  keys `item` and `amount`, once each, any order; `item` is 1–32 of
  `[A-Za-z0-9_-]`, `amount` an integer in 1–10000. Inputs such as
  `item=book'OR1=1`, `item=bad<script>`, or an extra `role=admin` key fail
  because they do not match, not because the engine recognises the attack.
  Splitting with `split(";", -1)` keeps trailing empty fields, so `item=a;amount=1;`
  is rejected instead of silently accepted.

## Build and run

Requirements: JDK 17+ and GNU Make.

```sh
make                                   # compile to build/
java -cp build Main traces/mixed.trace # run one trace
make test                              # all 7 traces vs. expected/*.out
make show                              # print every trace's decisions
```

Trace format:

```text
BUCKET <capacity> <refill_per_sec>          # applies to the whole trace
TOKEN  <token> <user_id> <role>
REQ    <time_ms> <ip> <token|-> <METHOD> <path> [body]
```

## Example

`traces/mixed.trace`: an attacker at 10.0.0.9 with a 2-token bucket, then a
legitimate user.

```text
$ java -cp build Main traces/mixed.trace
DENY req=0 ip=10.0.0.9 method=GET path=/users/bob/profile status=403 reason=BOLA_FORBIDDEN
DENY req=1 ip=10.0.0.9 method=POST path=/orders/alice status=400 reason=SCHEMA_INVALID
DENY req=2 ip=10.0.0.9 method=GET path=/users/alice/profile status=429 reason=RATE_LIMIT
ALLOW req=3 ip=10.0.0.2 user=bob method=POST path=/orders/bob status=200
STATS total=4 allowed=1 denied=3 rate_limited=1 auth_denied=1 schema_denied=1
```

## Verification

```text
$ make test
PASS  clean
PASS  ratelimit
PASS  bola
PASS  schema
PASS  mixed
PASS  edge-cases
PASS  clock-skew
```

The first five traces were provided with the assignment; the expected output
was checked by hand against each trace's comments. `edge-cases` (18 requests)
and `clock-skew` (5 requests) are mine. As a check that the suite has teeth,
replacing the ownership condition with `if (true)` makes `bola` and `mixed`
fail.

## Known gaps (found while writing the edge-case traces)

These are pinned in the traces so any change in behavior is visible:

1. **Dot-segments are not normalized.** `GET /users/alice/../bob/profile` with
   alice's token is allowed, because the owner check reads the literal second
   segment (`alice`). A backend that normalizes the path would serve bob's
   profile. Fix: reject any `.`/`..`/empty segment (or percent-encoded form)
   before the ownership check.
2. **`amount` parsing is lenient.** `amount=+5` and `amount=0005` are
   accepted. Harmless for the range check, but a strict schema should require
   `[1-9][0-9]{0,4}`.
3. **`lastMs` can move backwards.** The refill clamps negative elapsed time to
   zero, but still stores the earlier timestamp. After the clock steps back
   from 5000 ms to 4000 ms, a request at 5000 ms is credited the same
   4000–5000 ms interval a second time and allowed. Fix:
   `lastMs = Math.max(lastMs, nowMs)`, or use a monotonic clock.
4. **Unbounded bucket map.** One `TokenBucket` per IP is kept forever, so
   traffic from many spoofed or rotating IPs grows memory without limit. A real
   deployment needs idle-bucket eviction (an LRU or periodic sweep of full
   buckets).

## License

Course work shared for portfolio purposes. Instructor-provided files remain
the instructor's work.
