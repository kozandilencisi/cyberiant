# Business Logic & Race Conditions

Business-logic flaws and race conditions are the two classes that automated scanners almost never
find, because there is no malformed input to detect — the request is perfectly well-formed, the
parameter values are valid, and the server does exactly what it was told. The defect is in the
*intended workflow* itself: a step that can be skipped, a state that can be re-entered, a limit that
is checked once but enforced late, a price the client is trusted to compute, a coupon that was meant
to apply once. Finding these is a human activity — you have to understand what the application is
*for*, model how the developer expected it to be used, and then deliberately use it in a way they did
not expect. This reference is a **methodology** for doing that against a target you are **authorized**
to test, and for confirming what you find with the smallest, most reversible proof possible.

> **Authorization first.** Everything here assumes the target URL is in an active bug-bounty / VDP
> scope, in a signed pentest engagement, or is an asset you own. Logic and race testing touch money,
> inventory, quotas, and other users' entitlements — the very things a careless proof-of-concept can
> permanently distort. Read `references/01-authorization-and-scope.md` before your first request. If a
> workflow moves real value (payments, payouts, points, stock), treat every test as potentially
> irreversible and plan the smallest confirmation before you send anything.

---

## Scope, rules of engagement, and safety

Logic and race bugs are confirmed by *making the application do the wrong thing*. The line between a
clean proof-of-concept and real damage is narrow, so discipline matters more here than in almost any
other class.

- **Use your own accounts and minimal amounts.** Every actor in a logic test — the buyer, the seller,
  the referrer, the referred — must be an account you control. Prove a price bug with a 1-cent item, a
  free-tier product, or a sandbox SKU, not a real purchase. Prove a quota bug by overrunning it by
  *one*, not by a thousand.
- **Confirm, do not exploit.** The goal is to demonstrate that the limit can be crossed, not to bank
  the proceeds. Overrun a one-time-use coupon *twice* (once legitimately, once via the flaw) and stop.
  Do not drain balances, mint credits at scale, or accumulate value.
- **Revert immediately.** Cancel the order, refund the test charge, delete the extra account, release
  the reserved stock. Capture the proof (request/response, screenshot, timestamps) *before* you undo,
  then leave the system as you found it.
- **Never harm real users or real inventory.** Do not race against another customer's checkout, do
  not consume limited real-world stock, do not manipulate a shared leaderboard or a live auction that
  other people are bidding in.
- **Rate limits and volume.** Race-condition testing sends bursts of concurrent requests. That is
  *not* a denial-of-service test — the burst is a handful of requests (typically 2–30) aimed at one
  logical operation, sent once or a few times. Do not loop it, do not scale it up "to be sure," and
  respect any request-rate rules in the program's policy. If the policy caps concurrency or forbids
  automated bursts, ask before you send. This skill does not cover volumetric or availability attacks.
- **Data handling.** If a flaw exposes another user's order, address, or payment data, stop at the
  first record that proves it, redact it in your report, and never retain it. See
  `references/01-authorization-and-scope.md` for evidence-handling rules.

> **Non-destructive by default.** Where a payload below could move real value, it is shown in its
> *safe confirmation form* — the minimal version that proves the flaw exists without banking the gain.

---

## OWASP and PortSwigger mapping

| This reference | Maps to | Notes |
|---|---|---|
| Business logic flaws | OWASP **API6:2023 – Unrestricted Access to Sensitive Business Flows** | Also WSTG "Business Logic Testing" (OTG-BUSLOGIC / WSTG-BUSL) |
| Broken workflow / step bypass | OWASP WSTG-BUSL-06 (circumvention of work flows) | State-machine abuse |
| Price / quantity manipulation | OWASP WSTG-BUSL-01/07 (data validation, upload of malicious/unexpected values) | Client-trusted values |
| Insufficient anti-automation | OWASP **API6:2023**; ASVS V11 | Coupon/referral abuse, limit overrun |
| Race conditions | CWE-362 (concurrent execution), CWE-367 (TOCTOU) | PortSwigger "Race conditions" topic |
| Limit-overrun / double-spend | CWE-841 (improper enforcement of behavioral workflow) | Single-request → multi-endpoint |

Authoritative reading, cited throughout:

- PortSwigger Web Security Academy — **Business logic vulnerabilities**:
  https://portswigger.net/web-security/logic-flaws
- PortSwigger Web Security Academy — **Race conditions**:
  https://portswigger.net/web-security/race-conditions
- PortSwigger research — **Smashing the state machine: the true potential of web race conditions**
  (James Kettle, 2023, the single-packet attack): https://portswigger.net/research/smashing-the-state-machine
- OWASP WSTG — **Business Logic Testing**:
  https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/
- OWASP API Security Top 10 — **API6:2023**:
  https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/

---

## Overall approach to the target

Logic bugs cannot be found by fuzzing values blindly. The workflow *is* the attack surface, so you
have to reconstruct it first, then look for the assumptions holding it together.

1. **Learn the intended workflow.** Walk every multi-step flow end to end as a normal user, with Burp
   proxying: registration → email/phone verification → login → onboarding; add-to-cart → shipping →
   payment → confirmation; request payout → approval → disbursement; invite → signup → reward. Note
   every request, its parameters, and the *order* the server expects them in. The proxy history and
   sitemap (`references/02-proxy-and-target.md`) become your map of the state machine.
2. **Write down the developer's assumptions.** For each step, ask: *what does the server take on
   trust here?* That the previous step happened. That this parameter is a positive integer. That the
   price came from the catalog. That this token is used once. That only one request runs at a time.
   Each assumption is a candidate bug.
3. **Model the state machine.** Draw the states (cart, pending, paid, shipped; unverified, verified;
   requested, approved, paid) and the transitions between them. Logic bugs live on the edges: a
   transition you can trigger out of order, a state you can re-enter, a terminal state you can leave.
4. **Probe each assumption deliberately.** Skip the step. Send it twice. Send it in the wrong order.
   Send a negative, zero, huge, or wrong-type value. Change the currency. Reuse the token. Send two
   requests at once. Watch the *response and the resulting state*, not just the HTTP status.
5. **Confirm with the smallest proof, then revert.** Once a deviation produces a wrong outcome,
   capture the minimal evidence and undo it. Do not scale.

### Burp Suite mapping (quick reference)

| Task | Burp feature | Skill reference |
|---|---|---|
| Record the intended workflow | Proxy history + Target sitemap | `burp-suite/references/02-proxy-and-target.md` |
| Replay / tamper single steps | Repeater | `burp-suite/references/03-repeater-and-intruder.md` |
| Skip / reorder steps | Repeater (edit, drop, resend) | `burp-suite/references/03` |
| Fuzz a value across a range | Intruder (Sniper/Battering ram) | `burp-suite/references/03` |
| Race: parallel / single-packet send | Repeater **tab group → Send group in parallel** | `burp-suite/references/03` (§ "sequenced and parallel (single-packet) sends") |
| Race: high-concurrency / scripted | **Turbo Intruder** extension | `burp-suite/references/03` (§ "Turbo Intruder") and `burp-suite/references/06-extensions.md` |
| Compare good vs bad responses | Repeater response diff / Comparer | `burp-suite/references/03`, `burp-suite/references/08-tools-and-utilities.md` |
| Session freshness during tests | Session handling rules / macros | `burp-suite/references/05-auth-and-session-testing.md` |

> The single most useful Burp reference for this whole file is
> **`.claude/skills/burp-suite/references/03-repeater-and-intruder.md`** — its sections on parallel
> group sends (the single-packet attack) and Turbo Intruder are the exact tooling for the race work
> below, and its Example C is a race-condition walkthrough.

---

## Business logic flaws

### What a logic flaw actually is

A logic flaw is a valid request that produces an invalid *business* outcome because the server trusted
something it should have re-derived or re-checked. There is no injection, no malformed input — the
exploit is a legitimate sequence of legitimate requests that the developer never imagined. Because the
"bug" is an unstated assumption, the finding is only as strong as your description of the intended
behavior it violates, so document the expected workflow alongside the deviation.

### Where to look

- Any multi-step flow (checkout, KYC, password reset, payout, subscription upgrade/downgrade).
- Any value the *client* sends that the *server* should own: price, currency, quantity, discount,
  tax, shipping, tier, role, expiry.
- Any limit that is meant to hold: one coupon per order, one signup bonus per person, N free trials,
  a withdrawal ceiling, an item's stock.
- Any assumption about *order* or *identity*: that step 3 follows step 2, that the payer is the
  account holder, that the "confirm" request matches the "initiate" one.

---

### Workflow / step bypass

The server enforces the workflow by expecting each step in sequence, but if it does not *re-verify*
that earlier steps completed, you can jump straight to a later one.

**Method:**

1. Complete the flow once normally, capturing every request in order.
2. Identify the "valuable" late step (place order, mark paid, grant access, finalize).
3. In Repeater, send that late request *without* first sending the earlier ones — using a fresh
   session or a state where the prerequisite has not been met.
4. Success = the late step succeeds anyway.

```
# SAFE confirmation: does the server let you finalize without paying?
# Both the account and the cart are YOURS; the item is a free/1-cent test SKU.
# Normal flow: POST /cart/checkout  ->  POST /payment  ->  POST /order/confirm
# Test: send only the final confirm, skipping /payment.

POST /order/confirm HTTP/1.1
Host: target.example
Cookie: session=<your-session>
Content-Type: application/json

{"cartId":"<your-cart-id>"}

# Flaw confirmed if the order moves to "confirmed"/"paid" with no payment step.
# STOP here. Cancel the order immediately; do not ship or fulfill anything.
```

Related: some flows gate a step on a *client-controlled* signal (`?step=4`, `state=verified`, a hidden
`stage` field). Editing that value in Repeater to jump ahead is the same bug in a different shape.

PortSwigger lab family: "Insufficient workflow validation," "Authentication bypass via flawed state
machine" — https://portswigger.net/web-security/logic-flaws/examples

---

### State-machine abuse and replay

State-machine bugs are transitions the server allows from states it should not.

- **Re-entering a terminal state:** can you "confirm" an already-confirmed order, "apply" an
  already-applied credit, "verify" an already-verified email — each time re-triggering the side effect
  (a reward, a discount, a status change)?
- **Leaving a terminal state:** can you edit a cart *after* payment but *before* dispatch, changing
  quantity or items while the paid total stays fixed?
- **Replay of a completed action:** does resending a successful state-changing request repeat its
  effect? A refund that pays out each time it is submitted; a "claim bonus" that credits on every send.

**Method:** in Repeater, take a request that produced a one-time side effect and send it again (and,
separately, test whether two of them at once both succeed — see *Race conditions* below). Watch the
resulting balance/state, not the HTTP code.

```
# SAFE confirmation of replay: resend a completed one-time reward claim ONCE more.
# Account is yours; reward is nominal test value.
POST /rewards/claim HTTP/1.1
Host: target.example
Cookie: session=<your-session>
Content-Type: application/json

{"rewardId":"welcome-bonus"}

# Flaw confirmed if the SECOND claim also credits the account.
# Stop after two total. Note the balance delta, then have it reversed.
```

---

### Negative, zero, overflow, and wrong-type values

The server may validate that a field is present and numeric but not that it is *sane* for the business
operation.

| Value class | What to try | What it can prove |
|---|---|---|
| Negative | quantity `-1`, amount `-100`, transfer `-50` | Refund/credit instead of charge; balance increase; inventory increase |
| Zero | quantity `0`, price `0` | Free item; divide-by-zero side effects; bypass of "minimum order" |
| Overflow / very large | `2147483648`, `9999999999`, `1e30` | Integer wrap to negative; rounding to 0; type coercion errors |
| Fractional | quantity `0.5`, `1.999` | Rounding in the buyer's favor; sub-unit currency abuse |
| Wrong type | number as string, array where scalar expected, `null` | Coercion that skips a check; `[1,1]` treated as `1` twice |

```
# SAFE confirmation: does a negative quantity credit instead of debit?
# Your account, your test cart, nominal item.
POST /cart/update HTTP/1.1
Host: target.example
Cookie: session=<your-session>
Content-Type: application/json

{"itemId":"TEST-SKU","quantity":-1}

# Flaw confirmed if the cart total DROPS (item price subtracted) or a credit appears.
# Do NOT proceed to checkout to "bank" it. Screenshot the total, then reset the cart.
```

Fuzz the numeric range efficiently with **Intruder** (Sniper on the single parameter, a numbers
payload set covering negatives/zero/boundaries/overflow), and eyeball the resulting totals in the
response — see `burp-suite/references/03` (§ "Payload sets and payload types," § "Detecting
success/failure automatically: Grep").

---

### Price, quantity, and currency manipulation

The classic e-commerce logic bug: the client sends a value the server should own.

- **Client-supplied price:** the add-to-cart or checkout request contains `price`, `unitPrice`,
  `amount`, or `total`. Change it in Repeater and see whether the server honors it instead of the
  catalog price.
- **Quantity/price desync:** change price on the item request but let quantity ride, or vice versa,
  so the line total is computed from mismatched inputs.
- **Currency confusion:** switch `currency` from a high-value to a low-value code (`USD`→a weaker
  currency) while the numeric amount stays the same, or vice versa, if the server charges the number
  but records the currency separately. Also test currencies the store does not officially support.
- **Rounding and sub-units:** exploit per-line rounding by ordering many tiny-fraction lines, or a
  price like `0.001` that rounds to `0.00`.
- **Shipping/tax/discount as client input:** the same trust bug applied to `shipping`, `tax`, or a
  `discount` field the client can set directly.

```
# SAFE confirmation: is the price client-controlled?
# Free/1-cent test SKU; your account. Change the price to a DIFFERENT small value
# (e.g. from 0.01 to 0.02) so you only need to observe which value the server uses.
POST /cart/add HTTP/1.1
Host: target.example
Cookie: session=<your-session>
Content-Type: application/json

{"itemId":"TEST-SKU","quantity":1,"price":0.02}

# Flaw confirmed if the cart/order reflects YOUR price, not the catalog price.
# Prove the server trusts the field, then stop. Never checkout a real item at $0.
```

> **Discipline:** you are proving *"the server trusts a client-supplied price/currency,"* which a 1-
> cent-vs-2-cent test on a test SKU establishes just as well as setting a $2000 TV to $1. Choose the
> version that moves the least real value.

---

### Coupon, referral, and reward abuse (insufficient anti-automation)

These are logic + limit bugs around promotional value. OWASP calls this class *Unrestricted Access to
Sensitive Business Flows* (API6:2023).

- **Coupon reuse / stacking:** apply a "one per order" coupon twice (same or different endpoints),
  stack two mutually exclusive codes, or re-apply after removing it. Also test applying, checking out
  partially, cancelling, and reusing the same code.
- **Referral self-abuse:** can the referrer and referred be the same person (same device, disposable
  email, alias like `you+1@`)? Does the reward fire before the referred user completes the qualifying
  action?
- **Signup-bonus farming:** is the "one bonus per person" tied only to email, only to a cookie, or to
  nothing durable? Register-once bugs overlap heavily here.
- **Race on a single-use code:** applying the *same* one-time coupon in two concurrent requests — this
  is where logic testing meets race conditions (below).

```
# SAFE confirmation: can a one-time coupon be applied twice sequentially?
# Your account, test cart. Apply the code once (works), then send the same request again.
POST /cart/coupon HTTP/1.1
Host: target.example
Cookie: session=<your-session>
Content-Type: application/json

{"code":"WELCOME10"}

# Flaw confirmed if the discount is applied a SECOND time (doubled, or re-accepted
# after being "used"). Note the discount delta, then remove the coupon and reset.
```

Test the *durability* of a "one per person" rule by registering a second **test** account you control
and checking whether the same bonus fires — never with throwaway details tied to real people.

---

## Race conditions

A race condition is a logic bug in the *time* dimension: the server checks a condition and then acts
on it, but between the check and the action (the TOCTOU window, CWE-367) a second request slips in,
sees the same "not yet used / still under limit" state, and also acts. The result is a limit crossed
more times than allowed — the coupon used twice, the balance withdrawn twice, the seat booked twice,
the account registered twice.

### The mental model

Think of it as *"how many requests can pass the check before the first one finishes writing the
result?"* If the answer is more than one, you have a limit-overrun (a.k.a. limit-overrun / TOCTOU)
race. The defender's job is to make the check-and-act atomic (a lock, a unique constraint, a
conditional update); your job is to find where they forgot.

### Where to look

- **One-time actions:** redeem a gift card / coupon / token, claim a one-per-account bonus, use a
  single-use password-reset or MFA code, cast a one-per-user vote.
- **Balance / quota operations:** withdraw funds, transfer credits, spend loyalty points, consume API
  quota — anywhere the new value depends on the old value being read first.
- **Uniqueness constraints applied in code, not the database:** "register once per email," "one
  username," "one review per purchase," "reserve the last item in stock."
- **Multi-endpoint (single-request) races:** two *different* endpoints that together must be
  consistent — e.g. confirming an email address while simultaneously changing it, so you confirm a
  value that is no longer set (PortSwigger's "single-endpoint" vs "multi-endpoint" race families).

### Why timing precision matters — and the single-packet attack

Naïvely sending requests "at the same time" fails because normal network jitter spreads their arrival
by tens of milliseconds — wider than the race window. The **single-packet attack** (James Kettle,
2023) removes network jitter as a variable: it withholds the last byte of each of 20–30 HTTP/2
requests, then releases all the final bytes in a single TCP packet, so the server receives the
complete requests within ~1 ms of each other. Burp implements this natively.

- **In Repeater:** put the requests in a **tab group** and choose **Send group in parallel
  (single-packet attack)**. Burp auto-selects the single-packet technique for HTTP/2 and last-byte
  synchronization for HTTP/1. This is the fastest way to confirm a race with a handful of requests.
  See `burp-suite/references/03` (§ "Sending a group: sequenced and parallel (single-packet) sends")
  and its **Example C** race walkthrough.
- **In Turbo Intruder:** use the `engine=Engine.BURP2` / `RequestEngine` with a gate so requests are
  queued and released together (`engine.openGate` / `gate=...`), for higher concurrency or scripted
  logic. See `burp-suite/references/03` (§ "Turbo Intruder") and `burp-suite/references/06-extensions.md`.

PortSwigger reference: https://portswigger.net/web-security/race-conditions and the research paper
https://portswigger.net/research/smashing-the-state-machine

---

### Confirming a limit-overrun race with Repeater (single-packet)

This is the primary, lowest-volume technique — a small burst, sent once.

1. Capture the state-changing request (e.g. redeem a one-time code) in your own account.
2. **Establish the baseline first:** send it once in Repeater and confirm it succeeds exactly once and
   a second manual send is rejected ("already used"). This proves the limit *is* enforced serially, so
   any overrun is genuinely a race, not just a replay bug.
3. Reset to a fresh single-use item (new code / new one-time token).
4. Duplicate the request into a **Repeater tab group** — a modest number of copies (start with
   ~10–20; you rarely need more).
5. **Send group in parallel (single-packet attack).**
6. Success = the action succeeds **more than once** (e.g. the code redeems twice, two bonuses land,
   two accounts register with the same email).

```
# SAFE race confirmation: does a single-use token redeem more than once?
# Your account; nominal test value. Duplicate this identical request across the
# tab group, then "Send group in parallel". Expect exactly ONE success if safe.
POST /gift/redeem HTTP/1.1
Host: target.example
Cookie: session=<your-session>
Content-Type: application/json

{"code":"ONE-TIME-TEST-CODE"}

# Flaw confirmed if >1 request returns success / the balance increases twice.
# Overrun by ONE is enough proof. Record the responses + resulting balance,
# then have the extra credit reversed. Do not repeat the burst.
```

> **Interpreting results:** look at *how many* succeeded and the *final state*, not just status codes.
> Two `200`s where one should be possible, or a balance that went up by 2× the intended amount, is the
> finding. If exactly one succeeds and the rest are cleanly rejected, the operation is atomic — record
> the negative result and move on.

---

### Higher-concurrency and scripted races with Turbo Intruder

Use Turbo Intruder when you need more requests than a Repeater group is comfortable with, when the
race needs many attempts to hit, or when the logic requires scripting (e.g. mint N one-time tokens and
race each). Keep the *total* volume proportionate — concurrency to win the race, not to flood.

```python
# Turbo Intruder — minimal single-endpoint limit-overrun test (authorized target).
# Queues identical requests and releases them together via a gate to minimize jitter.
# Keep the count small; this is a race PoC, not a load test.
def queueRequests(target, wordlists):
    engine = RequestEngine(endpoint=target.endpoint,
                           concurrentConnections=1,
                           engine=Engine.BURP2)
    # Queue ~20 copies of the SAME single-use action, gated so they fire together.
    for i in range(20):
        engine.queue(target.req, gate='race1')
    engine.openGate('race1')

def handleResponse(req, interesting):
    table.add(req)   # inspect: how many succeeded vs. were rejected
```

See `burp-suite/references/03` (§ "Turbo Intruder") for install, the request template, and the
`gate` pattern, and `burp-suite/references/06-extensions.md` for managing the extension.

---

### Multi-endpoint (single-request) races

Some races are not "the same request twice" but "two related requests at once" that leave the system
inconsistent.

- **Confirm-vs-change:** race an "apply new email" request against a "confirm current email" request
  so you confirm ownership of an address the account no longer has set.
- **Add-to-cart vs apply-discount:** race a bulk discount check against a quantity change.
- **Book vs cancel / reserve vs release:** race so the same seat/item is granted to two flows.

Method is the same tooling (Repeater tab group with *different* requests, sent in parallel; or Turbo
Intruder), but the tabs contain the *two different* endpoints you want to interleave. Confirm by
inspecting the final state for the inconsistency, using your own accounts and reverting after.

---

### When a race is really something else

Distinguish carefully, because the fix and the severity differ:

| Observation | Likely class | Note |
|---|---|---|
| Resending sequentially also works | **Replay**, not a race | The action isn't idempotent; no timing needed |
| Only concurrent sends overrun the limit | **Race / TOCTOU** | Serial is enforced, concurrent is not |
| A stale value is confirmed/committed | **Multi-endpoint race** | Two endpoints read/write the same state |
| Limit never enforced at all | **Business logic**, not a race | Missing check entirely |

---

## Non-destructive verification and reporting

### Verification checklist (do this every time)

1. **All actors are your accounts.** Buyer, seller, referrer, referred, both sides of a transfer.
2. **Minimal value.** Test SKUs, 1-cent items, nominal points, sandbox mode if the program offers one.
3. **Baseline the intended behavior.** Show the limit *is* enforced normally, so the deviation is
   unambiguous. This is what turns "it worked" into a credible finding.
4. **Overrun by the minimum.** Twice where once is allowed; balance +2 where +1 is intended. Never
   scale to "prove" it harder.
5. **Capture before you revert.** Request(s), response(s), the resulting state (balance/order/status),
   timestamps, and — for races — how many of the burst succeeded. Then undo everything.
6. **Redact real data.** If a flaw leaks another user's information, stop at the first proof and
   redact it in the report.

Cross-reference `burp-suite/references/03-repeater-and-intruder.md` for the exact Repeater group and
Turbo Intruder mechanics, and `references/01-authorization-and-scope.md` for scope and evidence rules.

### What to put in the report

- **Intended workflow / limit**, in one or two sentences (the assumption being violated).
- **The deviation**, as the exact request(s) and the wrong outcome.
- **Reproduction steps**, including the baseline that shows normal enforcement.
- **Impact in business terms**: free goods, doubled credit, bypassed payment, farmed bonuses,
  bypassed uniqueness — quantify with the *unit* value, not an inflated total.
- **Remediation guidance**: server-side re-derivation of trusted values (price, currency), server-
  enforced workflow/state checks, and — for races — atomic check-and-act (database unique constraints,
  row locks, conditional/`UPDATE ... WHERE` updates, idempotency keys).

### Remediation reference

- Idempotency keys for state-changing APIs (double-submit / replay defense).
- Database-level uniqueness and atomic conditional updates for limit enforcement (defeats the race
  window rather than widening it).
- Never trust client-supplied price, currency, quantity sign, discount, tax, or tier — re-derive
  server-side from authoritative data.
- PortSwigger remediation notes: https://portswigger.net/web-security/logic-flaws and
  https://portswigger.net/web-security/race-conditions

---

## Quick reference resources

- PortSwigger — Business logic vulnerabilities: https://portswigger.net/web-security/logic-flaws
- PortSwigger — Business logic examples & labs: https://portswigger.net/web-security/logic-flaws/examples
- PortSwigger — Race conditions (topic + labs): https://portswigger.net/web-security/race-conditions
- PortSwigger research — Smashing the state machine: https://portswigger.net/research/smashing-the-state-machine
- OWASP WSTG — Business Logic Testing: https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/10-Business_Logic_Testing/
- OWASP API6:2023 — Unrestricted Access to Sensitive Business Flows: https://owasp.org/API-Security/editions/2023/en/0xa6-unrestricted-access-to-sensitive-business-flows/
- Local: `burp-suite/references/03-repeater-and-intruder.md` (Repeater groups, single-packet, Turbo Intruder)
- Local: `references/01-authorization-and-scope.md` (scope, rules of engagement, evidence handling)
