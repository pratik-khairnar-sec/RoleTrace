# Understanding RoleTrace — A Plain-Language Walkthrough

If you're overwhelmed looking at the full codebase, start here. Don't try to read every file in
order. Read this document first, slowly, one section at a time. By the end you'll be able to
explain every piece in your own words — that's the actual goal, not memorizing code.

**Golden rule while reading this**: you don't need to understand every line of Java syntax. You
need to understand *what each piece does and why it exists*. If you can explain that in Hinglish
to a friend, you understand it well enough for an interview.

---

## Step 1: The big picture (read this twice)

Forget code for a second. In plain words, RoleTrace does four things, in order:

1. **Watches traffic.** Every time Burp sees a request/response (because you clicked something
   in the browser, or used Repeater), RoleTrace gets a copy of it.
2. **Figures out what just happened.** "Was that a login? An OTP check? A password reset?"
   It labels each request with a type.
3. **Remembers the story so far.** It keeps a timeline per user: "this user logged in, then
   verified OTP, then changed their password..." — like a diary.
4. **Checks rules against that diary.** "Hey wait, this user's OTP was rejected, but two
   requests later they're authenticated? That shouldn't happen." If a rule is broken, it raises
   a finding.

That's it. Everything else is just *how* these four steps are implemented in Java. Keep this
four-step picture in your head while reading code — every file maps to one of these four jobs.

---

## Step 2: Where each job lives in the code

| Job (from Step 1) | Folder | In plain words |
|---|---|---|
| 1. Watches traffic | `com.roletrace.burp` | The ONLY folder that talks to Burp directly. Converts Burp's request/response into RoleTrace's own simple format. |
| 2. Figures out what happened | `com.roletrace.interpreter` | Reads the URL, method, status code, body — decides "this looks like a login attempt" using simple pattern matching (regex), like `if path contains "/login"`. |
| 3. Remembers the story | `com.roletrace.graph` + `com.roletrace.tracker` | `graph` keeps the "diary" of states (Anonymous → OTP-Pending → Authenticated...). `tracker` keeps a list of every token/cookie/OTP it has seen and what happened to each one. |
| 4. Checks rules | `com.roletrace.invariants` | Each file in `invariants/builtin/` is ONE rule. E.g. `OtpReplayInvariant.java` = "has this exact OTP code been accepted twice?" |

Everything else supports these four:
- `com.roletrace.core.model` — just data containers (think: labeled boxes to carry information between the four jobs above). No logic, just storage.
- `com.roletrace.correlator` — after Step 4 finds several rule-breaks, this checks "do any of these connect into a bigger attack story?"
- `com.roletrace.report` — turns findings into a Markdown document.
- `com.roletrace.ui` — the Burp tab you see (tables, buttons).

---

## Step 3: Walk through ONE real example, start to finish

This is the best way to actually understand it — trace a single request through all four jobs.

**Scenario:** you log into NimbusBank. Browser sends `POST /api/login` with your username and
password.

1. **Job 1 (burp folder):** `RoleTraceExtension.java` has a function called
   `handleHttpResponseReceived`. Burp calls this automatically every time a response comes back.
   It takes the raw Burp request+response and hands it to `MontoyaTrafficAdapter`, which copies
   the useful parts (method, path, headers, body, status code) into a simple object called
   `HttpExchange`. Think of `HttpExchange` as a plain index card with the request's details
   written on it — nothing fancy, no Burp-specific stuff anymore.

2. **Job 2 (interpreter folder):** `TrafficInterpreter.java` looks at that index card. It checks:
   "does the path contain `/login`? Is the method POST? What's the status code?" There's a line
   like `LOGIN_PATH.matcher(path).find()` — `LOGIN_PATH` is just a saved pattern (regex) for
   things like `/login`, `/signin`, `/authenticate`. If it matches, and the response was
   successful, it labels this exchange as `LOGIN_SUCCESS` (or `LOGIN_FAILURE` if the status code
   looked like an error). This labeled result is called an `AuthEvent`.

3. **Job 3 (graph + tracker folders):** The `AuthEvent` gets added to that user's "diary"
   (`FlowGraph`). Before this request, the diary said "Anonymous." Now it says "Credentials
   Submitted" or "Authenticated," depending on what Job 2 decided. Separately, if this request
   had a cookie or token in it, `TokenLifecycleTracker` notes "I saw this exact token at this
   exact time."

4. **Job 4 (invariants folder):** Every time new events come in, each rule file gets a chance to
   look at the WHOLE diary (not just this one event) and ask its one question. For example,
   `OtpReplayInvariant` asks: "scanning this user's whole diary, was the exact same OTP code
   marked as successfully used twice?" If yes, it creates a `Finding` object describing the
   problem, with the exact two requests as evidence.

That's the entire pipeline. Every single feature in RoleTrace is one of these four steps, just
with different details.

---

## Step 4: How to explain each new (v1.1) invariant in your own words

Don't memorize the Java. Memorize the ONE sentence of "what this rule checks." Here they are in
the simplest possible Hinglish-flavored English:

- **OTP Client-Trust Bypass** — "Did the server mark someone as logged-in BEFORE actually
  checking if their OTP was correct?" (a classic bug: the order of two steps was swapped)
- **No Old-Password Check** — "Did changing a password work without asking for the CURRENT
  password?"
- **CSRF Missing** — "Is there a hidden extra 'proof' value (CSRF token) sent along with
  sensitive actions, so a stranger's website can't trigger them on your behalf?"
- **Insecure Cookie Flags** — "Does the session cookie have the three safety labels
  (HttpOnly, Secure, SameSite) a browser understands?"
- **Host-Header Reset Poisoning** — "Can I, the person SENDING the request, control which
  website the password-reset email link points to?"
- **Weak OTP Length** — "Is the OTP code too short to resist guessing (less than 6 digits)?"
- **Refresh Token Not Rotated** — "After using a 'refresh' token once, does the server give you
  back the SAME token again, or a new one?" (same = bad, means it can be reused forever)
- **JWT Algorithm-Confusion Surface** — "Is this login token (JWT) signed in a way
  (asymmetric) that's known to sometimes be trickable into a weaker signing method?"
- **JWT Sensitive Claim Exposure** — "Can anyone who HAS this token just read their own role/
  admin status directly, in plain text, inside the token?" (JWTs are not encrypted, just encoded)
- **Reset Token Not Invalidated on New Request** — "If I ask for a SECOND password reset link,
  does my FIRST (older) link still work?"
- **Logout Doesn't Invalidate Session** — "After clicking logout, does the OLD cookie value
  still let someone back in if they replay it?"
- **Account Enumeration** — "Does the server respond DIFFERENTLY when I guess a username that
  exists vs. one that doesn't — even before I try a password?"

If you can say all twelve of these sentences out loud without looking, you already understand
80% of what an interviewer will ask about the new invariants.

---

## Step 5: Common interview questions, answered simply

**"Why did you build this instead of using an existing tool?"**
> Existing Burp tools (AuthMatrix, Autorize) are great at catching "can user B see user A's
> data" — but none of them track a login → OTP → password-reset *journey* over time, or remember
> whether a specific token was already used. RoleTrace fills that specific gap.

**"How does it decide which user a request belongs to?"**
> By default, it looks at the session cookie or token in the request — same cookie means same
> user. For precise testing, you can also add a header that explicitly tags which test account
> you're using.

**"What happens if your rule is wrong and gives a false alarm?"**
> Every rule only fires when it has actual proof (specific requests as evidence) — never a
> guess. Rules that CAN'T be 100% sure (like "maybe this isn't rate-limited") are clearly labeled
> HEURISTIC instead of CONFIRMED, so I never overstate what I actually proved.

**"Walk me through what happens when I load your jar into Burp."**
> Burp calls my `initialize()` function once. It registers a traffic listener (so I get a copy
> of every request/response) and adds my tab to the UI. From then on, every response that comes
> back through Burp gets passed through my four-step pipeline automatically.

**"What was the hardest bug you found while building this?"**
> My own tool had a blind spot: once it believed a session was "dead" (right after logout), it
> stopped checking if that same cookie was still secretly working. I only caught this because I
> tested the full flow end-to-end instead of trusting my code — found it, fixed the actual logic,
> documented it honestly instead of hiding it.

---

## Step 6: What to do next, in order

1. Read this document again — seriously, a second read makes it click much more.
2. Open ONE invariant file (start with `OtpReplayInvariant.java`, it's short) and read it next to
   its description in Step 4. Don't read any other file yet.
3. Run the lab (`npm start` in ROLETRACE-LAB), click through the UI yourself as a normal user.
4. Try ONE challenge from `LAB_GUIDE.md` by hand before checking `LAB_SOLUTIONS.md`.
5. Only after that, open `TrafficInterpreter.java` and see if you can find the line that
   classifies a login request. You already know what to look for from Step 3.

Do not try to understand all 50 files in one sitting. Nobody does that, including professional
engineers reading a new codebase for the first time. One file a day, in this order, and within a
week you'll genuinely own this project.
