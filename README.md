# Security Steroid 🛡️🔑

**Check passwords, sniff phishing links, grade security headers, hash
anything — 100% in your browser. Secrets never leave your device.**

![Security Steroid — password strength, a phishing URL scored 92/100, headers graded A–F, SHA-256 via WebCrypto](assets/hero.svg)

**Check the password, the suspicious link and the headers — without sending any of them anywhere.**

> Proof: entropy estimate, `crypto.getRandomValues` generator, local phishing-URL heuristics (link never fetched) and an A–F header grade from pasted `curl -I` output.
> **Try it: open `index.html`, paste a suspicious URL, read why it was flagged.**

**Problem:** The quick security checks people actually need — "is this
password any good?", "is this link a trap?", "are my headers sane?",
"does this download match its hash?" — usually mean pasting secrets into
random websites.
**Result:** One free file that does all four locally: entropy-based
password scoring with a secure generator, phishing-URL heuristics that
never open the link, an A–F security-headers grader with a copy-paste
starter set, and WebCrypto hashes for text or files.
**Try it:** Open [`index.html`](index.html), click **Try a nasty sample**
in the phishing checker, then **Generate passphrase**.

> "Steroid" is a metaphor for performance. This is a local tool: no
> account, no network calls, no tracking, no paid tier. Passwords are
> never stored — only your header-checklist ticks and a short
> host+score URL history persist on this device.

## What it does

- **🔑 Password strength** — entropy estimate with penalties for common
  passwords (incl. French favourites), keyboard/alphabet sequences,
  repeats, years, and the classic `Word123!` shape; plain-language
  findings and a rough offline cracking-time estimate (assumption stated).
- **🎲 Generator** — `crypto.getRandomValues` passwords (length + classes,
  ambiguous characters excluded) and memorable passphrases, one-click copy.
- **🎣 Phishing URL checker** — local heuristics, link never fetched:
  brand impersonation (`paypal` on someone else's domain), `@` credential
  trick, raw-IP hosts, punycode look-alikes, typo-squats, risky TLDs,
  shorteners, subdomain stuffing, download extensions, urgency keywords.
  Risk score /100 with every reason listed.
- **🧱 Security headers** — paste `curl -I` output, get a weighted A–F
  grade across CSP, HSTS, nosniff, Referrer-Policy, Permissions-Policy,
  clickjacking, COOP/CORP; weak-CSP and short-HSTS warnings; persistent
  checklist; recommended starter snippet to copy.
- **#️⃣ Hash** — SHA-256/384/512 (SHA-1 for legacy checks) of text or a
  file via WebCrypto, with expected-hash comparison for verifying downloads.
- **Persistence + mobile** — checklist/history in `localStorage`,
  responsive single-column layout on phones, 44px touch targets.

## Run it

No install, no build, no dependencies:

```bash
open index.html          # macOS   (xdg-open on Linux, double-click anywhere)
python3 -m http.server 8000   # or serve it, then http://localhost:8000
```

Works offline after first load. To publish: enable GitHub Pages
(Settings → Pages → `main` / root) — the app is `index.html` at the root.
Note: WebCrypto needs a secure context (`https://`, `localhost`, or a
local file in most browsers).

## Tests

```bash
node tests/run-tests.mjs   # 10 tests, no dependencies
```

Tests extract the real pure logic from `index.html` (`<script id="core">`):
weak/strong passwords, sequence+year penalties, generator classes,
phishing vs legitimate URLs, header grading, and the known SHA-256
vector for `"hello"`.

## Honest limits

- Scores are **local-rule estimates**, not a threat database: a clean
  phishing score is not a safety guarantee, and a strong-looking password
  may still have leaked elsewhere (that check needs a breach service).
- Entropy/cracking-time figures assume a fast offline hash; bcrypt/argon2
  make real attacks far slower, online rate-limiting slower still.
- Header grading checks presence and obvious weakness, not whether your
  CSP actually fits your app — test before enforcing.
- This complements, never replaces, a password manager + two-factor auth.

## Licence

MIT — see [LICENSE](LICENSE). Free forever, use it anywhere.
