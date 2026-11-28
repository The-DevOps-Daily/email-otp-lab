# email-otp-lab

```bash
npm ci
npm test                      # 69 offline tests, no keys needed
node server.js                # demo sign-up flow on http://localhost:8787 (codes print to the console)
```

Email verification codes done carefully, and the three newer pieces around them tested with real sends and a real browser:

- the `OTP-Token` email header from [draft-goto-otp-token-01](https://datatracker.ietf.org/doc/draft-goto-otp-token/) (an individual Internet-Draft; no mail client reads it yet)
- Chrome's [Email Verification API](https://developer.chrome.com/docs/identity/email-verification) (origin trial, Chrome 150 to 160)
- WebOTP, which only knows the `sms` transport

Write-up: [Email verification codes: what works today and what is still a draft](https://devops-daily.com/posts/email-verification-codes-what-works-today).

## What the demo does

`server.js` is a sign-up form with two paths:

1. The form carries a hidden `autocomplete="email-verification-token"` field with a per-form nonce. If Chrome fills it, `src/evt.js` verifies the token (SD-JWT parsing, DNS delegation, issuer keys, key binding to our origin and nonce) and no email is sent.

   The token's `iss` is not trusted until the email domain's `_email-verification` TXT record names it, and even then the host belongs to whoever owns that domain. So `src/safe-fetch.js` only contacts https hostnames on the default port, checks every resolved address at connect time (no loopback, private, link-local or metadata ranges; IPv6 only from global unicast, minus the ranges that embed an IPv4 address), follows no redirects, and caps the total time, the idle time and the size. `jwks_uri` must be on the issuer's origin, keys are cached for 10 minutes, and `EVP_ALLOWED_ISSUERS` restricts issuers to a list.
2. Otherwise it emails a code from `src/codes.js`: 6 digits, 10 minute expiry, 5 attempts, single use, stored as an HMAC, bound to the site's origin, with a 60 s resend cooldown and per-address and per-IP hourly limits. The email has the code alone on its own line and an `OTP-Token` header.

## Scripts

Each stage reads the previous stage's file in `results/` and stamps its output with a run id and a hash of the code.

| Script | What it does | Output |
| --- | --- | --- |
| `01-send-header-variants.js` | Sends each header variant through each configured provider (same message, same layout, `OTP_LAB_LAYOUT` picks one of the five in `src/message.js`) to an inbox you own; refuses any other domain | `results/sends.json` |
| `02-fetch-received.js` | Waits for them in an SMTPfast inbound inbox and saves the raw MIME | `results/raw/*.eml` (gitignored), `results/received.json` |
| `03-check-headers.js` | Compares sent and received `OTP-Token`, runs the draft's parsing algorithm, lists DKIM `h=` coverage | `results/header-report.json` |
| `04-tamper-otp-token.js` | The break script: forges the `OTP-Token` header and re-checks DKIM, with a Subject edit as the control | `results/tamper-report.json` |
| `05-evp-browser.js` | Drives Chrome through the Email Verification API against the public mock issuer from Chrome's docs | `results/evp-*.json`, screenshots |
| `06-webotp-probe.js` | Asks WebOTP for an `email` transport | `results/webotp-*.json` |
| `07-replay-real-token.js` | A replay harness: presents a token Chrome minted in stage 5 with another session's nonce and another site's audience, to `src/evt.js` and to the snippet from Chrome's verifier guide | `results/replay-report.json` |
| `08-sd-jwt-versions.sh` | For `@sd-jwt/core` 0.24.3 and 0.25.1: prints the `verify()` source lines that matter and runs the snippet test | `results/sd-jwt-versions.txt` |

Stages 1 to 4 need `.env` (see `.env.example`). Stages 5 to 7 need Playwright and a display:

```bash
npm i --no-save playwright@1.65.1 && npx playwright install chromium
EVP_CAPTURE=1 node server.js &
# Chrome's first-use prompt is browser UI, outside the page. The script clicks it
# with a synthetic XTEST click at fixed screen coordinates (python-xlib).
HEADLESS=0 CHROME_CHANNEL=chromium EVP_MODE=flag-local RUN_LABEL=prompt-accepted EVP_CLICK=801,413 \
  xvfb-run -a -s "-screen 0 1280x900x24" node scripts/05-evp-browser.js
node scripts/07-replay-real-token.js
```

## Security notes for anyone copying this

- `src/evt.js` does not trust the token's `iss` until the `_email-verification` TXT record of the email's domain names it. That record belongs to whoever owns the domain, so `src/safe-fetch.js` only contacts https hostnames on the default port (no IP literals, no credentials), checks every resolved address at connect time (IPv4 blocklist; IPv6 only from global unicast, minus the ranges that embed an IPv4 address), follows no redirects, and caps the total time, the idle time and the size. `jwks_uri` must be on the issuer's origin, except for Gmail's documented key host. Keys are cached for 10 minutes. `EVP_ALLOWED_ISSUERS` restricts issuers to a list. An `AbortSignal` stops DNS and HTTP work when the caller gives up.
- `verifyEvt()` requires a nonce, an audience that is a bare origin, `typ: evt+jwt`, and passes `keyBindingNonce` and `expectedKeyBindingAudience` to `@sd-jwt/core`, then fails closed if no key binding was verified.
- `server.js` is a single-process demo: sessions, limits and codes live in memory. It treats an IPv4 address or an IPv6 /64 as one client for every limit. It creates sessions only when it renders the form, rate limited per client. A client with 20 live sessions gets 429 and nothing is evicted for it. At the global cap it evicts only a session that is idle and has not progressed (no email, not verified, unused for 2 minutes) from a client that holds more than one, and otherwise answers 503. It refuses cross-site posts by `Origin`, validates the email, and applies a per-client request budget and a cap of 8 concurrent verifications (released only when the verification itself ends) before any token work. Every in-memory store is bounded. It is meant to run directly, not behind a proxy, because its per-IP limits use the socket address.
- The demo log rotates through five files and rate-limits the events an unverified client can trigger. In production, send these events to an append-only log sink instead of local files.

## Limits

This is a single-process demo: sessions, rate limits and codes live in one process's memory. The per-client caps (an IPv4 address or an IPv6 /64) stop one client from using up the server. A flood from many addresses can still fill the global session cap, and then new visitors get 503. In production, keep sessions in a shared store and put a CDN or WAF rate limit in front of the app.

## Results (28 and 29 November 2026)

Lab results, labelled by the commit that produced them (`git_commit` in each JSON report; `server-log.jsonl` and `sd-jwt-versions.txt` come from the 3de32b6 browser session). Later commits changed only the demo server's request limits, not the verifier or the scripts' output. Mail: commit `e033d94`, one message per variant and provider, Amazon SES on the sending and the receiving side. Browser, replay and WebOTP: commit `3de32b6`, Chrome for Testing 159.0.8154.6 from Playwright 1.65.1.

| Check | Result |
| --- | --- |
| `OTP-Token` value, SMTPfast and Resend, 4 variants each that carry it | 10 sends, 9 delivered: 7 carrying the header and 2 controls. Values identical after unfolding and trimming in all 7. Resend folded the two lines over 78 characters at the `;` and delivered the name as `Otp-Token`; SMTPfast did neither |
| Two fields (`OTP-Token` and `otp-token` keys) | SMTPfast delivered both, and the draft's parser rejects that message. Resend accepted the send (HTTP 200) but the message had not arrived 10 minutes later |
| Control message without the header | No `OTP-Token` added on either path |
| DKIM `h=` lists (customer domain and amazonses.com, both providers) | None includes `OTP-Token` |
| Forged `OTP-Token` after delivery | DKIM still passes on all 7; a Subject edit fails DKIM on all 9 |
| Email Verification API, our verifier with the feature flag | Headless and prompt ignored: empty token, fallback to a code. Prompt accepted (synthetic click): 781-character token, verified by `src/evt.js` |
| Docs' verifier demo, origin trial meta tag, no flag | Prompt ignored: "No verification token was sent". Prompt accepted: "Email successfully verified" |
| Real token replayed with another nonce or audience | Rejected by `src/evt.js`; accepted by the guide's snippet, which never verifies the key binding |
| WebOTP with `transport: ["email"]` | `TypeError`: not a valid enum value |

Not tested: Gmail's "Copy code" button, and receiving services other than Amazon SES (Gmail, Outlook.com) or mail clients (Apple Mail, Outlook). The send script supports other inboxes; we did not have test mailboxes there.

## License

MIT
