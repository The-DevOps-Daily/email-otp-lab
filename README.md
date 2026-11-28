# email-otp-lab

```bash
npm ci
npm test                      # 53 offline tests, no keys needed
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
| `01-send-header-variants.js` | Sends one email per header variant to an inbox you own (refuses any other domain) | `results/sends.json` |
| `02-fetch-received.js` | Waits for them in an SMTPfast inbound inbox and saves the raw MIME | `results/raw/*.eml` (gitignored), `results/received.json` |
| `03-check-headers.js` | Compares sent and received `OTP-Token`, runs the draft's parsing algorithm, lists DKIM `h=` coverage | `results/header-report.json` |
| `04-tamper-otp-token.js` | The break script: forges the `OTP-Token` header and re-checks DKIM, with a Subject edit as the control | `results/tamper-report.json` |
| `05-evp-browser.js` | Drives Chrome through the Email Verification API against the public mock issuer from Chrome's docs | `results/evp-*.json`, screenshots |
| `06-webotp-probe.js` | Asks WebOTP for an `email` transport | `results/webotp-*.json` |
| `07-replay-real-token.js` | Replays a token Chrome minted in stage 5 to another session and another site, through `src/evt.js` and through the snippet from Chrome's verifier guide | `results/replay-report.json` |

Stages 1 to 4 need `.env` (see `.env.example`). Stages 5 to 7 need Playwright and a display:

```bash
npm i --no-save playwright@1.65.1 && npx playwright install chromium
EVP_CAPTURE=1 node server.js &
# Chrome's first-use prompt is browser UI, so it is clicked with XTEST (python-xlib)
HEADLESS=0 CHROME_CHANNEL=chromium EVP_MODE=flag-local EVP_CLICK=801,413 \
  xvfb-run -a -s "-screen 0 1280x900x24" node scripts/05-evp-browser.js
node scripts/07-replay-real-token.js
```

## Results (28 November 2026)

Lab results: one send per variant, Amazon SES on both the sending and the receiving side.

| Check | Result |
| --- | --- |
| `OTP-Token` value after SMTPfast and after Resend | Byte-identical in 5 of 5 sends that carried it; Resend sent the name as `Otp-Token` |
| Long line, `token=` parameter | Arrived unchanged, not folded |
| Two `OTP-Token` fields (`OTP-Token` and `otp-token` keys) | Both delivered; the draft's parser rejects the message |
| DKIM `h=` lists (customer domain and amazonses.com, both providers) | None includes `OTP-Token` |
| Forged `OTP-Token` after delivery | DKIM still passes for all 5; a Subject edit fails DKIM for all 6 |
| Email Verification API, Chrome for Testing 159, mock issuer | Prompt shown on first use; token only after the prompt was accepted; token verified by `src/evt.js` |
| Real token replayed to another session or another site | Rejected by `src/evt.js`; accepted by the guide's snippet (key binding never checked) |
| WebOTP with `transport: ["email"]` | `TypeError`: not a valid enum value |

Not tested: Gmail's "Copy code" button and any non-SES mailbox (Gmail, Outlook, Apple Mail). The send script supports other inboxes; we did not have test mailboxes there.

## License

MIT
