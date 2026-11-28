# CBCT referral form — deployment to IONOS

This file explains how to get the self-hosted CBCT referral endpoint running on
the practice's existing IONOS Standard plan, replacing Formspree.

Do the steps in order. Each step says what to do and how to test it.

---

## 0. One-time: create the `noreply@` mailbox

In the IONOS portal → **Email** section for `copsondental.co.uk`:

1. Create a new mailbox: `noreply@copsondental.co.uk`
2. Set a strong password (20+ characters, random). Store it in your password manager.
3. Save the password — you'll paste it into one file on the server in step 3.

This mailbox is write-only in practice: the form script logs into it to send
mail out, but no human reads it, and replies from radiology staff go to the
referring dentist, not back here.

---

## 1. Download PHPMailer

Only 3 files are needed.

1. Go to https://github.com/PHPMailer/PHPMailer/releases
2. Download the latest **Source code (zip)** — currently v6.9+.
3. Extract the zip. Inside the extracted folder, open `src/`.
4. You need exactly these three files from `src/`:
   - `Exception.php`
   - `PHPMailer.php`
   - `SMTP.php`

Keep them handy — you'll upload them in step 3.

---

## 2. Connect via SFTP

Use FileZilla, Cyberduck, or WinSCP.

- Host: `access-5019178000.webspace-host.com`
- Port: `22`
- Protocol: `SFTP`
- Username: `su685040`
- Password: (set / reset in IONOS portal → SFTP → Manage)

When you log in, you should see the existing site files (`index.html`,
`cbct-referral.html`, etc.). Whatever directory contains those is the webroot.
All paths below are relative to that webroot.

---

## 3. Upload files

From this working directory, upload to the IONOS webroot in this order:

| Local path                      | Remote path                        | Notes                                                 |
| ------------------------------- | ---------------------------------- | ----------------------------------------------------- |
| `send-cbct.php`                 | `/send-cbct.php`                   | The public endpoint                                   |
| `.htaccess`                     | `/.htaccess`                       | HTTPS + security headers (merge if one already exists) |
| `cbct-referral.html`            | `/cbct-referral.html`              | Updated form (action → `./send-cbct.php` + honeypot)  |
| `_cbct/.htaccess`               | `/_cbct/.htaccess`                 | Deny-all for the private dir                          |
| `_cbct/config.php.example`      | `/_cbct/config.php`                | **Rename on upload** — then edit (see 3a)             |
| PHPMailer `Exception.php`       | `/_cbct/PHPMailer/Exception.php`   | From step 1                                           |
| PHPMailer `PHPMailer.php`       | `/_cbct/PHPMailer/PHPMailer.php`   | From step 1                                           |
| PHPMailer `SMTP.php`            | `/_cbct/PHPMailer/SMTP.php`        | From step 1                                           |

### 3a. Edit `/_cbct/config.php` on the server

Open the file via SFTP (edit in place in FileZilla/WinSCP). Replace the one
placeholder:

```php
'password' => 'REPLACE_WITH_NOREPLY_MAILBOX_PASSWORD',
```

…with the real `noreply@copsondental.co.uk` password from step 0.

Save. Do **not** keep a copy of this file in git — the `.gitignore` in the repo
already excludes it.

### 3b. Check file permissions

On IONOS you normally don't need to touch permissions. If sending fails with
"permission denied" when writing logs or rate-limit data, chmod `/_cbct/` to
`0755` and the files inside to `0644`.

---

## 4. Test from a browser

1. Visit `https://copsondental.co.uk/cbct-referral.html`
2. Check the padlock — must be HTTPS.
3. Fill the form (use real-looking data) and submit.
4. You should see the green **"Thank you. Your referral has been sent…"** alert.
5. Open `radiology@copsondental.co.uk` — the referral should be there within a
   minute, From: *Copson Street Dental - CBCT Referrals <noreply@…>*, with
   Reply-To set to the referring dentist's email.

### What success looks like in the logs

Download `/_cbct/logs/send-cbct.log` via SFTP. You should see lines like:

```
[2026-11-07 12:34:56] SENT ip=203.0.113.45 id=ab12cd34ef
```

### What failure looks like

| Symptom                                              | Likely cause                                     | Fix                                                                             |
| ---------------------------------------------------- | ------------------------------------------------ | ------------------------------------------------------------------------------- |
| Red alert: "problem sending this referral"           | SMTP credentials wrong                           | Re-check `_cbct/config.php` password; try the IONOS webmail login to verify    |
| Red alert: "Request not permitted" (403)             | Testing from a different domain                   | Only submit from `copsondental.co.uk` or `www.copsondental.co.uk`               |
| Green success but no email in `radiology@`           | Email landed in spam, or `From`/`Reply-To` mismatch | Check junk folder; confirm `noreply@` is on IONOS and DNS for domain is at IONOS |
| 429: "too many submissions"                          | Rate limit (5/hr/IP) hit                         | Expected — you've tested a lot. Wait or delete `_cbct/rate-limit.json`         |
| 500: "Server not configured"                         | `_cbct/config.php` missing                       | Re-upload and re-edit per step 3                                                |
| Page loads over HTTP not HTTPS                       | `.htaccess` rewrite rule didn't take              | IONOS sometimes caches; wait, or confirm `mod_rewrite` is on                    |

---

## 5. Once live: things to do once a month

- Download `/_cbct/logs/send-cbct.log` and review for abuse patterns (lots of
  `REJECT_ORIGIN`, `HONEYPOT`, or `RATE_LIMIT` entries are fine — they mean the
  defences are working). Delete old entries.
- Rotate the `noreply@` mailbox password once a year.

---

## 6. If something goes badly wrong

To temporarily switch back to Formspree, change line 180 of
`cbct-referral.html` back to:

```html
<form id="cbct-form" action="https://formspree.io/f/xqppokjp" method="POST" novalidate>
```

and re-upload. The Formspree ID still works; you'd just be back on the 50-free
plan with the submission cap.

---

## What the security hardening does

| Layer                                      | What it stops                                                                    |
| ------------------------------------------ | -------------------------------------------------------------------------------- |
| HTTPS enforcement (`.htaccess`)            | Eavesdropping on patient data in transit                                         |
| HSTS header                                | Browsers refusing to downgrade to HTTP even on first visit (after first success) |
| `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, `Permissions-Policy` | Clickjacking, MIME sniffing, URL leakage, needless browser APIs |
| Deny-all on `/_cbct/`                      | Direct HTTP access to SMTP credentials and logs                                  |
| POST-only + Origin/Referer check           | Cross-site form posting                                                          |
| Honeypot + 3-second timing trap            | Dumb bots                                                                        |
| Rate limit 5/IP/hour                       | Credential-stuffing-style abuse of the endpoint                                  |
| Server-side required-field re-validation   | Client-bypass attacks                                                            |
| Length caps + control-char stripping       | Payload bloat, log injection                                                     |
| CRLF strip + PHPMailer                     | SMTP header injection (sending to arbitrary addresses)                           |
| Dedicated `noreply@` sender                | Even if SMTP credentials leak, attacker can send spam but can't read referrals   |
| Errors logged not echoed                   | Information disclosure through error messages                                    |
