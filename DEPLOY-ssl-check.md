# SSL certificate monitor — deploy guide

`_cbct/ssl-check.php` checks the website's SSL certificate once a day and emails
**info@copsondental.co.uk** when there is a problem or an expiry is coming up.

IONOS does not auto-renew or auto-assign the certificate and sends no reminders.
In Nov–Dec 2026 the site was down (ERR_SSL_PROTOCOL_ERROR) because a renewed
certificate was never assigned to the domain. This monitor is the safety net.

## What it emails

| When | Email |
|---|---|
| First run | "Website SSL monitor is now active" (confirms cron + email work) |
| 30, 14, 7, 3, 1 day(s) before expiry | "Action needed: … expires in N days" (once per step) |
| Every day while broken (no certificate, expired, untrusted, unreachable) | "URGENT: … SSL certificate problem" |
| When a problem is fixed | "Resolved: … working again" |
| 1st of each month | "Monthly check: … OK" (proves the monitor is still alive) |

It uses the existing `noreply@` SMTP login in `/_cbct/config.php` and the bundled
`/_cbct/PHPMailer/`, so **no new configuration or passwords are needed**.

## 1. Upload (SFTP)

| Local file | Upload to |
|---|---|
| `_cbct/ssl-check.php` | `/public/_cbct/ssl-check.php` |
| `_cbct/cron-key.php` (secret, not in git) | `/public/_cbct/cron-key.php` |
| `cron-ssl-check.php` | `/public/cron-ssl-check.php` |
| `.htaccess` | `/public/.htaccess` (adds the http exception below) |

`/_cbct/` is blocked from the web. The only way in is `cron-ssl-check.php`,
which needs the secret key and runs at most once every 6 hours.

## 2. Create the cron job in IONOS

IONOS Web Hosting cron jobs call a URL (HTTP GET); they cannot run a script.

1. IONOS → **Hosting** → **Cron Jobs** → **Create cron job**.
2. Domain: **www.copsondental.co.uk**
3. Path: `/cron-ssl-check.php?key=<the key in _cbct/cron-key.php>`
4. If IONOS lets you choose, use **http://**, not https://. The script must still be
   reachable when the certificate is broken, which is when it matters most.
   `.htaccess` exempts this one URL from the HTTPS redirect for that reason.
5. Schedule: **daily**, e.g. **08:00**. Save.

The URL replies with one word: `OK`, `SKIPPED` (ran less than 6 hours ago),
`DONE - but an email failed`, or `ERROR`. A wrong key gets a 404.

## 3. Confirm it works

- After the first run you should receive **"Website SSL monitor is now active"**
  at info@. To trigger it at once, open the full cron URL in a browser once.
  It should say `OK`. The 6-hour limit means the 08:00 run still goes ahead
  as long as you test before 02:00.
- If it doesn't arrive, check the junk folder, then the log at
  `/public/_cbct/logs/ssl-check.log` (download via SFTP).

## Notes

- Runtime files (`_cbct/ssl-check-state.json`, `_cbct/logs/`) are created on the
  server and are git-ignored.
- Deleting `ssl-check-state.json` makes the next run behave as a first run
  (sends the "now active" email again), which is a handy way to re-test.
- Options for anyone with command-line access: `--dry-run` (print, send
  nothing) and `--test-email` (send one test email).
- If you stop receiving the monthly email on the 1st, the cron job has stopped.
- To change the key: edit `_cbct/cron-key.php`, upload it, and update the cron URL.
- Runtime files on the server: `_cbct/ssl-check-state.json`, `_cbct/cron-last-run.txt`, `_cbct/logs/` (all git-ignored).
