<?php
declare(strict_types=1);

/**
 * Web entry point for the daily SSL certificate check.
 *
 * IONOS Web Hosting cron jobs can only call a URL (HTTP GET), not run a script,
 * so the IONOS cron job calls:
 *
 *   http://www.copsondental.co.uk/cron-ssl-check.php?key=<secret>
 *
 * Deliberately plain http:// (exempted from the HTTPS redirect in .htaccess):
 * if the certificate breaks, an https:// cron call would fail too and the
 * monitor would go silent exactly when it is needed.
 *
 * Protection:
 *   - wrong or missing key  -> 404, as if this file did not exist
 *   - at most one run every 6 hours, even with the right key, so a leaked key
 *     cannot be used to flood info@ with email
 *   - the response is a one-word status; no certificate or error details
 *
 * The real work is in /_cbct/ssl-check.php (blocked from the web). The secret
 * key is in /_cbct/cron-key.php (blocked from the web, not in git).
 */

ini_set('display_errors', '0');
header('Content-Type: text/plain; charset=utf-8');
header('Cache-Control: no-store');
header('X-Robots-Tag: noindex, nofollow');

const MIN_INTERVAL = 6 * 3600;   // seconds between runs

$key_file = __DIR__ . '/_cbct/cron-key.php';
$expected = is_file($key_file) ? (string)(require $key_file) : '';
$given    = (string)($_GET['key'] ?? '');
if (strlen($expected) < 32 || !hash_equals($expected, $given)) {
    http_response_code(404);
    exit;
}

$stamp = __DIR__ . '/_cbct/cron-last-run.txt';
if (is_file($stamp) && time() - (int)filemtime($stamp) < MIN_INTERVAL) {
    http_response_code(429);
    echo "SKIPPED - already ran in the last 6 hours\n";
    exit;
}
@file_put_contents($stamp, gmdate('c') . "\n");

ignore_user_abort(true);   // finish even if the cron caller hangs up early
set_time_limit(300);

define('SSL_CHECK_WEB', true);
$GLOBALS['ssl_check_failed'] = null;

// Swallow everything the check prints; reply with a one-word status instead.
ob_start(function (string $buffer): string {
    $failed = $GLOBALS['ssl_check_failed'] ?? null;
    if ($failed === null) return "ERROR - the check did not finish; see /_cbct/logs/ssl-check.log\n";
    return $failed ? "DONE - but an email failed to send; see /_cbct/logs/ssl-check.log\n" : "OK\n";
});

require __DIR__ . '/_cbct/ssl-check.php';
