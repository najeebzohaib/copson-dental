<?php
declare(strict_types=1);

/**
 * Daily SSL certificate monitor for copsondental.co.uk.
 *
 * IONOS does not auto-renew or auto-assign the certificate and sends no
 * reminders. In Nov-Dec 2026 the site went down with ERR_SSL_PROTOCOL_ERROR
 * for weeks because the renewed certificate was never attached to the domain.
 * This script exists so that never goes unnoticed again.
 *
 * Run once a day from an IONOS cron job (see DEPLOY-ssl-check.md). It:
 *   - connects to each hostname on port 443 and reads the certificate
 *   - emails ALERT_TO when the certificate is 30 / 14 / 7 / 3 / 1 day(s) from
 *     expiry (one email per step, not every day)
 *   - emails ALERT_TO EVERY DAY while there is a problem: no certificate, a
 *     certificate that is expired / untrusted / for the wrong name, or the
 *     site cannot be reached over HTTPS
 *   - emails once when a problem is resolved
 *   - emails a short "still watching" heartbeat on the 1st of each month, so a
 *     silent monitor (e.g. the cron job was deleted) is noticed too
 *
 * Mail goes through the same noreply@ SMTP account and bundled PHPMailer that
 * send-cbct.php uses (/_cbct/config.php, /_cbct/PHPMailer/), so no new
 * configuration is needed on the server.
 *
 * Command-line options (for testing over SSH or a one-off cron run):
 *   --dry-run     check and print what would be emailed, send nothing,
 *                 do not update the state file
 *   --test-email  send one test email to confirm delivery works, then stop
 *
 * This file lives in /_cbct/, which .htaccess blocks from the web, and it also
 * refuses to run unless started from the command line (cron).
 */

// Refuse direct web requests. The only web route in is /cron-ssl-check.php,
// which checks a secret key and defines SSL_CHECK_WEB before including this
// file. (Checked via REQUEST_METHOD rather than PHP_SAPI, because some hosts
// run CLI cron jobs with a CGI build of PHP.)
$via_web = isset($_SERVER['REQUEST_METHOD']);
if ($via_web && !defined('SSL_CHECK_WEB')) {
    http_response_code(404);
    exit;
}

ini_set('display_errors', $via_web ? '0' : '1');
ini_set('html_errors', '0');   // keep logged error text plain, even in web mode
error_reporting(E_ALL);

// ---------------------------------------------------------------------------
// Settings
// ---------------------------------------------------------------------------

const HOSTS          = ['www.copsondental.co.uk', 'copsondental.co.uk'];
const ALERT_TO       = 'info@copsondental.co.uk';
const ALERT_TO_NAME  = 'Copson Street Dental';
const FROM_NAME      = 'Copson Street Dental - Website Monitor';
const WARN_DAYS      = [30, 14, 7, 3, 1];   // reminder steps before expiry
const CONNECT_TIMEOUT = 20;                 // seconds
// Seconds to wait before re-checking a failure (shorter when run by an HTTP
// cron call, so the request finishes well within the caller's timeout).
define('RETRY_DELAY', $via_web ? 20 : 60);
const STATE_FILE     = __DIR__ . '/ssl-check-state.json';
const LOG_FILE       = __DIR__ . '/logs/ssl-check.log';
const FIX_HINT       = 'To fix: log in to IONOS > Domains & SSL > copsondental.co.uk > SSL certificate. '
                     . 'If it says "Activate", click it and assign the *.copsondental.co.uk certificate '
                     . '(check the www address too). If the certificate has expired, renew it first, then assign it.';

// Options only from the real command line: on some servers PHP fills $argv
// from a web request's query string, so a web call must never read it.
$args    = $via_web ? [] : array_slice($argv ?? [], 1);
$dry_run = in_array('--dry-run', $args, true);
$test    = in_array('--test-email', $args, true);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function log_line(string $line): void {
    $dir = dirname(LOG_FILE);
    if (!is_dir($dir)) { @mkdir($dir, 0700, true); }
    $ts = gmdate('Y-m-d H:i:s');
    @file_put_contents(LOG_FILE, "[$ts] $line\n", FILE_APPEND | LOCK_EX);
    echo "[$ts] $line\n";
}

/**
 * Connect to $url, collecting EVERY PHP warning raised on the way (OpenSSL
 * reports its real reason, e.g. "certificate verify failed", in an earlier
 * warning than the final, vague "Unable to connect ... (Unknown error)").
 * Returns [stream|false, 'warning 1 | warning 2 | ...'].
 */
function connect(string $url, $ctx): array {
    $warnings = [];
    set_error_handler(function ($no, $msg) use (&$warnings) {
        $warnings[] = trim(preg_replace('/^stream_socket_client\(\): /', '', $msg));
        return true;
    });
    $errno = 0; $errstr = '';
    try {
        $fp = stream_socket_client($url, $errno, $errstr, CONNECT_TIMEOUT, STREAM_CLIENT_CONNECT, $ctx);
    } finally {
        restore_error_handler();
    }
    if ($errstr !== '' && !in_array($errstr, $warnings, true)) $warnings[] = $errstr;
    return [$fp, str_replace(["\r", "\n"], ' ', implode(' | ', $warnings))];
}

/**
 * Open a TLS connection to $host and return the certificate details, or an
 * 'error' describing why there is no usable certificate.
 *
 * Two handshakes: the first skips verification so we can still read an
 * expired / wrong-name certificate and report its details; the second does a
 * full browser-style verification to catch anything else browsers reject.
 */
function check_host(string $host): array {
    $result = ['host' => $host, 'error' => null, 'expires' => null, 'days_left' => null,
               'serial' => null, 'subject' => null, 'issuer' => null];

    $ctx = stream_context_create(['ssl' => [
        'capture_peer_cert' => true,
        'verify_peer'       => false,
        'verify_peer_name'  => false,
        'SNI_enabled'       => true,
        'peer_name'         => $host,
    ]]);
    [$fp, $detail] = connect("ssl://$host:443", $ctx);
    $cert = null;
    if ($fp) {
        // NB: when the server hangs up mid-handshake without a certificate (the
        // Dec 2026 IONOS fault), PHP can still return an open stream - just one
        // with no encryption and no certificate. Treat that as a failed handshake.
        $cert = stream_context_get_params($fp)['options']['ssl']['peer_certificate'] ?? null;
        fclose($fp);
        if (!$cert && $detail === '') $detail = 'handshake ended without a certificate';
    }
    if (!$cert) {
        // Tell "server unreachable" apart from "server reachable but no certificate".
        [$tcp, $tcp_detail] = connect("tcp://$host:443", stream_context_create());
        if ($tcp) {
            fclose($tcp);
            $result['error'] = 'The server is reachable but did not complete a secure (HTTPS) connection, '
                             . 'so it is probably sending no certificate at all - browsers show '
                             . "ERR_SSL_PROTOCOL_ERROR. (Technical detail: $detail)";
        } else {
            $result['error'] = 'The website could not be reached at all on port 443 (the hosting may be '
                             . 'down, or the domain\'s DNS settings may have changed). This may not be a '
                             . "certificate problem, but the site is not loading. (Technical detail: $tcp_detail)";
        }
        return $result;
    }

    $info = openssl_x509_parse($cert);
    if (!$info) {
        $result['error'] = 'The server sent a certificate that could not be read.';
        return $result;
    }

    $expires_ts            = (int)$info['validTo_time_t'];
    $result['expires']     = gmdate('j F Y', $expires_ts);
    $result['days_left']   = (int)floor(($expires_ts - time()) / 86400);
    $result['serial']      = (string)($info['serialNumberHex'] ?? $info['serialNumber'] ?? '');
    $result['subject']     = (string)($info['subject']['CN'] ?? '');
    $result['issuer']      = (string)($info['issuer']['O'] ?? $info['issuer']['CN'] ?? '');

    if ($expires_ts <= time()) {
        $result['error'] = "The certificate EXPIRED on {$result['expires']}. Browsers are showing a security warning.";
        return $result;
    }

    // Full verification, as a browser would do it.
    $ctx2 = stream_context_create(['ssl' => [
        'verify_peer'      => true,
        'verify_peer_name' => true,
        'SNI_enabled'      => true,
        'peer_name'        => $host,
    ]]);
    [$fp2, $detail] = connect("ssl://$host:443", $ctx2);
    if (!$fp2) {
        $result['error'] = "A certificate is present (for {$result['subject']}, expires {$result['expires']}) "
                         . 'but browsers will not trust it - for example it is for the wrong name or the '
                         . "certificate chain is incomplete. (Technical detail: $detail)";
        return $result;
    }
    fclose($fp2);
    return $result;
}

/**
 * check_host(), but a failure is re-checked after RETRY_DELAY seconds so a
 * momentary network blip does not send a false URGENT email.
 */
function check_host_confirmed(string $host): array {
    $r = check_host($host);
    if ($r['error'] !== null && RETRY_DELAY > 0) {
        log_line("RETRY $host in " . RETRY_DELAY . "s after: {$r['error']}");
        sleep(RETRY_DELAY);
        $r = check_host($host);
    }
    return $r;
}

function load_state(): array {
    if (!is_file(STATE_FILE)) return [];
    $s = json_decode((string)@file_get_contents(STATE_FILE), true);
    return is_array($s) ? $s : [];
}

function save_state(array $state): void {
    @file_put_contents(STATE_FILE, json_encode($state, JSON_PRETTY_PRINT), LOCK_EX);
}

function send_mail(string $subject, string $text): void {
    $config_path = __DIR__ . '/config.php';
    if (!is_file($config_path)) {
        throw new RuntimeException('config.php missing - cannot send email');
    }
    $config = require $config_path;
    require_once __DIR__ . '/PHPMailer/Exception.php';
    require_once __DIR__ . '/PHPMailer/PHPMailer.php';
    require_once __DIR__ . '/PHPMailer/SMTP.php';

    $mail = new PHPMailer\PHPMailer\PHPMailer(true);
    $mail->isSMTP();
    $mail->Host       = $config['smtp']['host'];
    $mail->Port       = (int)$config['smtp']['port'];
    $mail->SMTPAuth   = true;
    $mail->Username   = $config['smtp']['username'];
    $mail->Password   = $config['smtp']['password'];
    $mail->SMTPSecure = PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_STARTTLS;
    $mail->CharSet    = 'UTF-8';
    $mail->Timeout    = 20;
    $mail->setFrom($config['from']['email'], FROM_NAME);
    $mail->addAddress(ALERT_TO, ALERT_TO_NAME);
    $mail->Subject = $subject;
    $mail->isHTML(false);
    $mail->Body    = $text;
    $mail->send();
}

function describe(array $r): string {
    if ($r['error']) return "{$r['host']}: PROBLEM - {$r['error']}";
    return "{$r['host']}: OK - certificate for {$r['subject']} from {$r['issuer']}, "
         . "expires {$r['expires']} ({$r['days_left']} days left)";
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------

$footer = "\n\n--\nThis is an automatic message from the daily SSL check on the website hosting "
        . "(/_cbct/ssl-check.php, run by an IONOS cron job). IONOS does not renew or "
        . "assign the certificate automatically and sends no reminders, so this is the "
        . "only warning you will get.";

if ($test) {
    $lines = array_map('describe', array_map('check_host_confirmed', HOSTS));
    try {
        send_mail('Website SSL monitor - test email',
                  "This is a test email from the website SSL monitor. If you are reading it, alerts will reach you.\n\n"
                  . "Current status:\n" . implode("\n", $lines) . $footer);
        log_line('TEST_EMAIL sent to ' . ALERT_TO);
    } catch (\Throwable $e) {
        log_line('TEST_EMAIL FAILED: ' . str_replace(["\r", "\n"], ' ', $e->getMessage()));
        exit(1);
    }
    exit(0);
}

// Without PHP's openssl extension every check would fail, and the emails would
// wrongly blame the website. Report it as a fault in the monitor instead.
if (!extension_loaded('openssl')) {
    log_line('MONITOR_ERROR openssl extension not loaded - cannot check certificates');
    if (!$dry_run) {
        try {
            send_mail('Website SSL monitor cannot run - needs attention',
                "The daily SSL check could not run because PHP's openssl extension is not available on the "
                . "hosting. This is a problem with the monitor, NOT with the website, but until it is fixed "
                . "certificate problems will not be detected.\n\n"
                . "To fix: in IONOS, check the PHP version selected for the website / cron job and choose a "
                . "current 8.x version (openssl is normally included)." . $footer);
        } catch (\Throwable $e) {
            log_line('EMAIL_FAILED monitor-error msg=' . str_replace(["\r", "\n"], ' ', $e->getMessage()));
        }
    }
    $GLOBALS['ssl_check_failed'] = true;
    exit(1);
}

$first_run = !is_file(STATE_FILE);
$state     = load_state();
$results   = array_map('check_host_confirmed', HOSTS);
$emails    = [];   // [subject, body]

if ($first_run) {
    // Confirms the cron job and email delivery both work, without needing SSH.
    $emails[] = [
        'Website SSL monitor is now active',
        "The daily SSL certificate check for copsondental.co.uk is now running, and alerts will be sent to this address.\n\n"
        . "You will get an email:\n"
        . "  - 30, 14, 7, 3 and 1 day(s) before the certificate expires\n"
        . "  - every day while the website has a certificate problem, and once when it is fixed\n"
        . "  - on the 1st of each month, confirming the monitor is still running\n\n"
        . "Current status:\n" . implode("\n", array_map('describe', $results)) . $footer,
    ];
}

$problems = array_values(array_filter($results, fn($r) => $r['error'] !== null));
$had_problem = !empty($state['problem']);

if ($problems) {
    // Something is broken right now: alert every day until it is fixed.
    $emails[] = [
        'URGENT: copsondental.co.uk SSL certificate problem - website not loading securely',
        "The daily check found a problem with the website's SSL certificate. Visitors will see an "
        . "error or security warning instead of the website until this is fixed.\n\n"
        . implode("\n\n", array_map('describe', $results)) . "\n\n" . FIX_HINT
        . "\n\nYou will get this email every day until the problem is resolved." . $footer,
    ];
    $state['problem'] = true;
} else {
    if ($had_problem) {
        $emails[] = [
            'Resolved: copsondental.co.uk SSL certificate is working again',
            "The website's SSL certificate is working again.\n\n"
            . implode("\n", array_map('describe', $results)) . $footer,
        ];
    }
    $state['problem'] = false;

    // Expiry reminders: one email per step in WARN_DAYS, using the soonest-expiring host.
    usort($results, fn($a, $b) => $a['days_left'] <=> $b['days_left']);
    $soonest = $results[0];

    // A new certificate (different serial) resets the reminder steps.
    if (($state['serial'] ?? null) !== $soonest['serial']) {
        $state['serial'] = $soonest['serial'];
        $state['warned_step'] = null;
    }

    $step = null;
    foreach (WARN_DAYS as $d) {
        if ($soonest['days_left'] <= $d) $step = $d;   // ends on the smallest step reached
    }
    $warned = $state['warned_step'] ?? null;
    if ($step !== null && ($warned === null || $step < $warned)) {
        $days = $soonest['days_left'];
        $when = $days <= 1 ? 'TOMORROW OR SOONER' : "in $days days";
        $emails[] = [
            "Action needed: copsondental.co.uk SSL certificate expires $when ({$soonest['expires']})",
            "The website's SSL certificate expires on {$soonest['expires']} ($days days left). "
            . "When it expires, the website will stop loading and visitors will see a security error.\n\n"
            . "Please renew it in IONOS before then, and make sure the renewed certificate is ASSIGNED "
            . "to the domain - in 2026 a renewal was issued but never assigned, and the site went down.\n\n"
            . FIX_HINT . "\n\nCurrent status:\n" . implode("\n", array_map('describe', $results)) . $footer,
        ];
        $state['warned_step'] = $step;
    } elseif (gmdate('j') === '1' && ($state['heartbeat'] ?? '') !== gmdate('Y-m')) {
        // Monthly "still watching" note, so a dead monitor gets noticed.
        $emails[] = [
            "Monthly check: copsondental.co.uk SSL certificate OK (expires {$soonest['expires']})",
            "Monthly confirmation that the website SSL monitor is running and everything is fine.\n\n"
            . implode("\n", array_map('describe', $results)) . "\n\n"
            . "If you stop receiving this email on the 1st of each month, the monitor itself has stopped - "
            . "check the cron job in IONOS (Hosting > Cron Jobs)." . $footer,
        ];
        $state['heartbeat'] = gmdate('Y-m');
    }
}

foreach ($results as $r) log_line(describe($r));

if ($dry_run) {
    foreach ($emails as [$subject, $body]) {
        echo "\n===== WOULD EMAIL " . ALERT_TO . " =====\nSubject: $subject\n\n$body\n";
    }
    if (!$emails) echo "\n(no email would be sent today)\n";
    exit(0);
}

$failed = false;
foreach ($emails as [$subject, $body]) {
    try {
        send_mail($subject, $body);
        log_line("EMAIL_SENT subject=\"$subject\"");
    } catch (\Throwable $e) {
        $failed = true;
        log_line("EMAIL_FAILED subject=\"$subject\" msg=" . str_replace(["\r", "\n"], ' ', $e->getMessage()));
    }
}

// Only record that a reminder/heartbeat went out if it actually did, so a
// failed send is retried tomorrow.
if (!$failed) save_state($state);
$GLOBALS['ssl_check_failed'] = $failed;   // read by cron-ssl-check.php
exit($failed ? 1 : 0);
