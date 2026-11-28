<?php
declare(strict_types=1);

/**
 * Patient-registration endpoint for copsondental.co.uk.
 *
 * Handles BOTH the NHS registration form (register-nhs.html) and the Private
 * registration form (register-private.html). The incoming "type" hidden field
 * selects the destination mailbox and subject line:
 *
 *   type = "NHS Registration"     -> nhs@copsondental.co.uk
 *   type = "Private Registration" -> private@copsondental.co.uk
 *
 * The email is sent via authenticated SMTP from noreply@copsondental.co.uk
 * using the same credentials that send-cbct.php already uses, so no new
 * configuration is required on the server beyond uploading this file.
 *
 * Returns Formspree-compatible JSON ({ok:true} / {errors:[{message:...}]}) so
 * the existing client JS keeps working unchanged.
 *
 * Hardening (mirrors send-cbct.php):
 *   - POST-only; everything else is 405.
 *   - Same-origin check on Origin / Referer.
 *   - Honeypot field (silent accept).
 *   - Timing trap (<3s or >24h since render = silent accept).
 *   - Per-IP rate limit (5 / hour, flat-file store, separate from CBCT's).
 *   - Server-side required-field re-validation.
 *   - Per-field length caps and control-character stripping.
 *   - CRLF stripped so user input cannot inject SMTP headers.
 *   - PHPMailer handles encoding and header assembly.
 *   - Secrets live in /_cbct/config.php which is deny-all via .htaccess.
 *   - Errors are logged, never echoed.
 */

ini_set('display_errors', '0');
ini_set('log_errors', '1');
error_reporting(E_ALL);

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: no-referrer');
header('Cache-Control: no-store');

// Fatal-error catcher: if PHP dies with a parse/fatal/compile error before any
// respond() call, log the real cause server-side and return a generic JSON 500
// so the visitor never sees internal paths or error details.
register_shutdown_function(function () {
    $e = error_get_last();
    if (!$e) return;
    $fatal_types = [E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR];
    if (!in_array($e['type'], $fatal_types, true)) return;
    $summary = sprintf('%s in %s:%d', $e['message'], $e['file'], $e['line']);
    if (function_exists('log_line')) {
        log_line('FATAL ' . str_replace(["\r", "\n"], ' ', $summary));
    }
    if (!headers_sent()) {
        http_response_code(500);
        header('Content-Type: application/json; charset=utf-8');
    }
    echo json_encode(['errors' => [['message' => 'Sorry, there was a problem submitting this registration. Please try again or call us on 0161 434 9129.']]]);
});

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function respond(int $status, array $body): void {
    http_response_code($status);
    echo json_encode($body, JSON_UNESCAPED_SLASHES);
    exit;
}

function log_line(string $line): void {
    $dir = __DIR__ . '/_cbct/logs';
    if (!is_dir($dir)) { @mkdir($dir, 0700, true); }
    $ts = gmdate('Y-m-d H:i:s');
    @file_put_contents($dir . '/send-registration.log', "[$ts] $line\n", FILE_APPEND | LOCK_EX);
}

function client_ip(): string {
    if (!empty($_SERVER['HTTP_CF_CONNECTING_IP'])) {
        $ip = $_SERVER['HTTP_CF_CONNECTING_IP'];
    } else {
        $ip = $_SERVER['REMOTE_ADDR'] ?? '0.0.0.0';
    }
    return filter_var($ip, FILTER_VALIDATE_IP) ?: '0.0.0.0';
}

function field(string $name, int $max_len = 500): string {
    $v = $_POST[$name] ?? '';
    if (!is_string($v)) return '';
    $v = trim($v);
    if (strlen($v) > $max_len) $v = substr($v, 0, $max_len);
    $v = str_replace(["\r\n", "\r"], "\n", $v);
    $v = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $v);
    return $v;
}

function field_array(string $name, int $max_items = 20, int $max_len_each = 200): array {
    $v = $_POST[$name] ?? [];
    if (!is_array($v)) return [];
    $out = [];
    foreach ($v as $item) {
        if (!is_string($item)) continue;
        $item = trim($item);
        if ($item === '') continue;
        if (strlen($item) > $max_len_each) $item = substr($item, 0, $max_len_each);
        $item = str_replace(["\r\n", "\r", "\n"], ' ', $item);
        $item = preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $item);
        $out[] = $item;
        if (count($out) >= $max_items) break;
    }
    return $out;
}

function require_val(string $v, string $label, array &$errs): void {
    if ($v === '') $errs[] = "$label is required.";
}

// ---------------------------------------------------------------------------
// 1. Method
// ---------------------------------------------------------------------------
if (($_SERVER['REQUEST_METHOD'] ?? '') !== 'POST') {
    respond(405, ['errors' => [['message' => 'Method not allowed.']]]);
}

// ---------------------------------------------------------------------------
// 2. Same-origin check (Origin / Referer)
// ---------------------------------------------------------------------------
$allowed_hosts = ['copsondental.co.uk', 'www.copsondental.co.uk'];
$origin_ok = false;
foreach (['HTTP_ORIGIN', 'HTTP_REFERER'] as $hdr) {
    if (!empty($_SERVER[$hdr])) {
        $host = parse_url($_SERVER[$hdr], PHP_URL_HOST);
        if ($host && in_array(strtolower($host), $allowed_hosts, true)) {
            $origin_ok = true;
            break;
        }
    }
}
if (!$origin_ok) {
    log_line('REJECT_ORIGIN ip=' . client_ip());
    respond(403, ['errors' => [['message' => 'Request not permitted.']]]);
}

// ---------------------------------------------------------------------------
// 3. Honeypot
// ---------------------------------------------------------------------------
if (!empty($_POST['website_url'])) {
    log_line('HONEYPOT ip=' . client_ip());
    respond(200, ['ok' => true]);
}

// ---------------------------------------------------------------------------
// 4. Timing trap
// ---------------------------------------------------------------------------
$rendered_at = $_POST['_form_rendered_at'] ?? null;
if ($rendered_at !== null && ctype_digit((string)$rendered_at)) {
    $elapsed_ms = (int)(microtime(true) * 1000) - (int)$rendered_at;
    if ($elapsed_ms < 3000 || $elapsed_ms > 86400000) {
        log_line('REJECT_TIMING ip=' . client_ip() . " elapsed_ms=$elapsed_ms");
        respond(200, ['ok' => true]);
    }
}

// ---------------------------------------------------------------------------
// 5. Rate limit (5 submissions / IP / hour; separate store from CBCT)
// ---------------------------------------------------------------------------
$ip       = client_ip();
$rl_file  = __DIR__ . '/_cbct/rate-limit-reg.json';
$rl_data  = [];
if (is_file($rl_file)) {
    $json    = @file_get_contents($rl_file);
    $rl_data = $json ? (json_decode($json, true) ?: []) : [];
}
$window_start = time() - 3600;
$bucket = array_values(array_filter($rl_data[$ip] ?? [], fn($t) => $t >= $window_start));
if (count($bucket) >= 5) {
    log_line("RATE_LIMIT ip=$ip count=" . count($bucket));
    respond(429, ['errors' => [['message' => 'Too many submissions from this network. Please wait a few minutes and try again, or call the practice on 0161 434 9129.']]]);
}
$bucket[] = time();
$rl_data[$ip] = $bucket;
foreach ($rl_data as $k => $v) {
    $v = array_values(array_filter($v, fn($t) => $t >= $window_start));
    if (empty($v)) { unset($rl_data[$k]); } else { $rl_data[$k] = $v; }
}
@file_put_contents($rl_file, json_encode($rl_data), LOCK_EX);

// ---------------------------------------------------------------------------
// 6. Route by form type
// ---------------------------------------------------------------------------
$form_type = field('type', 50);

$routes = [
    'NHS Registration' => [
        'email'   => 'nhs@copsondental.co.uk',
        'name'    => 'NHS Registrations',
        'subject' => 'New NHS patient registration',
    ],
    'Private Registration' => [
        'email'   => 'private@copsondental.co.uk',
        'name'    => 'Private Registrations',
        'subject' => 'New private patient registration',
    ],
];

if (!isset($routes[$form_type])) {
    log_line("REJECT_TYPE ip=$ip type=" . substr($form_type, 0, 50));
    respond(400, ['errors' => [['message' => 'Unknown form type.']]]);
}
$route = $routes[$form_type];
$is_nhs = ($form_type === 'NHS Registration');

// ---------------------------------------------------------------------------
// 7. Pull fields (common to both forms)
// ---------------------------------------------------------------------------
$title          = field('Title', 20);
$first_name     = field('First-Name', 100);
$surname        = field('Surname', 100);
$dob            = field('Date-Of-Birth', 20);
$contact_number = field('Contact-Number', 50);
$email          = field('Email', 200);
$address        = field('Address', 500);
$postcode       = field('Postcode', 20);
$gp_surgery     = field('GP-Surgery', 200);
$data_consent   = field('dataConsent', 20);

// NHS-only
$nhs_number        = field('NHS-Number', 20);
$pays_for_treatment = field('Pays-For-Treatment', 10);
$exemption_reason  = field('Exemption-Reason', 300);

// Private-only
$interests = field_array('Interest');

// ---------------------------------------------------------------------------
// 8. Server-side validation
// ---------------------------------------------------------------------------
$errors = [];

require_val($title,          'Title',           $errors);
require_val($first_name,     'First name',      $errors);
require_val($surname,        'Surname',         $errors);
require_val($dob,            'Date of birth',   $errors);
require_val($contact_number, 'Contact number',  $errors);
require_val($email,          'Email',           $errors);
require_val($address,        'Address',         $errors);
require_val($postcode,       'Postcode',        $errors);
require_val($gp_surgery,     'GP surgery',      $errors);

if ($data_consent === '') {
    $errors[] = 'You must agree to the data processing terms.';
}
if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
    $errors[] = 'Email is not a valid email address.';
}
if ($dob !== '' && !preg_match('#^(0[1-9]|[12][0-9]|3[01])/(0[1-9]|1[0-2])/\d{4}$#', $dob)) {
    $errors[] = 'Date of birth must be in DD/MM/YYYY format.';
}

if ($is_nhs) {
    require_val($pays_for_treatment, 'NHS payment status', $errors);
    if ($nhs_number !== '') {
        $clean_nhs = preg_replace('/\s+/', '', $nhs_number);
        if (!ctype_digit($clean_nhs) || strlen($clean_nhs) !== 10) {
            $errors[] = 'NHS number must be 10 digits.';
        }
    }
}

if (!empty($errors)) {
    respond(422, ['errors' => array_map(fn($m) => ['message' => $m], $errors)]);
}

// ---------------------------------------------------------------------------
// 9. Build email body
// ---------------------------------------------------------------------------
function row(string $label, string $value): string {
    if ($value === '') return '';
    $label_safe = htmlspecialchars($label, ENT_QUOTES, 'UTF-8');
    $value_safe = nl2br(htmlspecialchars($value, ENT_QUOTES, 'UTF-8'));
    return "<p style='margin:0 0 6px 0'><strong>{$label_safe}:</strong> {$value_safe}</p>\n";
}

$host_safe = htmlspecialchars($_SERVER['HTTP_HOST'] ?? 'copsondental.co.uk', ENT_QUOTES, 'UTF-8');
$ip_safe   = htmlspecialchars($ip, ENT_QUOTES, 'UTF-8');
$type_safe = htmlspecialchars($form_type, ENT_QUOTES, 'UTF-8');

$html_body =
    "<div style='font-family:Arial,sans-serif;color:#1a2530;line-height:1.5'>" .
    "<h2 style='color:#009da6;margin:0 0 12px 0'>{$type_safe}</h2>" .

    "<h3>Patient details</h3>" .
    row('Title',           $title) .
    row('First name',      $first_name) .
    row('Surname',         $surname) .
    row('Date of birth',   $dob) .
    row('Contact number',  $contact_number) .
    row('Email',           $email) .
    row('Address',         $address) .
    row('Postcode',        $postcode) .
    row('GP surgery',      $gp_surgery);

if ($is_nhs) {
    $html_body .=
        "<h3>NHS details</h3>" .
        row('NHS number',          $nhs_number !== '' ? $nhs_number : '(not provided)') .
        row('Pays for treatment',  $pays_for_treatment) .
        row('Exemption reason',    $exemption_reason);
} else {
    $interests_str = empty($interests) ? '(none selected)' : implode(', ', $interests);
    $html_body .=
        "<h3>Areas of interest</h3>" .
        row('Interested in', $interests_str);
}

$html_body .=
    "<h3>Consent</h3>" .
    row('Data processing consent', $data_consent) .

    "<hr style='border:none;border-top:1px solid #ccc;margin:16px 0'>" .
    "<p style='color:#777;font-size:12px;margin:0'>Sent from {$host_safe} at " . gmdate('Y-m-d H:i:s') . " UTC. Submitter IP: {$ip_safe}.</p>" .
    "</div>";

$text_body = strip_tags(
    preg_replace(
        ['/<br\s*\/?>/i', '/<\/p>/i', '/<\/h[1-6]>/i'],
        ["\n", "\n", "\n"],
        $html_body
    )
);

// ---------------------------------------------------------------------------
// 10. Send via SMTP (PHPMailer)
// ---------------------------------------------------------------------------
$config_path = __DIR__ . '/_cbct/config.php';
if (!is_file($config_path)) {
    log_line('CONFIG_MISSING');
    respond(500, ['errors' => [['message' => 'Server not configured. Please contact the practice.']]]);
}
$config = require $config_path;

require_once __DIR__ . '/_cbct/PHPMailer/Exception.php';
require_once __DIR__ . '/_cbct/PHPMailer/PHPMailer.php';
require_once __DIR__ . '/_cbct/PHPMailer/SMTP.php';

try {
    $mail = new PHPMailer\PHPMailer\PHPMailer(true);
    $mail->isSMTP();
    $mail->Host       = $config['smtp']['host'];
    $mail->Port       = (int)$config['smtp']['port'];
    $mail->SMTPAuth   = true;
    $mail->Username   = $config['smtp']['username'];
    $mail->Password   = $config['smtp']['password'];
    $mail->SMTPSecure = PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_STARTTLS;
    $mail->CharSet    = 'UTF-8';
    $mail->Timeout    = 15;

    $mail->setFrom($config['from']['email'], $config['from']['name']);
    $mail->addAddress($route['email'], $route['name']);
    if (filter_var($email, FILTER_VALIDATE_EMAIL)) {
        $reply_name = trim($first_name . ' ' . $surname);
        if ($reply_name === '') $reply_name = $email;
        $mail->addReplyTo($email, $reply_name);
    }

    $subject = $route['subject'];
    $patient_name = trim($first_name . ' ' . $surname);
    if ($patient_name !== '') $subject .= ' - ' . mb_substr($patient_name, 0, 60);
    $mail->Subject = $subject;

    $mail->isHTML(true);
    $mail->Body    = $html_body;
    $mail->AltBody = $text_body;

    $mail->send();
    log_line("SENT ip=$ip type=\"$form_type\" id=" . substr(sha1($patient_name . $dob . microtime(true)), 0, 10));
    respond(200, ['ok' => true]);

} catch (\Throwable $e) {
    log_line("SMTP_ERROR ip=$ip type=\"$form_type\" msg=" . str_replace(["\r", "\n"], ' ', $e->getMessage()));
    respond(502, ['errors' => [['message' => 'Sorry, there was a problem submitting this registration. Please try again or call us on 0161 434 9129.']]]);
}
