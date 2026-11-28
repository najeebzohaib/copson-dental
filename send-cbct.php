<?php
declare(strict_types=1);

/**
 * CBCT referral form endpoint for copsondental.co.uk.
 *
 * Accepts POST from cbct-referral.html, validates, emails to radiology@ via
 * authenticated SMTP from noreply@. Returns Formspree-compatible JSON so the
 * existing client-side success/error UI keeps working.
 *
 * Hardening in this file:
 *   - POST-only; everything else is 405.
 *   - Same-origin check on Origin / Referer.
 *   - Honeypot field (silent accept).
 *   - Timing trap (<3s or >24h since render = silent accept).
 *   - Per-IP rate limit (5 / hour, flat-file store).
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
    @file_put_contents($dir . '/send-cbct.log', "[$ts] $line\n", FILE_APPEND | LOCK_EX);
}

function client_ip(): string {
    // Behind Cloudflare, REMOTE_ADDR is Cloudflare's edge. Prefer CF-Connecting-IP.
    // (Trivially spoofable if Cloudflare is ever disabled — acceptable for rate-limit only.)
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
    // Strip control characters except tab/LF; collapse CRLF into LF so nothing
    // user-supplied can inject an email header.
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
// 3. Honeypot (bots fill, humans do not; hidden via CSS in the HTML)
// ---------------------------------------------------------------------------
if (!empty($_POST['website_url'])) {
    log_line('HONEYPOT ip=' . client_ip());
    respond(200, ['ok' => true]); // pretend success so bots don't tune their payload
}

// ---------------------------------------------------------------------------
// 4. Timing trap
// ---------------------------------------------------------------------------
$rendered_at = $_POST['_form_rendered_at'] ?? null;
if ($rendered_at !== null && ctype_digit((string)$rendered_at)) {
    $elapsed_ms = (int)(microtime(true) * 1000) - (int)$rendered_at;
    if ($elapsed_ms < 3000 || $elapsed_ms > 86400000) {
        log_line('REJECT_TIMING ip=' . client_ip() . " elapsed_ms=$elapsed_ms");
        respond(200, ['ok' => true]); // silent accept
    }
}

// ---------------------------------------------------------------------------
// 5. Rate limit (5 submissions / IP / hour)
// ---------------------------------------------------------------------------
$ip       = client_ip();
$rl_file  = __DIR__ . '/_cbct/rate-limit.json';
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
// 6. Pull fields with length caps
// ---------------------------------------------------------------------------
$referring_dentist  = field('Referring-Dentist', 200);
$gdc_number         = field('GDC-Number', 50);
$practice_name      = field('Practice-Name', 200);
$professional_email = field('Professional-Email', 200);
$practice_telephone = field('Practice-Telephone', 50);
$practice_postcode  = field('Practice-Postcode', 20);
$practice_address   = field('Practice-Address', 500);
$date_of_referral   = field('Date-Of-Referral', 20);

$patient_name       = field('Patient-Full-Name', 200);
$patient_dob        = field('Patient-DOB', 20);
$patient_gender     = field('Patient-Gender', 20);
$patient_telephone  = field('Patient-Telephone', 50);
$patient_email      = field('Patient-Email', 200);

$exam_type          = field('Examination-Type', 200);
$fov                = field('CBCT-Field-Of-View', 200);
$region             = field('Region-Of-Interest', 500);
$urgency            = field('Urgency', 20);
$urgency_reason     = field('Urgency-Reason', 500);

$implant_guided     = field('Implant-Guided-Surgery', 10);
$stent_required     = field('Stent-Required', 10);
$stent_option       = field('Stent-Option', 100);
$justification      = field_array('Justification-For-Xray');

$presenting_symptoms = field('Presenting-Symptoms', 2000);
$clinical_question   = field('Clinical-Question', 2000);

$pregnancy_status   = field('Pregnancy-Status', 20);
$support_needs      = field('Support-Needs', 500);

$reporting_pref     = field('Reporting-Preference', 200);
$delivery_method    = field('Delivery-Method', 100);
$payer              = field('Payer', 100);
$billing_reference  = field('Billing-Reference', 500);

$referrer_decl      = field('Referrer-Declaration', 20);
$referrer_signature = field('Referrer-Signature', 200);
$privacy_consent    = field('Privacy-Consent', 20);

// ---------------------------------------------------------------------------
// 7. Server-side required-field validation
// ---------------------------------------------------------------------------
$errors = [];

require_val($referring_dentist,   'Referring dentist',    $errors);
require_val($gdc_number,          'GDC number',           $errors);
require_val($practice_name,       'Practice name',        $errors);
require_val($professional_email,  'Professional email',   $errors);
require_val($practice_telephone,  'Practice telephone',   $errors);
require_val($practice_postcode,   'Practice postcode',    $errors);
require_val($practice_address,    'Practice address',     $errors);
require_val($date_of_referral,    'Date of referral',     $errors);
require_val($patient_name,        'Patient full name',    $errors);
require_val($patient_dob,         'Patient date of birth', $errors);
require_val($patient_gender,      'Patient gender',       $errors);
require_val($exam_type,           'Examination type',     $errors);
require_val($urgency,             'Urgency',              $errors);
require_val($implant_guided,      'Implant guided surgery', $errors);
require_val($stent_required,      'Stent required',       $errors);
require_val($presenting_symptoms, 'Presenting symptoms',  $errors);
require_val($clinical_question,   'Clinical question',    $errors);
require_val($reporting_pref,      'Reporting preference', $errors);
require_val($delivery_method,     'Delivery method',      $errors);
require_val($payer,               'Payer',                $errors);
require_val($referrer_decl,       'Referrer declaration', $errors);
require_val($referrer_signature,  'Referrer signature',   $errors);
require_val($privacy_consent,     'Privacy consent',      $errors);

if (empty($justification)) {
    $errors[] = 'Please select at least one justification for the X-ray.';
}
if (strcasecmp($stent_required, 'yes') === 0 && $stent_option === '') {
    $errors[] = 'Please select a stent option when a stent will be worn.';
}
if (stripos($exam_type, 'CBCT') === 0 && $fov === '') {
    $errors[] = 'CBCT field of view is required when CBCT is selected.';
}
if ($professional_email !== '' && !filter_var($professional_email, FILTER_VALIDATE_EMAIL)) {
    $errors[] = 'Professional email is not a valid email address.';
}
if ($patient_email !== '' && !filter_var($patient_email, FILTER_VALIDATE_EMAIL)) {
    $errors[] = 'Patient email is not a valid email address.';
}
if (strcasecmp($urgency, 'urgent') === 0 && $urgency_reason === '') {
    $errors[] = 'Please provide a reason when the referral is marked urgent.';
}
if (stripos($payer, 'practice') !== false && $billing_reference === '') {
    $errors[] = 'Billing reference is required when the referring practice is paying.';
}

if (!empty($errors)) {
    respond(422, ['errors' => array_map(fn($m) => ['message' => $m], $errors)]);
}

// ---------------------------------------------------------------------------
// 8. Build email body
// ---------------------------------------------------------------------------
function row(string $label, string $value): string {
    if ($value === '') return '';
    $label_safe = htmlspecialchars($label, ENT_QUOTES, 'UTF-8');
    $value_safe = nl2br(htmlspecialchars($value, ENT_QUOTES, 'UTF-8'));
    return "<p style='margin:0 0 6px 0'><strong>{$label_safe}:</strong> {$value_safe}</p>\n";
}

$host_safe = htmlspecialchars($_SERVER['HTTP_HOST'] ?? 'copsondental.co.uk', ENT_QUOTES, 'UTF-8');
$ip_safe   = htmlspecialchars($ip, ENT_QUOTES, 'UTF-8');

$html_body =
    "<div style='font-family:Arial,sans-serif;color:#1a2530;line-height:1.5'>" .
    "<h2 style='color:#009da6;margin:0 0 12px 0'>New OPG / CBCT referral</h2>" .

    "<h3>1. Referring dentist and practice</h3>" .
    row('Referring dentist',  $referring_dentist) .
    row('GDC number',         $gdc_number) .
    row('Practice name',      $practice_name) .
    row('Professional email', $professional_email) .
    row('Practice telephone', $practice_telephone) .
    row('Practice postcode',  $practice_postcode) .
    row('Practice address',   $practice_address) .
    row('Date of referral',   $date_of_referral) .

    "<h3>2. Patient details</h3>" .
    row('Patient full name', $patient_name) .
    row('Date of birth',     $patient_dob) .
    row('Gender',            $patient_gender) .
    row('Telephone',         $patient_telephone) .
    row('Email',             $patient_email) .

    "<h3>3. Examination requested</h3>" .
    row('Examination',               $exam_type) .
    row('CBCT field of view',        $fov) .
    row('Region / teeth',            $region) .
    row('Urgency',                   $urgency) .
    row('Urgency reason',            $urgency_reason) .
    row('Implant guided surgery',    $implant_guided) .
    row('Stent required',            $stent_required) .
    row('Stent option',              $stent_option) .

    "<h3>4. Clinical indication and justification (IR(ME)R)</h3>" .
    row('Justification for X-ray', empty($justification) ? '' : implode(', ', $justification)) .
    row('Presenting symptoms', $presenting_symptoms) .
    row('Clinical question',   $clinical_question) .

    "<h3>5. Additional patient information</h3>" .
    row('Pregnancy possibility', $pregnancy_status) .
    row('Support needs',         $support_needs) .

    "<h3>6. Radiographic reporting and compliance</h3>" .
    row('Reporting arrangement', $reporting_pref) .

    "<h3>7. Delivery and payment</h3>" .
    row('Delivery',          $delivery_method) .
    row('Payer',             $payer) .
    row('Billing reference', $billing_reference) .

    "<h3>8. Referrer declaration</h3>" .
    row('Declaration',       $referrer_decl) .
    row('Typed signature',   $referrer_signature) .

    "<h3>9. Privacy and submission</h3>" .
    row('Privacy consent',   $privacy_consent) .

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
// 9. Send via SMTP (PHPMailer)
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
    $mail->addAddress($config['to']['email'], $config['to']['name']);
    if (filter_var($professional_email, FILTER_VALIDATE_EMAIL)) {
        $reply_name = $referring_dentist !== '' ? $referring_dentist : $professional_email;
        $mail->addReplyTo($professional_email, $reply_name);
    }

    $subject = 'New OPG / CBCT referral';
    if ($patient_name !== '')               $subject .= ' - ' . mb_substr($patient_name, 0, 60);
    if (strcasecmp($urgency, 'urgent') === 0) $subject  = '[URGENT] ' . $subject;
    $mail->Subject = $subject;

    $mail->isHTML(true);
    $mail->Body    = $html_body;
    $mail->AltBody = $text_body;

    $mail->send();
    log_line("SENT ip=$ip id=" . substr(sha1($patient_name . $patient_dob . microtime(true)), 0, 10));
    respond(200, ['ok' => true]);

} catch (\Throwable $e) {
    log_line("SMTP_ERROR ip=$ip msg=" . str_replace(["\r", "\n"], ' ', $e->getMessage()));
    respond(502, ['errors' => [['message' => 'Sorry, there was a problem sending this referral. Please try again or call us on 0161 434 9129.']]]);
}
