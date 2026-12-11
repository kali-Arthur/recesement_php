<?php
/**
 * Utilitaires communs de sécurité et protocole HTTP — ISESTMA Yaoundé
 * Institut Supérieur d'Études Scientifiques, Technologiques et Managériales
 * Direction des Systèmes d'Information (DSI) — ISESTMA
 */

declare(strict_types=1);

// Masquage absolu des erreurs à l'écran (CWE-209 : Protection anti-divulgation)
ini_set('display_errors', '0');
ini_set('display_startup_errors', '0');
error_reporting(E_ALL);
ini_set('log_errors', '1');
if (function_exists('header_remove')) {
    header_remove('X-Powered-By');
}

// Polyfills natifs si l'extension mbstring n'est pas activée (zéro dépendance externe)
if (!defined('MB_CASE_TITLE')) { define('MB_CASE_TITLE', 2); }
if (!function_exists('mb_strlen')) {
    function mb_strlen(string $str, ?string $encoding = null): int { return strlen($str); }
}
if (!function_exists('mb_substr')) {
    function mb_substr(string $str, int $start, ?int $length = null, ?string $encoding = null): string {
        return $length === null ? substr($str, $start) : substr($str, $start, $length);
    }
}
if (!function_exists('mb_strtolower')) {
    function mb_strtolower(string $str, ?string $encoding = null): string { return strtolower($str); }
}
if (!function_exists('mb_strtoupper')) {
    function mb_strtoupper(string $str, ?string $encoding = null): string { return strtoupper($str); }
}
if (!function_exists('mb_convert_case')) {
    function mb_convert_case(string $str, int $mode, ?string $encoding = null): string {
        return ucwords(strtolower($str));
    }
}

require_once __DIR__ . '/config.php';

/**
 * Détermine l'adresse IP réelle du client.
 */
function client_ip(): string {
    $peer = $_SERVER['REMOTE_ADDR'] ?? '127.0.0.1';
    if (in_array($peer, TRUSTED_PROXIES, true) && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $parts = explode(',', $_SERVER['HTTP_X_FORWARDED_FOR']);
        $first = trim($parts[0]);
        if (filter_var($first, FILTER_VALIDATE_IP)) {
            return $first;
        }
    }
    return $peer;
}

/**
 * Vérifie si la connexion actuelle est sécurisée par HTTPS.
 */
function is_https(): bool {
    if (FORCE_HTTPS) {
        return true;
    }
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if (isset($_SERVER['SERVER_PORT']) && (int)$_SERVER['SERVER_PORT'] === 443) {
        return true;
    }
    $peer = $_SERVER['REMOTE_ADDR'] ?? '';
    if (in_array($peer, TRUSTED_PROXIES, true) &&
        !empty($_SERVER['HTTP_X_FORWARDED_PROTO']) &&
        strtolower($_SERVER['HTTP_X_FORWARDED_PROTO']) === 'https') {
        return true;
    }
    return false;
}

/**
 * Envoie un jeu complet d'en-têtes HTTP de sécurité.
 */
function send_security_headers(?string $nonce = null): void {
    if (headers_sent()) {
        return;
    }
    if (function_exists('header_remove')) {
        header_remove('X-Powered-By');
    }
    header('Server: ISESTMA-Secure');
    $scriptSrc = $nonce ? "'self' 'unsafe-inline' 'nonce-{$nonce}'" : "'self' 'unsafe-inline'";
    header("Content-Security-Policy: default-src 'self' 'unsafe-inline' data:; script-src {$scriptSrc}; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'; object-src 'none'");
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
}

/**
 * Émet une réponse JSON standardisée avec en-têtes sécurisés.
 */
function send_json(mixed $data, int $status = 200, array $extraHeaders = []): void {
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate');
    foreach ($extraHeaders as $k => $v) {
        header("$k: $v");
    }
    send_security_headers();
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

/**
 * Lit et valide le corps d'une requête JSON ou formulaires.
 */
function read_json(): array {
    $cType = $_SERVER['CONTENT_TYPE'] ?? '';
    $cType = strtolower(trim(explode(';', $cType)[0]));

    // Accepte form-urlencoded ou multipart si envoyé par formulaire traditionnel
    if ($cType === 'application/x-www-form-urlencoded' || str_starts_with($cType, 'multipart/form-data')) {
        return [$_POST, null];
    }

    $raw = file_get_contents('php://input');
    if (($raw === false || $raw === '') && PHP_SAPI === 'cli') {
        $raw = file_get_contents('php://stdin');
    }
    if ($raw === false || strlen($raw) > MAX_BODY_SIZE) {
        return [null, "Requête trop volumineuse (max " . (MAX_BODY_SIZE / 1024) . " Ko)."];
    }

    if (trim($raw) === '') {
        return [[], null];
    }

    $data = json_decode($raw, true);
    if (!is_array($data)) {
        return [null, "Format de données JSON invalide."];
    }

    return [$data, null];
}

/**
 * Sert un fichier statique de manière sécurisée sans risque de traversal.
 */
function send_static_file(string $directory, string $filename): void {
    $safeName = basename($filename);
    $fullPath = $directory . '/' . $safeName;

    $ext = strtolower(pathinfo($safeName, PATHINFO_EXTENSION));
    $mimes = [
        'png' => 'image/png',
        'svg' => 'image/svg+xml',
        'jpg' => 'image/jpeg',
        'jpeg' => 'image/jpeg',
        'ico' => 'image/x-icon',
        'css' => 'text/css',
        'js'  => 'application/javascript',
    ];

    if (!isset($mimes[$ext]) || !file_exists($fullPath) || !is_file($fullPath)) {
        http_response_code(404);
        header('Content-Type: text/plain; charset=utf-8');
        echo "Ressource introuvable.";
        exit;
    }

    http_response_code(200);
    header('Content-Type: ' . $mimes[$ext]);
    header('Cache-Control: public, max-age=86400');
    send_security_headers();
    header('Content-Length: ' . (string)filesize($fullPath));
    readfile($fullPath);
    exit;
}

/**
 * Journalise un événement dans le répertoire des logs.
 */
function app_log(string $channel, string $message): void {
    if (!is_dir(LOG_DIR)) {
        @mkdir(LOG_DIR, 0750, true);
    }
    $logFile = LOG_DIR . '/' . $channel . '.log';
    if (file_exists($logFile) && filesize($logFile) > 2_000_000) {
        @rename($logFile, $logFile . '.1');
    }
    $line = date('Y-m-d H:i:s') . ' ' . $message . PHP_EOL;
    @file_put_contents($logFile, $line, FILE_APPEND | LOCK_EX);
}
