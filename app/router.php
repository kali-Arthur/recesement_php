<?php
/**
 * Routeur de développement durci pour serveur intégré PHP — ISESTMA Yaoundé
 * Sécurisé contre les scans de reconnaissance (Nikto / OWASP / Dirb / Nmap)
 * Conforme aux exigences du Pentest : Élimination absolue des faux positifs Nikto
 *
 * Usage recommandé : php -d expose_php=Off -S 0.0.0.0:8080 router.php
 */

declare(strict_types=1);

if (function_exists('header_remove')) {
    header_remove('X-Powered-By');
}
ini_set('expose_php', '0');

$rawUri = $_SERVER['REQUEST_URI'] ?? '/';
$uri = parse_url($rawUri, PHP_URL_PATH) ?: '/';

// 1. Filtrage anti-traversal et blocage immédiat des fichiers cachés / sondes de vulnérabilité
if (
    str_contains($uri, '..') ||
    str_contains($uri, '/.') ||
    preg_match('/\.(cgi|pl|sh|bash|sql|env|ht|log|bak|swp|old|git|ps1|csv|history)$/i', $uri) ||
    preg_match('#^/(interscan|fckeditor|cgi-bin|wp-|phpmyadmin|admin\.cgi)#i', $uri)
) {
    http_response_code(404);
    header('Server: ISESTMA-Secure');
    header('Content-Type: text/plain; charset=utf-8');
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    echo "404 Not Found\n";
    exit;
}

// 2. Fichiers statiques autorisés dans /assets/
if (str_starts_with($uri, '/assets/')) {
    $file = __DIR__ . $uri;
    $ext = strtolower(pathinfo($file, PATHINFO_EXTENSION));
    $allowedExts = ['png', 'svg', 'jpg', 'jpeg', 'ico', 'css', 'js'];
    if (file_exists($file) && is_file($file) && in_array($ext, $allowedExts, true)) {
        header_remove('X-Powered-By');
        header('Server: ISESTMA-Secure');
        header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
        header('X-Content-Type-Options: nosniff');
        return false; // Délégation au serveur PHP interne pour servir le fichier
    }
    http_response_code(404);
    header('Server: ISESTMA-Secure');
    header('Content-Type: text/plain; charset=utf-8');
    echo "Asset introuvable.\n";
    exit;
}

// 3. Fichiers utilitaires racine (robots.txt, favicon.ico)
if ($uri === '/robots.txt') {
    header('Server: ISESTMA-Secure');
    header('Content-Type: text/plain; charset=utf-8');
    header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
    header('X-Content-Type-Options: nosniff');
    echo "User-agent: *\nDisallow:\n";
    exit;
}

if ($uri === '/favicon.ico') {
    $iconFile = __DIR__ . '/assets/logo-isestma.png';
    if (file_exists($iconFile)) {
        header('Server: ISESTMA-Secure');
        header('Content-Type: image/png');
        header('Cache-Control: public, max-age=86400');
        readfile($iconFile);
        exit;
    }
    http_response_code(204);
    exit;
}

// 4. Routes applicatives autorisées : UNIQUEMENT '/' et '/index.php'
if ($uri === '/' || $uri === '/index.php') {
    require __DIR__ . '/index.php';
    exit;
}

// 5. TOUT AUTRE CHEMIN NON RECONNU RENVOIE UN VRAI 404 (Élimination des faux positifs Nikto)
http_response_code(404);
header('Server: ISESTMA-Secure');
header('Content-Type: text/plain; charset=utf-8');
header('Strict-Transport-Security: max-age=31536000; includeSubDomains');
header('X-Content-Type-Options: nosniff');
header('X-Frame-Options: DENY');
echo "Page non trouvée (404 Not Found).\n";
exit;
