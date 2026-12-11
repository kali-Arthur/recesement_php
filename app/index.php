<?php
/**
 * Portail Unique ISESTMA Yaoundé — Recensement Étudiant & Console d'Administration
 * Institut Supérieur d'Études Scientifiques, Technologiques et Managériales — Campus de Yaoundé
 * 
 * - Architecture 100% autonome compatible hébergement mutualisé standard (cPanel / Apache / PHP 8 / MySQL)
 * - Ségrégation stricte des rôles : Le portail étudiant public ne divulgue AUCUN code HTML/JS d'administration
 * - L'Espace Administration est strictement protégé et isolé derrière l'URL : index.php?admin
 */

declare(strict_types=1);

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/common.php';
require_once __DIR__ . '/db.php';

// Initialisation et auto-création des tables MySQL (Fail-safe automatique)
$dbConnected = false;
$dbError = null;
try {
    init_db();
    $dbConnected = true;
} catch (Throwable $e) {
    $dbConnected = false;
    $dbError = $e->getMessage();
    app_log('error', "Initialisation DB impossible : " . $dbError);
}

// Extraction du chemin ou de l'action demandée
$rawUri = $_SERVER['REQUEST_URI'] ?? '/';
$path = parse_url($rawUri, PHP_URL_PATH) ?: '/';
$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
$apiAction = $_GET['api'] ?? $_POST['action'] ?? null;

// Rétrocompatibilité et normalisation du query string
if (!$apiAction) {
    $qStr = $_SERVER['QUERY_STRING'] ?? (parse_url($rawUri, PHP_URL_QUERY) ?: '');
    if ($qStr) {
        parse_str($qStr, $parsedParams);
        $apiAction = $parsedParams['api'] ?? null;
        foreach ($parsedParams as $pk => $pv) {
            if (!isset($_GET[$pk])) {
                $_GET[$pk] = $pv;
            }
        }
    }
}

// Normalisation des requêtes /api/... vers ?api=...
if (!$apiAction && str_starts_with($path, '/api/')) {
    $apiAction = substr($path, 5);
}

// Validation stricte du chemin URL pour éliminer tout soft-404 / faux-positif scanner (Nikto / Dirb)
if ($path !== '/' && $path !== '/index.php' && !str_starts_with($path, '/assets/') && !str_starts_with($path, '/api/')) {
    if ($path === '/robots.txt') {
        send_security_headers();
        header('Content-Type: text/plain; charset=utf-8');
        echo "User-agent: *\nDisallow:\n";
        exit;
    }
    if ($path === '/favicon.ico') {
        $iconFile = __DIR__ . '/assets/logo-isestma.png';
        if (file_exists($iconFile)) {
            send_security_headers();
            header('Content-Type: image/png');
            readfile($iconFile);
            exit;
        }
        http_response_code(204);
        exit;
    }
    http_response_code(404);
    send_security_headers();
    header('Content-Type: text/plain; charset=utf-8');
    echo "Page non trouvée (404 Not Found).\n";
    exit;
}

// ====================================================================
// 1. GESTION DES SESSIONS ADMINISTRATEUR
// ====================================================================
if (!function_exists('current_admin')) {
    function current_admin(): ?array {
        $token = $_COOKIE[SESSION_COOKIE_NAME] ?? null;
        if (!$token) {
            return null;
        }
        try {
            return get_session(get_db(), $token);
        } catch (Throwable $e) {
            return null;
        }
    }
}

if (!function_exists('require_admin_user')) {
    function require_admin_user(): array {
        $user = current_admin();
        if (!$user) {
            send_json(['status' => 'error', 'message' => 'Session expirée ou non autorisée.'], 401);
        }
        return $user;
    }
}

if (!function_exists('set_session_cookie')) {
    function set_session_cookie(string $token, int $maxAge): void {
        $flags = [
            'expires'  => $maxAge > 0 ? time() + $maxAge : 1,
            'path'     => '/',
            'domain'   => '',
            'secure'   => is_https(),
            'httponly' => true,
            'samesite' => 'Lax',
        ];
        setcookie(SESSION_COOKIE_NAME, $token, $flags);
    }
}

// ====================================================================
// 2. DISTRIBUTION DES ASSETS STATIQUES
// ====================================================================
if (str_starts_with($path, '/assets/')) {
    send_static_file(ASSETS_DIR, substr($path, 8));
}
if (isset($_GET['asset'])) {
    send_static_file(ASSETS_DIR, (string)$_GET['asset']);
}

// ====================================================================
// 3. TRAITEMENT DE L'API (JSON / EXPORTS)
// ====================================================================
if ($apiAction !== null) {
    if (!$dbConnected) {
        send_json([
            'status' => 'error',
            'message' => 'La base de données MySQL est inaccessible. Veuillez vérifier vos identifiants dans config.php.'
        ], 500);
    }

    $pdo = get_db();
    $ip = client_ip();

    // Inscription étudiant (Portail Étudiant)
    if ($apiAction === 'submit' && $method === 'POST') {
        if (is_rate_limited($pdo, $ip)) {
            send_json([
                'status' => 'error',
                'message' => 'Nombre maximal de soumissions atteint. Veuillez patienter quelques minutes.'
            ], 429);
        }

        [$data, $err] = read_json();
        if ($err) {
            send_json(['status' => 'error', 'message' => $err], 400);
        }

        try {
            $student = add_student(
                $pdo,
                $data['nom'] ?? '',
                $data['prenom'] ?? '',
                $data['email'] ?? '',
                $data['specialite'] ?? '',
                $data['niveau'] ?? ''
            );

            app_log('client', "[RECENSEMENT] Succès : {$student['login']} ({$student['email']}) depuis $ip");

            send_json([
                'status'  => 'success',
                'message' => 'Votre recensement a été enregistré avec succès.',
                'student' => $student,
            ], 201);
        } catch (InvalidArgumentException $e) {
            send_json(['status' => 'error', 'message' => $e->getMessage()], 422);
        } catch (RuntimeException $e) {
            send_json(['status' => 'error', 'message' => $e->getMessage()], 409);
        } catch (Throwable $e) {
            app_log('error', "[ERREUR RECENSEMENT] " . $e->getMessage());
            send_json(['status' => 'error', 'message' => 'Une erreur interne est survenue lors de l\'enregistrement.'], 500);
        }
    }

    // Connexion administrateur
    if ($apiAction === 'admin-login' && $method === 'POST') {
        [$data, $err] = read_json();
        if ($err) {
            send_json(['status' => 'error', 'message' => $err], 400);
        }

        $user = trim((string)($data['username'] ?? ''));
        $pass = (string)($data['password'] ?? '');

        // Vérification du verrouillage anti force brute (3 tentatives max)
        $rem = lock_remaining($pdo, $ip, $user);
        if ($rem > 0) {
            $min = (int)ceil($rem / 60);
            send_json([
                'status'      => 'error',
                'message'     => "Trop de tentatives infructueuses. Accès bloqué pendant encore $min minute(s).",
                'retry_after' => $rem,
            ], 429, ['Retry-After' => (string)$rem]);
        }

        [$admin, $authErr] = authenticate_admin($pdo, $user, $pass);
        if ($authErr) {
            $rem = register_failure($pdo, $ip, $user);
            app_log('admin', "[AUTH-FAIL] Échec pour '$user' depuis $ip");
            if ($rem > 0) {
                send_json([
                    'status'      => 'error',
                    'message'     => "Identifiant ou mot de passe incorrect. Compte temporairement verrouillé pour 15 minutes.",
                    'retry_after' => $rem,
                ], 429, ['Retry-After' => (string)$rem]);
            }
            send_json(['status' => 'error', 'message' => $authErr], 401);
        }

        clear_failures($pdo, $ip, $user);
        $token = create_session($pdo, (int)$admin['id']);
        set_session_cookie($token, SESSION_SECONDS);

        app_log('admin', "[AUTH-SUCCESS] {$admin['username']} connecté depuis $ip");

        send_json([
            'status' => 'success',
            'admin'  => [
                'username'     => $admin['username'],
                'display_name' => $admin['display_name'] ?: $admin['username'],
                'must_change'  => (bool)$admin['must_change'],
            ],
        ]);
    }

    // Vérification de la session admin active
    if ($apiAction === 'admin-check') {
        $user = current_admin();
        if (!$user) {
            send_json(['status' => 'unauthenticated', 'authenticated' => false]);
        }
        send_json([
            'status'        => 'success',
            'authenticated' => true,
            'admin'         => [
                'username'     => $user['username'],
                'display_name' => $user['display_name'] ?: $user['username'],
                'must_change'  => (bool)$user['must_change'],
            ]
        ]);
    }

    // Déconnexion administrateur
    if ($apiAction === 'admin-logout') {
        $token = $_COOKIE[SESSION_COOKIE_NAME] ?? null;
        destroy_session($pdo, $token);
        set_session_cookie('', -3600);
        send_json(['status' => 'success', 'message' => 'Déconnexion effectuée.']);
    }

    // Liste des étudiants pour l'espace admin (Protégé)
    if ($apiAction === 'students') {
        require_admin_user();
        $q = isset($_GET['q']) ? (string)$_GET['q'] : null;
        $cycle = isset($_GET['cycle']) ? (string)$_GET['cycle'] : null;
        $spec = isset($_GET['specialite']) ? (string)$_GET['specialite'] : null;

        $students = get_all_students($pdo, $q, $cycle, $spec);
        send_json(['status' => 'success', 'students' => $students]);
    }

    // Ajout manuel d'un étudiant par l'admin (Protégé)
    if ($apiAction === 'add-student' && $method === 'POST') {
        $admin = require_admin_user();
        [$data, $err] = read_json();
        if ($err) {
            send_json(['status' => 'error', 'message' => $err], 400);
        }

        try {
            $student = add_student(
                $pdo,
                $data['nom'] ?? '',
                $data['prenom'] ?? '',
                $data['email'] ?? '',
                $data['specialite'] ?? '',
                $data['niveau'] ?? ''
            );
            app_log('admin', "[MANUAL-ADD] {$admin['username']} a ajouté {$student['login']} depuis $ip");
            send_json(['status' => 'success', 'student' => $student], 201);
        } catch (InvalidArgumentException $e) {
            send_json(['status' => 'error', 'message' => $e->getMessage()], 422);
        } catch (RuntimeException $e) {
            send_json(['status' => 'error', 'message' => $e->getMessage()], 409);
        }
    }

    // Suppression d'un étudiant par l'admin (Protégé)
    if ($apiAction === 'delete-student' && $method === 'POST') {
        $admin = require_admin_user();
        [$data, $err] = read_json();
        $login = trim((string)($data['login'] ?? ''));

        if ($login === '') {
            send_json(['status' => 'error', 'message' => 'Identifiant login requis.'], 400);
        }

        $ok = delete_student($pdo, $login);
        if (!$ok) {
            send_json(['status' => 'error', 'message' => 'Étudiant introuvable ou déjà supprimé.'], 404);
        }

        app_log('admin', "[DELETE] {$admin['username']} a supprimé $login depuis $ip");
        send_json(['status' => 'success', 'message' => "L'étudiant $login a été supprimé."]);
    }

    // Modification du profil admin (Nom d'utilisateur, Nom affiché, Mot de passe) (Protégé)
    if (($apiAction === 'change-password' || $apiAction === 'admin-update-profile') && $method === 'POST') {
        $admin = require_admin_user();
        [$data, $err] = read_json();
        if ($err) {
            send_json(['status' => 'error', 'message' => $err], 400);
        }

        $curPass = (string)($data['current_password'] ?? '');
        $newUser = trim((string)($data['username'] ?? ''));
        $newDisp = trim((string)($data['display_name'] ?? ''));
        $newPass = (string)($data['new_password'] ?? '');

        if ($curPass === '') {
            send_json(['status' => 'error', 'message' => 'Le mot de passe actuel est obligatoire pour valider les modifications.'], 400);
        }

        $curToken = $_COOKIE[SESSION_COOKIE_NAME] ?? null;
        [$updated, $upErr] = update_admin_profile(
            $pdo,
            (int)$admin['id'],
            $curPass,
            $newUser !== '' ? $newUser : $admin['username'],
            $newDisp !== '' ? $newDisp : $admin['display_name'],
            $newPass !== '' ? $newPass : null,
            $curToken
        );

        if ($upErr) {
            send_json(['status' => 'error', 'message' => $upErr], 422);
        }

        app_log('admin', "[PROFILE-UPDATE] {$admin['username']} a mis à jour son compte (Identifiant: {$updated['username']}, Nom: {$updated['display_name']}) depuis $ip");
        send_json([
            'status' => 'success',
            'message' => 'Paramètres du compte administrateur mis à jour avec succès.',
            'admin' => $updated
        ]);
    }

    // Téléchargement direct du fichier CSV (Protégé)
    if ($apiAction === 'download-csv') {
        $admin = require_admin_user();
        sync_exports($pdo);
        app_log('admin', "[EXPORT-CSV] {$admin['username']} a téléchargé annuaire.csv depuis $ip");
        header('Content-Type: text/csv; charset=utf-8');
        header('Content-Disposition: attachment; filename="annuaire.csv"');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        send_security_headers();
        readfile(CSV_FILE);
        exit;
    }

    // Téléchargement direct du script PowerShell Active Directory (Protégé)
    if ($apiAction === 'download-ps1') {
        $admin = require_admin_user();
        sync_exports($pdo);
        app_log('admin', "[EXPORT-PS1] {$admin['username']} a téléchargé Importer-Etudiants-AD.ps1 depuis $ip");
        header('Content-Type: text/plain; charset=utf-8');
        header('Content-Disposition: attachment; filename="Importer-Etudiants-AD.ps1"');
        header('Cache-Control: no-store, no-cache, must-revalidate');
        send_security_headers();
        readfile(PS1_FILE);
        exit;
    }

    send_json(['status' => 'error', 'message' => 'Action inconnue.'], 404);
}

// ====================================================================
// 4. ROUTAGE ET CONTRÔLE D'ACCÈS SERVEUR (SÉGRÉGATION STRICTE)
// ====================================================================
send_security_headers();

// Détection de l'accès Administration (ex: index.php?admin ou ?view=admin)
$isAdminRequest = isset($_GET['admin']) || (isset($_GET['view']) && $_GET['view'] === 'admin');
$currentAdmin = current_admin();

$showAdminDashboard = $isAdminRequest && ($currentAdmin !== null);
$showAdminLogin = $isAdminRequest && ($currentAdmin === null);
$showStudentPortal = !$isAdminRequest;
?>
<!DOCTYPE html>
<html lang="fr">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title><?= $isAdminRequest ? 'Console d\'Administration — ISESTMA Yaoundé' : 'Portail de Recensement des Étudiants — ISESTMA Yaoundé' ?></title>
    <link rel="icon" type="image/png" href="assets/logo-isestma.png">
    <style>
        :root {
            --navy-900: #101a3d;
            --primary: #1c2a64;
            --primary-hover: #25368a;
            --accent: #b08a3e;
            --accent-light: #dfc17b;
            --bg: #f2f4f8;
            --surface: #ffffff;
            --text: #161c2d;
            --muted: #667085;
            --border: #dde1e9;
            --border-light: #eceff5;
            --danger: #b42318;
            --danger-bg: #fef3f2;
            --danger-border: #fecdca;
            --success: #067647;
            --success-bg: #ecfdf3;
            --success-border: #abefc6;
            --shadow-sm: 0 1px 3px rgba(16, 26, 61, 0.06);
            --shadow-md: 0 6px 18px rgba(16, 26, 61, 0.08);
            --shadow-lg: 0 16px 36px rgba(16, 26, 61, 0.12);
        }

        * { box-sizing: border-box; margin: 0; padding: 0; }

        body {
            font-family: "Segoe UI", system-ui, -apple-system, BlinkMacSystemFont, "Helvetica Neue", Arial, sans-serif;
            background: var(--bg);
            color: var(--text);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            -webkit-font-smoothing: antialiased;
        }

        button, input, select { font-family: inherit; }

        /* ============ RIDEAUX D'OUVERTURE / SPLASH SCREEN (Coupe diagonale) ============ */
        .splash {
            position: fixed;
            inset: 0;
            z-index: 9999;
            display: flex;
            align-items: center;
            justify-content: center;
            overflow: hidden;
            cursor: pointer;
            transition: visibility 0s linear 0.9s;
        }
        .splash.opening, .splash.opened {
            visibility: hidden;
            pointer-events: none;
        }

        .half {
            position: absolute;
            inset: 0;
            transition: transform 0.9s cubic-bezier(0.77, 0, 0.175, 1);
        }
        .half-top {
            background: linear-gradient(135deg, #5a3b2c 0%, #7a5442 100%);
            clip-path: polygon(0 0, 100% 0, 0 100%);
        }
        .half-bottom {
            background: linear-gradient(135deg, #101a3d 0%, #1c2a64 100%);
            clip-path: polygon(100% 0, 100% 100%, 0 100%);
        }
        .splash.opening .half-top, .splash.opened .half-top {
            transform: translate(-100%, -100%);
        }
        .splash.opening .half-bottom, .splash.opened .half-bottom {
            transform: translate(100%, 100%);
        }

        .split-line {
            position: absolute;
            inset: 0;
            width: 100%;
            height: 100%;
            pointer-events: none;
            transition: opacity 0.35s;
        }
        .split-line line {
            stroke: rgba(255, 255, 255, 0.35);
            stroke-width: 1;
            vector-effect: non-scaling-stroke;
        }

        .splash-content {
            position: relative;
            text-align: center;
            color: #ffffff;
            padding: 24px;
            max-width: 500px;
            transition: opacity 0.3s;
            z-index: 10;
        }
        .splash.opening .split-line, .splash.opened .split-line,
        .splash.opening .splash-content, .splash.opened .splash-content {
            opacity: 0;
        }

        .splash-logo {
            width: 120px;
            height: 120px;
            margin: 0 auto 20px;
            border-radius: 50%;
            background: #ffffff;
            padding: 6px;
            box-shadow: 0 10px 30px rgba(0, 0, 0, 0.35);
        }
        .splash-logo img {
            width: 100%;
            height: 100%;
            object-fit: contain;
            display: block;
        }

        .splash-title {
            font-size: 28px;
            font-weight: 750;
            letter-spacing: -0.01em;
            margin-bottom: 6px;
            color: #ffffff;
        }
        .splash-sub {
            font-size: 14.5px;
            color: rgba(255, 255, 255, 0.85);
            margin-bottom: 24px;
            line-height: 1.45;
        }
        .splash-cta {
            display: inline-block;
            padding: 12px 28px;
            border: 1px solid rgba(255, 255, 255, 0.6);
            border-radius: 999px;
            font-size: 14px;
            font-weight: 650;
            color: #ffffff;
            background: rgba(255, 255, 255, 0.1);
            transition: all 0.2s;
            cursor: pointer;
        }
        .splash:hover .splash-cta {
            background: rgba(255, 255, 255, 0.22);
            border-color: #ffffff;
            transform: translateY(-1px);
        }

        /* ================= EN-TÊTE PRINCIPAL ================= */
        .site-header {
            background: #ffffff;
            border-bottom: 2px solid var(--accent);
            box-shadow: var(--shadow-sm);
            position: sticky;
            top: 0;
            z-index: 100;
        }
        .header-wrap {
            max-width: 1200px;
            margin: 0 auto;
            padding: 14px 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
            flex-wrap: wrap;
        }
        .brand {
            display: flex;
            align-items: center;
            gap: 14px;
            text-decoration: none;
            color: inherit;
        }
        .brand-logo {
            width: 50px;
            height: 50px;
            object-fit: contain;
            border-radius: 8px;
            background: #fff;
        }
        .brand-text h1 {
            font-size: 18px;
            font-weight: 750;
            color: var(--primary);
            letter-spacing: -0.01em;
            line-height: 1.2;
        }
        .brand-text p {
            font-size: 11.5px;
            color: var(--muted);
            font-weight: 500;
            margin-top: 2px;
        }

        .header-badge {
            font-size: 12px;
            color: var(--primary);
            background: #eef1fa;
            border: 1px solid #c7d2fe;
            padding: 5px 12px;
            border-radius: 999px;
            font-weight: 650;
            display: inline-flex;
            align-items: center;
            gap: 6px;
        }

        .header-link-btn {
            font-size: 13px;
            font-weight: 650;
            color: var(--primary);
            text-decoration: none;
            padding: 8px 14px;
            border-radius: 8px;
            border: 1px solid var(--border);
            background: #fff;
            transition: all 0.15s ease;
            display: inline-flex;
            align-items: center;
            gap: 6px;
        }
        .header-link-btn:hover {
            background: #f7f8fa;
            border-color: #cfd4de;
        }

        /* Notification de configuration base de données */
        .db-alert-bar {
            background: #fff8e6;
            border-bottom: 1px solid #ffd591;
            color: #d46b08;
            padding: 10px 20px;
            font-size: 13px;
            text-align: center;
            font-weight: 500;
        }

        /* Conteneur principal */
        .main-container {
            flex: 1;
            max-width: 1200px;
            width: 100%;
            margin: 0 auto;
            padding: 24px 20px 48px;
        }

        /* Boutons génériques */
        .btn {
            height: 44px;
            padding: 0 18px;
            border-radius: 8px;
            border: 1px solid transparent;
            font-size: 14px;
            font-weight: 650;
            cursor: pointer;
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 8px;
            text-decoration: none;
            transition: all 0.15s ease;
        }
        .btn-primary {
            background: var(--primary);
            color: #ffffff;
        }
        .btn-primary:hover:not(:disabled) {
            background: var(--primary-hover);
        }
        .btn-outline {
            background: #ffffff;
            color: #344054;
            border-color: #cfd4de;
        }
        .btn-outline:hover:not(:disabled) {
            background: #f7f8fa;
        }
        .btn-danger {
            background: #ffffff;
            color: var(--danger);
            border-color: #fecdca;
        }
        .btn-danger:hover {
            background: var(--danger-bg);
        }
        .btn-block {
            width: 100%;
        }
        .btn:disabled {
            opacity: 0.65;
            cursor: not-allowed;
        }

        .alert-box {
            display: none;
            padding: 11px 14px;
            border-radius: 8px;
            font-size: 13.5px;
            line-height: 1.45;
            margin-bottom: 16px;
        }
        .alert-box.show { display: block; }
        .alert-box.danger {
            background: var(--danger-bg);
            border: 1px solid var(--danger-border);
            color: var(--danger);
        }
        .alert-box.success {
            background: var(--success-bg);
            border: 1px solid var(--success-border);
            color: var(--success);
        }

        /* ================= VUE ÉTUDIANT (PORTAIL) ================= */
        .student-portal {
            max-width: 620px;
            margin: 0 auto;
        }
        .portal-intro {
            text-align: center;
            margin-bottom: 24px;
        }
        .portal-intro h2 {
            font-size: 24px;
            font-weight: 750;
            color: var(--primary);
            margin-bottom: 8px;
            letter-spacing: -0.01em;
        }
        .portal-intro p {
            font-size: 14.5px;
            color: var(--muted);
            line-height: 1.5;
        }

        .form-card {
            background: #ffffff;
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 28px 24px;
            box-shadow: var(--shadow-md);
            position: relative;
            overflow: hidden;
        }
        .form-card::before {
            content: "";
            position: absolute;
            top: 0; left: 0; right: 0;
            height: 4px;
            background: linear-gradient(90deg, var(--primary) 0%, var(--accent) 100%);
        }

        .form-grid-2 {
            display: grid;
            grid-template-columns: 1fr;
            gap: 16px;
        }
        @media (min-width: 540px) {
            .form-grid-2 {
                grid-template-columns: 1fr 1fr;
            }
        }

        .field {
            margin-bottom: 14px;
        }
        .field label {
            display: block;
            font-size: 13px;
            font-weight: 650;
            color: #344054;
            margin-bottom: 6px;
        }
        .field input, .field select {
            width: 100%;
            height: 44px;
            padding: 0 14px;
            border: 1px solid #cfd4de;
            border-radius: 8px;
            font-size: 14.5px;
            color: var(--text);
            background: #fff;
            outline: none;
            transition: border-color 0.15s, box-shadow 0.15s;
        }
        .field input:focus, .field select:focus {
            border-color: var(--primary);
            box-shadow: 0 0 0 3px rgba(28, 42, 100, 0.12);
        }

        /* Aperçu en temps réel du Login Active Directory */
        .login-preview-box {
            background: #f8f9fc;
            border: 1px dashed #b8c3e0;
            border-radius: 8px;
            padding: 10px 14px;
            margin: 6px 0 16px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            font-size: 13px;
        }
        .login-preview-box span {
            color: var(--muted);
        }
        .login-preview-tag {
            font-family: ui-monospace, "Cascadia Mono", Consolas, monospace;
            font-weight: 700;
            font-size: 14px;
            color: var(--primary);
            background: #e9ecf8;
            padding: 3px 10px;
            border-radius: 6px;
        }

        /* Récépissé officiel */
        .receipt-card {
            display: none;
            background: #ffffff;
            border: 2px solid #b08a3e;
            border-radius: 14px;
            padding: 32px 28px;
            box-shadow: var(--shadow-lg);
            position: relative;
        }
        .receipt-header {
            text-align: center;
            border-bottom: 2px solid #e2e8f0;
            padding-bottom: 18px;
            margin-bottom: 20px;
        }
        .receipt-country {
            font-size: 11.5px;
            letter-spacing: 0.08em;
            text-transform: uppercase;
            font-weight: 700;
            color: #475467;
            margin-bottom: 4px;
        }
        .receipt-motto {
            font-size: 10px;
            font-style: italic;
            color: #98a2b3;
            margin-bottom: 12px;
        }
        .receipt-brand-row {
            display: flex;
            align-items: center;
            justify-content: center;
            gap: 14px;
            margin-bottom: 10px;
        }
        .receipt-brand-row img {
            width: 58px;
            height: 58px;
            object-fit: contain;
        }
        .receipt-title {
            font-size: 19px;
            font-weight: 800;
            color: var(--primary);
            text-transform: uppercase;
            letter-spacing: 0.02em;
        }
        .receipt-subtitle {
            font-size: 12px;
            color: var(--accent);
            font-weight: 600;
        }
        .receipt-table {
            width: 100%;
            border-collapse: collapse;
            margin: 18px 0;
            font-size: 13.5px;
        }
        .receipt-table td {
            padding: 9px 12px;
            border-bottom: 1px solid #edf0f5;
        }
        .receipt-table td:first-child {
            color: var(--muted);
            width: 38%;
            font-weight: 500;
        }
        .receipt-table td:last-child {
            font-weight: 650;
            color: var(--text);
        }
        .receipt-login-val {
            font-family: ui-monospace, "Cascadia Mono", monospace;
            font-size: 15px;
            color: var(--primary);
            background: #eef1fa;
            padding: 3px 8px;
            border-radius: 6px;
        }
        .receipt-footer-stamp {
            display: flex;
            justify-content: space-between;
            align-items: flex-end;
            margin-top: 24px;
            padding-top: 18px;
            border-top: 1px dashed #cbd5e1;
        }
        .stamp-box {
            text-align: center;
            border: 2px dashed #94a3b8;
            border-radius: 8px;
            padding: 10px 14px;
            font-size: 11px;
            color: #475467;
            background: #f8fafc;
        }
        .stamp-box strong {
            display: block;
            color: var(--primary);
            margin-bottom: 4px;
        }
        .receipt-actions {
            display: flex;
            gap: 12px;
            margin-top: 22px;
        }

        /* ================= VUE ADMIN (CONNEXION & TABLEAU DE BORD) ================= */
        .login-card {
            max-width: 440px;
            margin: 40px auto;
            background: #ffffff;
            border: 1px solid var(--border);
            border-radius: 14px;
            box-shadow: var(--shadow-md);
            overflow: hidden;
        }
        .login-head {
            background: #ffffff;
            padding: 24px;
            border-bottom: 1px solid var(--border-light);
            text-align: center;
            position: relative;
        }
        .login-head::after {
            content: "";
            position: absolute;
            left: 0; bottom: -1px; width: 60px; height: 3px;
            background: var(--accent);
        }
        .login-head img {
            width: 58px; height: 58px; margin: 0 auto 10px; display: block;
        }
        .login-head h2 {
            font-size: 18px; font-weight: 750; color: var(--primary);
        }
        .login-head p {
            font-size: 12.5px; color: var(--muted); margin-top: 4px;
        }
        .login-body {
            padding: 24px;
        }

        .dashboard-header {
            background: #ffffff;
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 18px 22px;
            margin-bottom: 20px;
            box-shadow: var(--shadow-sm);
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 14px;
            position: relative;
            overflow: hidden;
        }
        .dashboard-header::before {
            content: "";
            position: absolute; left: 0; top: 0; bottom: 0; width: 4px;
            background: var(--accent);
        }
        .dashboard-title h2 {
            font-size: 18px; font-weight: 750; color: var(--primary);
        }
        .dashboard-title p {
            font-size: 12.5px; color: var(--muted); margin-top: 2px;
        }
        .dashboard-actions {
            display: flex; gap: 8px; flex-wrap: wrap;
        }

        .stats-grid {
            display: grid;
            grid-template-columns: repeat(2, 1fr);
            gap: 14px;
            margin-bottom: 20px;
        }
        @media (min-width: 768px) {
            .stats-grid {
                grid-template-columns: repeat(4, 1fr);
            }
        }
        .stat-card {
            background: #ffffff;
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 16px 18px;
            box-shadow: var(--shadow-sm);
        }
        .stat-card .label {
            font-size: 12px; font-weight: 650; color: var(--muted); text-transform: uppercase; letter-spacing: 0.04em;
        }
        .stat-card .num {
            font-size: 28px; font-weight: 800; color: var(--primary); margin-top: 6px; font-variant-numeric: tabular-nums;
        }

        .filter-bar {
            background: #ffffff;
            border: 1px solid var(--border);
            border-radius: 12px;
            padding: 14px 18px;
            margin-bottom: 20px;
            display: flex;
            gap: 12px;
            flex-wrap: wrap;
            align-items: center;
            box-shadow: var(--shadow-sm);
        }
        .search-input-wrap {
            flex: 1;
            min-width: 220px;
            position: relative;
        }
        .search-input-wrap input {
            width: 100%;
            height: 40px;
            padding: 0 14px 0 36px;
            border: 1px solid #cfd4de;
            border-radius: 8px;
            font-size: 14px;
            outline: none;
        }
        .search-icon {
            position: absolute; left: 12px; top: 50%; transform: translateY(-50%);
            width: 16px; height: 16px; color: #98a2b3; pointer-events: none;
        }
        .filter-select {
            height: 40px;
            padding: 0 12px;
            border: 1px solid #cfd4de;
            border-radius: 8px;
            font-size: 13.5px;
            background: #fff;
            color: var(--text);
            outline: none;
            cursor: pointer;
        }

        .table-wrap {
            background: #ffffff;
            border: 1px solid var(--border);
            border-radius: 12px;
            overflow-x: auto;
            box-shadow: var(--shadow-sm);
        }
        table.data-table {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            font-size: 13.5px;
        }
        table.data-table th {
            background: #f8fafc;
            padding: 12px 16px;
            font-size: 11.5px;
            font-weight: 700;
            color: #475467;
            text-transform: uppercase;
            letter-spacing: 0.05em;
            border-bottom: 1px solid var(--border);
            white-space: nowrap;
        }
        table.data-table td {
            padding: 12px 16px;
            border-bottom: 1px solid #edf0f5;
            vertical-align: middle;
        }
        table.data-table tr:last-child td {
            border-bottom: none;
        }
        table.data-table tr:hover td {
            background: #fafbfd;
        }

        .tag-pill {
            font-size: 12px;
            font-weight: 650;
            padding: 3px 9px;
            border-radius: 999px;
            display: inline-block;
        }
        .tag-bts { background: #eef1fa; color: #2c3a78; }
        .tag-licence { background: #eaf4ef; color: #1d5c3e; }
        .tag-master { background: #f3eefa; color: #4f3a82; }

        .empty-state {
            display: none;
            text-align: center;
            padding: 40px 20px;
            color: var(--muted);
        }

        /* Modales */
        .modal-overlay {
            position: fixed; inset: 0;
            background: rgba(16, 26, 61, 0.5);
            z-index: 2000;
            display: none;
            align-items: center;
            justify-content: center;
            padding: 16px;
        }
        .modal-overlay.show { display: flex; }
        .modal-box {
            background: #fff;
            border-radius: 14px;
            width: 100%;
            max-width: 480px;
            box-shadow: var(--shadow-lg);
            overflow: hidden;
            max-height: calc(100vh - 32px);
            overflow-y: auto;
        }
        .modal-head {
            padding: 16px 20px;
            border-bottom: 1px solid var(--border);
            display: flex; align-items: center; justify-content: space-between;
        }
        .modal-head h3 { font-size: 16.5px; font-weight: 750; color: var(--primary); }
        .modal-close {
            background: none; border: none; font-size: 22px; cursor: pointer; color: #98a2b3;
        }
        .modal-body { padding: 20px; }
        .modal-foot {
            padding: 14px 20px;
            background: #f8fafc;
            border-top: 1px solid var(--border);
            display: flex; justify-content: flex-end; gap: 10px;
        }

        /* Pied de page */
        .site-footer {
            background: #ffffff;
            border-top: 1px solid var(--border);
            padding: 18px 20px;
            font-size: 12px;
            color: var(--muted);
            text-align: center;
            margin-top: auto;
            line-height: 1.6;
        }
        .site-footer strong { color: var(--primary); }

        /* ================= IMPRESSION DU RÉCÉPISSÉ (Zéro URL, Zéro En-tête Navigateur) ================= */
        @page {
            size: A4 portrait;
            margin: 0mm;
        }

        @media print {
            @page {
                size: A4 portrait;
                margin: 0mm;
            }
            *, *:before, *:after {
                -webkit-print-color-adjust: exact !important;
                print-color-adjust: exact !important;
            }
            html, body {
                margin: 0 !important;
                padding: 0 !important;
                background: #ffffff !important;
                color: #000000 !important;
                width: 100% !important;
            }
            .site-header, .portal-intro, .form-card, .receipt-actions, .site-footer, .splash, .db-alert-bar {
                display: none !important;
            }
            .main-container {
                margin: 0 !important;
                padding: 12mm 15mm !important;
                max-width: 100% !important;
                width: 100% !important;
            }
            .receipt-card {
                display: block !important;
                border: 2px solid #1c2a64 !important;
                border-radius: 12px !important;
                box-shadow: none !important;
                max-width: 100% !important;
                margin: 0 auto !important;
                padding: 24px 28px !important;
                page-break-inside: avoid !important;
                background: #ffffff !important;
            }
        }
    </style>
</head>
<body>

<!-- ============================================================== -->
<!-- EN-TÊTE DYNAMIQUE SELON LE RÔLE                                 -->
<!-- ============================================================== -->
<header class="site-header">
    <div class="header-wrap">
        <a href="<?= $isAdminRequest ? 'index.php?admin' : 'index.php' ?>" class="brand">
            <img src="assets/logo-isestma.png" alt="Logo ISESTMA" class="brand-logo" onerror="this.style.display='none'">
            <div class="brand-text">
                <h1>ISESTMA — Yaoundé</h1>
                <p>Institut Supérieur d'Études Scientifiques, Technologiques et Managériales</p>
            </div>
        </a>

        <?php if ($isAdminRequest): ?>
            <!-- En-tête Espace Administration -->
            <div style="display:flex; align-items:center; gap:12px;">
                <span class="header-badge">🔐 Console Administrateur</span>
            </div>
        <?php else: ?>
            <!-- En-tête Portail Étudiant (Aucun bouton ni indication admin) -->
            <div style="display:flex; align-items:center; gap:10px;">
                <span class="header-badge">Année académique 2025-2026</span>
            </div>
        <?php endif; ?>
    </div>
</header>

<?php if (!$dbConnected): ?>
<div class="db-alert-bar">
    ⚠️ <strong>Configuration requise</strong> : Impossible de se connecter.
</div>
<?php endif; ?>

<main class="main-container">

    <?php if ($showStudentPortal): ?>
    <!-- ============================================================== -->
    <!-- RIDEAUX D'ACCUEIL ÉTUDIANT (COUPE DIAGONALE)                   -->
    <!-- ============================================================== -->
    <div class="splash" id="studentSplash" role="button" tabindex="0" aria-label="Accéder au portail de recensement">
        <div class="half half-top"></div>
        <div class="half half-bottom"></div>
        <svg class="split-line" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
            <line x1="100" y1="0" x2="0" y2="100"/>
        </svg>
        <div class="splash-content">
            <div class="splash-logo"><img src="assets/logo-isestma.png" alt="ISESTMA"></div>
            <div class="splash-title">ISESTMA — Yaoundé</div>
            <div class="splash-sub">Portail Officiel de Recensement des Étudiants<br>Année Académique 2025-2026</div>
            <div class="splash-cta">Accéder au formulaire de recensement →</div>
        </div>
    </div>

    <!-- ============================================================== -->
    <!-- 1. PORTAIL ÉTUDIANT (SEUL CODE REÇU PAR LES CLIENTS/ÉTUDIANTS) -->
    <!-- ============================================================== -->
    <section class="student-portal" id="studentSection">
        <div class="portal-intro">
            <h2>Recensement Académique des Étudiants</h2>
            <p>Renseignez vos coordonnées pour la génération automatique de votre identifiant institutionnel Active Directory et l'obtention de votre attestation officielle d'enrôlement.</p>
        </div>

        <!-- Formulaire d'enrôlement -->
        <div class="form-card" id="studentFormCard">
            <div class="alert-box danger" id="studentErrorBox"></div>

            <form id="studentEnrollForm" novalidate>
                <div class="form-grid-2">
                    <div class="field">
                        <label for="stNom">Nom de famille *</label>
                        <input type="text" id="stNom" name="nom" placeholder="Ex: KAMGA" required autocomplete="family-name">
                    </div>
                    <div class="field">
                        <label for="stPrenom">Prénom(s) *</label>
                        <input type="text" id="stPrenom" name="prenom" placeholder="Ex: Jean-Paul" required autocomplete="given-name">
                    </div>
                </div>

                <!-- Aperçu dynamique du login AD généré en direct -->
                <div class="login-preview-box">
                    <span>Identifiant Active Directory prévu :</span>
                    <span class="login-preview-tag" id="loginPreview">—</span>
                </div>

                <div class="field">
                    <label for="stEmail">Adresse Email étudiante *</label>
                    <input type="email" id="stEmail" name="email" placeholder="Ex: jean.kamga@isestma.cm" required autocomplete="email">
                </div>

                <div class="form-grid-2">
                    <div class="field">
                        <label for="stSpecialite">Filière / Spécialité * <span style="font-weight:normal; font-size:12px; color:var(--muted);">(écrivez librement le nom de votre filière)</span></label>
                        <input type="text" id="stSpecialite" name="specialite" list="filieresList" placeholder="Tapez librement votre filière (ex: Génie Logiciel, Droit, Santé...)" required autocomplete="off">
                        <datalist id="filieresList">
                            <!-- Sciences, Informatique & Technologies -->
                            <option value="Réseaux et Sécurité (RS)">
                            <option value="Génie Logiciel (GL)">
                            <option value="Systèmes et Réseaux (SR)">
                            <option value="Télécommunications (TEL)">
                            <option value="Gestion des Systèmes d'Information (GSI)">
                            <option value="Informatique Industrielle & Automatique (IIA)">
                            <option value="Maintenance des Systèmes Informatiques (MSI)">
                            <option value="Cybersécurité & Défense des Systèmes">
                            <option value="Génie Électrique & Informatique Industrielle (GEII)">
                            <option value="Électronique et Électrotechnique">
                            <option value="Génie Civil & Bâtiment">
                            <option value="Mécatronique & Robotique">
                            <option value="Web & Développement Mobile">
                            <option value="Data Science & Intelligence Artificielle">
                            <!-- Gestion, Économie & Commerce -->
                            <option value="Comptabilité et Gestion des Organisations (CGO)">
                            <option value="Banque et Finance (BF)">
                            <option value="Marketing, Commerce et Vente (MCV)">
                            <option value="Gestion Logistique et Transport (GLT)">
                            <option value="Gestion des Ressources Humaines (GRH)">
                            <option value="Commerce International (CI)">
                            <option value="Douane et Transit">
                            <option value="Management des Organisations">
                            <option value="Assurance et Gestion des Risques">
                            <option value="Comptabilité, Contrôle et Audit (CCA)">
                            <option value="Gestion des Projets">
                            <!-- Droit, Sciences Politiques & Communication -->
                            <option value="Droit des Affaires & Carrières Juridiques">
                            <option value="Droit Privé & Sciences Criminelles">
                            <option value="Droit Public & Administration">
                            <option value="Communication des Organisations">
                            <option value="Journalisme & Médias Numériques">
                            <option value="Relations Internationales">
                            <!-- Santé & Sciences Paramédicales -->
                            <option value="Soins Infirmiers & Santé Publique">
                            <option value="Sage-Femme / Maïeutique">
                            <option value="Kinésithérapie & Rééducation">
                            <option value="Analyses Médicales & Biologie">
                            <option value="Pharmacie & Délégué Médical">
                            <option value="Radiologie et Imagerie Médicale">
                            <!-- Tourisme, Agronomie & Environnement -->
                            <option value="Hôtellerie et Restauration">
                            <option value="Tourisme et Loisirs">
                            <option value="Design Graphique & Multimédia">
                            <option value="Qualité, Hygiène, Sécurité, Environnement (QHSE)">
                            <option value="Agronomie & Agro-industrie">
                        </datalist>
                        <small style="color:var(--muted); font-size:11px; display:block; margin-top:4px;">
                            💡 <strong>Saisie 100% libre</strong> : Vous pouvez taper n'importe quel intitulé de filière ou en choisir une dans les suggestions.
                        </small>
                    </div>

                    <div class="field">
                        <label for="stNiveau">Niveau académique *</label>
                        <select id="stNiveau" name="niveau" required>
                            <option value="">Sélectionnez...</option>
                            <option value="BTS 1">BTS 1</option>
                            <option value="BTS 2">BTS 2</option>
                            <option value="Licence 1">Licence 1</option>
                            <option value="Licence 2">Licence 2</option>
                            <option value="Licence 3">Licence 3</option>
                            <option value="Master 1">Master 1</option>
                            <option value="Master 2">Master 2</option>
                        </select>
                    </div>
                </div>

                <button type="submit" class="btn btn-primary btn-block" id="btnEnroll">
                    Valider mon Recensement
                </button>
            </form>
        </div>

        <!-- Récépissé officiel après succès -->
        <article class="receipt-card" id="studentReceiptCard">
            <header class="receipt-header">
                <div class="receipt-country">République du Cameroun</div>
                <div class="receipt-motto">Paix — Travail — Patrie</div>
                <div class="receipt-brand-row">
                    <img src="assets/logo-isestma.png" alt="Logo ISESTMA" onerror="this.style.display='none'">
                    <div>
                        <div class="receipt-title">ISESTMA — Yaoundé</div>
                        <div class="receipt-subtitle">Institut Supérieur d'Études Scientifiques, Technologiques et Managériales</div>
                    </div>
                </div>
                <div style="font-size:14px; font-weight:750; color:var(--primary); margin-top:8px; text-transform:uppercase;">
                    Attestation Officielle d'Enrôlement & Identifiant Active Directory
                </div>
            </header>

            <table class="receipt-table">
                <tr>
                    <td>Identifiant Officiel (AD) :</td>
                    <td><span class="receipt-login-val" id="recLogin">—</span></td>
                </tr>
                <tr>
                    <td>Nom de famille :</td>
                    <td id="recNom">—</td>
                </tr>
                <tr>
                    <td>Prénom(s) :</td>
                    <td id="recPrenom">—</td>
                </tr>
                <tr>
                    <td>Adresse Email :</td>
                    <td id="recEmail">—</td>
                </tr>
                <tr>
                    <td>Filière / Spécialité :</td>
                    <td id="recSpecialite">—</td>
                </tr>
                <tr>
                    <td>Niveau académique :</td>
                    <td id="recNiveau">—</td>
                </tr>
                <tr>
                    <td>Domaine d'Annuaire :</td>
                    <td><strong>isestma.lan</strong></td>
                </tr>
                <tr>
                    <td>Date & Heure d'Enrôlement :</td>
                    <td id="recDate">—</td>
                </tr>
            </table>

            <div class="receipt-footer-stamp">
                <div style="font-size:11px; color:#64748b; line-height:1.4;">
                    Ce récépissé atteste de votre enregistrement académique officiel.<br>
                    Conservez votre identifiant pour vous connecter aux postes du campus et au Wi-Fi.
                </div>
                <div class="stamp-box">
                    <strong>DIRECTION DU SYSTÈME D'INFORMATION</strong>
                    ISESTMA YAOUNDÉ • SERVICE SCOLARITÉ<br>
                    <em>Authentifié par signature électronique</em>
                </div>
            </div>

            <!-- Règle stricte : Un seul enregistrement officiel par étudiant -->
            <div style="background:#ecfdf3; border:1px solid #abefc6; color:#067647; padding:14px 18px; border-radius:8px; font-size:13px; margin-top:20px; display:flex; align-items:center; gap:12px;">
                <span style="font-size:24px;">🔒</span>
                <div>
                    <strong style="font-size:14px;">Recensement officiel unique &amp; définitif</strong><br>
                    <span style="font-size:12px; opacity:0.95;">Votre inscription est définitivement enregistrée dans l'annuaire institutionnel ISESTMA. Conformément au règlement académique, <strong>un seul enregistrement par étudiant</strong> est autorisé. Conservez précieusement ce récépissé officiel.</span>
                </div>
            </div>

            <div class="receipt-actions" style="margin-top:20px;">
                <button type="button" class="btn btn-primary" onclick="printReceipt()" style="font-size:14px; padding:12px 28px;">
                    🖨️ Imprimer / Sauvegarder mon Récépissé Officiel (PDF)
                </button>
            </div>
        </article>
    </section>

    <script>
        // Rideau d'accueil étudiant
        const splashEl = document.getElementById('studentSplash');
        if (splashEl) {
            const openSplash = () => { splashEl.classList.add('opening'); setTimeout(() => { splashEl.style.display = 'none'; }, 900); };
            splashEl.addEventListener('click', openSplash);
            splashEl.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openSplash(); }
            });
        }

        // Logique exclusive du Portail Étudiant
        const stNom = document.getElementById('stNom');
        const stPrenom = document.getElementById('stPrenom');
        const loginPreview = document.getElementById('loginPreview');
        const studentEnrollForm = document.getElementById('studentEnrollForm');
        const studentErrorBox = document.getElementById('studentErrorBox');
        const btnEnroll = document.getElementById('btnEnroll');

        function cleanString(str) {
            return (str || '').normalize("NFD").replace(/[\u0300-\u036f]/g, "").replace(/[^A-Za-z]/g, '');
        }

        function updateLoginPreview() {
            const nom = cleanString(stNom.value);
            const prenomParts = (stPrenom.value || '').trim().split(/\s+/);
            const prenom = cleanString(prenomParts[0] || '');
            if (!nom && !prenom) {
                loginPreview.textContent = '—';
                return;
            }
            const initial = nom ? nom.charAt(0).toUpperCase() : 'X';
            const formattedPrenom = prenom ? prenom.charAt(0).toUpperCase() + prenom.slice(1).toLowerCase() : 'Etudiant';
            loginPreview.textContent = initial + '.' + formattedPrenom;
        }

        stNom.addEventListener('input', updateLoginPreview);
        stPrenom.addEventListener('input', updateLoginPreview);

        studentEnrollForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            studentErrorBox.classList.remove('show');

            const nom = stNom.value.trim();
            const prenom = stPrenom.value.trim();
            const email = document.getElementById('stEmail').value.trim();
            const specialite = document.getElementById('stSpecialite').value;
            const niveau = document.getElementById('stNiveau').value;

            if (!nom || !prenom || !email || !specialite || !niveau) {
                studentErrorBox.textContent = "Veuillez renseigner tous les champs obligatoires.";
                studentErrorBox.classList.add('show');
                return;
            }

            btnEnroll.disabled = true;
            btnEnroll.textContent = "Enregistrement en cours...";

            try {
                const res = await fetch('index.php?api=submit', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ nom, prenom, email, specialite, niveau })
                });
                const data = await res.json();

                if (res.ok && data.status === 'success') {
                    localStorage.setItem('isestma_receipt', JSON.stringify(data.student));
                    showReceipt(data.student);
                } else {
                    studentErrorBox.textContent = data.message || "Erreur lors de l'enregistrement.";
                    studentErrorBox.classList.add('show');
                }
            } catch (err) {
                studentErrorBox.textContent = "Impossible de joindre le serveur. Vérifiez votre connexion.";
                studentErrorBox.classList.add('show');
            } finally {
                btnEnroll.disabled = false;
                btnEnroll.textContent = "Valider mon Recensement";
            }
        });

        function printReceipt() {
            const originalTitle = document.title;
            document.title = "Attestation_Recensement_ISESTMA";
            window.print();
            setTimeout(() => {
                document.title = originalTitle;
            }, 1000);
        }

        function showReceipt(st) {
            document.getElementById('studentFormCard').style.display = 'none';
            document.getElementById('recLogin').textContent = st.login || '—';
            document.getElementById('recNom').textContent = st.nom || '—';
            document.getElementById('recPrenom').textContent = st.prenom || '—';
            document.getElementById('recEmail').textContent = st.email || '—';
            document.getElementById('recSpecialite').textContent = st.specialite || '—';
            document.getElementById('recNiveau').textContent = st.niveau || '—';
            document.getElementById('recDate').textContent = st.created_at || new Date().toLocaleString('fr-FR');
            document.getElementById('studentReceiptCard').style.display = 'block';
        }

        function resetEnrollment() {
            localStorage.removeItem('isestma_receipt');
            studentEnrollForm.reset();
            updateLoginPreview();
            document.getElementById('studentReceiptCard').style.display = 'none';
            document.getElementById('studentFormCard').style.display = 'block';
        }

        window.addEventListener('DOMContentLoaded', () => {
            const savedRec = localStorage.getItem('isestma_receipt');
            if (savedRec) {
                try {
                    const s = JSON.parse(savedRec);
                    showReceipt(s);
                } catch (e) {
                    localStorage.removeItem('isestma_receipt');
                }
            }
        });
    </script>

    <?php elseif ($showAdminLogin): ?>
    <!-- ============================================================== -->
    <!-- RIDEAUX D'ACCUEIL ADMINISTRATEUR (CONNEXION)                   -->
    <!-- ============================================================== -->
    <div class="splash" id="adminLoginSplash" role="button" tabindex="0" aria-label="Accéder à la console d'administration">
        <div class="half half-top"></div>
        <div class="half half-bottom"></div>
        <svg class="split-line" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
            <line x1="100" y1="0" x2="0" y2="100"/>
        </svg>
        <div class="splash-content">
            <div class="splash-logo"><img src="assets/logo-isestma.png" alt="ISESTMA"></div>
            <div class="splash-title">Welcome Admin</div>
            <div class="splash-sub">Direction des Systèmes d'Information (DSI)<br>Console d'Administration & Annuaire ISESTMA</div>
            <div class="splash-cta">Accéder à la console d'authentification →</div>
        </div>
    </div>

    <!-- ============================================================== -->
    <!-- 2. FORMULAIRE DE CONNEXION ADMIN (AFFICHÉ UNIQUEMENT SI ?admin) -->
    <!-- ============================================================== -->
    <div class="login-card">
        <header class="login-head">
            <img src="assets/logo-isestma.png" alt="ISESTMA" onerror="this.style.display='none'">
            <h2>Authentification Requise</h2>
            <p>Service Informatique & Annuaire — ISESTMA Yaoundé</p>
        </header>

        <div class="login-body">
            <div class="alert-box danger" id="adminLoginError"></div>

            <form id="adminLoginForm" novalidate>
                <div class="field">
                    <label for="adminUser">Nom d'utilisateur</label>
                    <input type="text" id="adminUser" placeholder="admin" required autocomplete="username" autofocus>
                </div>

                <div class="field">
                    <label for="adminPass">Mot de passe</label>
                    <input type="password" id="adminPass" placeholder="••••••••" required autocomplete="current-password">
                </div>

                <button type="submit" class="btn btn-primary btn-block" id="btnAdminLogin">
                    Se connecter à la console
                </button>
            </form>

            <div style="margin-top:16px; font-size:12px; color:var(--muted); text-align:center;">
                Protection anti-bruteforce active (3 tentatives max, verrouillage 15 min).
            </div>
        </div>
    </div>

    <script>
        // Rideau d'accueil admin (connexion)
        const loginSplashEl = document.getElementById('adminLoginSplash');
        if (loginSplashEl) {
            const openLoginSplash = () => {
                loginSplashEl.classList.add('opening');
                setTimeout(() => { loginSplashEl.style.display = 'none'; }, 900);
            };
            loginSplashEl.addEventListener('click', openLoginSplash);
            loginSplashEl.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openLoginSplash(); }
            });
        }

        const adminLoginForm = document.getElementById('adminLoginForm');
        const adminLoginError = document.getElementById('adminLoginError');
        const btnAdminLogin = document.getElementById('btnAdminLogin');

        let lockTimer = null;
        function startCountdown(sec) {
            clearInterval(lockTimer);
            btnAdminLogin.disabled = true;
            const tick = () => {
                if (sec <= 0) {
                    clearInterval(lockTimer);
                    btnAdminLogin.disabled = false;
                    btnAdminLogin.textContent = 'Se connecter à la console';
                    adminLoginError.classList.remove('show');
                    return;
                }
                btnAdminLogin.textContent = 'Bloqué — ' + Math.floor(sec / 60) + ':' + String(sec % 60).padStart(2, '0');
                sec--;
            };
            tick();
            lockTimer = setInterval(tick, 1000);
        }

        adminLoginForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            adminLoginError.classList.remove('show');

            const username = document.getElementById('adminUser').value.trim();
            const password = document.getElementById('adminPass').value;

            if (!username || !password) {
                adminLoginError.textContent = "Veuillez renseigner votre identifiant et mot de passe.";
                adminLoginError.classList.add('show');
                return;
            }

            btnAdminLogin.disabled = true;
            btnAdminLogin.textContent = "Vérification...";

            try {
                const res = await fetch('index.php?api=admin-login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, password })
                });
                const data = await res.json();

                if (res.ok && data.status === 'success') {
                    window.location.href = 'index.php?admin';
                    return;
                }
                if (res.status === 429 && data.retry_after) {
                    adminLoginError.textContent = data.message || "Accès bloqué.";
                    adminLoginError.classList.add('show');
                    startCountdown(data.retry_after);
                    return;
                }
                adminLoginError.textContent = data.message || "Identifiant ou mot de passe incorrect.";
                adminLoginError.classList.add('show');
            } catch (err) {
                adminLoginError.textContent = "Erreur de connexion au serveur.";
                adminLoginError.classList.add('show');
            } finally {
                if (!lockTimer || btnAdminLogin.textContent === 'Vérification...') {
                    btnAdminLogin.disabled = false;
                    btnAdminLogin.textContent = "Se connecter à la console";
                }
            }
        });
    </script>

    <?php elseif ($showAdminDashboard): ?>
    <!-- ============================================================== -->
    <!-- RIDEAUX D'ACCUEIL ADMINISTRATEUR (COUPE DIAGONALE)            -->
    <!-- ============================================================== -->
    <div class="splash" id="adminSplash" role="button" tabindex="0" aria-label="Ouvrir le tableau de bord">
        <div class="half half-top"></div>
        <div class="half half-bottom"></div>
        <svg class="split-line" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden="true">
            <line x1="100" y1="0" x2="0" y2="100"/>
        </svg>
        <div class="splash-content">
            <div class="splash-logo"><img src="assets/logo-isestma.png" alt="ISESTMA"></div>
            <div class="splash-title">Welcome Admin</div>
            <div class="splash-sub">Console d'Administration & Annuaire Active Directory<br>Connecté en tant que <?= htmlspecialchars($currentAdmin['display_name']) ?></div>
            <div class="splash-cta">Accéder au tableau de bord →</div>
        </div>
    </div>

    <!-- ============================================================== -->
    <!-- 3. TABLEAU DE BORD ADMIN (AFFICHÉ UNIQUEMENT SI AUTHENTIFIÉ)   -->
    <!-- ============================================================== -->
    <div id="adminDashboard">
        <header class="dashboard-header">
            <div class="dashboard-title">
                <h2>Tableau de bord — ISESTMA Yaoundé</h2>
                <p>Connecté : <strong><?= htmlspecialchars($currentAdmin['display_name']) ?></strong></p>
            </div>

            <div class="dashboard-actions">
                <button type="button" class="btn btn-outline" onclick="downloadCsv()">
                    📥 Exporter CSV (annuaire.csv)
                </button>
                <button type="button" class="btn btn-outline" onclick="downloadPs1()">
                    ⚡ Script Active Directory (.ps1)
                </button>
                <button type="button" class="btn btn-primary" onclick="openAddModal()">
                    ➕ Ajouter un étudiant
                </button>
                <button type="button" class="btn btn-outline" onclick="openPassModal()">
                    ⚙️ Mon compte &amp; Sécurité
                </button>
                <button type="button" class="btn btn-danger" onclick="logoutAdmin()">
                    🚪 Déconnexion
                </button>
            </div>
        </header>

        <!-- 4 Cartes Métriques -->
        <div class="stats-grid">
            <div class="stat-card">
                <div class="label">Total Recensés</div>
                <div class="num" id="statTotal">0</div>
            </div>
            <div class="stat-card">
                <div class="label">Cycle BTS</div>
                <div class="num" id="statBts">0</div>
            </div>
            <div class="stat-card">
                <div class="label">Cycle Licence</div>
                <div class="num" id="statLic">0</div>
            </div>
            <div class="stat-card">
                <div class="label">Cycle Master</div>
                <div class="num" id="statMas">0</div>
            </div>
        </div>

        <!-- Barre de filtrage & recherche -->
        <div class="filter-bar">
            <div class="search-input-wrap">
                <svg class="search-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                    <circle cx="11" cy="11" r="8"></circle>
                    <line x1="21" y1="21" x2="16.65" y2="16.65"></line>
                </svg>
                <input type="text" id="adminSearchInput" placeholder="Rechercher par nom, prénom, email, login AD..." oninput="filterAdminStudents()">
            </div>

            <select id="adminFilterCycle" class="filter-select" onchange="filterAdminStudents()">
                <option value="">Tous les cycles</option>
                <option value="BTS">Cycle BTS</option>
                <option value="Licence">Cycle Licence</option>
                <option value="Master">Cycle Master</option>
            </select>

            <select id="adminFilterSpec" class="filter-select" onchange="filterAdminStudents()">
                <option value="">Toutes les spécialités</option>
            </select>
        </div>

        <!-- Tableau d'étudiants -->
        <div class="table-wrap">
            <table class="data-table">
                <thead>
                    <tr>
                        <th>Identifiant (AD)</th>
                        <th>Nom & Prénom</th>
                        <th>Spécialité / Filière</th>
                        <th>Niveau</th>
                        <th>Adresse Email</th>
                        <th style="text-align:right;">Action</th>
                    </tr>
                </thead>
                <tbody id="adminTableBody"></tbody>
            </table>
            <div class="empty-state" id="adminEmptyState">
                Aucun étudiant ne correspond aux critères de recherche.
            </div>
        </div>
    </div>

    <!-- Modale Ajout Étudiant -->
    <div class="modal-overlay" id="addStudentModal">
        <div class="modal-box">
            <header class="modal-head">
                <h3>Ajouter un étudiant</h3>
                <button type="button" class="modal-close" onclick="closeAddModal()">&times;</button>
            </header>
            <div class="modal-body">
                <div class="alert-box danger" id="addModalError"></div>
                <form id="addStudentForm" novalidate>
                    <div class="field">
                        <label>Nom de famille *</label>
                        <input type="text" id="addNom" placeholder="Ex: KAMGA" required>
                    </div>
                    <div class="field">
                        <label>Prénom(s) *</label>
                        <input type="text" id="addPrenom" placeholder="Ex: Paul" required>
                    </div>
                    <div class="field">
                        <label>Email *</label>
                        <input type="email" id="addEmail" placeholder="Ex: paul.kamga@isestma.cm" required>
                    </div>
                    <div class="field">
                        <label>Spécialité *</label>
                        <input type="text" id="addSpecialite" list="filieresList" placeholder="Ex: Réseaux et Sécurité (RS)" required>
                    </div>
                    <div class="field">
                        <label>Niveau académique *</label>
                        <select id="addNiveau" required>
                            <option value="BTS 1">BTS 1</option>
                            <option value="BTS 2" selected>BTS 2</option>
                            <option value="Licence 1">Licence 1</option>
                            <option value="Licence 2">Licence 2</option>
                            <option value="Licence 3">Licence 3</option>
                            <option value="Master 1">Master 1</option>
                            <option value="Master 2">Master 2</option>
                        </select>
                    </div>
                    <div class="modal-foot">
                        <button type="button" class="btn btn-outline" onclick="closeAddModal()">Annuler</button>
                        <button type="submit" class="btn btn-primary" id="btnAddStudentSubmit">Ajouter</button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <!-- Modale Modification Compte Administrateur -->
    <div class="modal-overlay" id="changePassModal">
        <div class="modal-box">
            <header class="modal-head">
                <h3>⚙️ Paramètres du compte Administrateur</h3>
                <button type="button" class="modal-close" onclick="closePassModal()">&times;</button>
            </header>
            <div class="modal-body">
                <div class="alert-box danger" id="passModalError"></div>
                <div class="alert-box success" id="passModalSuccess"></div>
                <form id="changePassForm" novalidate>
                    <div class="field">
                        <label for="adminUsername">Nom d'utilisateur (Identifiant de connexion) *</label>
                        <input type="text" id="adminUsername" required autocomplete="username" placeholder="ex: admin">
                        <small style="color:var(--muted); font-size:11px; display:block; margin-top:4px;">Identifiant requis pour vous connecter à la console admin (3 à 32 car. alphanumériques).</small>
                    </div>
                    <div class="field">
                        <label for="adminDisplayName">Nom affiché (Signature DSI) *</label>
                        <input type="text" id="adminDisplayName" required placeholder="ex: Administrateur Système (DSI)">
                        <small style="color:var(--muted); font-size:11px; display:block; margin-top:4px;">Nom affiché dans la console et sur le rideau d'accueil.</small>
                    </div>
                    <div class="field">
                        <label for="adminNewPassword">Nouveau mot de passe <span style="font-weight:normal; color:var(--muted);">(optionnel)</span></label>
                        <input type="password" id="adminNewPassword" placeholder="Laisser vide pour ne pas modifier" autocomplete="new-password">
                        <small style="color:var(--muted); font-size:11px; display:block; margin-top:4px;">Remplir uniquement si vous souhaitez le changer (min 10 car., lettres + chiffres).</small>
                    </div>
                    <div class="field">
                        <label for="adminCurrentPassword">Mot de passe actuel * <span style="font-weight:normal; color:var(--danger);">(requis pour valider)</span></label>
                        <input type="password" id="adminCurrentPassword" required placeholder="••••••••" autocomplete="current-password">
                        <small style="color:var(--muted); font-size:11px; display:block; margin-top:4px;">Votre mot de passe actuel est requis par sécurité pour valider toute modification.</small>
                    </div>
                    <div class="modal-foot">
                        <button type="button" class="btn btn-outline" onclick="closePassModal()">Annuler</button>
                        <button type="submit" class="btn btn-primary" id="btnChangePassSubmit">Enregistrer les modifications</button>
                    </div>
                </form>
            </div>
        </div>
    </div>

    <script>
        // Rideau d'accueil admin
        const adminSplashEl = document.getElementById('adminSplash');
        if (adminSplashEl) {
            const openAdminSplash = () => { adminSplashEl.classList.add('opening'); setTimeout(() => { adminSplashEl.style.display = 'none'; }, 900); };
            adminSplashEl.addEventListener('click', openAdminSplash);
            adminSplashEl.addEventListener('keydown', (e) => {
                if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); openAdminSplash(); }
            });
        }

        // Logique exclusive du Tableau de Bord Administrateur
        let allStudents = [];

        async function logoutAdmin() {
            try {
                await fetch('index.php?api=admin-logout');
            } catch (e) {}
            window.location.href = 'index.php?admin';
        }

        async function loadStudents() {
            try {
                const res = await fetch('index.php?api=students');
                if (res.status === 401) {
                    window.location.href = 'index.php?admin';
                    return;
                }
                const data = await res.json();
                if (data.status === 'success') {
                    allStudents = data.students || [];
                    updateStats(allStudents);
                    fillSpecialiteFilter(allStudents);
                    filterAdminStudents();
                }
            } catch (e) {}
        }

        function updateStats(students) {
            let bts = 0, lic = 0, mas = 0;
            students.forEach(s => {
                const n = s.niveau || '';
                if (n.includes('BTS')) bts++;
                else if (n.includes('Licence')) lic++;
                else if (n.includes('Master')) mas++;
            });
            document.getElementById('statTotal').textContent = students.length;
            document.getElementById('statBts').textContent = bts;
            document.getElementById('statLic').textContent = lic;
            document.getElementById('statMas').textContent = mas;
        }

        function fillSpecialiteFilter(students) {
            const sel = document.getElementById('adminFilterSpec');
            const cur = sel.value;
            const specs = [...new Set(students.map(s => s.specialite).filter(Boolean))].sort();
            sel.innerHTML = '<option value="">Toutes les spécialités</option>' +
                specs.map(sp => `<option value="${escapeHtml(sp)}">${escapeHtml(sp)}</option>`).join('');
            sel.value = specs.includes(cur) ? cur : '';
        }

        function filterAdminStudents() {
            const text = document.getElementById('adminSearchInput').value.trim().toLowerCase();
            const cycle = document.getElementById('adminFilterCycle').value;
            const spec = document.getElementById('adminFilterSpec').value;

            const filtered = allStudents.filter(s => {
                const rowText = [s.login, s.nom, s.prenom, s.email, s.specialite].join(' ').toLowerCase();
                return (!text || rowText.includes(text)) &&
                       (!cycle || (s.niveau || '').includes(cycle)) &&
                       (!spec || s.specialite === spec);
            });

            renderAdminTable(filtered);
        }

        function tagClass(niveau) {
            if ((niveau || '').includes('Licence')) return 'tag-pill tag-licence';
            if ((niveau || '').includes('Master')) return 'tag-pill tag-master';
            return 'tag-pill tag-bts';
        }

        function escapeHtml(str) {
            return (str || '').replace(/[&<>"']/g, m => ({
                '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#039;'
            }[m]));
        }

        function renderAdminTable(list) {
            const tbody = document.getElementById('adminTableBody');
            const empty = document.getElementById('adminEmptyState');
            tbody.innerHTML = '';

            if (list.length === 0) {
                empty.style.display = 'block';
                return;
            }
            empty.style.display = 'none';

            list.forEach(s => {
                const tr = document.createElement('tr');
                tr.innerHTML = `
                    <td><span style="font-family:monospace;font-weight:700;color:var(--primary);background:#eef1fa;padding:3px 8px;border-radius:6px;">${escapeHtml(s.login)}</span></td>
                    <td><strong>${escapeHtml(s.nom)}</strong> ${escapeHtml(s.prenom)}</td>
                    <td>${escapeHtml(s.specialite)}</td>
                    <td><span class="${tagClass(s.niveau)}">${escapeHtml(s.niveau)}</span></td>
                    <td style="color:#475467;">${escapeHtml(s.email)}</td>
                    <td style="text-align:right;">
                        <button type="button" class="btn btn-danger" style="height:32px;padding:0 10px;font-size:12px;" onclick="deleteStudent('${escapeHtml(s.login)}')">
                            Supprimer
                        </button>
                    </td>
                `;
                tbody.appendChild(tr);
            });
        }

        async function deleteStudent(login) {
            if (!confirm(`Confirmez-vous la suppression de l'étudiant ${login} ?`)) {
                return;
            }
            try {
                const res = await fetch('index.php?api=delete-student', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ login })
                });
                const data = await res.json();
                if (data.status === 'success') {
                    allStudents = allStudents.filter(s => s.login !== login);
                    updateStats(allStudents);
                    fillSpecialiteFilter(allStudents);
                    filterAdminStudents();
                } else {
                    alert(data.message || 'Erreur lors de la suppression.');
                }
            } catch (e) {
                alert('Erreur réseau.');
            }
        }

        function downloadCsv() {
            window.location.href = 'index.php?api=download-csv';
        }

        function downloadPs1() {
            window.location.href = 'index.php?api=download-ps1';
        }

        function openAddModal() {
            document.getElementById('addStudentModal').classList.add('show');
            document.getElementById('addModalError').classList.remove('show');
            document.getElementById('addStudentForm').reset();
        }
        function closeAddModal() {
            document.getElementById('addStudentModal').classList.remove('show');
        }

        document.getElementById('addStudentForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const err = document.getElementById('addModalError');
            err.classList.remove('show');

            const nom = document.getElementById('addNom').value.trim();
            const prenom = document.getElementById('addPrenom').value.trim();
            const email = document.getElementById('addEmail').value.trim();
            const specialite = document.getElementById('addSpecialite').value.trim();
            const niveau = document.getElementById('addNiveau').value;

            try {
                const res = await fetch('index.php?api=add-student', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ nom, prenom, email, specialite, niveau })
                });
                const data = await res.json();
                if (res.ok && data.status === 'success') {
                    closeAddModal();
                    loadStudents();
                } else {
                    err.textContent = data.message || "Erreur lors de l'ajout.";
                    err.classList.add('show');
                }
            } catch (e) {
                err.textContent = "Erreur de connexion.";
                err.classList.add('show');
            }
        });

        function openPassModal() {
            document.getElementById('changePassModal').classList.add('show');
            document.getElementById('passModalError').classList.remove('show');
            document.getElementById('passModalSuccess').classList.remove('show');
            document.getElementById('adminUsername').value = "<?= htmlspecialchars($currentAdmin['username'] ?? 'admin', ENT_QUOTES) ?>";
            document.getElementById('adminDisplayName').value = "<?= htmlspecialchars($currentAdmin['display_name'] ?? 'Administrateur', ENT_QUOTES) ?>";
            document.getElementById('adminNewPassword').value = '';
            document.getElementById('adminCurrentPassword').value = '';
        }
        function closePassModal() {
            document.getElementById('changePassModal').classList.remove('show');
        }

        document.getElementById('changePassForm').addEventListener('submit', async (e) => {
            e.preventDefault();
            const err = document.getElementById('passModalError');
            const suc = document.getElementById('passModalSuccess');
            const btn = document.getElementById('btnChangePassSubmit');
            err.classList.remove('show');
            suc.classList.remove('show');

            const username = document.getElementById('adminUsername').value.trim();
            const display_name = document.getElementById('adminDisplayName').value.trim();
            const new_password = document.getElementById('adminNewPassword').value;
            const current_password = document.getElementById('adminCurrentPassword').value;

            if (!username) {
                err.textContent = "Le nom d'utilisateur est requis.";
                err.classList.add('show');
                return;
            }
            if (!display_name) {
                err.textContent = "Le nom affiché est requis.";
                err.classList.add('show');
                return;
            }
            if (!current_password) {
                err.textContent = "Veuillez renseigner votre mot de passe actuel pour valider.";
                err.classList.add('show');
                return;
            }

            btn.disabled = true;
            btn.textContent = "Enregistrement...";

            try {
                const res = await fetch('index.php?api=change-password', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ username, display_name, new_password, current_password })
                });
                const data = await res.json();
                if (res.ok && data.status === 'success') {
                    suc.textContent = data.message || "Paramètres mis à jour avec succès.";
                    suc.classList.add('show');
                    setTimeout(() => {
                        closePassModal();
                        window.location.reload();
                    }, 1200);
                } else {
                    err.textContent = data.message || "Erreur lors de la modification.";
                    err.classList.add('show');
                }
            } catch (e) {
                err.textContent = "Erreur de connexion au serveur.";
                err.classList.add('show');
            } finally {
                btn.disabled = false;
                btn.textContent = "Enregistrer les modifications";
            }
        });

        // Chargement initial des étudiants au démarrage du dashboard
        window.addEventListener('DOMContentLoaded', loadStudents);
    </script>
    <?php endif; ?>

</main>

<footer class="site-footer">
    <strong>ISESTMA — Yaoundé</strong> | Institut Supérieur d'Études Scientifiques, Technologiques et Managériales<br>
    Direction des Systèmes d'Information • Année académique 2025-2026
</footer>

</body>
</html>
