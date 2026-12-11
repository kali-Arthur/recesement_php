<?php
/**
 * Module Base de Données & Sécurité — ISESTMA Yaoundé
 * Institut Supérieur d'Études Scientifiques, Technologiques et Managériales
 * Direction des Systèmes d'Information (DSI) — ISESTMA
 * 
 * - Standard MySQL via PDO (requêtes préparées strictes)
 * - Mots de passe sécurisés Bcrypt (cost 12)
 * - Verrouillage anti force brute : 3 essais max, 15 min de blocage
 * - Sessions stockées en base MySQL (jeton haché SHA-256)
 * - Validation stricte des données + échappement PowerShell / CSV (anti injection)
 * - Exports : login, nom, prenom, email, specialite, niveau (AUCUNE DATE)
 * - Synchronisation atomique de annuaire.csv et Importer-Etudiants-AD.ps1
 */

declare(strict_types=1);

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/common.php';

const EXPORT_FIELDS = ['login', 'nom', 'prenom', 'email', 'specialite', 'niveau'];
const NIVEAUX = ['BTS 1', 'BTS 2', 'Licence 1', 'Licence 2', 'Licence 3', 'Master 1', 'Master 2'];

// Regex de validation des champs étudiants
const NAME_REGEX = "~^[^\p{N}_\W](?:[^\p{N}_\W]|[\s'\-\ .])*$~u";
const SPEC_REGEX = '/^[\p{L}\p{N}][\p{L}\p{N}\s\-\x27\x{2019}&\/(),.+:;_]{1,119}$/u';
const EMAIL_REGEX = '/^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,24}$/';

/**
 * Retourne une instance PDO connectée à MySQL.
 */
function get_db(): PDO {
    static $pdo = null;
    if ($pdo !== null) {
        return $pdo;
    }

    $options = [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::MYSQL_ATTR_INIT_COMMAND => "SET NAMES utf8mb4 COLLATE utf8mb4_unicode_ci",
    ];

    $candidates = [];

    // 1. DSN standard MySQL selon config.php
    $candidates[] = [
        'dsn'  => sprintf('mysql:host=%s;port=%d;dbname=%s;charset=%s', DB_HOST, DB_PORT, DB_NAME, DB_CHARSET),
        'user' => DB_USER,
        'pass' => DB_PASS,
    ];

    // 2. Détection TCP loopback explicite (127.0.0.1)
    if (DB_HOST === 'localhost') {
        $candidates[] = [
            'dsn'  => sprintf('mysql:host=127.0.0.1;port=%d;dbname=%s;charset=%s', DB_PORT, DB_NAME, DB_CHARSET),
            'user' => DB_USER,
            'pass' => DB_PASS,
        ];
    }

    // 3. Détection éventuelle de socket local
    $socket = DB_SOCKET;
    if ($socket === '') {
        foreach (['/tmp/mysql.sock', '/run/mysqld/mysqld.sock', '/var/run/mysqld/mysqld.sock'] as $s) {
            if (file_exists($s)) {
                $socket = $s;
                break;
            }
        }
    }
    if ($socket !== '') {
        $candidates[] = [
            'dsn'  => sprintf('mysql:unix_socket=%s;dbname=%s;charset=%s', $socket, DB_NAME, DB_CHARSET),
            'user' => DB_USER,
            'pass' => DB_PASS,
        ];
        $sysUser = getenv('USER') ?: (function_exists('posix_geteuid') ? (posix_getpwuid(posix_geteuid())['name'] ?? 'root') : 'root');
        $candidates[] = [
            'dsn'  => sprintf('mysql:unix_socket=%s;dbname=%s;charset=%s', $socket, DB_NAME, DB_CHARSET),
            'user' => $sysUser,
            'pass' => '',
        ];
        $candidates[] = [
            'dsn'  => sprintf('mysql:unix_socket=%s;dbname=%s;charset=%s', $socket, DB_NAME, DB_CHARSET),
            'user' => 'root',
            'pass' => '',
        ];
    }

    // 4. Repli local standard
    $candidates[] = [
        'dsn'  => sprintf('mysql:host=localhost;port=%d;dbname=%s;charset=%s', DB_PORT, DB_NAME, DB_CHARSET),
        'user' => 'root',
        'pass' => '',
    ];

    $lastErr = null;
    foreach ($candidates as $c) {
        try {
            $pdo = new PDO($c['dsn'], $c['user'], $c['pass'], $options);
            return $pdo;
        } catch (PDOException $e) {
            $lastErr = $e;
        }
    }

    // 5. Auto-création Fail-Safe si la base n'existe pas encore sur le serveur MySQL
    $serverCandidates = [];
    $serverCandidates[] = [
        'dsn'  => sprintf('mysql:host=%s;port=%d;charset=%s', DB_HOST, DB_PORT, DB_CHARSET),
        'user' => DB_USER,
        'pass' => DB_PASS,
    ];
    $serverCandidates[] = [
        'dsn'  => sprintf('mysql:host=127.0.0.1;port=%d;charset=%s', DB_PORT, DB_CHARSET),
        'user' => DB_USER,
        'pass' => DB_PASS,
    ];
    if ($socket !== '') {
        $serverCandidates[] = [
            'dsn'  => sprintf('mysql:unix_socket=%s;charset=%s', $socket, DB_CHARSET),
            'user' => DB_USER,
            'pass' => DB_PASS,
        ];
        $serverCandidates[] = [
            'dsn'  => sprintf('mysql:unix_socket=%s;charset=%s', $socket, DB_CHARSET),
            'user' => 'root',
            'pass' => '',
        ];
    }
    foreach ($serverCandidates as $sc) {
        try {
            $rawPdo = new PDO($sc['dsn'], $sc['user'], $sc['pass'], $options);
            $rawPdo->exec("CREATE DATABASE IF NOT EXISTS `" . DB_NAME . "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci");
            $rawPdo->exec("USE `" . DB_NAME . "`");
            $pdo = $rawPdo;
            return $pdo;
        } catch (PDOException $e) {
            $lastErr = $e;
        }
    }

    app_log('error', 'Échec de connexion MySQL : ' . ($lastErr ? $lastErr->getMessage() : 'Inconnu'));
    throw new RuntimeException("La base de données est temporairement inaccessible. Vérifiez config.php.");
}

/**
 * Initialise les répertoires et tables MySQL si inexistantes (Fail-Safe automatique).
 */
function init_db(): bool {
    if (!is_dir(FORMAT_CSV_DIR)) { @mkdir(FORMAT_CSV_DIR, 0755, true); }
    if (!is_dir(FORMAT_PS1_DIR)) { @mkdir(FORMAT_PS1_DIR, 0755, true); }
    if (!is_dir(LOG_DIR))        { @mkdir(LOG_DIR, 0750, true); }

    $pdo = get_db();

    // Table des étudiants recensés
    $pdo->exec("CREATE TABLE IF NOT EXISTS `students` (
        `id` INT AUTO_INCREMENT PRIMARY KEY,
        `login` VARCHAR(60) NOT NULL UNIQUE,
        `nom` VARCHAR(100) NOT NULL,
        `prenom` VARCHAR(100) NOT NULL,
        `email` VARCHAR(150) NOT NULL UNIQUE,
        `specialite` VARCHAR(100) NOT NULL,
        `niveau` VARCHAR(50) NOT NULL,
        `created_at` DATETIME NOT NULL,
        INDEX `idx_login` (`login`),
        INDEX `idx_email` (`email`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    // Table des administrateurs
    $pdo->exec("CREATE TABLE IF NOT EXISTS `admins` (
        `id` INT AUTO_INCREMENT PRIMARY KEY,
        `username` VARCHAR(50) NOT NULL UNIQUE,
        `display_name` VARCHAR(100) NOT NULL,
        `password_hash` VARCHAR(255) NOT NULL,
        `salt` VARCHAR(64) DEFAULT '',
        `must_change` TINYINT(1) NOT NULL DEFAULT 0,
        `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    // Table anti-bruteforce
    $pdo->exec("CREATE TABLE IF NOT EXISTS `auth_failures` (
        `fail_key` VARCHAR(100) PRIMARY KEY,
        `attempts` INT NOT NULL DEFAULT 0,
        `locked_until` DOUBLE NOT NULL DEFAULT 0,
        INDEX `idx_locked` (`locked_until`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    // Table des sessions persistantes
    $pdo->exec("CREATE TABLE IF NOT EXISTS `sessions` (
        `token_hash` VARCHAR(64) PRIMARY KEY,
        `admin_id` INT NOT NULL,
        `expires_at` DOUBLE NOT NULL,
        INDEX `idx_expires` (`expires_at`),
        INDEX `idx_admin` (`admin_id`),
        FOREIGN KEY (`admin_id`) REFERENCES `admins`(`id`) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    // Table de limitation de débit
    $pdo->exec("CREATE TABLE IF NOT EXISTS `rate_limits` (
        `ip` VARCHAR(64) PRIMARY KEY,
        `hits` INT NOT NULL DEFAULT 1,
        `reset_at` DOUBLE NOT NULL,
        INDEX `idx_reset` (`reset_at`)
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci");

    // Création du compte administrateur par défaut si aucun compte n'existe
    $stmt = $pdo->query("SELECT COUNT(*) AS total FROM `admins`");
    $count = (int)$stmt->fetchColumn();

    if ($count === 0) {
        $hash = hash_password(DEFAULT_ADMIN_PASSWORD);
        $ins = $pdo->prepare("INSERT INTO `admins` (`username`, `display_name`, `password_hash`, `salt`, `must_change`) VALUES (?, ?, ?, '', 0)");
        $ins->execute([DEFAULT_ADMIN_USER, 'Administrateur Système (DSI)', $hash]);
    }

    return true;
}

function hash_password(string $password): string {
    return password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
}

function verify_password(string $password, string $storedHash): bool {
    if ($storedHash === '') {
        return false;
    }
    return password_verify($password, $storedHash);
}

function validate_new_password(string $pwd, string $username): ?string {
    if (strlen($pwd) < 10) {
        return "Le mot de passe doit comporter au moins 10 caractères.";
    }
    if (strcasecmp($pwd, $username) === 0) {
        return "Le mot de passe ne doit pas être identique à l'identifiant.";
    }
    $hasAlpha = (bool)preg_match('/[A-Za-z]/', $pwd);
    $hasDigit = (bool)preg_match('/\d/', $pwd);
    if (!$hasAlpha || !$hasDigit) {
        return "Le mot de passe doit combiner des lettres et des chiffres.";
    }
    return null;
}

function _keys(string $ip, string $username): array {
    $u = trim(mb_strtolower($username));
    return [
        'ip'   => 'ip:' . $ip,
        'user' => $u !== '' ? 'user:' . $u : '',
    ];
}

function lock_remaining(PDO $pdo, string $ip, string $username): int {
    $keys = _keys($ip, $username);
    $now = microtime(true);
    $stmt = $pdo->prepare("SELECT fail_key, attempts, locked_until FROM `auth_failures` WHERE fail_key IN (?, ?) AND locked_until > ?");
    $stmt->execute([$keys['ip'], $keys['user'], $now]);
    $rows = $stmt->fetchAll();

    $maxRemaining = 0;
    foreach ($rows as $r) {
        $rem = (int)ceil((float)$r['locked_until'] - $now);
        if ($rem > $maxRemaining) {
            $maxRemaining = $rem;
        }
    }
    return $maxRemaining;
}

function register_failure(PDO $pdo, string $ip, string $username): int {
    $keys = _keys($ip, $username);
    $now = microtime(true);
    $maxRemaining = 0;

    foreach (array_filter($keys) as $k) {
        $stmt = $pdo->prepare("SELECT attempts, locked_until FROM `auth_failures` WHERE fail_key = ?");
        $stmt->execute([$k]);
        $row = $stmt->fetch();

        $attempts = ($row ? (int)$row['attempts'] : 0) + 1;
        $lockedUntil = $row ? (float)$row['locked_until'] : 0.0;

        if ($attempts >= MAX_LOGIN_ATTEMPTS) {
            $lockedUntil = $now + LOCKOUT_SECONDS;
            $maxRemaining = max($maxRemaining, LOCKOUT_SECONDS);
        }

        $ins = $pdo->prepare("INSERT INTO `auth_failures` (fail_key, attempts, locked_until)
                              VALUES (?, ?, ?)
                              ON DUPLICATE KEY UPDATE attempts = ?, locked_until = ?");
        $ins->execute([$k, $attempts, $lockedUntil, $attempts, $lockedUntil]);
    }

    return $maxRemaining;
}

function clear_failures(PDO $pdo, string $ip, string $username): void {
    $keys = array_filter(_keys($ip, $username));
    if (empty($keys)) {
        return;
    }
    $in = implode(',', array_fill(0, count($keys), '?'));
    $stmt = $pdo->prepare("DELETE FROM `auth_failures` WHERE fail_key IN ($in)");
    $stmt->execute(array_values($keys));
}

function authenticate_admin(PDO $pdo, string $username, string $password): array {
    $user = trim($username);
    if ($user === '' || $password === '') {
        return [null, "Identifiant et mot de passe requis."];
    }

    $stmt = $pdo->prepare("SELECT * FROM `admins` WHERE username = ?");
    $stmt->execute([$user]);
    $admin = $stmt->fetch();

    if (!$admin || !verify_password($password, (string)$admin['password_hash'])) {
        return [null, "Identifiant ou mot de passe incorrect."];
    }

    return [$admin, null];
}

function _th(string $token): string {
    return hash('sha256', $token);
}

function create_session(PDO $pdo, int $adminId): string {
    // Nettoie les sessions expirées
    $clean = $pdo->prepare("DELETE FROM `sessions` WHERE expires_at < ?");
    $clean->execute([microtime(true)]);

    $token = bin2hex(random_bytes(32));
    $th = _th($token);
    $expires = microtime(true) + SESSION_SECONDS;

    $stmt = $pdo->prepare("INSERT INTO `sessions` (token_hash, admin_id, expires_at) VALUES (?, ?, ?)");
    $stmt->execute([$th, $adminId, $expires]);

    return $token;
}

function get_session(PDO $pdo, ?string $token): ?array {
    if (!$token) {
        return null;
    }
    $th = _th($token);
    $now = microtime(true);

    $stmt = $pdo->prepare("
        SELECT a.id, a.username, a.display_name, a.must_change, s.expires_at
        FROM `sessions` s
        JOIN `admins` a ON a.id = s.admin_id
        WHERE s.token_hash = ? AND s.expires_at > ?
    ");
    $stmt->execute([$th, $now]);
    $row = $stmt->fetch();

    if (!$row) {
        return null;
    }

    // Prolongation glissante de la session
    $up = $pdo->prepare("UPDATE `sessions` SET expires_at = ? WHERE token_hash = ?");
    $up->execute([$now + SESSION_SECONDS, $th]);

    return [
        'id'           => (int)$row['id'],
        'username'     => $row['username'],
        'display_name' => $row['display_name'],
        'must_change'  => (bool)$row['must_change'],
    ];
}

function destroy_session(PDO $pdo, ?string $token): void {
    if (!$token) {
        return;
    }
    $stmt = $pdo->prepare("DELETE FROM `sessions` WHERE token_hash = ?");
    $stmt->execute([_th($token)]);
}

function update_admin_profile(
    PDO $pdo,
    int $adminId,
    string $currentPassword,
    string $newUsername,
    string $newDisplayName,
    ?string $newPassword,
    ?string $keepToken
): array {
    $stmt = $pdo->prepare("SELECT * FROM `admins` WHERE id = ?");
    $stmt->execute([$adminId]);
    $admin = $stmt->fetch();

    if (!$admin || !verify_password($currentPassword, (string)$admin['password_hash'])) {
        return [null, "Le mot de passe actuel est incorrect."];
    }

    $cleanUser = trim($newUsername);
    if ($cleanUser === '') {
        $cleanUser = $admin['username'];
    } elseif (!preg_match('/^[A-Za-z0-9._\-]{3,32}$/', $cleanUser)) {
        return [null, "Nom d'utilisateur invalide (3 à 32 caractères alphanumériques)."];
    }

    // Vérifie unicité
    if (strcasecmp($cleanUser, $admin['username']) !== 0) {
        $dup = $pdo->prepare("SELECT COUNT(*) FROM `admins` WHERE username = ? AND id != ?");
        $dup->execute([$cleanUser, $adminId]);
        if ((int)$dup->fetchColumn() > 0) {
            return [null, "Cet identifiant est déjà utilisé."];
        }
    }

    $cleanName = trim($newDisplayName) ?: $cleanUser;

    $newHash = $admin['password_hash'];
    $mustChange = 0;
    if ($newPassword !== null && $newPassword !== '') {
        $err = validate_new_password($newPassword, $cleanUser);
        if ($err) {
            return [null, $err];
        }
        $newHash = hash_password($newPassword);
    }

    $up = $pdo->prepare("UPDATE `admins` SET username = ?, display_name = ?, password_hash = ?, salt = '', must_change = ? WHERE id = ?");
    $up->execute([$cleanUser, $cleanName, $newHash, $mustChange, $adminId]);

    // Déconnecte les autres sessions si mot de passe modifié
    if ($newPassword !== null && $newPassword !== '') {
        $keepHash = $keepToken ? _th($keepToken) : '';
        $del = $pdo->prepare("DELETE FROM `sessions` WHERE admin_id = ? AND token_hash != ?");
        $del->execute([$adminId, $keepHash]);
    }

    return [[
        'id'           => $adminId,
        'username'     => $cleanUser,
        'display_name' => $cleanName,
        'must_change'  => false,
    ], null];
}

function _clean(mixed $value, string $label, string $regex, int $maxLen): string {
    $str = trim((string)($value ?? ''));
    if ($str === '') {
        throw new InvalidArgumentException("Le champ '$label' est obligatoire.");
    }
    if (mb_strlen($str) > $maxLen) {
        throw new InvalidArgumentException("Le champ '$label' dépasse la longueur maximale ($maxLen caractères).");
    }
    if (!preg_match($regex, $str)) {
        throw new InvalidArgumentException("Le champ '$label' contient des caractères non autorisés.");
    }
    return $str;
}

function ps_quote(string $value): string {
    $v = str_replace(["\r", "\n", "\0"], ' ', $value);
    return "'" . str_replace("'", "''", $v) . "'";
}

function csv_safe(string $value): string {
    $v = str_replace(["\r", "\n"], ' ', trim($value));
    if ($v !== '' && in_array($v[0], ['=', '+', '-', '@', "\t"], true)) {
        $v = "'" . $v;
    }
    return $v;
}

function generate_login(PDO $pdo, string $nom, string $prenom): string {
    // Supprime accents pour générer un login AD propre
    $transliterator = function(string $str): string {
        $unaccented = iconv('UTF-8', 'ASCII//TRANSLIT//IGNORE', $str);
        if ($unaccented !== false && $unaccented !== '') {
            return $unaccented;
        }
        return preg_replace('/[^A-Za-z]/', '', $str) ?: 'user';
    };

    // Prend le premier mot du prénom si l'étudiant a plusieurs prénoms (ex: Jean-Paul -> Jean)
    $prenomParts = preg_split('/\s+/', trim($prenom));
    $firstPrenomPart = $prenomParts[0] ?? $prenom;

    $cleanNom = preg_replace('/[^A-Za-z]/', '', $transliterator($nom)) ?: 'Etudiant';
    $cleanPrenom = preg_replace('/[^A-Za-z]/', '', $transliterator($firstPrenomPart)) ?: 'User';

    // Règle institutionnelle ISESTMA : InitialeNom.Prenom (ex: J.Kamga)
    $initial = strtoupper(substr($cleanNom, 0, 1));
    $basePrenom = ucfirst(strtolower($cleanPrenom));
    $baseLogin = sprintf('%s.%s', $initial, $basePrenom);

    // Vérifie les doublons et suffixe par un numéro si nécessaire
    $login = $baseLogin;
    $suffix = 1;
    $stmt = $pdo->prepare("SELECT COUNT(*) FROM `students` WHERE login = ?");

    while (true) {
        $stmt->execute([$login]);
        if ((int)$stmt->fetchColumn() === 0) {
            return $login;
        }
        $login = $baseLogin . $suffix;
        $suffix++;
    }
}

function add_student(
    PDO $pdo,
    mixed $nom,
    mixed $prenom,
    mixed $email,
    mixed $specialite,
    mixed $niveau
): array {
    $cleanNom = _clean($nom, 'Nom', NAME_REGEX, 100);
    $cleanPrenom = _clean($prenom, 'Prénom', NAME_REGEX, 100);
    $cleanEmail = mb_strtolower(trim((string)$email));

    if (!filter_var($cleanEmail, FILTER_VALIDATE_EMAIL) || !preg_match(EMAIL_REGEX, $cleanEmail)) {
        throw new InvalidArgumentException("Adresse email invalide.");
    }

    $cleanSpec = preg_replace('/\s+/', ' ', _clean($specialite, 'Spécialité', SPEC_REGEX, 120));
    $cleanNiveau = trim((string)$niveau);
    if (!in_array($cleanNiveau, NIVEAUX, true)) {
        throw new InvalidArgumentException("Niveau invalide. Valeurs autorisées : " . implode(', ', NIVEAUX));
    }

    // 1. Unicité stricte par Email (Un seul enregistrement par étudiant)
    $check = $pdo->prepare("SELECT id FROM `students` WHERE email = ?");
    $check->execute([$cleanEmail]);
    if ($check->fetch()) {
        throw new RuntimeException("Cette adresse email ($cleanEmail) est déjà enregistrée. Un seul enregistrement par étudiant est autorisé.");
    }

    // 2. Unicité stricte par Nom + Prénom (Insensible à la casse et aux espaces multiples)
    $normNom = mb_strtolower(trim(preg_replace('/\s+/', ' ', $cleanNom)));
    $normPrenom = mb_strtolower(trim(preg_replace('/\s+/', ' ', $cleanPrenom)));
    $checkName = $pdo->prepare("SELECT id, login FROM `students` WHERE LOWER(TRIM(nom)) = ? AND LOWER(TRIM(prenom)) = ?");
    $checkName->execute([$normNom, $normPrenom]);
    if ($checkName->fetch()) {
        throw new RuntimeException("L'étudiant(e) $cleanNom $cleanPrenom est déjà recensé(e) dans l'annuaire institutionnel. Conformément à la politique académique, un seul enregistrement par étudiant est autorisé.");
    }

    $login = generate_login($pdo, $cleanNom, $cleanPrenom);
    $now = date('Y-m-d H:i:s');

    $stmt = $pdo->prepare("INSERT INTO `students` (login, nom, prenom, email, specialite, niveau, created_at)
                           VALUES (?, ?, ?, ?, ?, ?, ?)");
    $stmt->execute([$login, $cleanNom, $cleanPrenom, $cleanEmail, $cleanSpec, $cleanNiveau, $now]);

    $studentId = (int)$pdo->lastInsertId();

    // Synchronisation automatique des fichiers d'export
    sync_exports($pdo);

    return [
        'id'         => $studentId,
        'login'      => $login,
        'nom'        => $cleanNom,
        'prenom'     => $cleanPrenom,
        'email'      => $cleanEmail,
        'specialite' => $cleanSpec,
        'niveau'     => $cleanNiveau,
        'created_at' => $now,
    ];
}

function delete_student(PDO $pdo, string $login): bool {
    $stmt = $pdo->prepare("DELETE FROM `students` WHERE login = ?");
    $stmt->execute([$login]);
    $deleted = $stmt->rowCount() > 0;

    if ($deleted) {
        sync_exports($pdo);
    }
    return $deleted;
}

function get_all_students(PDO $pdo, ?string $q = null, ?string $niveau = null, ?string $specialite = null): array {
    $sql = "SELECT id, login, nom, prenom, email, specialite, niveau, created_at FROM `students` WHERE 1=1";
    $params = [];

    if ($q !== null && trim($q) !== '') {
        $term = '%' . trim($q) . '%';
        $sql .= " AND (login LIKE ? OR nom LIKE ? OR prenom LIKE ? OR email LIKE ? OR specialite LIKE ?)";
        $params = array_merge($params, [$term, $term, $term, $term, $term]);
    }
    if ($niveau !== null && trim($niveau) !== '') {
        $sql .= " AND niveau = ?";
        $params[] = trim($niveau);
    }
    if ($specialite !== null && trim($specialite) !== '') {
        $sql .= " AND specialite = ?";
        $params[] = trim($specialite);
    }

    $sql .= " ORDER BY id DESC";
    $stmt = $pdo->prepare($sql);
    $stmt->execute($params);
    return $stmt->fetchAll();
}

function atomic_write(string $path, string $content): void {
    $dir = dirname($path);
    if (!is_dir($dir)) {
        @mkdir($dir, 0755, true);
    }
    $tmp = $path . '.tmp.' . bin2hex(random_bytes(4));
    file_put_contents($tmp, $content, LOCK_EX);
    rename($tmp, $path);
}

function sync_exports(PDO $pdo): void {
    $stmt = $pdo->query("SELECT login, nom, prenom, email, specialite, niveau FROM `students` ORDER BY id ASC");
    $students = $stmt->fetchAll();

    // 1. Export CSV : login, nom, prenom, email, specialite, niveau (AUCUNE DATE)
    $fp = fopen('php://temp', 'r+');
    fputcsv($fp, EXPORT_FIELDS, ',', '"', "\\");
    foreach ($students as $s) {
        $row = array_map(fn($k) => csv_safe((string)($s[$k] ?? '')), EXPORT_FIELDS);
        fputcsv($fp, $row, ',', '"', "\\");
    }
    rewind($fp);
    $csvContent = stream_get_contents($fp);
    fclose($fp);

    atomic_write(CSV_FILE, $csvContent);
    atomic_write(ROOT_CSV_FILE, $csvContent);

    // 2. Export PowerShell Active Directory (.ps1)
    $lines = [];
    $lines[] = '<#';
    $lines[] = '====================================================================';
    $lines[] = ' SCRIPT D\'IMPORTATION ACTIVE DIRECTORY — ISESTMA YAOUNDÉ';
    $lines[] = ' Institut Supérieur d\'Études Scientifiques, Technologiques et Managériales';
    $lines[] = " Direction des Systèmes d'Information (DSI) — ISESTMA";
    $lines[] = ' Généré automatiquement depuis la base de données MySQL';
    $lines[] = '====================================================================';
    $lines[] = '#>';
    $lines[] = '';
    $lines[] = '#Requires -Modules ActiveDirectory';
    $lines[] = '$ErrorActionPreference = "Stop"';
    $lines[] = '';
    $lines[] = sprintf('$DomaineBase = %s', ps_quote(AD_BASE_DN));
    $lines[] = '$OU_Etudiants = "OU=Etudiants,$DomaineBase"';
    $lines[] = '';
    $lines[] = 'Write-Host "[ISESTMA] Démarrage du provisionnement des comptes étudiants..." -ForegroundColor Cyan';
    $lines[] = '';

    foreach ($students as $s) {
        $qLogin = ps_quote($s['login']);
        $qNom   = ps_quote($s['nom']);
        $qPren  = ps_quote($s['prenom']);
        $qMail  = ps_quote($s['email']);
        $qSpec  = ps_quote($s['specialite']);
        $qNiv   = ps_quote($s['niveau']);

        $lines[] = sprintf('New-ADUser -SamAccountName %s -Name %s -GivenName %s -Surname %s -UserPrincipalName ("{0}@{1}" -f %s, "isestma.lan") -EmailAddress %s -Department %s -Description %s -Path $OU_Etudiants -AccountPassword (ConvertTo-SecureString "Isestma2026!" -AsPlainText -Force) -ChangePasswordAtLogon $true -Enabled $true',
            $qLogin,
            ps_quote("{$s['prenom']} {$s['nom']}"),
            $qPren,
            $qNom,
            $qLogin,
            $qMail,
            $qSpec,
            ps_quote("{$s['niveau']} - {$s['specialite']}")
        );
    }

    $lines[] = '';
    $lines[] = 'Write-Host "[ISESTMA] Importation terminée avec succès." -ForegroundColor Green';
    $lines[] = '';

    atomic_write(PS1_FILE, implode("\r\n", $lines));
}

function is_rate_limited(PDO $pdo, string $ip): bool {
    $now = microtime(true);
    $stmt = $pdo->prepare("SELECT hits, reset_at FROM `rate_limits` WHERE ip = ?");
    $stmt->execute([$ip]);
    $row = $stmt->fetch();

    if (!$row || $now > (float)$row['reset_at']) {
        $ins = $pdo->prepare("INSERT INTO `rate_limits` (ip, hits, reset_at)
                              VALUES (?, 1, ?)
                              ON DUPLICATE KEY UPDATE hits = 1, reset_at = ?");
        $ins->execute([$ip, $now + SUBMIT_RATE_WINDOW, $now + SUBMIT_RATE_WINDOW]);
        return false;
    }

    $hits = (int)$row['hits'] + 1;
    if ($hits > SUBMIT_RATE_MAX) {
        return true;
    }

    $up = $pdo->prepare("UPDATE `rate_limits` SET hits = ? WHERE ip = ?");
    $up->execute([$hits, $ip]);
    return false;
}
