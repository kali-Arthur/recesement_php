<?php
/**
 * Configuration de l'application ISESTMA - Recensement Académique & Annuaire
 * Institut Supérieur d'Études Scientifiques, Technologiques et Managériales — Yaoundé
 * Direction des Systèmes d'Information (DSI) — ISESTMA
 * 
 * Compatible hébergement mutualisé standard (cPanel, Plesk, Apache, LiteSpeed, phpMyAdmin).
 * Aucune dépendance externe requise (PHP 8 natif + PDO MySQL standard).
 */

declare(strict_types=1);

// ====================================================================
// 1. PARAMÈTRES DE CONNEXION MYSQL (À renseigner selon votre hébergeur)
// ====================================================================
// Sur cPanel, l'hôte est presque toujours 'localhost' ou '127.0.0.1'.
// Le nom de base et l'utilisateur MySQL commencent généralement par le préfixe
// de votre compte cPanel (exemple : u123456_recensement).
define('DB_HOST', getenv('DB_HOST') ?: 'localhost');
define('DB_PORT', (int)(getenv('DB_PORT') ?: 3306));
define('DB_NAME', getenv('DB_NAME') ?: 'isestma_recensement');
define('DB_USER', getenv('DB_USER') ?: 'root');
define('DB_PASS', getenv('DB_PASS') !== false ? getenv('DB_PASS') : '');
define('DB_CHARSET', 'utf8mb4');
define('DB_SOCKET', getenv('DB_SOCKET') ?: '');

// ====================================================================
// 2. CONFIGURATION ACTIVE DIRECTORY (Export PowerShell)
// ====================================================================
define('AD_DOMAIN', 'isestma.lan');
define('AD_BASE_DN', 'DC=isestma,DC=lan');

// ====================================================================
// 3. CHEMINS DES DOSSIERS ET FICHIERS LOCAUX
// ====================================================================
define('BASE_DIR', __DIR__);
define('LOG_DIR', BASE_DIR . '/logs');
define('FORMAT_CSV_DIR', BASE_DIR . '/format/format_csv');
define('FORMAT_PS1_DIR', BASE_DIR . '/format/format_ps1');
define('CSV_FILE', FORMAT_CSV_DIR . '/annuaire.csv');
define('PS1_FILE', FORMAT_PS1_DIR . '/Importer-Etudiants-AD.ps1');
define('ROOT_CSV_FILE', BASE_DIR . '/annuaire.csv');
define('ASSETS_DIR', BASE_DIR . '/assets');

// ====================================================================
// 4. POLITIQUES DE SÉCURITÉ & LIMITATION (Anti Brute Force & Rate Limit)
// ====================================================================
define('MAX_LOGIN_ATTEMPTS', 3);              // 3 essais max avant blocage
define('LOCKOUT_SECONDS', 900);               // 15 minutes de verrouillage temporaire
define('SESSION_SECONDS', 28800);             // 8 heures de validité de session
define('SUBMIT_RATE_MAX', 10);                // 10 inscriptions max
define('SUBMIT_RATE_WINDOW', 600);            // par fenêtre de 10 minutes
define('FORCE_HTTPS', false);                 // Mettre à true si un certificat SSL/HTTPS est actif
define('TRUSTED_PROXIES', ['127.0.0.1', '::1']);
define('SESSION_COOKIE_NAME', 'isestma_admin_session');
define('DEFAULT_ADMIN_USER', 'admin');
define('DEFAULT_ADMIN_PASSWORD', 'isestma2026');
define('MAX_BODY_SIZE', 64 * 1024);           // 64 Ko max par requête JSON
