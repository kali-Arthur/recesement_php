-- ====================================================================
-- BASE DE DONNÉES DE RECENSEMENT ÉTUDIANT — ISESTMA YAOUNDÉ
-- Institut Supérieur d'Études Scientifiques, Technologiques et Managériales
-- Direction des Systèmes d'Information (DSI) — ISESTMA
-- 
-- FORMAT : PURE SQL STANDARD (MySQL 5.7 / MySQL 8.0)
-- ZÉRO DÉPENDANCE MARIADB : Syntaxe 100% MySQL standard universelle.
-- COMPATIBILITÉ : cPanel, Plesk, phpMyAdmin, Apache, LiteSpeed, Nginx.
-- ÉTAT DU SCHÉMA : Base de données vierge (0 étudiant recensé).
--
-- UTILISATION CPANEL / PHPMYADMIN :
-- 1. Créez votre base de données dans cPanel (ex: u1234_recensement).
-- 2. Ouvrez phpMyAdmin, sélectionnez la base créée dans la colonne gauche.
-- 3. Cliquez sur l'onglet "Importer", choisissez ce fichier et validez.
-- ====================================================================

-- 1. Table des étudiants recensés (Table vierge - 0 enregistrement)
CREATE TABLE IF NOT EXISTS `students` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `login` VARCHAR(60) NOT NULL UNIQUE COMMENT 'Identifiant officiel AD (ex: J.Kamga)',
    `nom` VARCHAR(100) NOT NULL COMMENT 'Nom de famille de letudiant',
    `prenom` VARCHAR(100) NOT NULL COMMENT 'Prenom(s) de letudiant',
    `email` VARCHAR(150) NOT NULL UNIQUE COMMENT 'Adresse email etudiante unique',
    `specialite` VARCHAR(120) NOT NULL COMMENT 'Filiere / Specialite academique (saisie libre)',
    `niveau` VARCHAR(50) NOT NULL COMMENT 'Niveau (BTS 1, BTS 2, Licence 1-3, Master 1-2)',
    `created_at` DATETIME NOT NULL COMMENT 'Horodatage denregistrement',
    INDEX `idx_login` (`login`),
    INDEX `idx_email` (`email`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 2. Table des administrateurs
CREATE TABLE IF NOT EXISTS `admins` (
    `id` INT AUTO_INCREMENT PRIMARY KEY,
    `username` VARCHAR(50) NOT NULL UNIQUE COMMENT 'Identifiant administrateur',
    `display_name` VARCHAR(100) NOT NULL COMMENT 'Nom affiche sur la console',
    `password_hash` VARCHAR(255) NOT NULL COMMENT 'Empreinte Bcrypt securisee',
    `salt` VARCHAR(64) DEFAULT '' COMMENT 'Sel optionnel',
    `must_change` TINYINT(1) NOT NULL DEFAULT 0 COMMENT '0=acces direct, 1=changement obligatoire',
    `created_at` DATETIME DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 3. Table de verrouillage anti force brute
CREATE TABLE IF NOT EXISTS `auth_failures` (
    `fail_key` VARCHAR(100) PRIMARY KEY COMMENT 'Cle de verrouillage (ip:... ou user:...)',
    `attempts` INT NOT NULL DEFAULT 0 COMMENT 'Compteur dechecs consecutifs',
    `locked_until` DOUBLE NOT NULL DEFAULT 0 COMMENT 'Horodatage Unix dexpiration du blocage',
    INDEX `idx_locked` (`locked_until`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 4. Table des sessions persistantes (jetons sécurisés)
CREATE TABLE IF NOT EXISTS `sessions` (
    `token_hash` VARCHAR(64) PRIMARY KEY COMMENT 'Empreinte SHA-256 du jeton de session',
    `admin_id` INT NOT NULL COMMENT 'Cle etrangere vers admins.id',
    `expires_at` DOUBLE NOT NULL COMMENT 'Horodatage Unix dexpiration',
    INDEX `idx_expires` (`expires_at`),
    INDEX `idx_admin` (`admin_id`),
    CONSTRAINT `fk_session_admin` FOREIGN KEY (`admin_id`) REFERENCES `admins` (`id`) ON DELETE CASCADE
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 5. Table de limitation de débit (anti-spam d'inscription)
CREATE TABLE IF NOT EXISTS `rate_limits` (
    `ip` VARCHAR(64) PRIMARY KEY COMMENT 'Adresse IP client',
    `hits` INT NOT NULL DEFAULT 1 COMMENT 'Nombre dinscriptions dans la fenetre',
    `reset_at` DOUBLE NOT NULL COMMENT 'Horodatage de reinitialisation',
    INDEX `idx_reset` (`reset_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci;

-- 6. Compte administrateur par défaut : admin / isestma2026
-- Mot de passe haché en Bcrypt standard (cost 12) correspondant à 'isestma2026'
INSERT IGNORE INTO `admins` (`id`, `username`, `display_name`, `password_hash`, `salt`, `must_change`)
VALUES (1, 'admin', 'Administrateur Système (DSI)', '$2y$12$3uOxtJ4fYbYDxWuF2HBItu5ATAFIQ/2uSVjoE/d5GiXUNOZ.BM7qe', '', 0);
