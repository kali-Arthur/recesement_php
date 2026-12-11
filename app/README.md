# 🎓 Application de Recensement Académique & Annuaire — ISESTMA Yaoundé

**Institut Supérieur d'Études Scientifiques, Technologiques et Managériales — Campus de Yaoundé**  
*Direction des Systèmes d'Information (DSI) — ISESTMA*  
*Superviseur académique : M. Daniel MOUNE*

---

## 🌟 Présentation & Ségrégation Stricte des Rôles

Cette application a été spécialement conçue pour un **déploiement direct sur hébergement web mutualisé standard** (cPanel, Plesk, Apache, LiteSpeed, phpMyAdmin) :
- **Portail Public Étudiant (`index.php`)** : Réservé exclusivement aux étudiants (recensement, calcul dynamique du login AD `J.Kamga`, génération du récépissé d'inscription officiel imprimable). **Aucun accès direct, aucun onglet et aucun code d'administration n'est visible pour les clients/étudiants.**
- **Espace Administration Protégé (`index.php?admin`)** : Strictement isolé derrière l'URL d'administration avec authentification obligatoire, protection anti-force brute (3 essais maximum, blocage de 15 minutes), métriques en temps réel, filtres et téléchargement des exports.
- **Zéro fuite d'informations (DOM Protection)** : Le serveur PHP n'envoie JAMAIS le code HTML ou JavaScript du tableau de bord administrateur aux utilisateurs non connectés.
- **Zéro dépendance externe** : fonctionne en PHP 8 natif avec PDO MySQL standard.
- **Aucune ligne de commande / Aucun script exécutable** : tout se gère via l'interface web et le gestionnaire de fichiers cPanel / phpMyAdmin.
- **Base de données MySQL standard** : compatible MySQL 5.7 / 8.0, importable en 1 clic dans phpMyAdmin via `database.sql`.

---

## 🚀 Guide Rapide de Déploiement en 4 Étapes (cPanel)

1. **Créer la base de données MySQL dans cPanel** :
   - Rendez-vous dans **« Bases de données MySQL »**.
   - Créez une nouvelle base (ex: `votrecompte_recensement`) et un utilisateur avec **Tous les privilèges**.

2. **Importer `database.sql` dans phpMyAdmin** :
   - Ouvrez **phpMyAdmin**, sélectionnez votre base, allez dans l'onglet **« Importer »**, choisissez `database.sql`, et cliquez sur **Exécuter**.

3. **Configurer `config.php`** :
   - Renseignez les 4 constantes MySQL :
     ```php
     define('DB_HOST', 'localhost');
     define('DB_NAME', 'votrecompte_recensement');
     define('DB_USER', 'votrecompte_utilisateur');
     define('DB_PASS', 'VotreMotDePasse');
     ```

4. **Transférer les fichiers dans `public_html`** :
   - Glissez-déposez le contenu du dossier `app/` dans `public_html`.
   - Votre site est prêt :
     - Accès Étudiant : `https://votredomaine.com/`
     - Accès Administration : `https://votredomaine.com/index.php?admin`

---

## 🔐 Identifiants Administrateur par Défaut

- **URL d'accès** : `https://votredomaine.com/index.php?admin`
- **Nom d'utilisateur** : `admin`
- **Mot de passe** : `isestma2026`
- **Protection** : 3 tentatives max avant verrouillage automatique de 15 minutes.

---

## 📁 Structure des Fichiers

```
app/
├── index.php                             # Application unifiée avec ségrégation stricte des rôles
├── config.php                            # Configuration MySQL (4 variables à renseigner)
├── database.sql                          # Schéma de base de données MySQL standard pour phpMyAdmin
├── common.php                            # Fonctions utilitaires, sécurité HTTP et journalisation
├── db.php                                # Requêtes préparées PDO, anti-bruteforce et exports
├── .htaccess                             # Sécurisation Apache (interdiction listing et accès .sql/.log)
├── assets/
│   └── logo-isestma.png                  # Logo officiel de l'ISESTMA Yaoundé
├── format/
│   ├── format_csv/                       # Fichier annuaire.csv synchronisé
│   └── format_ps1/                       # Fichier Importer-Etudiants-AD.ps1 pour Active Directory
├── logs/                                 # Fichiers de logs sécurisés (client.log, admin.log, error.log)
├── GUIDE_DEPLOIEMENT_CPANEL_MUTUALISE.md # Guide de déploiement pas-à-pas illustré
├── GUIDE_DEPLOIEMENT_CPANEL_MUTUALISE.pdf# Version PDF imprimable du guide
└── README.md                             # Ce document
```
