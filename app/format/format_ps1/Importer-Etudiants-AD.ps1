<#
====================================================================
 SCRIPT D'IMPORTATION ACTIVE DIRECTORY — ISESTMA YAOUNDÉ
 Institut Supérieur d'Études Scientifiques, Technologiques et Managériales
 Direction des Systèmes d'Information (DSI) — ISESTMA
 Généré automatiquement depuis la base de données MySQL
====================================================================
#>

#Requires -Modules ActiveDirectory
$ErrorActionPreference = "Stop"

$DomaineBase = 'DC=isestma,DC=lan'
$OU_Etudiants = "OU=Etudiants,$DomaineBase"

Write-Host "[ISESTMA] Démarrage du provisionnement des comptes étudiants..." -ForegroundColor Cyan


Write-Host "[ISESTMA] Importation terminée avec succès." -ForegroundColor Green
