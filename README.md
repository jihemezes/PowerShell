# 🛠️ Mes Scripts PowerShell

Ce dépôt me sert de boîte à outils personnelle pour centraliser mes scripts d'automatisation, d'audit et d'administration système. L'objectif est simple : éviter les tâches répétitives à la souris et garder sous la main des bouts de code propres, testés et réutilisables.

![Bannière PowerShell Active Directory](./assets/banner.png)


---

## 🗂️ Index des scripts

### 🏢 Silos d'authentification (`/AD_Silos`)
Gestion graphique des silos d'authentification et de leurs politiques.

| Script | Utilité |
| :--- | :--- |
| [`Manage-ADAuthSilo-v1.8.2.ps1`](./AD_Silos/Manage-ADAuthSilo-v1.8.2.ps1) | Version 1.8.2 du gestionnaire graphique de silos d'authentification Active Directory. |
| [`Manage-ADAuthenticationSilo.ps1`](./AD_Silos/Manage-ADAuthenticationSilo.ps1) | Gestionnaire graphique de silos : configuration, membres, vérifications et génération d'un plan de commandes. |

### 🧱 Modèle de tiering (`/Tiering_Model`)
| Script | Utilité |
| :--- | :--- |
| [`TierModel_Deployment_v1.1.ps1`](./Tiering_Model/TierModel_Deployment_v1.1.ps1) | Assistant graphique pour créer la structure d'OU, les groupes de délégation et les comptes d'administration par tier. |

### 🗂️ Active Directory (`/Active_Directory`)
Scripts d'administration, de délégation et de sécurisation d'Active Directory.

#### Protection contre la suppression accidentelle
| Script | Utilité |
| :--- | :--- |
| [`Set-AccidentalDeletionProtection_v1.0.4.ps1`](./Active_Directory/Accidental_Deletion/Set-AccidentalDeletionProtection_v1.0.4.ps1) | Interface graphique pour rechercher des objets AD, consulter leur protection contre la suppression accidentelle et l'activer ou la désactiver. |

#### BugBuster
| Script | Utilité |
| :--- | :--- |
| [`Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1`](./Active_Directory/BugBuster/Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1) | Audite, corrige ou restaure de façon ciblée l'ACL de la racine du domaine pour Enterprise Key Admins. |

#### Comptes de service gérés (`/gMSA`)
| Script | Utilité |
| :--- | :--- |
| [`Manage-GmsaTierModel_v1.5.0.ps1`](./Active_Directory/gMSA/Manage-GmsaTierModel_v1.5.0.ps1) | Assistant graphique pour le cycle de vie des gMSA dans un modèle de tiering, y compris les forêts multi-domaines. |
| [`New-GmsaGui.ps1`](./Active_Directory/gMSA/New-GmsaGui.ps1) | Assistant graphique pour créer un gMSA et configurer le groupe d'ordinateurs autorisés à récupérer son mot de passe. |
| [`New-GmsaMicroService.ps1`](./Active_Directory/gMSA/New-GmsaMicroService.ps1) | Déploie un micro-service Windows exécuté sous un gMSA déjà créé. |
| [`Set-MSADelegation.ps1`](./Active_Directory/gMSA/Set-MSADelegation.ps1) | Audite, applique ou restaure la délégation des comptes gMSA/sMSA sur une OU de tier. |

---

## ⚡ Utilisation rapide

### Récupérer le dépôt en local
```powershell
git clone https://github.com/TON-PSEUDO/TON-DEPOT.git
cd TON-DEPOT
```

### Lancer un script
Toujours vérifier l'aide intégrée ou faire un test à blanc avant de lancer en prod :

```powershell
# Voir la syntaxe et les paramètres
Get-Help .\ActiveDirectory\NomDuScript.ps1 -Full

# Simuler l'exécution sans rien modifier (si supporté par le script)
.\ActiveDirectory\NomDuScript.ps1 -WhatIf
```

---

## 🔧 Prérequis & Notes

* **Environnement :** PowerShell 5.1 ou PowerShell 7+.
* **Modules :** Le module `ActiveDirectory` (RSAT) est nécessaire pour le dossier AD.
  ```powershell
  # Installation rapide des outils RSAT AD sur Windows 10/11
  Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0
  ```
* **Règle d'or :** Toujours tester sur une OU de test ou en environnement de lab avant de lancer une modification en masse sur la prod.# PowerShell
Dépot de mes scripts PowerShell pour l'admin Active Directory
