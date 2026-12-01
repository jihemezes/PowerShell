<#
.NOTES
    ============================================================================================
    Nom          : Manage-GmsaTierModel_v1.5.0.ps1
    Version      : 1.5.0
    Date         : 2026-12-01
    Auteur       : Jean-Michel EZES
    Co-auteur    : Assistant IA LaPlace (conception, développement, tests)
    Contact      : [A RENSEIGNER - messagerie / équipe]
    Licence/Usage: Usage interne. Relecture et recette obligatoires avant production.
    Statut       : v1.5.0 validée en simulation (AD et interface simulés) ; recette réelle sous Windows à faire.
    Compatibilité: Windows PowerShell 5.1+ (ou PowerShell 7 sous Windows), module RSAT ActiveDirectory,
                   contrôleurs de domaine Windows Server 2012+, session administrateur délégué sur les OU de service.
    Référentiels : Bonnes pratiques Microsoft (Tier Model / gMSA), recommandations ANSSI (AD, Kerberos AES).
    Convention   : à chaque évolution, incrémenter la version (SemVer : MAJEUR.MINEUR.CORRECTIF), la variable
                   $script:ScriptVersion ci-dessous, ce bloc et l'historique ; le nom du fichier porte la version.
    Le script d'association de service complet (droit « Ouvrir une session en tant que service », ACL,
    pare-feu) reste New-GmsaMicroService.ps1.

    HISTORIQUE DES VERSIONS
    ----------------------------------------------------------------------------------------------
    1.5.0  2026-12-01  Préfixes du nom du gMSA et du groupe modifiables (onglet 2) ; bouton « Sélectionner… » pour un groupe d'hôtes
                       existant (partageable entre gMSA) ; OU par défaut : détection automatique du préfixe de Tier (_Tier0) ;
                       plan : Tier du Responsable contrôlé, Tier du groupe existant et de ses membres, hôtes autorisés vérifiés
                       dans le silo.
    1.4.1  2026-12-01  Correctif : sélecteur du Responsable, colonne « Nom (SAM) » vide (sAMAccountName non demandé à Get-ADObject).
    1.4.2  2026-12-01  Correctif : OU de Tier préfixée (ex. _Tier0) reconnue ; le Tier est déduit malgré un préfixe _ - . ou espace.
    1.4.0  2026-12-01  Onglet 2 : bouton « Sélectionner… » du Responsable (groupes / utilisateurs du domaine du gMSA, filtre ;
                       saisie manuelle toujours possible).
    1.3.2  2026-12-01  Correctif : association à un service (Install/Test-ADServiceAccount n'ont pas de paramètre -Server :
                       il n'est plus transmis, ni dans les commandes générées, ni à l'exécution).
    1.3.1  2026-12-01  Correctif : création du gMSA en erreur « paramètre ManagedBy introuvable » (Set-ADServiceAccount n'a pas de
                       -ManagedBy : l'attribut managedBy est maintenant écrit via -Replace).
    1.3.0  2026-12-01  Hôtes autorisés de Tier inconnu : plus de blocage (avertissement + case d'acceptation, ou Tier défini
                       manuellement dans le sélecteur / la grille d'hôtes) ; sélecteur de silo corrigé (propriété Enforced) ;
                       onglet 4 : boutons de sélection du gMSA et du serveur cible (saisie manuelle toujours possible) ;
                       Accueil et Aide : mise en forme appliquée à la création du handle avec contrôle et repli ;
                       nom et version du script mis à jour automatiquement dans l'en-tête (build).
    1.2.0  2026-12-01  Accueil et Aide : mise en forme (titres, couleurs, libellés) rétablie, générée en RTF ;
                       onglet 2 : plan de création expliqué dès l'ouverture, bouton « Actualiser le plan » et avertissement
                       lorsque les paramètres ont changé ; bloc .NOTES (informations + historique) placé en tête de fichier.
    1.1.0  2026-12-01  Onglet 1 : tableau des contrôles défilant (noms longs) ; confirmation détaillée avant toute création
                       de KDS Root Key (production et LAB, double confirmation en LAB réel).
                       Onglet 2 : indicateur de longueur du nom très visible au-delà de 15 caractères ; boutons de sélection
                       des OU (gMSA, groupes) et du silo, la saisie manuelle / création d'OU restant possible ; boutons « ? ».
                       Aide : défilement corrigé (Dock + molette + fenêtre adaptée à l'écran), sommaire cliquable, aide
                       didactique (besoin / impact / risque / bonne pratique), rubriques SPN et Responsable.
    1.0.1  2026-12-01  Correctif : page d'accueil (process) tronquée, défilement vertical rétabli ;
                       ajout de l'en-tête (auteur, co-auteur, historique) et du versionnage dans le nom de fichier.
    1.0.0  2026-12-01  Version initiale : GUI WinForms multi-domaines, prérequis, création, gestion/audit,
                       association à un service, modes Prerequisites/Audit/Rollback/Help, journal + état JSON.
    ============================================================================================

.SYNOPSIS
    Assistant graphique de création et de gestion des gMSA (Group Managed Service Accounts) en Tier Model, compatible forêt multi-domaines.

.DESCRIPTION
    Outil AUTONOME (indépendant de TierModel_Deployment) qui guide l'administrateur Active Directory
    sur tout le cycle de vie d'un gMSA :
      1. Prérequis      : forêt/domaines, KDS Root Key, niveau fonctionnel, conteneurs et OU, droits.
      2. Création       : nommage par jetons, OU du Tier, groupe d'hôtes autorisés, AES uniquement,
                          SPN, rotation, responsable (ManagedBy), silo d'authentification (option).
      3. Gestion        : inventaire et audit (conformité Tier Model / ANSSI), ajout/retrait d'hôtes,
                          activation/désactivation, suppression, export CSV, rollback.
      4. Association    : installation du gMSA sur le serveur, test, affectation à un service Windows
                          (ou génération des commandes : tâche planifiée, pool IIS, SQL Server).
    L'onglet « Accueil » est la page de garde (process complet) ; l'onglet « Aide » détaille l'usage.

    Forêt multi-domaines : le script détecte tous les domaines de la forêt (au minimum domaine racine
    + domaine de production). Chaque domaine est interrogé via son propre contrôleur (-Server),
    avec des identifiants optionnels par session (bouton « Identifiants… »). Les hôtes autorisés
    peuvent appartenir à un autre domaine que le gMSA (le groupe d'hôtes doit alors être de portée
    DomainLocal ou Universal ; une portée Global est refusée). La KDS Root Key est unique pour la forêt.

    Règles Tier Model appliquées : un gMSA ne peut être récupéré QUE par des hôtes de son propre Tier
    (refus des affectations inter-Tiers, y compris via groupes imbriqués lors de l'audit), le Tier est
    déduit du chemin de l'OU (modèle -TierOuPattern).

    Sécurité (Microsoft / ANSSI) : aucun mot de passe manipulé (géré par l'AD), chiffrement AES128/AES256
    uniquement (RC4 refusé par défaut), pas de délégation, pas d'appartenance à des groupes privilégiés,
    un groupe d'hôtes dédié par gMSA, rotation 30 jours par défaut.

    Traçabilité : journal horodaté (.log) de toutes les actions, y compris celles simulées, et fichier
    d'état JSON (avant/après) permettant le Rollback. Mode simulation (-WhatIf / case « Mode simulation »)
    activé par défaut dans l'interface : aucune modification n'est faite tant que la case est cochée.

    Modes non graphiques (automatisation) : Prerequisites, Audit (export CSV), Rollback, Help.

.PARAMETER Mode
    Gui (défaut) | Prerequisites | Audit | Rollback | Help.

.PARAMETER Forest
    Nom DNS de la forêt à gérer. Défaut : forêt de la session (vide).

.PARAMETER Domain
    Limite aux domaines DNS listés (ex. contoso.local, prod.contoso.local). Défaut : tous les domaines de la forêt.

.PARAMETER LogFolder
    Dossier du journal et des états JSON. Défaut : %ProgramData%\GmsaTierModel\Logs.

.PARAMETER NamePattern
    Modèle du nom du gMSA (SAM, 15 caractères max hors '$'). Jetons : {N} Tier, {App}, {Role}, {Dom} (3 premières lettres du NetBIOS).
    Défaut : gmsa{N}-{App}.

.PARAMETER GroupPattern
    Modèle du groupe d'hôtes autorisés (mêmes jetons). Défaut : GRP-gMSA-T{N}-{App}.

.PARAMETER TierOuPattern
    Nom de l'OU racine d'un Tier ({N} = numéro), utilisé pour déduire le Tier d'un objet. Défaut : Tier{N}.
    Les contrôleurs de domaine (OU=Domain Controllers) sont considérés Tier 0.

.PARAMETER GmsaOuPattern
    OU de création des gMSA. Jetons : {N}, {DomainDN}. Défaut : OU=Services,OU=Tier{N},{DomainDN}.

.PARAMETER GroupOuPattern
    OU de création des groupes d'hôtes. Défaut : OU=Groupes,OU=Tier{N},{DomainDN}.

.PARAMETER GroupScope
    Portée du groupe d'hôtes : DomainLocal (défaut, accepte des comptes de tous les domaines), Universal, Global (domaine unique).

.PARAMETER PasswordIntervalDays
    Intervalle de rotation du mot de passe (non modifiable après création). Défaut : 30.

.PARAMETER EncryptionTypes
    Types Kerberos. Défaut : AES128, AES256 (RC4 déconseillé).

.PARAMETER StateFile
    Mode Rollback : fichier d'état JSON à annuler. Défaut : le plus récent du dossier de journaux.

.PARAMETER ReportPath
    Mode Audit : fichier CSV de sortie. Défaut : <LogFolder>\GmsaAudit_<horodatage>.csv.

.EXAMPLE
    .\Manage-GmsaTierModel_v1.5.0.ps1
    Ouvre l'interface graphique (mode simulation activé par défaut).

.EXAMPLE
    .\Manage-GmsaTierModel_v1.5.0.ps1 -Mode Prerequisites
    Contrôle les prérequis de tous les domaines de la forêt, sans interface.

.EXAMPLE
    .\Manage-GmsaTierModel_v1.5.0.ps1 -Mode Audit -Domain contoso.local,prod.contoso.local -ReportPath C:\Rapports\gmsa.csv
    Audite les gMSA des deux domaines et exporte les constats en CSV (lecture seule).

.EXAMPLE
    .\Manage-GmsaTierModel_v1.5.0.ps1 -Mode Rollback -WhatIf
    Simule l'annulation de la dernière opération journalisée.

.EXAMPLE
    .\Manage-GmsaTierModel_v1.5.0.ps1 -NamePattern 'sg{N}{Dom}-{App}' -GroupOuPattern 'OU=Grp,OU=Tier{N},{DomainDN}'
    Interface graphique avec une convention de nommage personnalisée.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseShouldProcessForStateChangingFunctions', '', Justification = 'Fonctions utilitaires/constructeurs de contrôles : aucun changement d''état système ; les fonctions modifiant l''AD portent SupportsShouldProcess.')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSUseSingularNouns', '', Justification = 'Noms internes explicites (ex. Get-GmsaHosts).')]
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'Paramètres du script lus par les fonctions (portée script) ; paramètres de blocs Invoke-Ui.')]
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [ValidateSet('Gui', 'Prerequisites', 'Audit', 'Rollback', 'Help')]
    [string]$Mode = 'Gui',
    [string]$Forest = '',
    [string[]]$Domain = @(),
    [string]$LogFolder = (Join-Path ([Environment]::GetFolderPath('CommonApplicationData')) 'GmsaTierModel\Logs'),
    [string]$NamePattern = 'gmsa{N}-{App}',
    [string]$GroupPattern = 'GRP-gMSA-T{N}-{App}',
    [string]$TierOuPattern = 'Tier{N}',
    [string]$GmsaOuPattern = 'OU=Services,OU=Tier{N},{DomainDN}',
    [string]$GroupOuPattern = 'OU=Groupes,OU=Tier{N},{DomainDN}',
    [ValidateSet('DomainLocal', 'Universal', 'Global')]
    [string]$GroupScope = 'DomainLocal',
    [ValidateRange(1, 365)]
    [int]$PasswordIntervalDays = 30,
    [ValidateSet('AES128', 'AES256', 'RC4')]
    [string[]]$EncryptionTypes = @('AES128', 'AES256'),
    [string]$StateFile = '',
    [string]$ReportPath = ''
)

Set-StrictMode -Version 1.0   # (1.0 : les objets AD omettent les attributs non renseignés)
$ErrorActionPreference = 'Stop'

# ----------------------------------------------------------------------------
# État global
# ----------------------------------------------------------------------------
$script:ScriptVersion = '1.5.0'
$script:TierRootCache = @{}
$script:ScriptAuthor  = 'Jean-Michel EZES'
$script:ScriptCoAuthor = 'Assistant IA LaPlace'
$script:ScriptDate    = '2026-12-01'
$script:Credential    = $null
$script:ForestCtx        = $null
$script:Domains       = @{}        # clé : nom DNS en minuscules
$script:DryRun        = $true
$script:LogFile       = $null
$script:Journal       = $null
$script:GuiLog        = $null      # TextBox du journal (GUI)
$script:AdAvailable   = [bool](Get-Module -ListAvailable -Name ActiveDirectory)
$script:PrivRids      = @('512', '518', '519')                       # Domain/Schema/Enterprise Admins
$script:PrivBuiltin   = @('S-1-5-32-544', 'S-1-5-32-548', 'S-1-5-32-549', 'S-1-5-32-550', 'S-1-5-32-551')

# ============================================================================
# SOCLE : journal, contexte forêt/domaines, utilitaires AD
# ============================================================================
function Initialize-LogFile {
    try {
        if (-not (Test-Path -LiteralPath $LogFolder)) { [void](New-Item -ItemType Directory -Path $LogFolder -Force -ErrorAction Stop -WhatIf:$false) }
        $script:LogFile = Join-Path $LogFolder ('GmsaTierModel_{0}.log' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
    }
    catch { $script:LogFile = $null }
}

function Write-GmsaLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Message,
        [ValidateSet('INFO', 'ACTION', 'SIMUL', 'WARN', 'ERROR')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $Level, $Message
    if ($script:LogFile) {
        try { Add-Content -LiteralPath $script:LogFile -Value $line -Encoding UTF8 -ErrorAction Stop -WhatIf:$false } catch { $null = $_ }
    }
    if ($script:GuiLog) {
        $script:GuiLog.AppendText($line + [Environment]::NewLine)
        [System.Windows.Forms.Application]::DoEvents()
    }
    else { Write-Information $line }
}

function ConvertTo-AdFilterValue {
    param([string]$Value)
    ($Value -replace "'", "''")
}

# --- Journal d'état JSON (rollback) ------------------------------------------
function Start-Journal {
    param([Parameter(Mandatory)][string]$Operation)
    $id = '{0}_{1}' -f (Get-Date -Format 'yyyyMMdd_HHmmss_fff'), ([guid]::NewGuid().ToString('N').Substring(0, 4))
    $script:Journal = [pscustomobject]@{
        Id        = $id
        Operation = $Operation
        Started   = (Get-Date).ToString('o')
        User      = [Environment]::UserName
        Forest    = if ($script:ForestCtx) { $script:ForestCtx.Name } else { '' }
        Path      = (Join-Path $LogFolder ('GmsaState_{0}_{1}.json' -f $Operation, $id))
        Entries   = New-Object System.Collections.ArrayList
    }
    $script:Journal
}

function Add-JournalEntry {
    param([Parameter(Mandatory)][string]$Type, [hashtable]$Data = @{})
    if (-not $script:Journal) { return }
    $e = [ordered]@{ Type = $Type; Time = (Get-Date).ToString('o') }
    foreach ($k in $Data.Keys) { $e[$k] = $Data[$k] }
    [void]$script:Journal.Entries.Add([pscustomobject]$e)
    Save-Journal
}

function Save-Journal {
    if (-not $script:Journal -or $script:Journal.Entries.Count -eq 0) { return }
    try {
        if (-not (Test-Path -LiteralPath $LogFolder)) { [void](New-Item -ItemType Directory -Path $LogFolder -Force -WhatIf:$false) }
        $script:Journal | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $script:Journal.Path -Encoding UTF8 -WhatIf:$false
    }
    catch { Write-GmsaLog "Écriture de l'état JSON impossible : $($_.Exception.Message)" 'ERROR' }
}

# --- Forêt / domaines ----------------------------------------------------------
function Get-AdSplat {
    param([Parameter(Mandatory)][object]$Dom)
    $h = @{ Server = $Dom.Server }
    if ($script:Credential) { $h['Credential'] = $script:Credential }
    $h
}

function Get-ForestContext {
    <# Détecte la forêt et ses domaines (racine + enfants/arbres). Renseigne $script:ForestCtx et $script:Domains. #>
    param([string]$ForestName = '', [string[]]$OnlyDomains = @())
    if (-not $script:AdAvailable) { throw "Module ActiveDirectory (RSAT) introuvable sur ce poste." }
    Import-Module ActiveDirectory -ErrorAction Stop
    $cred = @{}
    if ($script:Credential) { $cred['Credential'] = $script:Credential }
    $f = if ($ForestName) { Get-ADForest -Identity $ForestName @cred } else { Get-ADForest @cred }
    $domains = @{}
    $list = New-Object System.Collections.ArrayList
    foreach ($d in $f.Domains) {
        if ($OnlyDomains.Count -gt 0 -and ($OnlyDomains -notcontains $d)) { continue }
        $info = Get-ADDomain -Identity $d @cred
        $o = [pscustomobject]@{
            Dns     = [string]$info.DNSRoot
            NetBIOS = [string]$info.NetBIOSName
            DN      = [string]$info.DistinguishedName
            Server  = [string]$info.PDCEmulator
            IsRoot  = ([string]$info.DNSRoot -eq [string]$f.RootDomain)
            Mode    = [string]$info.DomainMode
            Sid     = [string]$info.DomainSID.Value
        }
        $domains[$o.Dns.ToLowerInvariant()] = $o
        [void]$list.Add($o)
    }
    $script:Domains = $domains
    $script:ForestCtx = [pscustomobject]@{
        Name = [string]$f.Name; RootDomain = [string]$f.RootDomain; Mode = [string]$f.ForestMode
        Domains = @($list | Sort-Object @{ Expression = { -not $_.IsRoot } }, Dns)
    }
    $script:ForestCtx
}

function Get-DomainByDn {
    param([string]$Dn)
    $best = $null
    foreach ($d in $script:Domains.Values) {
        if ($Dn -and $Dn.EndsWith($d.DN, [StringComparison]::OrdinalIgnoreCase)) {
            if (-not $best -or $d.DN.Length -gt $best.DN.Length) { $best = $d }
        }
    }
    $best
}

function Get-DomainByDns {
    param([string]$Dns)
    if ($Dns -and $script:Domains.ContainsKey($Dns.ToLowerInvariant())) { return $script:Domains[$Dns.ToLowerInvariant()] }
    $null
}

# --- Tier ------------------------------------------------------------------------
function Get-TierFromDn {
    <# Déduit le Tier d'un objet à partir de son DN (OU racine de Tier, préfixe tolérant « _ », « - » : _Tier0 = Tier0 ; OU Domain Controllers = Tier 0). -1 = inconnu. #>
    param([string]$Dn, [string]$Pattern = $TierOuPattern)
    if (-not $Dn) { return -1 }
    $parts = $Pattern -split '\{N\}'
    $rx = '(?i)(?:^|,)OU=[_\-\s.]*' + (($parts | ForEach-Object { [regex]::Escape($_) }) -join '(\d+)') + '(?:,|$)'
    $m = [regex]::Match($Dn, $rx)
    if ($m.Success -and $m.Groups.Count -gt 1) { return [int]$m.Groups[1].Value }
    if ($Dn -match '(?i)(?:^|,)OU=Domain Controllers,DC=') { return 0 }
    -1
}

function Expand-Pattern {
    param(
        [Parameter(Mandatory)][string]$Pattern, [int]$Tier = 0, [string]$App = '', [string]$Role = '',
        [object]$Dom = $null
    )
    $dom3 = ''
    $domDn = ''
    if ($Dom) { $dom3 = ($Dom.NetBIOS.ToLowerInvariant() -replace '[^a-z0-9]', ''); if ($dom3.Length -gt 3) { $dom3 = $dom3.Substring(0, 3) }; $domDn = $Dom.DN }
    $s = $Pattern.Replace('{N}', [string]$Tier).Replace('{App}', $App).Replace('{Role}', $Role).Replace('{Dom}', $dom3).Replace('{DomainDN}', $domDn)
    if ($Pattern -notmatch '^OU=|DC=') { $s = ($s -replace '[-_]{2,}', '-').Trim('-', '_') }
    $s
}

function Get-TierRootOuName {
    <# Nom réel de l'OU racine de Tier dans un domaine (ex. « _Tier0 » pour Tier 0), détecté par Get-TierFromDn ; '' si introuvable. Cache 60 s. #>
    param([Parameter(Mandatory)][object]$Dom, [Parameter(Mandatory)][int]$Tier)
    $key = "$($Dom.Dns)|$Tier"
    $c = $script:TierRootCache[$key]
    if ($c -and ((Get-Date) - $c.When).TotalSeconds -lt 60) { return $c.Name }
    $name = ''
    try {
        $ad = Get-AdSplat -Dom $Dom
        $found = @(Get-ADOrganizationalUnit -Filter * -SearchBase $Dom.DN -SearchScope OneLevel @ad -ErrorAction Stop |
                Where-Object { ([string]$_.DistinguishedName) -ieq ('OU={0},{1}' -f $_.Name, $Dom.DN) -and (Get-TierFromDn -Dn ([string]$_.DistinguishedName)) -eq $Tier } |
                ForEach-Object { [string]$_.Name })
        $exact = Expand-Pattern -Pattern $TierOuPattern -Tier $Tier
        if ($found -contains $exact) { $name = $exact } elseif ($found.Count -gt 0) { $name = $found[0] }
    }
    catch { $null = $_ }
    $script:TierRootCache[$key] = @{ When = Get-Date; Name = $name }
    $name
}

function Expand-OuPattern {
    <# Développe un modèle d'OU puis, si l'OU racine de Tier théorique (ex. OU=Tier0) n'existe pas mais qu'une OU préfixée existe (ex. OU=_Tier0), la substitue automatiquement. #>
    param([Parameter(Mandatory)][string]$Pattern, [int]$Tier = 0, [object]$Dom = $null)
    $ou = Expand-Pattern -Pattern $Pattern -Tier $Tier -Dom $Dom
    if (-not $Dom) { return $ou }
    $theo = Expand-Pattern -Pattern $TierOuPattern -Tier $Tier
    $real = Get-TierRootOuName -Dom $Dom -Tier $Tier
    if ($real -and ($real -ne $theo)) {
        $rx = '(?i)(^|,)OU=' + [regex]::Escape($theo) + '(?=,|$)'
        $ou = [regex]::Replace($ou, $rx, { param($m) $m.Groups[1].Value + 'OU=' + $real })
    }
    $ou
}

function Get-EffectivePattern {
    <# Applique un préfixe saisi (GUI) à un modèle de nom : préfixe + partie du modèle à partir de {App}. $null = pas de surcharge. #>
    param([Parameter(Mandatory)][string]$Pattern, $Prefix = $null)
    if ($null -eq $Prefix) { return $Pattern }
    $i = $Pattern.IndexOf('{App}')
    if ($i -lt 0) { return ([string]$Prefix + $Pattern) }
    [string]$Prefix + $Pattern.Substring($i)
}

function Get-DefaultPrefix {
    <# Préfixe par défaut d'un modèle de nom (texte avant {App}). #>
    param([Parameter(Mandatory)][string]$Pattern)
    $i = $Pattern.IndexOf('{App}')
    if ($i -lt 0) { return '' }
    $Pattern.Substring(0, $i)
}

function ConvertTo-AsciiToken {
    <# Supprime accents et caractères non alphanumériques (table explicite : indépendante de la globalisation). #>
    param([string]$Text)
    if (-not $Text) { return '' }
    $from = [char[]]'àáâãäåçèéêëìíîïñòóôõöùúûüýÿÀÁÂÃÄÅÇÈÉÊËÌÍÎÏÑÒÓÔÕÖÙÚÛÜÝ'
    $to = [char[]]'aaaaaaceeeeiiiinooooouuuuyyAAAAAACEEEEIIIINOOOOOUUUUY'
    $sb = New-Object System.Text.StringBuilder
    foreach ($c in $Text.ToCharArray()) {
        $i = [array]::IndexOf($from, $c)
        if ($i -ge 0) { [void]$sb.Append($to[$i]) }
        elseif ($c -eq [char]0x153) { [void]$sb.Append('oe') }
        elseif ($c -eq [char]0x152) { [void]$sb.Append('OE') }
        elseif ($c -eq [char]0xE6) { [void]$sb.Append('ae') }
        else { [void]$sb.Append($c) }
    }
    ($sb.ToString() -replace '[^A-Za-z0-9]', '')
}

function Test-GmsaSam {
    param([string]$Name)
    if (-not $Name) { return $false }
    ($Name.Length -le 15) -and ($Name -match '^[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]$|^[A-Za-z0-9]$')
}

# --- Résolution d'objets multi-domaines ------------------------------------------
function Convert-AdObject {
    param([object]$Obj)
    if (-not $Obj) { return $null }
    $dn = [string]$Obj.DistinguishedName
    $dom = Get-DomainByDn -Dn $dn
    [pscustomobject]@{
        Dn     = $dn
        Name   = [string]$Obj.Name
        Sam    = [string]$Obj.SamAccountName
        Class  = ([string]$Obj.ObjectClass).ToLowerInvariant()
        Domain = if ($dom) { $dom.Dns } else { '' }
        Tier   = Get-TierFromDn -Dn $dn
        TierSource = $(if ((Get-TierFromDn -Dn $dn) -ge 0) { 'OU' } else { 'Inconnu' })
    }
}

function Resolve-AdMember {
    <# Résout un DN (y compris un ForeignSecurityPrincipal d'un autre domaine de la forêt) en objet décrit. #>
    param([Parameter(Mandatory)][string]$Dn)
    if ($Dn -match '^CN=(S-1-5-21-[\d-]+),CN=ForeignSecurityPrincipals,') {
        $sid = $Matches[1]
        foreach ($d in $script:Domains.Values) {
            $ad = Get-AdSplat -Dom $d
            $o = Get-ADObject -LDAPFilter "(objectSid=$sid)" -Properties ObjectClass, SamAccountName @ad -ErrorAction SilentlyContinue | Where-Object { $_.DistinguishedName -notmatch 'ForeignSecurityPrincipals' } | Select-Object -First 1
            if ($o) { return (Convert-AdObject $o) }
        }
        return [pscustomobject]@{ Dn = $Dn; Name = $sid; Sam = $sid; Class = 'unresolved'; Domain = ''; Tier = -1 }
    }
    $dom = Get-DomainByDn -Dn $Dn
    if (-not $dom) { return [pscustomobject]@{ Dn = $Dn; Name = $Dn; Sam = ''; Class = 'unresolved'; Domain = ''; Tier = -1 } }
    $ad = Get-AdSplat -Dom $dom
    $o = Get-ADObject -Identity $Dn -Properties ObjectClass, SamAccountName @ad -ErrorAction SilentlyContinue
    if (-not $o) { return [pscustomobject]@{ Dn = $Dn; Name = $Dn; Sam = ''; Class = 'unresolved'; Domain = $dom.Dns; Tier = -1 } }
    Convert-AdObject $o
}

function Get-GroupMembersExpanded {
    <# Membres d'un groupe, imbrications et domaines multiples inclus. Retourne tous les membres non-groupes. #>
    param([Parameter(Mandatory)][string]$GroupDn)
    $visited = @{}
    $queue = New-Object System.Collections.Queue
    $queue.Enqueue($GroupDn)
    $out = New-Object System.Collections.ArrayList
    while ($queue.Count -gt 0) {
        $dn = [string]$queue.Dequeue()
        if ($visited.ContainsKey($dn.ToLowerInvariant())) { continue }
        $visited[$dn.ToLowerInvariant()] = $true
        $dom = Get-DomainByDn -Dn $dn
        if (-not $dom) { continue }
        $ad = Get-AdSplat -Dom $dom
        $g = Get-ADGroup -Identity $dn -Properties Member @ad -ErrorAction SilentlyContinue
        if (-not $g) { continue }
        foreach ($m in @($g.Member)) {
            if (-not $m) { continue }
            $r = Resolve-AdMember -Dn ([string]$m)
            if ($r.Class -eq 'group') { $queue.Enqueue($r.Dn) }
            else { $r | Add-Member -NotePropertyName Via -NotePropertyValue $g.Name -Force; [void]$out.Add($r) }
        }
    }
    @($out)
}

function Split-Dn {
    param([string]$Dn)
    @([regex]::Split($Dn, '(?<!\\),'))
}

function Test-OuExists {
    param([Parameter(Mandatory)][string]$Dn)
    $dom = Get-DomainByDn -Dn $Dn
    if (-not $dom) { return $false }
    $ad = Get-AdSplat -Dom $dom
    try { [void](Get-ADObject -Identity $Dn @ad); $true } catch { $false }
}

function Get-OuToCreate {
    <# Liste (du plus haut au plus bas) les OU manquantes d'un chemin d'OU. #>
    param([Parameter(Mandatory)][string]$OuDn)
    $dom = Get-DomainByDn -Dn $OuDn
    if (-not $dom) { return @() }
    $parts = Split-Dn $OuDn
    $baseCount = (Split-Dn $dom.DN).Count
    $missing = @()
    for ($i = $parts.Count - $baseCount - 1; $i -ge 0; $i--) {
        $dn = ($parts[$i..($parts.Count - 1)]) -join ','
        if ($parts[$i] -notmatch '^(?i)OU=') { continue }
        if (-not (Test-OuExists -Dn $dn)) { $missing += $dn }
    }
    $missing
}

function New-OuPath {
    <# Crée les OU manquantes (protégées contre la suppression accidentelle). #>
    [CmdletBinding(SupportsShouldProcess = $true)]
    param([Parameter(Mandatory)][string]$OuDn)
    $dom = Get-DomainByDn -Dn $OuDn
    $ad = Get-AdSplat -Dom $dom
    foreach ($dn in (Get-OuToCreate -OuDn $OuDn)) {
        $parts = Split-Dn $dn
        $name = $parts[0] -replace '^(?i)OU=', ''
        $parent = ($parts[1..($parts.Count - 1)]) -join ','
        if ($PSCmdlet.ShouldProcess($dn, 'Créer l''OU')) {
            New-ADOrganizationalUnit -Name $name -Path $parent -ProtectedFromAccidentalDeletion $true @ad
            Write-GmsaLog "OU créée : $dn" 'ACTION'
            Add-JournalEntry -Type 'OuCreated' -Data @{ DomainDns = $dom.Dns; Dn = $dn }
        }
        else { Write-GmsaLog "OU à créer : $dn" 'SIMUL' }
    }
}

function Find-HostCandidates {
    <# Recherche d'ordinateurs par nom dans un domaine. #>
    param([Parameter(Mandatory)][object]$Dom, [string]$Text = '', [int]$Max = 200)
    $ad = Get-AdSplat -Dom $Dom
    $t = ConvertTo-AdFilterValue $Text
    $res = Get-ADComputer -Filter "Name -like '*$t*'" -Properties DNSHostName, OperatingSystem @ad -ResultSetSize $Max
    @($res | Sort-Object Name | ForEach-Object {
            [pscustomobject]@{
                Name = [string]$_.Name; Sam = [string]$_.SamAccountName; Dn = [string]$_.DistinguishedName
                Domain = $Dom.Dns; Tier = Get-TierFromDn -Dn ([string]$_.DistinguishedName)
                TierSource = $(if ((Get-TierFromDn -Dn ([string]$_.DistinguishedName)) -ge 0) { 'OU' } else { 'Inconnu' })
                Os = $(if ($_.PSObject.Properties['OperatingSystem']) { [string]$_.OperatingSystem } else { '' })
            }
        })
}

# ============================================================================
# PRÉREQUIS
# ============================================================================
function Set-HostTier {
    <# Déclare manuellement le Tier d'un hôte dont le Tier n'est pas déductible de son OU (LAB, ressources partielles).
       Retourne une copie de l'hôte avec Tier et TierSource = 'Déclaré'. #>
    param([Parameter(Mandatory)][object]$HostObject, [Parameter(Mandatory)][int]$Tier)
    $c = $HostObject | Select-Object *
    Add-Member -InputObject $c -NotePropertyName Tier -NotePropertyValue $Tier -Force
    Add-Member -InputObject $c -NotePropertyName TierSource -NotePropertyValue 'Déclaré' -Force
    $c
}

function New-Check {
    param([string]$Domain, [string]$Check, [ValidateSet('OK', 'WARN', 'KO', 'INFO')][string]$Status, [string]$Detail, [string]$Remedy = '')
    [pscustomobject]@{ Domain = $Domain; Check = $Check; Status = $Status; Detail = $Detail; Remedy = $Remedy }
}

function Test-GmsaPrerequisites {
    <# Contrôles de prérequis : forêt (KDS), puis chaque domaine passé en paramètre. #>
    param([Parameter(Mandatory)][object[]]$Domains)
    $r = New-Object System.Collections.ArrayList
    $fn = if ($script:ForestCtx) { $script:ForestCtx.Name } else { '(forêt)' }

    [void]$r.Add((New-Check $fn 'Module ActiveDirectory' $(if ($script:AdAvailable) { 'OK' } else { 'KO' }) $(if ($script:AdAvailable) { 'RSAT AD PowerShell présent.' } else { 'Module absent.' }) 'Installer RSAT : Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0'))
    [void]$r.Add((New-Check $fn 'Session' 'INFO' ("Opérateur : {0}{1}" -f [Environment]::UserName, $(if ($script:Credential) { " ; identifiants alternatifs : $($script:Credential.UserName)" } else { '' })) 'Droits requis : création d''objets gMSA/groupes dans les OU cibles ; Enterprise Admins pour créer la KDS Root Key.'))

    # KDS Root Key : unique pour la forêt
    try {
        $keys = @(Get-KdsRootKey -ErrorAction Stop)
        $eff = @($keys | Where-Object { $_.EffectiveTime -le (Get-Date) })
        if ($eff.Count -gt 0) { [void]$r.Add((New-Check $fn 'KDS Root Key' 'OK' ("{0} clé(s) effective(s) (la plus ancienne : {1:yyyy-MM-dd HH:mm})." -f $eff.Count, ($eff | Sort-Object EffectiveTime | Select-Object -First 1).EffectiveTime))) }
        elseif ($keys.Count -gt 0) {
            $next = ($keys | Sort-Object EffectiveTime | Select-Object -First 1).EffectiveTime
            [void]$r.Add((New-Check $fn 'KDS Root Key' 'WARN' ("Clé créée mais pas encore effective (le {0:yyyy-MM-dd HH:mm})." -f $next) 'Attendre la réplication (10 h) avant de créer un gMSA.'))
        }
        else { [void]$r.Add((New-Check $fn 'KDS Root Key' 'KO' 'Aucune KDS Root Key dans la forêt.' 'Bouton « Créer la KDS Root Key » (Enterprise Admins). Production : effective sous 10 h.')) }
    }
    catch { [void]$r.Add((New-Check $fn 'KDS Root Key' 'KO' "Lecture impossible : $($_.Exception.Message)" 'Cmdlet Get-KdsRootKey : session administrateur sur un poste/serveur 2012+.')) }

    if ($script:ForestCtx) {
        [void]$r.Add((New-Check $fn 'Forêt' 'INFO' ("Racine : {0} ; niveau : {1} ; {2} domaine(s)." -f $script:ForestCtx.RootDomain, $script:ForestCtx.Mode, $script:ForestCtx.Domains.Count)))
        if ($script:ForestCtx.Domains.Count -gt 1) {
            [void]$r.Add((New-Check $fn 'Multi-domaines' 'INFO' 'Hôtes d''un autre domaine : groupe d''hôtes DomainLocal ou Universal obligatoire (Global refusé). La KDS Root Key est commune à la forêt.' 'Vérifier la résolution DNS et la connectivité (Kerberos/LDAP) entre domaines.'))
        }
    }

    foreach ($d in $Domains) {
        $ad = Get-AdSplat -Dom $d
        $label = $d.Dns + $(if ($d.IsRoot) { ' (racine)' } else { '' })
        # Contrôleur joignable + niveau fonctionnel
        $credOnly = @{}
        if ($script:Credential) { $credOnly['Credential'] = $script:Credential }
        try {
            [void](Get-ADDomain -Identity $d.Dns @credOnly)
            [void]$r.Add((New-Check $label 'Contrôleur de domaine' 'OK' "Serveur utilisé : $($d.Server)"))
        }
        catch { [void]$r.Add((New-Check $label 'Contrôleur de domaine' 'KO' "Injoignable : $($_.Exception.Message)" 'Contrôler DNS, pare-feu (TCP 389/636/9389) et identifiants.')); continue }
        $year = 0
        if ($d.Mode -match 'Windows(\d{4})') { $year = [int]$Matches[1] }
        if ($year -ge 2012) { [void]$r.Add((New-Check $label 'Niveau fonctionnel du domaine' 'OK' $d.Mode)) }
        else { [void]$r.Add((New-Check $label 'Niveau fonctionnel du domaine' 'KO' "$($d.Mode) (minimum : Windows Server 2012)" 'Élever le niveau fonctionnel du domaine.')) }
        # Conteneur gMSA par défaut
        $cn = 'CN=Managed Service Accounts,' + $d.DN
        try { [void](Get-ADObject -Identity $cn @ad); [void]$r.Add((New-Check $label 'Conteneur Managed Service Accounts' 'OK' $cn)) }
        catch { [void]$r.Add((New-Check $label 'Conteneur Managed Service Accounts' 'WARN' 'Absent (les gMSA seront créés dans les OU de Tier, pas dans le conteneur).' '')) }
        # OU de Tier
        foreach ($t in 0..2) {
            foreach ($pair in @(@('OU gMSA', $GmsaOuPattern), @('OU groupes', $GroupOuPattern))) {
                $ou = Expand-OuPattern -Pattern $pair[1] -Tier $t -Dom $d
                if (Test-OuExists -Dn $ou) { [void]$r.Add((New-Check $label ("$($pair[0]) Tier $t") 'OK' $ou)) }
                else { [void]$r.Add((New-Check $label ("$($pair[0]) Tier $t") 'WARN' "Absente : $ou" 'Créée automatiquement si l''option « Créer les OU manquantes » est cochée à la création.')) }
            }
        }
    }
    @($r)
}

function New-KdsRootKey {
    <# Crée la KDS Root Key de la forêt. -Lab : effective immédiatement (jamais en production). #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([switch]$Lab)
    $when = if ($Lab) { (Get-Date).AddHours(-10) } else { (Get-Date).AddHours(10) }
    $desc = if ($Lab) { 'KDS Root Key (LAB, effective immédiatement)' } else { 'KDS Root Key (effective dans 10 h)' }
    if ($PSCmdlet.ShouldProcess($script:ForestCtx.Name, $desc)) {
        $k = Add-KdsRootKey -EffectiveTime $when
        Write-GmsaLog "$desc créée : $($k.Guid)" 'ACTION'
        Add-JournalEntry -Type 'KdsKeyCreated' -Data @{ KeyId = [string]$k.Guid; Effective = $when.ToString('o'); Note = 'Non supprimable par rollback (opération forêt irréversible).' }
    }
    else { Write-GmsaLog $desc 'SIMUL' }
}

# ============================================================================
# CRÉATION
# ============================================================================
function New-GmsaRequest {
    <# Requête de création avec les valeurs par défaut des paramètres du script. #>
    param([hashtable]$Override = @{})
    $r = [ordered]@{
        DomainDns = ''; Tier = 1; App = ''; Role = ''; Description = ''; ManagedBy = ''
        Spns = @(); Hosts = @(); Silo = ''; GmsaOu = ''; GroupOu = ''; GroupScope = $GroupScope
        Interval = $PasswordIntervalDays; Enc = @($EncryptionTypes); CreateOu = $false
        GmsaName = ''; GroupName = ''; AcceptUnknownTier = $false; GmsaPrefix = $null; GroupPrefix = $null
    }
    foreach ($k in $Override.Keys) { $r[$k] = $Override[$k] }
    [pscustomobject]$r
}

function New-GmsaPlan {
    <# Valide une requête et calcule le plan (noms, OU, contrôles Tier / domaines). Aucune modification. #>
    param([Parameter(Mandatory)][object]$Request)
    $errs = New-Object System.Collections.ArrayList
    $warns = New-Object System.Collections.ArrayList
    $dom = Get-DomainByDns -Dns $Request.DomainDns
    if (-not $dom) { [void]$errs.Add("Domaine inconnu : '$($Request.DomainDns)'."); return [pscustomobject]@{ Errors = @($errs); Warnings = @(); Valid = $false } }
    $ad = Get-AdSplat -Dom $dom
    $tier = [int]$Request.Tier
    $app = ConvertTo-AsciiToken $Request.App
    $role = ConvertTo-AsciiToken $Request.Role
    if (-not $app) { [void]$errs.Add("Le nom d'application est obligatoire (lettres/chiffres).") }

    $name = if ($Request.GmsaName) { $Request.GmsaName } else { Expand-Pattern -Pattern (Get-EffectivePattern -Pattern $NamePattern -Prefix $Request.GmsaPrefix) -Tier $tier -App $app -Role $role -Dom $dom }
    $group = if ($Request.GroupName) { $Request.GroupName } else { Expand-Pattern -Pattern (Get-EffectivePattern -Pattern $GroupPattern -Prefix $Request.GroupPrefix) -Tier $tier -App $app -Role $role -Dom $dom }
    $gmsaOu = if ($Request.GmsaOu) { $Request.GmsaOu } else { Expand-OuPattern -Pattern $GmsaOuPattern -Tier $tier -Dom $dom }
    $groupOu = if ($Request.GroupOu) { $Request.GroupOu } else { Expand-OuPattern -Pattern $GroupOuPattern -Tier $tier -Dom $dom }

    if (-not (Test-GmsaSam $name)) { [void]$errs.Add("Nom de gMSA invalide : '$name' ($($name.Length) car.). SAM : 15 caractères max hors '$', lettres/chiffres/-/_/.") }
    if ($group.Length -gt 63) { [void]$errs.Add("Nom de groupe trop long ($($group.Length) > 63) : $group") }
    foreach ($ou in @($gmsaOu, $groupOu)) {
        if (-not $ou.EndsWith($dom.DN, [StringComparison]::OrdinalIgnoreCase)) { [void]$errs.Add("L'OU '$ou' n'appartient pas au domaine $($dom.Dns).") }
    }
    $gname = ConvertTo-AdFilterValue $group
    $groupExists = $null
    $grp = @(Get-ADGroup -Filter "SamAccountName -eq '$gname'" -Properties GroupScope, Member @ad -ErrorAction SilentlyContinue)
    if ($grp.Count -gt 0) {
        $groupExists = $grp[0]
        [void]$warns.Add("Le groupe $group existe déjà : il sera réutilisé (portée $($grp[0].GroupScope)).")
        $gdn = [string]$grp[0].DistinguishedName
        $gt = Get-TierFromDn -Dn $gdn
        if ($gt -ge 0 -and $gt -ne $tier) { [void]$errs.Add("Le groupe existant $group est dans l'OU d'un autre Tier (Tier $gt) : un gMSA Tier $tier ne peut pas l'utiliser ($gdn).") }
        elseif ($gt -lt 0) { [void]$warns.Add("Le groupe existant $group n'est dans aucune OU de Tier (Tier inconnu) : vérifier qu'il convient au Tier $tier.") }
        $badMembers = @()
        if ($grp[0].PSObject.Properties['Member']) {
            foreach ($mdn in @($grp[0].Member)) {
                if (-not $mdn -or ([string]$mdn) -match '^CN=S-1-5-') { continue }
                $mt = Get-TierFromDn -Dn ([string]$mdn)
                if ($mt -ge 0 -and $mt -ne $tier) { $badMembers += [string]$mdn }
            }
        }
        if ($badMembers.Count -gt 0) { [void]$errs.Add("Le groupe existant $group contient $($badMembers.Count) membre(s) d'un autre Tier que $tier (affectation inter-Tiers refusée) : $($badMembers -join ' ; ')") }
        $usage = @(Get-GmsaGroupUsage -Dom $dom)
        $others = @($usage | Where-Object { $_.GroupDn -ieq $gdn } | ForEach-Object { $_.Gmsa })
        if ($others.Count -gt 0) { [void]$warns.Add("Le groupe $group est déjà utilisé par $($others.Count) autre(s) gMSA ($($others -join ', ')) : les hôtes du groupe pourront récupérer le mot de passe de TOUS ces gMSA (groupe partagé).") }
    }
    foreach ($pair in @(@('gMSA', $gmsaOu), @('groupes', $groupOu))) {
        if ($pair[0] -eq 'groupes' -and $groupExists) { continue }
        if ($pair[1].EndsWith($dom.DN, [StringComparison]::OrdinalIgnoreCase) -and -not (Test-OuExists -Dn $pair[1])) {
            if ($Request.CreateOu) { [void]$warns.Add("OU $($pair[0]) absente, sera créée : $($pair[1])") }
            else { [void]$errs.Add("OU $($pair[0]) absente : $($pair[1]) (cocher « Créer les OU manquantes »).") }
        }
    }
    $tg = Get-TierFromDn -Dn $gmsaOu
    if ($tg -ne $tier) { [void]$errs.Add("L'OU des gMSA ($gmsaOu) n'appartient pas au Tier $tier (Tier détecté : $(if ($tg -lt 0) { 'inconnu' } else { $tg })).") }

    # Existence
    $sam = ConvertTo-AdFilterValue ($name + '$')
    $existing = @(Get-ADServiceAccount -Filter "SamAccountName -eq '$sam'" @ad -ErrorAction SilentlyContinue)
    if ($existing.Count -gt 0) { [void]$errs.Add("Le gMSA $name existe déjà dans $($dom.Dns).") }
    $scope = if ($groupExists) { [string]$groupExists.GroupScope } else { [string]$Request.GroupScope }

    # Chiffrement
    $enc = @($Request.Enc)
    if ($enc.Count -eq 0) { [void]$errs.Add('Au moins un type de chiffrement Kerberos est requis.') }
    if ($enc -contains 'RC4') { [void]$warns.Add('RC4 activé : déconseillé (ANSSI/Microsoft). Préférer AES uniquement.') }
    if ([int]$Request.Interval -lt 1) { [void]$errs.Add('Intervalle de rotation invalide.') }

    # SPN
    $spns = @($Request.Spns | Where-Object { $_ -and $_.Trim() } | ForEach-Object { $_.Trim() })
    foreach ($s in $spns) {
        if ($s -notmatch '^[^/\s]+/[^/\s]+(/[^/\s]+)?$') { [void]$errs.Add("SPN invalide : '$s' (format service/hôte[:port][/nom]).") ; continue }
        $f = $s.Replace('\', '\5c').Replace('*', '\2a').Replace('(', '\28').Replace(')', '\29')
        $dup = @(Get-ADObject -LDAPFilter "(servicePrincipalName=$f)" @ad -ErrorAction SilentlyContinue)
        if ($dup.Count -gt 0) { [void]$errs.Add("SPN déjà utilisé dans $($dom.Dns) par $($dup[0].DistinguishedName). Contrôle forêt : setspn -F -Q $s") }
    }

    # ManagedBy
    $managedByDn = ''
    if ($Request.ManagedBy) {
        $mb = ConvertTo-AdFilterValue $Request.ManagedBy
        $o = @(Get-ADObject -Filter "SamAccountName -eq '$mb'" @ad -ErrorAction SilentlyContinue)
        if ($o.Count -gt 0) {
            $managedByDn = [string]$o[0].DistinguishedName
            $ot = Get-TierFromDn -Dn $managedByDn
            if ($ot -ge 0 -and $ot -ne $tier) { [void]$errs.Add("Responsable $($Request.ManagedBy) : compte du Tier $ot (OU : $managedByDn) alors que le gMSA est Tier $tier. Choisir un responsable du même Tier.") }
            elseif ($ot -lt 0) { [void]$warns.Add("Responsable $($Request.ManagedBy) : hors OU de Tier (Tier inconnu), impossible de vérifier qu'il appartient au Tier $tier ($managedByDn).") }
        }
        else { [void]$errs.Add("Responsable (ManagedBy) introuvable dans $($dom.Dns) : $($Request.ManagedBy)") }
    }
    else { [void]$warns.Add('Aucun responsable (ManagedBy) : recommandé pour la revue périodique.') }

    # Silo
    $siloObj = $null
    if ($Request.Silo) {
        try { $siloObj = Get-ADAuthenticationPolicySilo -Identity $Request.Silo @ad } catch { [void]$errs.Add("Silo d'authentification introuvable : $($Request.Silo)") }
    }

    # Hôtes : refus inter-Tiers, portée du groupe pour les hôtes d'un autre domaine
    $hosts = @($Request.Hosts)
    if ($hosts.Count -eq 0) { [void]$warns.Add("Aucun hôte autorisé : le gMSA ne sera utilisable qu'après ajout d'hôtes (onglet Gestion).") }
    $unknownHosts = @()
    foreach ($h in $hosts) {
        if ($h.Tier -lt 0) {
            $unknownHosts += $h
            [void]$warns.Add("Hôte $($h.Name) ($($h.Domain)) : Tier inconnu (hors OU de Tier). Non bloquant (LAB / ressources partielles) : confirmer à la création, cocher « Accepter les hôtes de Tier inconnu » ou définir son Tier manuellement.")
        }
        elseif ($h.Tier -ne $tier) { [void]$errs.Add("Hôte $($h.Name) ($($h.Domain)) est en Tier $($h.Tier) : affectation inter-Tiers refusée (gMSA Tier $tier).") }
        elseif ($h.PSObject.Properties['TierSource'] -and $h.TierSource -eq 'Déclaré') { [void]$warns.Add("Hôte $($h.Name) ($($h.Domain)) : Tier $($h.Tier) déclaré manuellement (non vérifiable par l'OU).") }
        if ($h.Domain -and ($h.Domain -ne $dom.Dns)) {
            if ($scope -eq 'Global') { [void]$errs.Add("Hôte $($h.Name) du domaine $($h.Domain) : un groupe Global ne peut pas contenir de membre d'un autre domaine (utiliser DomainLocal ou Universal).") }
            else { [void]$warns.Add("Hôte $($h.Name) du domaine $($h.Domain) (gMSA dans $($dom.Dns)) : valider avec Test-ADServiceAccount depuis l'hôte.") }
        }
    }

    # Silo : les hôtes autorisés doivent en être membres (sinon le gMSA sera refusé depuis ces hôtes si le silo est appliqué)
    if ($siloObj -and $hosts.Count -gt 0) {
        $sc = Test-SiloHosts -Silo $siloObj -Hosts $hosts -Ad $ad
        if ($sc.Unknown) { [void]$warns.Add("Silo $($Request.Silo) : liste des membres non lisible, appartenance des hôtes non vérifiée.") }
        elseif ($sc.Missing.Count -gt 0) {
            $enf = if ($sc.Enforced) { 'silo APPLIQUÉ : le gMSA sera refusé depuis ces hôtes' } else { 'silo en audit : événements d''audit générés, refus une fois appliqué' }
            [void]$warns.Add("Silo $($Request.Silo) : $($sc.Missing.Count) hôte(s) autorisé(s) ne sont pas membres du silo ($enf) : $($sc.Missing -join ', '). Les ajouter au silo (Manage-ADAuthenticationSilo.ps1).")
        }
    }

    $plan = [pscustomobject]@{
        Dom = $dom; Tier = $tier; Name = $name; Sam = $name + '$'; DnsHostName = ('{0}.{1}' -f $name, $dom.Dns)
        GroupName = $group; GroupExists = [bool]$groupExists; GroupScope = $scope
        GmsaOu = $gmsaOu; GroupOu = $groupOu; CreateOu = [bool]$Request.CreateOu
        Description = $Request.Description; ManagedByDn = $managedByDn; Spns = $spns
        Enc = $enc; Interval = [int]$Request.Interval; Hosts = $hosts; Silo = $Request.Silo; UnknownTierHosts = @($unknownHosts); AcceptUnknownTier = [bool]$Request.AcceptUnknownTier
        Errors = @($errs); Warnings = @($warns); Valid = ($errs.Count -eq 0)
    }
    $plan
}

function Get-GmsaGroupUsage {
    <# gMSA du domaine et groupe(s) autorisé(s) à récupérer leur mot de passe : liste { Gmsa, GroupDn }. #>
    param([Parameter(Mandatory)][object]$Dom)
    $ad = Get-AdSplat -Dom $Dom
    $out = @()
    try {
        foreach ($g in @(Get-ADServiceAccount -Filter * -Properties PrincipalsAllowedToRetrieveManagedPassword @ad -ErrorAction Stop)) {
            if (-not $g.PSObject.Properties['PrincipalsAllowedToRetrieveManagedPassword']) { continue }
            foreach ($pr in @($g.PrincipalsAllowedToRetrieveManagedPassword)) { if ($pr) { $out += [pscustomobject]@{ Gmsa = [string]$g.Name; GroupDn = [string]$pr } } }
        }
    }
    catch { $null = $_ }
    $out
}

function Test-SiloHosts {
    <# Vérifie que les hôtes sont membres d'un silo. Retourne { Missing (noms), Enforced, Unknown }. #>
    param([Parameter(Mandatory)][object]$Silo, [Parameter(Mandatory)][object[]]$Hosts, [hashtable]$Ad = @{})
    $members = $null
    if ($Silo.PSObject.Properties['Members']) { $members = @($Silo.Members) }
    else {
        try { $s2 = Get-ADAuthenticationPolicySilo -Identity ([string]$Silo.Name) -Properties Members @Ad -ErrorAction Stop; if ($s2.PSObject.Properties['Members']) { $members = @($s2.Members) } } catch { $null = $_ }
    }
    $enf = $false
    if ($Silo.PSObject.Properties['Enforced']) { $enf = [bool]$Silo.Enforced }
    if ($null -eq $members) { return [pscustomobject]@{ Missing = @(); Enforced = $enf; Unknown = $true } }
    $set = @{}
    foreach ($m in $members) { if ($m) { $set[([string]$m).ToLowerInvariant()] = $true } }
    $missing = @($Hosts | Where-Object { -not $set.ContainsKey(([string]$_.Dn).ToLowerInvariant()) } | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Domain })
    [pscustomobject]@{ Missing = $missing; Enforced = $enf; Unknown = $false }
}

function Format-GmsaPlan {
    param([Parameter(Mandatory)][object]$Plan)
    if (-not $Plan.PSObject.Properties['Name']) { return ('ERREURS :' + [Environment]::NewLine + (($Plan.Errors | ForEach-Object { '  [X] ' + $_ }) -join [Environment]::NewLine)) }
    $l = New-Object System.Collections.ArrayList
    [void]$l.Add("=== Plan de création gMSA ($($Plan.Dom.Dns), Tier $($Plan.Tier)) ===")
    [void]$l.Add("gMSA            : $($Plan.Sam)   (DNS : $($Plan.DnsHostName))")
    [void]$l.Add("OU gMSA         : $($Plan.GmsaOu)")
    [void]$l.Add("Groupe d'hôtes  : $($Plan.GroupName) [$($Plan.GroupScope)]$(if ($Plan.GroupExists) { ' (existant, réutilisé)' } else { ' (à créer)' })")
    [void]$l.Add("OU groupe       : $($Plan.GroupOu)")
    [void]$l.Add("Chiffrement     : $($Plan.Enc -join ', ') ; rotation : $($Plan.Interval) j")
    [void]$l.Add("SPN             : $(if ($Plan.Spns.Count) { $Plan.Spns -join ', ' } else { '(aucun)' })")
    [void]$l.Add("Responsable     : $(if ($Plan.ManagedByDn) { $Plan.ManagedByDn } else { '(aucun)' })")
    [void]$l.Add("Silo            : $(if ($Plan.Silo) { $Plan.Silo } else { '(aucun)' })")
    [void]$l.Add("Hôtes autorisés : $(if ($Plan.Hosts.Count) { (($Plan.Hosts | ForEach-Object { '{0} ({1}, T{2})' -f $_.Name, $_.Domain, $_.Tier }) -join ' ; ') } else { '(aucun)' })")
    if ($Plan.Warnings.Count) { [void]$l.Add(''); [void]$l.Add('AVERTISSEMENTS :'); foreach ($w in $Plan.Warnings) { [void]$l.Add("  [!] $w") } }
    if ($Plan.Errors.Count) { [void]$l.Add(''); [void]$l.Add('ERREURS (création bloquée) :'); foreach ($e in $Plan.Errors) { [void]$l.Add("  [X] $e") } }
    elseif ($Plan.Valid) { [void]$l.Add(''); [void]$l.Add('Plan valide.') }
    $l -join [Environment]::NewLine
}

function Get-HostMemberObject {
    <# Objet AD réel de l'hôte (résolu dans son propre domaine) : requis pour Add-ADGroupMember inter-domaines. #>
    param([Parameter(Mandatory)][string]$Dn)
    $hd = Get-DomainByDn -Dn $Dn
    $had = Get-AdSplat -Dom $hd
    Get-ADComputer -Identity $Dn @had
}

function Invoke-GmsaCreation {
    <# Exécute un plan valide : OU -> groupe -> hôtes -> gMSA -> responsable -> silo. Journalise chaque action. #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][object]$Plan)
    if (-not $Plan.Valid) { throw "Plan invalide : $($Plan.Errors -join ' | ')" }
    $dom = $Plan.Dom
    $ad = Get-AdSplat -Dom $dom
    [void](Start-Journal -Operation 'Create')
    try {
        # 1. OU
        if ($Plan.CreateOu) {
            New-OuPath -OuDn $Plan.GmsaOu -WhatIf:$WhatIfPreference
            New-OuPath -OuDn $Plan.GroupOu -WhatIf:$WhatIfPreference
        }
        # 2. Groupe d'hôtes
        $groupDn = ''
        if ($Plan.GroupExists) {
            $groupDn = [string](Get-ADGroup -Filter "SamAccountName -eq '$(ConvertTo-AdFilterValue $Plan.GroupName)'" @ad).DistinguishedName
            Write-GmsaLog "Groupe existant réutilisé : $groupDn" 'INFO'
        }
        elseif ($PSCmdlet.ShouldProcess($Plan.GroupName, "Créer le groupe d'hôtes ($($Plan.GroupScope))")) {
            $g = New-ADGroup -Name $Plan.GroupName -SamAccountName $Plan.GroupName -GroupScope $Plan.GroupScope -GroupCategory Security -Path $Plan.GroupOu `
                -Description ("Hôtes autorisés à récupérer le mot de passe du gMSA {0} (Tier {1})" -f $Plan.Sam, $Plan.Tier) -PassThru @ad
            $groupDn = [string]$g.DistinguishedName
            Write-GmsaLog "Groupe créé : $groupDn" 'ACTION'
            Add-JournalEntry -Type 'GroupCreated' -Data @{ DomainDns = $dom.Dns; Dn = $groupDn; Name = $Plan.GroupName }
        }
        else { $groupDn = "CN=$($Plan.GroupName),$($Plan.GroupOu)"; Write-GmsaLog "Créer le groupe $($Plan.GroupName) [$($Plan.GroupScope)] dans $($Plan.GroupOu)" 'SIMUL' }

        # 3. Hôtes
        foreach ($h in $Plan.Hosts) {
            if ($PSCmdlet.ShouldProcess($h.Name, "Ajouter l'hôte au groupe $($Plan.GroupName)")) {
                $obj = Get-HostMemberObject -Dn $h.Dn
                Add-ADGroupMember -Identity $groupDn -Members $obj @ad
                Write-GmsaLog "Hôte ajouté au groupe $($Plan.GroupName) : $($h.Name) ($($h.Domain))" 'ACTION'
                Add-JournalEntry -Type 'GroupMemberAdded' -Data @{ DomainDns = $dom.Dns; GroupDn = $groupDn; MemberDn = $h.Dn; MemberName = $h.Name }
            }
            else { Write-GmsaLog "Ajouter l'hôte $($h.Name) ($($h.Domain)) au groupe $($Plan.GroupName)" 'SIMUL' }
        }

        # 4. gMSA
        $p = @{
            Name = $Plan.Name; SamAccountName = $Plan.Name; DNSHostName = $Plan.DnsHostName; Path = $Plan.GmsaOu
            PrincipalsAllowedToRetrieveManagedPassword = $groupDn
            KerberosEncryptionType = $Plan.Enc; ManagedPasswordIntervalInDays = $Plan.Interval; Enabled = $true
        }
        if ($Plan.Description) { $p['Description'] = $Plan.Description }
        if ($Plan.Spns.Count) { $p['ServicePrincipalNames'] = $Plan.Spns }
        $gmsaDn = "CN=$($Plan.Name),$($Plan.GmsaOu)"
        if ($PSCmdlet.ShouldProcess($Plan.Sam, 'Créer le gMSA')) {
            New-ADServiceAccount @p @ad
            $created = Get-ADServiceAccount -Identity $Plan.Name @ad
            $gmsaDn = [string]$created.DistinguishedName
            Write-GmsaLog "gMSA créé : $gmsaDn" 'ACTION'
            Add-JournalEntry -Type 'GmsaCreated' -Data @{ DomainDns = $dom.Dns; Dn = $gmsaDn; Sam = $Plan.Sam }
            if ($Plan.ManagedByDn) {
                Set-ADServiceAccount -Identity $gmsaDn -Replace @{ managedBy = $Plan.ManagedByDn } @ad
                Write-GmsaLog "Responsable défini : $($Plan.ManagedByDn)" 'ACTION'
            }
        }
        else { Write-GmsaLog "Créer le gMSA $($Plan.Sam) dans $($Plan.GmsaOu) (AES, rotation $($Plan.Interval) j, principals : $($Plan.GroupName))" 'SIMUL' }

        # 5. Silo (option)
        if ($Plan.Silo) {
            if ($PSCmdlet.ShouldProcess($Plan.Sam, "Associer au silo $($Plan.Silo)")) {
                Grant-ADAuthenticationPolicySiloAccess -Identity $Plan.Silo -Account $gmsaDn @ad
                Set-ADAccountAuthenticationPolicySilo -Identity $gmsaDn -AuthenticationPolicySilo $Plan.Silo @ad
                Write-GmsaLog "gMSA associé au silo $($Plan.Silo)" 'ACTION'
                Add-JournalEntry -Type 'SiloAssigned' -Data @{ DomainDns = $dom.Dns; Dn = $gmsaDn; Silo = $Plan.Silo }
            }
            else { Write-GmsaLog "Associer $($Plan.Sam) au silo $($Plan.Silo)" 'SIMUL' }
        }
        if ($script:Journal.Entries.Count -gt 0) { Write-GmsaLog "État JSON (rollback) : $($script:Journal.Path)" 'INFO' }
        Write-GmsaLog 'Rappel : redémarrer les hôtes ajoutés (ou klist purge -li 0x3e7) avant Install-ADServiceAccount.' 'INFO'
        [pscustomobject]@{ GmsaDn = $gmsaDn; GroupDn = $groupDn; StateFile = $(if ($script:Journal.Entries.Count) { $script:Journal.Path } else { '' }) }
    }
    catch {
        Write-GmsaLog "Échec de la création : $($_.Exception.Message)" 'ERROR'
        Write-GmsaLog "Annulation possible avec l'état : $($script:Journal.Path)" 'WARN'
        throw
    }
}

# --- Sélecteurs (OU, silos) -------------------------------------------------------
function Find-OuCandidates {
    <# Liste les OU d'un domaine (DN + nom + Tier déduit) pour le sélecteur d'OU. Tri hiérarchique. #>
    param([Parameter(Mandatory)][object]$Dom)
    $ad = Get-AdSplat -Dom $Dom
    $ous = @(Get-ADOrganizationalUnit -Filter * -SearchBase $Dom.DN -SearchScope Subtree @ad)
    @($ous | ForEach-Object {
            [pscustomobject]@{ Dn = [string]$_.DistinguishedName; Name = [string]$_.Name; Tier = (Get-TierFromDn -Dn ([string]$_.DistinguishedName)) }
        })
}

function Find-SiloCandidates {
    <# Liste les silos d'authentification (objets de la forêt, lus via le contrôleur du domaine). #>
    param([Parameter(Mandatory)][object]$Dom)
    $ad = Get-AdSplat -Dom $Dom
    @(Get-ADAuthenticationPolicySilo -Filter * -Properties Description @ad | ForEach-Object {
            [pscustomobject]@{
                Name        = [string]$_.Name
                Enforced    = $(if ($_.PSObject.Properties['Enforced']) { [bool]$_.Enforced } else { $false })
                Description = $(if ($_.PSObject.Properties['Description']) { [string]$_.Description } else { '' })
            }
        } | Sort-Object Name)
}

function Find-GroupCandidates {
    <# Groupes de sécurité d'un domaine (nom, portée, Tier déduit de l'OU, nombre de membres, gMSA qui l'utilisent déjà). #>
    param([Parameter(Mandatory)][object]$Dom)
    $ad = Get-AdSplat -Dom $Dom
    $usage = @(Get-GmsaGroupUsage -Dom $Dom)
    @(Get-ADGroup -Filter "GroupCategory -eq 'Security'" -Properties GroupScope, Member @ad | ForEach-Object {
            $dn = [string]$_.DistinguishedName
            $used = @($usage | Where-Object { $_.GroupDn -ieq $dn } | ForEach-Object { $_.Gmsa })
            [pscustomobject]@{
                Name = [string]$_.SamAccountName; Dn = $dn; Tier = (Get-TierFromDn -Dn $dn)
                Scope = $(if ($_.PSObject.Properties['GroupScope']) { [string]$_.GroupScope } else { '' })
                Members = $(if ($_.PSObject.Properties['Member']) { @($_.Member).Count } else { 0 })
                UsedBy = $used
            }
        } | Sort-Object Name)
}

# ============================================================================
# GESTION : inventaire, audit, hôtes, cycle de vie, rollback
# ============================================================================
$script:GmsaProps = @('DNSHostName', 'Enabled', 'PasswordLastSet', 'PrincipalsAllowedToRetrieveManagedPassword', 'msDS-SupportedEncryptionTypes',
    'msDS-ManagedPasswordInterval', 'ManagedBy', 'MemberOf', 'ServicePrincipalNames', 'Description', 'whenCreated', 'msDS-AssignedAuthNPolicySilo', 'TrustedForDelegation')

function Get-PrivilegedGroupDns {
    <# DN des groupes privilégiés (Domain/Enterprise/Schema Admins, Administrators, opérateurs intégrés) du domaine. #>
    param([Parameter(Mandatory)][object]$Dom)
    $ad = Get-AdSplat -Dom $Dom
    $sids = @()
    foreach ($rid in $script:PrivRids) { $sids += ('{0}-{1}' -f $Dom.Sid, $rid) }
    $sids += $script:PrivBuiltin
    if ($script:ForestCtx) {
        $root = Get-DomainByDns -Dns $script:ForestCtx.RootDomain
        if ($root -and $root.Sid -ne $Dom.Sid) { foreach ($rid in '518', '519') { $sids += ('{0}-{1}' -f $root.Sid, $rid) } }
    }
    $dns = New-Object System.Collections.ArrayList
    foreach ($sid in ($sids | Select-Object -Unique)) {
        $g = Get-ADGroup -Identity $sid @ad -ErrorAction SilentlyContinue
        if ($g) { [void]$dns.Add(([string]$g.DistinguishedName).ToLowerInvariant()) }
    }
    @($dns)
}

function Get-GmsaHosts {
    <# Hôtes autorisés d'un gMSA : principals directs + membres (récursifs, multi-domaines) des groupes. #>
    param([Parameter(Mandatory)][object]$Gmsa)
    $res = New-Object System.Collections.ArrayList
    foreach ($p in @($Gmsa.PrincipalsAllowedToRetrieveManagedPassword)) {
        if (-not $p) { continue }
        $r = Resolve-AdMember -Dn ([string]$p)
        if ($r.Class -eq 'group') {
            foreach ($m in (Get-GroupMembersExpanded -GroupDn $r.Dn)) { $m | Add-Member -NotePropertyName Source -NotePropertyValue "groupe $($r.Name)" -Force; [void]$res.Add($m) }
        }
        else { $r | Add-Member -NotePropertyName Via -NotePropertyValue '' -Force; $r | Add-Member -NotePropertyName Source -NotePropertyValue 'direct' -Force; [void]$res.Add($r) }
    }
    @($res)
}

function Test-GmsaCompliance {
    <# Constats de conformité Tier Model / ANSSI d'un gMSA. Gravité : KO (bloquant), WARN, INFO. #>
    param([Parameter(Mandatory)][object]$Gmsa, [string[]]$PrivDns = @(), [object[]]$HostList = $null)
    $f = New-Object System.Collections.ArrayList
    $dn = [string]$Gmsa.DistinguishedName
    $tier = Get-TierFromDn -Dn $dn
    if ($tier -lt 0) { [void]$f.Add([pscustomobject]@{ Severity = 'WARN'; Code = 'TIER_UNKNOWN'; Message = "gMSA hors d'une OU de Tier ($dn)." }) }

    $encv = $Gmsa.'msDS-SupportedEncryptionTypes'
    if ($null -eq $encv -or [int]$encv -eq 0) { [void]$f.Add([pscustomobject]@{ Severity = 'WARN'; Code = 'ENC_UNSET'; Message = 'Types de chiffrement non définis (RC4 possible selon la stratégie du domaine).' }) }
    elseif (([int]$encv -band 7) -ne 0) { [void]$f.Add([pscustomobject]@{ Severity = 'KO'; Code = 'RC4_DES'; Message = "RC4/DES autorisé (msDS-SupportedEncryptionTypes=$([int]$encv))." }) }

    if (-not $Gmsa.ManagedBy) { [void]$f.Add([pscustomobject]@{ Severity = 'WARN'; Code = 'NO_OWNER'; Message = 'Aucun responsable (ManagedBy).' }) }
    if (-not $Gmsa.Description) { [void]$f.Add([pscustomobject]@{ Severity = 'INFO'; Code = 'NO_DESC'; Message = 'Aucune description.' }) }
    if ($Gmsa.PSObject.Properties['Enabled'] -and -not $Gmsa.Enabled) { [void]$f.Add([pscustomobject]@{ Severity = 'INFO'; Code = 'DISABLED'; Message = 'Compte désactivé.' }) }
    if ($Gmsa.PSObject.Properties['TrustedForDelegation'] -and $Gmsa.TrustedForDelegation) { [void]$f.Add([pscustomobject]@{ Severity = 'KO'; Code = 'UNCONSTRAINED'; Message = 'Délégation non contrainte activée.' }) }

    $interval = if ($Gmsa.'msDS-ManagedPasswordInterval') { [int]$Gmsa.'msDS-ManagedPasswordInterval' } else { 30 }
    if ($Gmsa.PasswordLastSet) {
        $age = ((Get-Date) - [datetime]$Gmsa.PasswordLastSet).TotalDays
        if ($age -gt ([Math]::Max(2 * $interval, 90))) { [void]$f.Add([pscustomobject]@{ Severity = 'WARN'; Code = 'STALE'; Message = ("Mot de passe inchangé depuis {0:N0} j (rotation {1} j) : gMSA probablement inutilisé." -f $age, $interval) }) }
    }

    foreach ($m in @($Gmsa.MemberOf)) { if ($m -and ($PrivDns -contains ([string]$m).ToLowerInvariant())) { [void]$f.Add([pscustomobject]@{ Severity = 'KO'; Code = 'PRIV_GROUP'; Message = "Membre direct d'un groupe privilégié : $m" }) } }

    $principals = @($Gmsa.PrincipalsAllowedToRetrieveManagedPassword | Where-Object { $_ })
    if ($principals.Count -eq 0) { [void]$f.Add([pscustomobject]@{ Severity = 'WARN'; Code = 'NO_HOSTS'; Message = 'Aucun principal autorisé à récupérer le mot de passe.' }) }
    else {
        if ($null -eq $HostList) { $HostList = Get-GmsaHosts -Gmsa $Gmsa }
        $direct = @($HostList | Where-Object { $_.PSObject.Properties['Source'] -and $_.Source -eq 'direct' })
        if ($direct.Count -gt 0) { [void]$f.Add([pscustomobject]@{ Severity = 'WARN'; Code = 'DIRECT_HOSTS'; Message = 'Ordinateurs autorisés directement (préférer un groupe d''hôtes dédié).' }) }
        foreach ($h in $HostList) {
            if ($h.Class -ne 'computer') { [void]$f.Add([pscustomobject]@{ Severity = 'WARN'; Code = 'HOST_NOT_COMPUTER'; Message = "Principal non-ordinateur : $($h.Name) ($($h.Class))." }); continue }
            if ($tier -ge 0 -and $h.Tier -lt 0) {
                [void]$f.Add([pscustomobject]@{ Severity = 'WARN'; Code = 'HOST_TIER_UNKNOWN'; Message = "Hôte $($h.Name) ($($h.Domain)) : Tier inconnu (hors OU de Tier) pour un gMSA Tier $tier." })
            }
            elseif ($tier -ge 0 -and $h.Tier -ne $tier) {
                [void]$f.Add([pscustomobject]@{ Severity = 'KO'; Code = 'CROSS_TIER'; Message = "Hôte $($h.Name) ($($h.Domain)) en Tier $(if ($h.Tier -lt 0) { 'inconnu' } else { $h.Tier }) pour un gMSA Tier $tier." })
            }
        }
    }
    @($f)
}

function Get-GmsaInventory {
    <# Inventaire + audit des gMSA des domaines demandés. Une ligne par gMSA avec constats. #>
    param([Parameter(Mandatory)][object[]]$Domains)
    $rows = New-Object System.Collections.ArrayList
    foreach ($d in $Domains) {
        $ad = Get-AdSplat -Dom $d
        Write-GmsaLog "Inventaire des gMSA du domaine $($d.Dns)…" 'INFO'
        $priv = @(Get-PrivilegedGroupDns -Dom $d)
        $list = @(Get-ADServiceAccount -Filter * -Properties $script:GmsaProps @ad | Where-Object { ([string]$_.ObjectClass) -match 'GroupManagedServiceAccount|msDS-GroupManagedServiceAccount' -or -not $_.PSObject.Properties['ObjectClass'] })
        foreach ($g in $list) {
            $hostList = @(Get-GmsaHosts -Gmsa $g)
            $findings = @(Test-GmsaCompliance -Gmsa $g -PrivDns $priv -HostList $hostList)
            $encv = $g.'msDS-SupportedEncryptionTypes'
            $encTxt = if ($null -eq $encv -or [int]$encv -eq 0) { 'non défini' } else {
                $e = @(); $v = [int]$encv
                if ($v -band 3) { $e += 'DES' }; if ($v -band 4) { $e += 'RC4' }; if ($v -band 8) { $e += 'AES128' }; if ($v -band 16) { $e += 'AES256' }
                $e -join '+' }
            $worst = if (@($findings | Where-Object Severity -eq 'KO').Count) { 'KO' } elseif (@($findings | Where-Object Severity -eq 'WARN').Count) { 'WARN' } else { 'OK' }
            [void]$rows.Add([pscustomobject]@{
                    Domain = $d.Dns; Name = [string]$g.Name; Sam = [string]$g.SamAccountName; Dn = [string]$g.DistinguishedName
                    Tier = Get-TierFromDn -Dn ([string]$g.DistinguishedName); Enabled = [bool]$g.Enabled; Encryption = $encTxt
                    HostCount = $hostList.Count; Hosts = $hostList; PasswordLastSet = $g.PasswordLastSet
                    ManagedBy = [string]$g.ManagedBy; Status = $worst; Findings = $findings; Object = $g
                })
        }
    }
    @($rows)
}

function Export-GmsaReport {
    param([Parameter(Mandatory)][AllowEmptyCollection()][object[]]$Inventory, [Parameter(Mandatory)][string]$Path)
    $out = foreach ($i in $Inventory) {
        if ($i.Findings.Count -eq 0) { [pscustomobject]@{ Domain = $i.Domain; Gmsa = $i.Sam; Tier = $i.Tier; Enabled = $i.Enabled; Encryption = $i.Encryption; Hosts = $i.HostCount; Severity = 'OK'; Code = ''; Message = 'Conforme' } }
        else { foreach ($f in $i.Findings) { [pscustomobject]@{ Domain = $i.Domain; Gmsa = $i.Sam; Tier = $i.Tier; Enabled = $i.Enabled; Encryption = $i.Encryption; Hosts = $i.HostCount; Severity = $f.Severity; Code = $f.Code; Message = $f.Message } } }
    }
    $dir = Split-Path -Parent $Path
    if ($dir -and -not (Test-Path -LiteralPath $dir)) { [void](New-Item -ItemType Directory -Path $dir -Force -WhatIf:$false) }
    $out | Export-Csv -LiteralPath $Path -NoTypeInformation -Encoding UTF8 -Delimiter ';' -WhatIf:$false
    Write-GmsaLog "Rapport exporté : $Path ($(@($out).Count) ligne(s))" 'INFO'
}

function Get-GmsaTargetGroup {
    <# Groupe d'hôtes unique d'un gMSA (ou erreur explicite). #>
    param([Parameter(Mandatory)][object]$Gmsa)
    $groups = @()
    foreach ($p in @($Gmsa.PrincipalsAllowedToRetrieveManagedPassword)) {
        if (-not $p) { continue }
        $r = Resolve-AdMember -Dn ([string]$p)
        if ($r.Class -eq 'group') { $groups += $r }
    }
    if ($groups.Count -ne 1) { throw "Le gMSA doit avoir exactement UN groupe d'hôtes (trouvé : $($groups.Count)). Gérer manuellement ou corriger PrincipalsAllowedToRetrieveManagedPassword." }
    $groups[0]
}

function Get-GmsaByDn {
    param([Parameter(Mandatory)][string]$Dn)
    $dom = Get-DomainByDn -Dn $Dn
    $ad = Get-AdSplat -Dom $dom
    Get-ADServiceAccount -Identity $Dn -Properties $script:GmsaProps @ad
}

function Add-GmsaHost {
    <# Ajoute des hôtes au groupe du gMSA (refus inter-Tiers, contrôle de portée pour les hôtes d'un autre domaine). #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][string]$GmsaDn, [Parameter(Mandatory)][object[]]$Hosts)
    $gmsa = Get-GmsaByDn -Dn $GmsaDn
    $tier = Get-TierFromDn -Dn $GmsaDn
    $grp = Get-GmsaTargetGroup -Gmsa $gmsa
    $gdom = Get-DomainByDn -Dn $grp.Dn
    $gad = Get-AdSplat -Dom $gdom
    $gobj = Get-ADGroup -Identity $grp.Dn -Properties GroupScope @gad
    [void](Start-Journal -Operation 'AddHost')
    $errors = @()
    foreach ($h in $Hosts) {
        if ($tier -lt 0) { $errors += "gMSA hors Tier : opération refusée."; break }
        if ($h.Tier -lt 0) { Write-GmsaLog "$($h.Name) : Tier inconnu (hors OU de Tier) - ajout accepté avec avertissement (gMSA Tier $tier)." 'WARN' }
        elseif ($h.Tier -ne $tier) { $errors += "$($h.Name) : Tier $($h.Tier) ≠ Tier $tier du gMSA (refusé)."; continue }
        if ($h.Domain -ne $gdom.Dns -and [string]$gobj.GroupScope -eq 'Global') { $errors += "$($h.Name) : groupe Global, hôte d'un autre domaine ($($h.Domain))."; continue }
        if ($PSCmdlet.ShouldProcess($h.Name, "Ajouter au groupe $($grp.Name)")) {
            Add-ADGroupMember -Identity $grp.Dn -Members (Get-HostMemberObject -Dn $h.Dn) @gad
            Write-GmsaLog "Hôte $($h.Name) ($($h.Domain)) ajouté à $($grp.Name) (gMSA $($gmsa.SamAccountName))" 'ACTION'
            Add-JournalEntry -Type 'GroupMemberAdded' -Data @{ DomainDns = $gdom.Dns; GroupDn = $grp.Dn; MemberDn = $h.Dn; MemberName = $h.Name }
        }
        else { Write-GmsaLog "Ajouter $($h.Name) ($($h.Domain)) à $($grp.Name)" 'SIMUL' }
    }
    foreach ($e in $errors) { Write-GmsaLog $e 'ERROR' }
    if ($errors.Count) { throw ($errors -join ' | ') }
}

function Remove-GmsaHost {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][string]$GmsaDn, [Parameter(Mandatory)][object[]]$Hosts)
    $gmsa = Get-GmsaByDn -Dn $GmsaDn
    $grp = Get-GmsaTargetGroup -Gmsa $gmsa
    $gdom = Get-DomainByDn -Dn $grp.Dn
    $gad = Get-AdSplat -Dom $gdom
    [void](Start-Journal -Operation 'RemoveHost')
    foreach ($h in $Hosts) {
        $isDirect = ($h.PSObject.Properties['Source'] -and $h.Source -eq 'direct')
        if ($isDirect) { Write-GmsaLog "$($h.Name) : principal direct, à retirer via Set-ADServiceAccount (non géré)." 'WARN'; continue }
        if ($PSCmdlet.ShouldProcess($h.Name, "Retirer du groupe $($grp.Name)")) {
            Remove-ADGroupMember -Identity $grp.Dn -Members (Get-HostMemberObject -Dn $h.Dn) -Confirm:$false @gad
            Write-GmsaLog "Hôte $($h.Name) retiré de $($grp.Name) (gMSA $($gmsa.SamAccountName))" 'ACTION'
            Add-JournalEntry -Type 'GroupMemberRemoved' -Data @{ DomainDns = $gdom.Dns; GroupDn = $grp.Dn; MemberDn = $h.Dn; MemberName = $h.Name }
        }
        else { Write-GmsaLog "Retirer $($h.Name) de $($grp.Name)" 'SIMUL' }
    }
}

function Set-GmsaState {
    <# Active ou désactive un gMSA. #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
    param([Parameter(Mandatory)][string]$GmsaDn, [Parameter(Mandatory)][bool]$Enabled)
    $dom = Get-DomainByDn -Dn $GmsaDn
    $ad = Get-AdSplat -Dom $dom
    $g = Get-GmsaByDn -Dn $GmsaDn
    $txt = if ($Enabled) { 'Activer' } else { 'Désactiver' }
    if ($PSCmdlet.ShouldProcess($g.SamAccountName, "$txt le gMSA")) {
        $previous = [bool]$g.Enabled
        [void](Start-Journal -Operation 'SetState')
        Set-ADServiceAccount -Identity $GmsaDn -Enabled $Enabled @ad
        Write-GmsaLog "gMSA $($g.SamAccountName) : $txt" 'ACTION'
        Add-JournalEntry -Type 'GmsaEnabledChanged' -Data @{ DomainDns = $dom.Dns; Dn = $GmsaDn; Previous = $previous }
    }
    else { Write-GmsaLog "$txt le gMSA $($g.SamAccountName)" 'SIMUL' }
}

function Remove-Gmsa {
    <# Supprime un gMSA ; ses attributs sont sauvegardés dans l'état JSON pour une recréation (rollback). #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$GmsaDn)
    $dom = Get-DomainByDn -Dn $GmsaDn
    $ad = Get-AdSplat -Dom $dom
    $g = Get-GmsaByDn -Dn $GmsaDn
    if ($PSCmdlet.ShouldProcess($g.SamAccountName, 'SUPPRIMER le gMSA')) {
        [void](Start-Journal -Operation 'RemoveGmsa')
        $parent = $GmsaDn.Substring($GmsaDn.IndexOf(',') + 1)
        Add-JournalEntry -Type 'GmsaRemoved' -Data @{
            DomainDns = $dom.Dns; Dn = $GmsaDn; Name = [string]$g.Name; Path = $parent; DnsHostName = [string]$g.DNSHostName
            Principals = @($g.PrincipalsAllowedToRetrieveManagedPassword | ForEach-Object { [string]$_ }); Spns = @($g.ServicePrincipalNames | ForEach-Object { [string]$_ })
            EncryptionTypes = $g.'msDS-SupportedEncryptionTypes'; Interval = $g.'msDS-ManagedPasswordInterval'; Description = [string]$g.Description
            ManagedBy = [string]$g.ManagedBy; Enabled = [bool]$g.Enabled
        }
        Remove-ADServiceAccount -Identity $GmsaDn -Confirm:$false @ad
        Write-GmsaLog "gMSA supprimé : $GmsaDn (groupe d'hôtes conservé)" 'ACTION'
    }
    else { Write-GmsaLog "Supprimer le gMSA $($g.SamAccountName)" 'SIMUL' }
}

function Get-LatestStateFile {
    if (-not (Test-Path -LiteralPath $LogFolder)) { return $null }
    $f = Get-ChildItem -LiteralPath $LogFolder -Filter 'GmsaState_*.json' -File | Sort-Object LastWriteTime, Name | Select-Object -Last 1
    if ($f) { $f.FullName } else { $null }
}

function ConvertTo-EncArray {
    param([object]$Mask)
    if ($null -eq $Mask -or [int]$Mask -eq 0) { return @('AES128', 'AES256') }
    $v = [int]$Mask; $e = @()
    if ($v -band 4) { $e += 'RC4' }; if ($v -band 8) { $e += 'AES128' }; if ($v -band 16) { $e += 'AES256' }
    if ($e.Count -eq 0) { $e = @('AES128', 'AES256') }
    $e
}

function Invoke-GmsaRollback {
    <# Rejoue en ordre inverse le fichier d'état JSON d'une opération. #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([Parameter(Mandatory)][string]$Path)
    if (-not (Test-Path -LiteralPath $Path)) { throw "Fichier d'état introuvable : $Path" }
    $st = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json
    $entries = @($st.Entries)
    [array]::Reverse($entries)
    Write-GmsaLog "Rollback de l'opération $($st.Operation) ($($st.Id)) : $($entries.Count) entrée(s)." 'INFO'
    foreach ($e in $entries) {
        $dom = $null
        if ($e.PSObject.Properties['DomainDns']) { $dom = Get-DomainByDns -Dns $e.DomainDns }
        $ad = if ($dom) { Get-AdSplat -Dom $dom } else { @{} }
        try {
            switch ($e.Type) {
                'GroupMemberAdded' {
                    if ($PSCmdlet.ShouldProcess($e.MemberName, "Retirer du groupe $($e.GroupDn)")) {
                        Remove-ADGroupMember -Identity $e.GroupDn -Members (Get-HostMemberObject -Dn $e.MemberDn) -Confirm:$false @ad
                        Write-GmsaLog "Rollback : $($e.MemberName) retiré de $($e.GroupDn)" 'ACTION'
                    } else { Write-GmsaLog "Rollback : retirer $($e.MemberName) de $($e.GroupDn)" 'SIMUL' }
                }
                'GroupMemberRemoved' {
                    if ($PSCmdlet.ShouldProcess($e.MemberName, "Rétablir dans le groupe $($e.GroupDn)")) {
                        Add-ADGroupMember -Identity $e.GroupDn -Members (Get-HostMemberObject -Dn $e.MemberDn) @ad
                        Write-GmsaLog "Rollback : $($e.MemberName) rétabli dans $($e.GroupDn)" 'ACTION'
                    } else { Write-GmsaLog "Rollback : rétablir $($e.MemberName) dans $($e.GroupDn)" 'SIMUL' }
                }
                'SiloAssigned' {
                    if ($PSCmdlet.ShouldProcess($e.Dn, "Retirer du silo $($e.Silo)")) {
                        Revoke-ADAuthenticationPolicySiloAccess -Identity $e.Silo -Account $e.Dn -Confirm:$false @ad
                        Set-ADObject -Identity $e.Dn -Clear 'msDS-AssignedAuthNPolicySilo' @ad
                        Write-GmsaLog "Rollback : $($e.Dn) retiré du silo $($e.Silo)" 'ACTION'
                    } else { Write-GmsaLog "Rollback : retirer $($e.Dn) du silo $($e.Silo)" 'SIMUL' }
                }
                'GmsaCreated' {
                    if ($PSCmdlet.ShouldProcess($e.Dn, 'Supprimer le gMSA créé')) {
                        Remove-ADServiceAccount -Identity $e.Dn -Confirm:$false @ad
                        Write-GmsaLog "Rollback : gMSA supprimé $($e.Dn)" 'ACTION'
                    } else { Write-GmsaLog "Rollback : supprimer le gMSA $($e.Dn)" 'SIMUL' }
                }
                'GroupCreated' {
                    if ($PSCmdlet.ShouldProcess($e.Dn, 'Supprimer le groupe créé')) {
                        Remove-ADGroup -Identity $e.Dn -Confirm:$false @ad
                        Write-GmsaLog "Rollback : groupe supprimé $($e.Dn)" 'ACTION'
                    } else { Write-GmsaLog "Rollback : supprimer le groupe $($e.Dn)" 'SIMUL' }
                }
                'OuCreated' {
                    if ($PSCmdlet.ShouldProcess($e.Dn, "Supprimer l'OU créée (si vide)")) {
                        $child = @(Get-ADObject -SearchBase $e.Dn -SearchScope OneLevel -Filter * @ad -ErrorAction SilentlyContinue)
                        if ($child.Count -gt 0) { Write-GmsaLog "Rollback : OU non vide conservée $($e.Dn)" 'WARN' }
                        else {
                            Set-ADObject -Identity $e.Dn -ProtectedFromAccidentalDeletion $false @ad
                            Remove-ADOrganizationalUnit -Identity $e.Dn -Confirm:$false @ad
                            Write-GmsaLog "Rollback : OU supprimée $($e.Dn)" 'ACTION'
                        }
                    } else { Write-GmsaLog "Rollback : supprimer l'OU $($e.Dn) si vide" 'SIMUL' }
                }
                'GmsaEnabledChanged' {
                    if ($PSCmdlet.ShouldProcess($e.Dn, "Restaurer Enabled=$($e.Previous)")) {
                        Set-ADServiceAccount -Identity $e.Dn -Enabled ([bool]$e.Previous) @ad
                        Write-GmsaLog "Rollback : $($e.Dn) Enabled=$($e.Previous)" 'ACTION'
                    } else { Write-GmsaLog "Rollback : Enabled=$($e.Previous) pour $($e.Dn)" 'SIMUL' }
                }
                'GmsaRemoved' {
                    if ($PSCmdlet.ShouldProcess($e.Dn, 'Recréer le gMSA supprimé')) {
                        $p = @{ Name = $e.Name; SamAccountName = $e.Name; DNSHostName = $e.DnsHostName; Path = $e.Path; Enabled = [bool]$e.Enabled
                            KerberosEncryptionType = (ConvertTo-EncArray $e.EncryptionTypes); PrincipalsAllowedToRetrieveManagedPassword = @($e.Principals) }
                        if ($e.Interval) { $p['ManagedPasswordIntervalInDays'] = [int]$e.Interval }
                        if ($e.Description) { $p['Description'] = $e.Description }
                        if (@($e.Spns).Count) { $p['ServicePrincipalNames'] = @($e.Spns) }
                        New-ADServiceAccount @p @ad
                        if ($e.ManagedBy) { Set-ADServiceAccount -Identity $e.Dn -Replace @{ managedBy = $e.ManagedBy } @ad }
                        Write-GmsaLog "Rollback : gMSA recréé $($e.Dn) (nouveau mot de passe géré : réinstaller sur les hôtes avec Install-ADServiceAccount)" 'ACTION'
                    } else { Write-GmsaLog "Rollback : recréer le gMSA $($e.Dn)" 'SIMUL' }
                }
                'ServiceAssociated' {
                    if ($PSCmdlet.ShouldProcess("$($e.Computer)\$($e.Service)", "Restaurer le compte $($e.PreviousAccount)")) {
                        Restore-ServiceAssociation -Entry $e
                    } else { Write-GmsaLog "Rollback : restaurer le compte $($e.PreviousAccount) du service $($e.Service) sur $($e.Computer)" 'SIMUL' }
                }
                'KdsKeyCreated' { Write-GmsaLog "Rollback : KDS Root Key $($e.KeyId) non supprimée (opération forêt, supprimer manuellement si nécessaire)." 'WARN' }
                default { Write-GmsaLog "Rollback : type d'entrée inconnu '$($e.Type)'." 'WARN' }
            }
        }
        catch { Write-GmsaLog "Rollback : échec sur $($e.Type) : $($_.Exception.Message)" 'ERROR' }
    }
}

# ============================================================================
# ASSOCIATION À UN SERVICE
# ============================================================================
function Test-IsLocalComputer {
    param([string]$ComputerName)
    (-not $ComputerName) -or ($ComputerName -in @('.', 'localhost', $env:COMPUTERNAME, [Environment]::MachineName))
}

function Get-ServiceAssociationCommands {
    <# Génère les commandes d'association d'un gMSA à un service / tâche / pool IIS / SQL Server. #>
    param(
        [Parameter(Mandatory)][string]$Gmsa,          # DOMAINE\nom$
        [Parameter(Mandatory)][string]$GmsaSam,       # nom$ (sans domaine)
        [string]$DcServer = '',
        [ValidateSet('Service', 'Task', 'IIS', 'SQL')][string]$Type = 'Service',
        [string]$ServiceName = 'MonService',
        [string]$Computer = ''
    )
    $srv = ''   # Install/Test-ADServiceAccount n'ont PAS de paramètre -Server (le DC est choisi par le localisateur de DC du serveur)
    if ($DcServer) { $null = $DcServer }
    $id = $GmsaSam.TrimEnd('$')
    $l = New-Object System.Collections.ArrayList
    [void]$l.Add("# --- Sur le serveur cible $(if ($Computer) { $Computer } else { '(exécuter en administrateur local)' }) ---")
    [void]$l.Add('# 0. Prérequis : le serveur est membre du groupe d''hôtes du gMSA, et a été redémarré (ou : klist purge -li 0x3e7)')
    [void]$l.Add('Add-WindowsFeature RSAT-AD-PowerShell        # Windows Server (sinon : Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0)')
    [void]$l.Add('klist.exe purge -li 0x3e7')
    [void]$l.Add("Install-ADServiceAccount -Identity '$id'$srv")
    [void]$l.Add("Test-ADServiceAccount -Identity '$id'$srv      # doit retourner True")
    [void]$l.Add('')
    switch ($Type) {
        'Service' {
            [void]$l.Add('# 1. Affecter le gMSA au service Windows (mot de passe VIDE obligatoire)')
            [void]$l.Add("sc.exe config '$ServiceName' obj= '$Gmsa'")
            [void]$l.Add('# 2. Droit « Ouvrir une session en tant que service » : à ajouter au gMSA (secpol.msc ou GPO) si la stratégie est restrictive')
            [void]$l.Add("Restart-Service -Name '$ServiceName'")
            [void]$l.Add("Get-CimInstance Win32_Service -Filter `"Name='$ServiceName'`" | Select-Object Name, StartName, State")
        }
        'Task' {
            [void]$l.Add('# Tâche planifiée exécutée sous le gMSA (LogonType Password, aucun mot de passe fourni)')
            [void]$l.Add("`$action    = New-ScheduledTaskAction -Execute 'C:\Scripts\MaTache.cmd'")
            [void]$l.Add("`$trigger   = New-ScheduledTaskTrigger -Daily -At 03:00")
            [void]$l.Add("`$principal = New-ScheduledTaskPrincipal -UserId '$Gmsa' -LogonType Password -RunLevel Limited")
            [void]$l.Add("Register-ScheduledTask -TaskName '$ServiceName' -Action `$action -Trigger `$trigger -Principal `$principal")
        }
        'IIS' {
            [void]$l.Add('# Pool d''applications IIS sous le gMSA (mot de passe vide)')
            [void]$l.Add('Import-Module WebAdministration')
            [void]$l.Add("Set-ItemProperty IIS:\AppPools\$ServiceName -Name processModel -Value @{ userName = '$Gmsa'; password = ''; identityType = 3 }")
            [void]$l.Add("Restart-WebAppPool -Name '$ServiceName'")
        }
        'SQL' {
            [void]$l.Add('# SQL Server : utiliser SQL Server Configuration Manager (ou le programme d''installation) :')
            [void]$l.Add("#   Service SQL Server > Propriétés > Ouvrir une session > Ce compte : $Gmsa  (mot de passe laissé vide)")
            [void]$l.Add('#   Puis redémarrer le service. Déclarer le SPN MSSQLSvc/<hôte>:1433 sur le gMSA (champ SPN à la création) pour Kerberos.')
        }
    }
    $l -join [Environment]::NewLine
}

# Bloc exécuté sur le serveur cible (local ou via Invoke-Command) : tout est autonome, aucune fonction du script.
$script:ServiceBlock = {
    param([string]$Mode, [string]$GmsaSam, [string]$GmsaFull, [string]$DcServer, [string]$Service, [bool]$Restart)
    $res = [ordered]@{ Mode = $Mode; Computer = $env:COMPUTERNAME; Steps = @(); Ok = $false; PreviousAccount = ''; InstalledByUs = $false; Error = '' }
    $id = $GmsaSam.TrimEnd('$')
    try {
        if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) { throw "Module ActiveDirectory absent sur $($env:COMPUTERNAME) (installer RSAT-AD-PowerShell)." }
        Import-Module ActiveDirectory -ErrorAction Stop
        # Install/Test-ADServiceAccount n'acceptent pas -Server : le DC est choisi par le serveur lui-même.
        if ($DcServer) { $res.Steps += "DC indicatif $DcServer (non transmis : Install/Test-ADServiceAccount n'ont pas de paramètre -Server)" }
        $already = $false
        try { $already = [bool](Test-ADServiceAccount -Identity $id) } catch { $already = $false }
        $res.Steps += ("Test-ADServiceAccount initial : {0}" -f $already)
        if ($Mode -eq 'Associate' -and -not $already) {
            & klist.exe purge -li 0x3e7 | Out-Null
            Install-ADServiceAccount -Identity $id
            $res.InstalledByUs = $true
            $res.Steps += 'Install-ADServiceAccount : OK'
            $already = [bool](Test-ADServiceAccount -Identity $id)
            $res.Steps += ("Test-ADServiceAccount après installation : {0}" -f $already)
        }
        if (-not $already) { throw "Test-ADServiceAccount = False : l'hôte ne peut pas récupérer le mot de passe (groupe d'hôtes, redémarrage/purge des tickets, KDS Root Key, réplication, portée du groupe)." }
        if ($Service) {
            $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Service'"
            if (-not $svc) { throw "Service '$Service' introuvable sur $($env:COMPUTERNAME)." }
            $res.PreviousAccount = [string]$svc.StartName
            $res.Steps += ("Compte actuel du service : {0} (état : {1})" -f $svc.StartName, $svc.State)
            if ($Mode -eq 'Associate') {
                & sc.exe config $Service obj= $GmsaFull | Out-Null
                if ($LASTEXITCODE -ne 0) { throw "sc.exe config a échoué (code $LASTEXITCODE)." }
                $res.Steps += "sc.exe config : compte $GmsaFull affecté"
                if ($Restart) { Restart-Service -Name $Service -Force; $res.Steps += 'Service redémarré' }
                $svc = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Service'"
                $res.Steps += ("Vérification : compte={0} ; état={1}" -f $svc.StartName, $svc.State)
            }
        }
        $res.Ok = $true
    }
    catch { $res.Error = $_.Exception.Message }
    [pscustomobject]$res
}

function Invoke-ServiceAction {
    param([ValidateSet('Test', 'Associate')][string]$Mode, [string]$Computer, [string]$GmsaSam, [string]$GmsaFull, [string]$DcServer, [string]$Service, [bool]$Restart = $true)
    $argsList = @($Mode, $GmsaSam, $GmsaFull, $DcServer, $Service, $Restart)
    if (Test-IsLocalComputer -ComputerName $Computer) { & $script:ServiceBlock @argsList }
    else {
        $p = @{ ComputerName = $Computer; ScriptBlock = $script:ServiceBlock; ArgumentList = $argsList }
        if ($script:Credential) { $p['Credential'] = $script:Credential }
        Invoke-Command @p
    }
}

function Test-GmsaOnHost {
    <# Lecture seule : Test-ADServiceAccount sur le serveur cible (+ compte actuel du service). #>
    param([string]$Computer, [string]$GmsaSam, [string]$GmsaFull, [string]$DcServer = '', [string]$Service = '')
    $r = Invoke-ServiceAction -Mode Test -Computer $Computer -GmsaSam $GmsaSam -GmsaFull $GmsaFull -DcServer $DcServer -Service $Service -Restart $false
    foreach ($s in $r.Steps) { Write-GmsaLog "[$($r.Computer)] $s" 'INFO' }
    if ($r.Ok) { Write-GmsaLog "[$($r.Computer)] Contrôle OK : l'hôte peut utiliser le gMSA." 'INFO' } else { Write-GmsaLog "[$($r.Computer)] $($r.Error)" 'ERROR' }
    $r
}

function Set-ServiceGmsa {
    <# Installe le gMSA sur le serveur cible, le teste puis l'affecte au service Windows (compte précédent journalisé). #>
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param([string]$Computer, [Parameter(Mandatory)][string]$GmsaSam, [Parameter(Mandatory)][string]$GmsaFull, [string]$DcServer = '', [Parameter(Mandatory)][string]$Service, [bool]$Restart = $true)
    $target = '{0}\{1}' -f $(if (Test-IsLocalComputer -ComputerName $Computer) { $env:COMPUTERNAME } else { $Computer }), $Service
    if ($PSCmdlet.ShouldProcess($target, "Installer et affecter le gMSA $GmsaFull")) {
        $r = Invoke-ServiceAction -Mode Associate -Computer $Computer -GmsaSam $GmsaSam -GmsaFull $GmsaFull -DcServer $DcServer -Service $Service -Restart $Restart
        foreach ($s in $r.Steps) { Write-GmsaLog "[$($r.Computer)] $s" 'ACTION' }
        if (-not $r.Ok) { Write-GmsaLog "[$($r.Computer)] Échec : $($r.Error)" 'ERROR' }
        if ($r.PreviousAccount -or $r.InstalledByUs) {
            [void](Start-Journal -Operation 'Service')
            Add-JournalEntry -Type 'ServiceAssociated' -Data @{
                Computer = $(if (Test-IsLocalComputer -ComputerName $Computer) { '' } else { $Computer }); Service = $Service; Gmsa = $GmsaFull; GmsaSam = $GmsaSam
                DcServer = $DcServer; PreviousAccount = $r.PreviousAccount; InstalledByUs = [bool]$r.InstalledByUs; Associated = [bool]$r.Ok
            }
        }
        $r
    }
    else {
        Write-GmsaLog "Sur $target : Install-ADServiceAccount + Test-ADServiceAccount + sc.exe config obj= $GmsaFull $(if ($Restart) { '+ redémarrage' })" 'SIMUL'
    }
}

function Restore-ServiceAssociation {
    <# Rollback d'une association : restaure le compte précédent (comptes intégrés uniquement) et désinstalle le gMSA si installé par ce script. #>
    param([Parameter(Mandatory)][object]$Entry)
    $blk = {
        param([string]$Service, [string]$Previous, [string]$GmsaSam, [bool]$Uninstall, [string]$DcServer)
        $out = @()
        if ($Service -and $Previous) {
            $builtin = @('LocalSystem', 'NT AUTHORITY\LocalService', 'NT AUTHORITY\NetworkService')
            if ($builtin -contains $Previous) {
                & sc.exe config $Service obj= $Previous | Out-Null
                $out += "Compte restauré : $Previous"
            }
            else { $out += "ATTENTION : compte précédent '$Previous' non restaurable automatiquement (mot de passe inconnu). À reconfigurer manuellement." }
        }
        if ($Uninstall) {
            Import-Module ActiveDirectory
            Uninstall-ADServiceAccount -Identity $GmsaSam.TrimEnd('$') -Confirm:$false
            $out += 'gMSA désinstallé de l''hôte'
        }
        $out
    }
    $argsList = @([string]$Entry.Service, [string]$Entry.PreviousAccount, [string]$Entry.GmsaSam, [bool]$Entry.InstalledByUs, [string]$Entry.DcServer)
    $res = if (Test-IsLocalComputer -ComputerName ([string]$Entry.Computer)) { & $blk @argsList }
    else {
        $p = @{ ComputerName = [string]$Entry.Computer; ScriptBlock = $blk; ArgumentList = $argsList }
        if ($script:Credential) { $p['Credential'] = $script:Credential }
        Invoke-Command @p
    }
    foreach ($m in @($res)) { Write-GmsaLog "Rollback service : $m" 'ACTION' }
}

# ============================================================================
# CONTENU : page de garde (process complet) et aide
# Balisage : '# ' titre, '## ' sous-titre, '- ' puce, '> ' commande, '!! ' point de vigilance, sinon texte.
# ============================================================================
$script:ProcessText = @'
# Process complet : de la forêt au service
Un gMSA (Group Managed Service Account) est un compte de service dont le mot de passe (240 caractères) est généré et renouvelé automatiquement par l'Active Directory. Personne ne le connaît, personne ne le saisit : il ne peut pas être volé dans un script, un fichier de configuration ou une session. En Tier Model, il apporte en plus un cloisonnement strict : un gMSA ne sert que les serveurs de son Tier.
## Règles Tier Model appliquées par cet outil
- 1 gMSA = 1 Tier = 1 application. Le Tier est déduit de l'OU (OU racine « Tier{N} »).
- Seuls des hôtes du MÊME Tier peuvent récupérer le mot de passe (refus inter-Tiers à la création, à l'ajout et à l'audit).
- 1 groupe d'hôtes dédié par gMSA, créé dans l'OU de groupes du Tier : on ajoute des serveurs au groupe, jamais on ne modifie le gMSA.
- Chiffrement AES uniquement, pas de délégation, aucune appartenance à un groupe privilégié, un responsable désigné (ManagedBy).
## Forêt multi-domaines (racine + production)
- Tous les domaines de la forêt sont détectés ; chaque action est envoyée au contrôleur du domaine concerné.
- La KDS Root Key est UNIQUE pour la forêt : à créer une seule fois, dans le domaine racine (Enterprise Admins).
- Le gMSA vit dans un domaine ; ses hôtes peuvent être d'un autre domaine de la forêt. Le groupe d'hôtes est alors DomainLocal (défaut) ou Universal ; un groupe Global est refusé.
- Typiquement : gMSA Tier 0 dans le domaine racine pour les services d'infrastructure (PKI, ADFS, sauvegarde AD) ; gMSA Tier 1 dans le domaine de production pour les applications.
- Les comptes d'administration diffèrent souvent entre domaines : bouton « Identifiants… » (onglet 1) pour agir avec un autre compte.
# Étape 1 - Prérequis (onglet « 1. Prérequis »)
- Poste d'administration : module RSAT ActiveDirectory, session administrateur, résolution DNS de tous les domaines.
- Domaines au niveau fonctionnel Windows Server 2012 minimum ; contrôleurs joignables (TCP 389/636/9389).
- KDS Root Key présente ET effective (10 h de réplication après création ; en lab seulement, création avec date antidatée).
- OU de Tier prévues pour les gMSA et leurs groupes (créables automatiquement à la création).
- Droits : création d'objets gMSA/groupes dans les OU cibles ; Enterprise Admins uniquement pour la KDS Root Key.
> Bouton « Détecter la forêt » puis « Lancer les contrôles » : tout doit être OK ou WARN compris.
# Étape 2 - Création (onglet « 2. Création »)
- Choisir le domaine, le Tier et l'application : le nom du gMSA, le groupe d'hôtes, le DNS et les OU sont calculés (modèles -NamePattern, -GroupPattern, -GmsaOuPattern, -GroupOuPattern).
- Renseigner description, responsable (ManagedBy, sAMAccountName), SPN si l'application utilise Kerberos (ex. HTTP/app.contoso.local, MSSQLSvc/srv:1433).
- Ajouter les hôtes autorisés (bouton « Ajouter des hôtes… », recherche dans n'importe quel domaine) : tout hôte hors Tier est refusé.
- « Actualiser le plan » (à recliquer après chaque modification ; un avertissement orange le rappelle) affiche noms, OU, avertissements et erreurs ; « Créer » exécute (mode simulation coché par défaut : décocher pour réellement créer).
- L'ordre réel : OU manquantes, groupe, hôtes, gMSA (AES, rotation), responsable, silo (option).
!! La rotation (30 j par défaut) ne peut plus être changée après création. Les hôtes ajoutés doivent redémarrer (ou klist purge -li 0x3e7).
# Étape 3 - Gestion (onglet « 3. Gestion »)
- « Charger / Auditer » : inventaire des gMSA par domaine avec constats (CROSS_TIER, RC4_DES, PRIV_GROUP, NO_HOSTS, NO_OWNER, STALE, DIRECT_HOSTS...). Export CSV pour la revue périodique.
- Ajouter / retirer des hôtes : passe par le groupe du gMSA, avec les mêmes contrôles Tier et portée.
- Désactiver / activer, supprimer (attributs sauvegardés dans l'état JSON).
- Rollback : « Annuler une opération… » rejoue en ordre inverse un fichier d'état JSON (création, ajout d'hôtes, suppression, association).
!! Revue recommandée : trimestrielle, et à chaque départ d'un responsable ou décommissionnement d'un serveur.
# Étape 4 - Association à un service (onglet « 4. Association service »)
- Sur le serveur cible : Install-ADServiceAccount puis Test-ADServiceAccount (doit retourner True).
- Service Windows : sc.exe config <service> obj= DOMAINE\gmsa$ (sans mot de passe : géré par AD), redémarrage du service.
- Autres usages : tâche planifiée (LogonType Password), pool IIS (identité personnalisée, mot de passe vide), SQL Server (Configuration Manager).
- L'onglet génère les commandes, teste à distance (WinRM) et peut réaliser l'association de bout en bout avec mémorisation du compte précédent.
!! Si une GPO limite « Ouvrir une session en tant que service », y ajouter le gMSA. Le script New-GmsaMicroService.ps1 traite aussi ce droit et les ACL.
# Contrôle final
- Test-ADServiceAccount = True sur chaque hôte ; service démarré sous DOMAINE\gmsa$ ; aucun événement Kerberos en échec ; audit sans KO.
'@

$script:HelpText = @'
# Comment lire cette aide
Cette aide explique, pour chaque écran : à quoi il sert (Besoin), ce qu'il change réellement dans l'annuaire (Impact), ce qui peut mal tourner (Risque) et la manière recommandée de faire (Bonne pratique). Le sommaire à gauche permet d'aller directement à une rubrique ; les boutons « ? » de l'onglet 2 ouvrent la rubrique du champ concerné.
## Le principe de l'outil
- Les onglets suivent le process : 1 Prérequis, 2 Création, 3 Gestion, 4 Association service. Travaillez de gauche à droite la première fois.
- La case « Mode simulation » (en bas de la fenêtre) est cochée par défaut : toutes les actions sont seulement journalisées (niveau SIMUL) et RIEN n'est modifié dans l'Active Directory.
Besoin : pouvoir répéter une opération, relire le plan et le journal, puis seulement la jouer pour de bon.
Impact : tant que la case est cochée, vous pouvez cliquer sans crainte ; décochée, chaque bouton d'action modifie réellement l'AD (une confirmation est alors demandée pour les actions sensibles).
Risque : oublier de décocher et croire que le gMSA est créé ; ou décocher par habitude et modifier la production. Vérifiez la case avant chaque action.
Bonne pratique : exécuter d'abord en simulation, relire le journal, puis décocher et rejouer.
## Journal et rollback
- Le journal (cadre du bas et fichier .log, bouton « Ouvrir le dossier des journaux ») liste chaque action réalisée ou simulée, avec l'heure et le niveau (INFO, ACTION, SIMUL, WARN, ERROR).
- Chaque opération réelle écrit un fichier GmsaState_*.json (état avant / après). L'onglet 3 (bouton « Annuler une opération (Rollback)… ») rejoue ce fichier en ordre inverse.
Impact : le rollback d'une création supprime le gMSA, le groupe et les OU créés par cette opération ; celui d'une suppression recrée le gMSA SANS son historique de mot de passe.
Risque : le rollback ne supprime pas la KDS Root Key et ne restaure que les comptes intégrés d'une association de service. Conservez les fichiers d'état tant que l'opération peut devoir être annulée.
# Comprendre avant d'agir : le vocabulaire
## gMSA (compte de service managé de groupe)
Un gMSA est un compte dont le mot de passe (240 caractères aléatoires) est calculé et renouvelé automatiquement par l'AD (30 jours par défaut). Les serveurs autorisés le récupèrent eux-mêmes ; personne ne le connaît ni ne le saisit.
Besoin : supprimer les comptes de service à mot de passe qui n'expire jamais, écrit dans des scripts, partagé entre admins et jamais changé.
Impact : un service peut s'exécuter sous DOMAINE\gmsa$ sans mot de passe ; une compromission d'un fichier de configuration ne livre plus de secret.
Risque : tous les logiciels ne supportent pas les gMSA (vérifier la documentation de l'éditeur) ; les clusters demandent une attention particulière.
## Tier Model
Le modèle en tiers sépare les niveaux de confiance : Tier 0 (contrôle de l'AD : DC, PKI, ADFS...), Tier 1 (serveurs applicatifs), Tier 2 (postes et utilisateurs). Un compte d'un Tier ne doit jamais ouvrir de session sur un Tier inférieur (moins sûr).
Besoin : empêcher qu'une compromission d'un serveur d'application ne rebondisse vers l'infrastructure d'identité.
Impact dans l'outil : 1 gMSA = 1 Tier. Seuls des serveurs du même Tier peuvent récupérer son mot de passe ; toute affectation inter-Tiers est refusée. Le Tier est déduit de l'OU (OU racine « Tier0 », « Tier1 », « Tier2 »).
Risque : une OU hors des OU de Tier = Tier inconnu = affectation refusée.
## KDS Root Key
Clé racine, unique pour la forêt, à partir de laquelle l'AD calcule les mots de passe de tous les gMSA.
Besoin : sans clé effective, aucun gMSA ne peut être créé ni utilisé.
Impact : se crée une seule fois pour la forêt (Enterprise Admins) ; elle devient utilisable 10 heures après sa création (réplication sur tous les DC).
Risque : créer une clé « immédiate » en production peut rendre les gMSA inutilisables sur les DC qui n'ont pas encore répliqué ; la clé n'est pas supprimable par le rollback.
## Groupe d'hôtes autorisés
Chaque gMSA possède un groupe de sécurité dédié dont les membres (ordinateurs) ont le droit de récupérer son mot de passe (PrincipalsAllowedToRetrieveManagedPassword).
Besoin : donner ou retirer l'accès à un serveur sans toucher au gMSA lui-même, et pouvoir auditer qui y a accès.
Impact : ajouter un serveur au groupe l'autorise ; il doit ensuite redémarrer (ou purger ses tickets : klist purge -li 0x3e7) pour que son ticket contienne le nouveau groupe.
## Silo d'authentification
Objet de l'AD qui restreint où et comment les comptes d'un Tier peuvent s'authentifier (comptes membres + stratégie).
Besoin : renforcer le cloisonnement du Tier 0 / Tier 1 au-delà des seuls droits.
Risque : un silo « Appliqué » trop strict peut bloquer l'authentification du compte. Commencer en mode audit.
# Onglet 1 - Prérequis
## Forêt et domaines
- « Détecter la forêt » lit la forêt (champ vide = forêt de la session) puis liste ses domaines avec leur niveau fonctionnel et leur contrôleur (PDC émulateur).
Besoin : travailler sur une forêt multi-domaines (racine + production) : chaque action est envoyée au contrôleur du domaine concerné.
Impact : lecture seule. Décochez les domaines que vous ne voulez pas contrôler.
Risque : un domaine injoignable (DNS, pare-feu, droits) apparaît en erreur ; corrigez avant de créer.
## Identifiants
- « Identifiants… » définit un compte alternatif utilisé pour TOUS les appels AD de la session.
Besoin : les comptes d'administration sont souvent différents entre le domaine racine et le domaine de production.
Impact : le compte saisi n'est conservé qu'en mémoire pour la session ; il n'est jamais écrit dans le journal.
Bonne pratique : utiliser un compte d'administration dédié du Tier concerné, jamais un compte de Tier inférieur.
## Lancer les contrôles
- Vérifie par domaine : KDS Root Key, niveau fonctionnel, contrôleur joignable, OU de Tier, conteneur « Managed Service Accounts ».
- Le tableau se fait défiler horizontalement et verticalement : les noms ou détails très longs ne sont plus tronqués.
- Vert = OK, jaune = à examiner (WARN), rouge = à corriger (KO).
Bonne pratique : ne passer à la création que lorsque tous les KO sont corrigés.
## Créer la KDS Root Key (production ou LAB)
- Chaque bouton demande une CONFIRMATION détaillée, même en mode simulation (le message précise alors qu'il ne s'agit que d'une simulation). Le bouton LAB demande une seconde confirmation en mode réel.
Besoin : créer la clé racine si elle n'existe pas encore (le contrôle des prérequis vous le dit).
Impact : production = effective dans 10 h ; lab = immédiate. La clé est unique pour toute la forêt et irréversible depuis l'outil. Si une clé existe déjà, le message vous en avertit : il n'est normalement pas utile d'en créer une autre.
Risque : clé « LAB » en production (voir « KDS Root Key » plus haut).
Bonne pratique : en production, créer la clé la veille de la première création de gMSA.
# Onglet 2 - Création
Le haut de l'onglet décrit le gMSA (identité), le bas son emplacement et ses paramètres. À droite : les hôtes autorisés et le plan de création. Le nom, le groupe, les OU et le nom DNS sont calculés automatiquement à partir du domaine, du Tier, de l'application et du rôle.
## Domaine du gMSA
Besoin : le gMSA vit dans UN domaine de la forêt (il ne peut pas être déplacé après création).
Impact : le gMSA, son groupe d'hôtes et les OU sont créés dans ce domaine, par son contrôleur.
Exemple : Tier 0 dans le domaine racine pour la PKI ; Tier 1 dans le domaine de production pour les applications métier.
## Tier
Besoin : définir le niveau de confiance du gMSA.
Impact : détermine les OU proposées et les hôtes acceptés (même Tier uniquement).
Risque : un Tier trop bas affaiblit le cloisonnement ; un Tier trop haut inutilement expose le Tier 0.
Bonne pratique : choisir le Tier du serveur le plus sensible qui utilisera le gMSA.
## Application et Rôle
- Application : nom court de l'application (lettres, chiffres, tiret ; les accents sont retirés automatiquement). Rôle : optionnel (web, sql, batch...).
Besoin : un nom lisible qui permet de retrouver à quoi sert le gMSA des années plus tard.
Impact : ces valeurs alimentent le modèle de nommage (jetons {App} et {Role}).
## Nom du gMSA et limite de 15 caractères
- Le nom SAM d'un compte ordinateur / gMSA est limité à 15 caractères (le « $ » final n'est pas compté).
- L'indicateur à droite du nom affiche « n/15 car. » ; au-delà, il devient ROUGE : « 18/15 : 3 EN TROP ! » et le champ du nom est teinté.
Besoin : éviter un nom refusé par l'AD ou tronqué.
Impact : un nom de plus de 15 caractères bloque la validation du plan.
Risque : raccourcir un nom a posteriori impose de recréer le gMSA et de reconfigurer les services.
Bonne pratique : avec le modèle par défaut gmsa{N}-{App}, l'application peut compter 9 caractères ; adopter des abréviations (ex. « Crm » plutôt que « GestionClients »).
## Préfixes du nom du gMSA et du groupe
- Les champs « Préfixe gMSA » et « Préfixe groupe » (onglet 2) sont modifiables. Défauts : « gmsa{N}- » et « GRP-gMSA-T{N}- » ; {N} = Tier, {Dom} = 3 premières lettres du domaine. L'application (et le rôle) sont ajoutés après le préfixe.
Besoin : respecter la convention de nommage de votre organisation sans modifier le script.
Impact : le nom final est recalculé immédiatement ; l'indicateur de longueur (15 caractères) en tient compte. Un préfixe plus court laisse plus de place à l'application.
Risque : changer de convention d'un gMSA à l'autre rend l'inventaire et les filtres d'audit moins lisibles ; le préfixe est figé dans le nom une fois créé.
Bonne pratique : fixer UNE convention pour toute la forêt ; la définir durablement avec les paramètres -NamePattern / -GroupPattern.
## Nom DNS
Nom DNS du gMSA (nom.domaine). Calculé, non modifiable. Il sert à l'attribut dNSHostName ; il n'a pas besoin d'enregistrement DNS réel.
## Groupe d'hôtes
Nom du groupe de sécurité créé (ou réutilisé s'il existe) pour recevoir les serveurs autorisés. Calculé par le modèle -GroupPattern et le « Préfixe groupe ».
- Bouton « Sélectionner… » : choisir un groupe EXISTANT (liste filtrable avec portée, Tier, nombre de membres et gMSA qui l'utilisent déjà). Le bouton « ↺ » revient au nom calculé (nouveau groupe).
Impact : par défaut un groupe par gMSA, créé dans l'OU des groupes du Tier. Un même groupe PEUT être partagé par plusieurs gMSA (il est simplement déclaré dans PrincipalsAllowedToRetrieveManagedPassword de chacun).
Risque : avec un groupe partagé, tout hôte du groupe récupère le mot de passe de TOUS les gMSA qui l'utilisent. Le plan refuse un groupe (ou un membre) d'un autre Tier et signale le partage.
Bonne pratique : ne jamais y ajouter d'utilisateurs, ni de groupes d'un autre Tier.
## Description
Texte libre stocké sur le gMSA : à quoi il sert, quelle application, quel ticket de demande.
Besoin : retrouver l'origine d'un compte lors des audits.
Bonne pratique : « Application CRM - serveurs web - demande INC12345 ».
## Responsable (ManagedBy)
Compte utilisateur ou groupe (nom SAM, du domaine du gMSA) enregistré dans l'attribut ManagedBy du gMSA. Le bouton « ? » ouvre cette rubrique.
Besoin : savoir QUI est responsable du gMSA : à contacter avant toute modification, pour la revue périodique et lors du décommissionnement.
Impact : purement informatif : ManagedBy ne donne AUCUN droit supplémentaire sur le gMSA. Le plan vérifie que le responsable est dans une OU du MÊME Tier que le gMSA (refus s'il est d'un autre Tier, avertissement s'il est hors de toute OU de Tier). L'audit signale NO_OWNER si le champ est vide.
Risque : un responsable nominatif qui quitte l'entreprise laisse un gMSA orphelin ; un nom introuvable bloque la validation du plan.
Bonne pratique : indiquer un GROUPE d'équipe (ex. GRP-Equipe-CRM) plutôt qu'une personne ; renseigner ce champ systématiquement.
Exemple : jdupont  ou  GRP-Equipe-CRM
## SPN (Service Principal Name)
Un SPN est l'étiquette « service/hôte[:port] » qui permet à Kerberos de savoir sous quel compte tourne un service. Le bouton « ? » ouvre cette rubrique. Un SPN par ligne.
Besoin : nécessaire seulement si des clients se connectent au service en Kerberos par un nom (site web HTTP, SQL Server, partage...). Inutile pour un service ou une tâche qui ne reçoit aucune connexion.
Impact : le SPN est écrit sur le gMSA. Les clients qui demandent un ticket pour ce SPN obtiennent un ticket chiffré pour ce compte.
Risque : un SPN UNIQUE dans toute la forêt. En doublon, Kerberos échoue (erreurs KRB_AP_ERR_MODIFIED, repli en NTLM, authentification impossible). L'outil refuse un SPN déjà utilisé et un format invalide.
Risque : un SPN mal écrit (alias DNS au lieu du nom réel, mauvais port) n'est jamais utilisé et ne produit pas d'erreur évidente.
Bonne pratique : vérifier avec setspn -F -Q service/hôte avant ; déclarer le nom de service réellement utilisé par les clients (celui de l'alias DNS si les clients utilisent l'alias).
Exemple : HTTP/crm.prod.contoso.local  ;  MSSQLSvc/sql01.prod.contoso.local:1433
## OU des gMSA et OU des groupes (bouton « Sélectionner… »)
- Les OU sont proposées automatiquement selon le Tier ; si votre OU racine de Tier porte un préfixe (ex. _Tier0), il est détecté et utilisé (« OU=Services,OU=_Tier0,... »). « Sélectionner… » ouvre la liste des OU existantes du domaine (indentée, avec le Tier de chacune, filtre texte, option « Seulement le Tier choisi »). Double-clic ou « Choisir cette OU ».
- Vous pouvez toujours saisir une OU à la main, y compris une OU qui n'existe pas encore : cochez alors « Créer les OU manquantes ».
Besoin : placer les gMSA et les groupes dans des OU dédiées et déléguées, par Tier.
Impact : l'OU détermine le Tier du gMSA ; elle doit appartenir au domaine choisi.
Risque : une OU d'un autre Tier est refusée ; une OU inexistante sans la case de création bloque la validation.
Bonne pratique : une OU « Services » pour les gMSA et une OU « Groupes » séparée, dans chaque Tier, avec une délégation limitée.
## Créer les OU manquantes
Crée les OU absentes du chemin saisi (protégées contre la suppression accidentelle). Elles sont retirées par le rollback de cette opération.
## Portée du groupe
- DomainLocal (défaut) : accepte des ordinateurs de tous les domaines de la forêt. Universal : idem, mais répliqué au catalogue global. Global : domaine unique.
Besoin : en forêt multi-domaines, des serveurs d'un autre domaine peuvent avoir besoin du gMSA.
Risque : un groupe Global ne peut pas contenir d'hôte d'un autre domaine : refusé par l'outil dans ce cas.
Bonne pratique : DomainLocal sauf besoin spécifique.
## Rotation (jours)
Besoin : délai entre deux changements automatiques du mot de passe (30 par défaut).
Impact : non modifiable après la création (Microsoft).
Risque : une valeur très longue réduit la sécurité ; très courte, elle n'apporte rien de plus.
## Chiffrement
- AES128 et AES256 cochés par défaut. RC4 est déconseillé et provoque un avertissement.
Besoin : RC4 est un algorithme faible, visé par les recommandations ANSSI et Microsoft.
Risque : décocher AES sur un service ancien qui ne supporte que RC4 casse l'authentification ; cocher RC4 expose aux attaques de type Kerberoasting facilitées.
Bonne pratique : AES uniquement ; tester les applications anciennes avant de revenir à RC4, et le documenter.
## Silo (bouton « Sélectionner… »)
- « Sélectionner… » liste les silos d'authentification de la forêt avec leur état (Appliqué ou audit) ; « Aucun silo » vide le champ. Optionnel.
Besoin : cloisonner l'authentification du gMSA avec le même silo que les autres comptes du Tier.
Impact : le gMSA est ajouté comme compte autorisé du silo puis membre du silo. Le plan contrôle aussi que les hôtes autorisés sont membres du silo : sinon un avertissement est émis (silo appliqué : le gMSA sera refusé depuis ces hôtes ; silo en audit : événements d'audit).
Risque : un silo appliqué trop restrictif peut empêcher le service de s'authentifier ; le silo doit déjà exister (voir Manage-ADAuthenticationSilo.ps1).
Bonne pratique : commencer par un silo en mode audit, constater les événements, puis appliquer.
## Hôtes autorisés
- « Ajouter des hôtes… » cherche des ordinateurs dans n'importe quel domaine de la forêt. Les hôtes d'un autre Tier sont refusés (ligne rouge).
Besoin : indiquer les serveurs qui exécuteront le service.
Impact : les hôtes sont ajoutés au groupe du gMSA ; ils devront redémarrer.
Risque : ajouter un serveur d'un Tier inférieur ouvrirait un chemin d'attaque vers le Tier du gMSA.
Bonne pratique : n'autoriser que les serveurs qui en ont besoin ; pour un cluster, ajouter chaque nœud.
## Hôtes dont le Tier est inconnu (LAB)
- Un hôte situé hors des OU de Tier a un Tier « ? ». Il n'est PAS refusé : le plan affiche un avertissement et la création demande une confirmation, sauf si la case « Accepter les hôtes de Tier inconnu » est cochée.
- Vous pouvez aussi déclarer son Tier : dans le sélecteur d'hôtes (liste « Tier si inconnu ») ou dans la grille (« Définir le Tier » puis « Appliquer à la sélection »). La colonne « Origine du Tier » indique alors « Déclaré ».
Besoin : en LAB, toutes les machines ne sont pas rangées dans des OU de Tier.
Impact : la règle « pas d'affectation inter-Tiers » ne peut pas être vérifiée pour ces hôtes ; l'audit les signale (HOST_TIER_UNKNOWN, avertissement).
Risque : un Tier déclaré à tort contourne le contrôle. Un hôte d'un Tier connu différent reste refusé.
Bonne pratique : en production, ranger les hôtes dans leur OU de Tier plutôt que d'accepter un Tier inconnu.
## Actualiser le plan puis Créer
- « Actualiser le plan » ne modifie rien (il recalcule le plan à partir des paramètres saisis ; l'avertissement orange signale un plan périmé) : il affiche noms, OU, avertissements et erreurs.
- « Créer le gMSA » enchaîne : OU manquantes, groupe, hôtes, gMSA (AES, rotation), responsable, silo.
Impact : en mode réel, un fichier d'état est écrit pour pouvoir annuler.
Bonne pratique : valider, corriger toutes les erreurs (rouge), relire les avertissements, créer en simulation, puis en réel.
# Onglet 3 - Gestion et audit
## Charger / Auditer
- Choisissez un domaine (ou tous) puis « Charger / Auditer ». Cliquer sur une ligne affiche les constats et les hôtes autorisés. Les tableaux défilent horizontalement si les noms sont longs.
- Gravités : KO = non conforme (à corriger), WARN = à examiner, INFO = information.
- Constats : CROSS_TIER (hôte d'un autre Tier), RC4_DES, ENC_UNSET, PRIV_GROUP (membre d'un groupe privilégié), UNCONSTRAINED (délégation sans contrainte), NO_HOSTS, DIRECT_HOSTS (hôtes saisis sans groupe), NO_OWNER, STALE (mot de passe jamais renouvelé), TIER_UNKNOWN, DISABLED.
Besoin : prouver régulièrement que les gMSA respectent le Tier Model.
Limite : l'appartenance aux groupes privilégiés est contrôlée en direct uniquement (pas par imbrication).
Bonne pratique : audit trimestriel, et à chaque départ d'un responsable ou décommissionnement de serveur ; exporter en CSV pour la revue.
## Ajouter / retirer des hôtes
Impact : passe par le groupe du gMSA, avec les mêmes contrôles de Tier et de portée qu'à la création.
Risque : un hôte retiré perd l'accès au mot de passe : le service qui s'y exécute échouera au prochain renouvellement du mot de passe ou du ticket ; vérifier qu'il n'est plus utilisé.
## Activer, désactiver, supprimer
- Désactiver : réversible, recommandé avant une suppression (observer pendant quelques semaines).
- Supprimer : les attributs sont sauvegardés dans le fichier d'état JSON.
Risque : supprimer un gMSA utilisé arrête les services ; le recréer par rollback ne restitue pas l'historique de mot de passe.
## Rollback
- « Annuler une opération… » choisit un fichier d'état JSON et rejoue l'opération en sens inverse.
# Onglet 4 - Association à un service
## Cible et commandes
- Renseignez le gMSA (DOMAINE\nom$) et le serveur cible (vide = poste local), à la main ou avec les boutons « Sélectionner… » (liste des gMSA d'un domaine ; recherche d'un ordinateur de la forêt). La saisie manuelle reste toujours possible, le type d'usage et le nom du service.
- « Générer les commandes » produit le bloc à exécuter sur le serveur ; « Tester » lance Test-ADServiceAccount à distance (WinRM) ; « Associer » installe le gMSA, teste, modifie le service avec sc.exe (mot de passe VIDE) et redémarre le service.
Besoin : brancher réellement le service sur le gMSA.
Impact : le service redémarre : brève interruption.
Risque : un mot de passe non vide dans la commande fait échouer l'ouverture de session ; le droit « Ouvrir une session en tant que service » peut manquer (GPO).
Bonne pratique : planifier une fenêtre de maintenance, vérifier Test-ADServiceAccount = True avant, tester le service après.
# Utilisation en ligne de commande
> .\Manage-GmsaTierModel_vX.Y.Z.ps1                                   (interface graphique)
> .\Manage-GmsaTierModel_vX.Y.Z.ps1 -Mode Prerequisites                (contrôle des prérequis)
> .\Manage-GmsaTierModel_vX.Y.Z.ps1 -Mode Audit -ReportPath C:\Rapports\gmsa.csv
> .\Manage-GmsaTierModel_vX.Y.Z.ps1 -Mode Rollback -WhatIf             (simulation de l'annulation de la dernière opération)
> Get-Help .\Manage-GmsaTierModel_vX.Y.Z.ps1 -Full
# Dépannage
## Test-ADServiceAccount retourne False
- KDS Root Key absente ou pas encore effective (10 h) ; réplication entre domaines non terminée.
- L'hôte n'a pas été redémarré depuis son ajout au groupe (ou klist purge -li 0x3e7).
- Hôte d'un autre domaine : groupe Global (impossible) ; vérifier DomainLocal/Universal et la résolution DNS.
- Heure du serveur décalée de plus de 5 minutes (Kerberos).
- Hôte hors Tier ou absent du groupe : revoir l'onglet Gestion.
- Événements utiles : journaux « Microsoft-Windows-Security-Netlogon » et « System » (sources Kerberos, NETLOGON).
## Le service ne démarre pas sous le gMSA
- Erreur 1069 : droit « Ouvrir une session en tant que service » manquant (GPO) ou mot de passe non vide dans sc.exe.
- SPN dupliqué : setspn -F -Q service/hôte puis supprimer le doublon.
## Défilement et affichage
- Les textes et tableaux défilent à la molette dès que la souris les survole ; les tableaux ont aussi des barres horizontales.
- Sur un petit écran, la fenêtre s'adapte à la zone de travail et les onglets 1 à 4 deviennent défilants.
# Références
- Microsoft : Group Managed Service Accounts Overview ; Get-ADServiceAccount ; Install-ADServiceAccount ; Enterprise access model (Tier Model).
- ANSSI : Recommandations de sécurité pour l'administration d'Active Directory (modèle en tiers).
'@

function ConvertTo-PlainHelp {
    param([string]$Text)
    $out = foreach ($l in ($Text -split "`r?`n")) {
        if ($l -match '^# ') { ''; $l.Substring(2).ToUpper(); ('=' * 60) }
        elseif ($l -match '^## ') { ''; $l.Substring(3); ('-' * 40) }
        elseif ($l -match '^> ') { '    ' + $l.Substring(2) }
        elseif ($l -match '^!! ') { '  [!] ' + $l.Substring(3) }
        else { $l }
    }
    $out -join [Environment]::NewLine
}


# ============================================================================
# INTERFACE GRAPHIQUE
# ============================================================================
function Show-Message {
    param([string]$Text, [string]$Title = 'gMSA Tier Model', [string]$Icon = 'Information')
    [void][System.Windows.Forms.MessageBox]::Show($Text, $Title, 'OK', $Icon)
}

function Confirm-Action {
    param([string]$Text, [string]$Title = 'Confirmation')
    ([System.Windows.Forms.MessageBox]::Show($Text, $Title, 'YesNo', 'Warning', 'Button2') -eq 'Yes')   # Button2 = « Non » par défaut
}

function Invoke-Ui {
    <# Exécute une action d'interface avec curseur d'attente et gestion d'erreur uniforme. #>
    param([string]$What, [scriptblock]$Block)
    $script:form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try { & $Block }
    catch {
        Write-GmsaLog "$What : $($_.Exception.Message)" 'ERROR'
        Show-Message -Text "$What`n`n$($_.Exception.Message)" -Title 'Erreur' -Icon 'Error'
    }
    finally { $script:form.Cursor = [System.Windows.Forms.Cursors]::Default }
}

function Get-DryRun { [bool]$script:chkDry.Checked }

function New-Lbl {
    param($Parent, [string]$Text, [int]$X, [int]$Y, [int]$W = 120, [int]$H = 20)
    $c = New-Object System.Windows.Forms.Label
    $c.Text = $Text; $c.Location = New-Object System.Drawing.Point($X, $Y); $c.Size = New-Object System.Drawing.Size($W, $H)
    $Parent.Controls.Add($c); $c
}

function New-Txt {
    param($Parent, [int]$X, [int]$Y, [int]$W, [string]$Text = '', [int]$H = 22, [switch]$Multi, [switch]$ReadOnly)
    $c = New-Object System.Windows.Forms.TextBox
    $c.Location = New-Object System.Drawing.Point($X, $Y); $c.Size = New-Object System.Drawing.Size($W, $H); $c.Text = $Text
    if ($Multi) { $c.Multiline = $true; $c.ScrollBars = 'Vertical' }
    if ($ReadOnly) { $c.ReadOnly = $true }
    $Parent.Controls.Add($c); $c
}

function New-Cmb {
    param($Parent, [int]$X, [int]$Y, [int]$W, [string[]]$Items = @(), [switch]$Editable)
    $c = New-Object System.Windows.Forms.ComboBox
    $c.Location = New-Object System.Drawing.Point($X, $Y); $c.Size = New-Object System.Drawing.Size($W, 22)
    $c.DropDownStyle = $(if ($Editable) { 'DropDown' } else { 'DropDownList' })
    foreach ($i in $Items) { [void]$c.Items.Add($i) }
    if ($Items.Count -gt 0 -and -not $Editable) { $c.SelectedIndex = 0 }
    $Parent.Controls.Add($c); $c
}

function New-Btn {
    param($Parent, [string]$Text, [int]$X, [int]$Y, [int]$W = 140, [int]$H = 28)
    $c = New-Object System.Windows.Forms.Button
    $c.Text = $Text; $c.Location = New-Object System.Drawing.Point($X, $Y); $c.Size = New-Object System.Drawing.Size($W, $H)
    $Parent.Controls.Add($c); $c
}

function New-Chk {
    param($Parent, [string]$Text, [int]$X, [int]$Y, [int]$W = 200, [bool]$Checked = $false)
    $c = New-Object System.Windows.Forms.CheckBox
    $c.Text = $Text; $c.Location = New-Object System.Drawing.Point($X, $Y); $c.Size = New-Object System.Drawing.Size($W, 22); $c.Checked = $Checked
    $Parent.Controls.Add($c); $c
}

function New-GroupBox {
    param($Parent, [string]$Text, [int]$X, [int]$Y, [int]$W, [int]$H)
    $c = New-Object System.Windows.Forms.GroupBox
    $c.Text = $Text; $c.Location = New-Object System.Drawing.Point($X, $Y); $c.Size = New-Object System.Drawing.Size($W, $H)
    $Parent.Controls.Add($c); $c
}

function New-Grid {
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H, [string[]]$Columns, [switch]$MultiSelect, [switch]$Scroll)
    $g = New-Object System.Windows.Forms.DataGridView
    $g.Location = New-Object System.Drawing.Point($X, $Y); $g.Size = New-Object System.Drawing.Size($W, $H)
    $g.ReadOnly = $true; $g.AllowUserToAddRows = $false; $g.AllowUserToDeleteRows = $false; $g.RowHeadersVisible = $false
    $g.SelectionMode = 'FullRowSelect'; $g.AutoSizeColumnsMode = 'Fill'; $g.MultiSelect = [bool]$MultiSelect
    $g.BackgroundColor = [System.Drawing.Color]::White
    foreach ($c in $Columns) { [void]$g.Columns.Add($c, $c) }
    if ($Scroll) {
        # Contenu long (noms, détails) : colonnes à la largeur du contenu + barres de défilement horizontale ET verticale.
        $g.AutoSizeColumnsMode = 'AllCells'; $g.ScrollBars = 'Both'
        $g.ShowCellToolTips = $true
    }
    $Parent.Controls.Add($g); $g
}

function Set-RowColor {
    param($Row, [string]$Status)
    $col = switch ($Status) {
        'OK' { [System.Drawing.Color]::FromArgb(226, 245, 226) }
        'WARN' { [System.Drawing.Color]::FromArgb(255, 243, 205) }
        'KO' { [System.Drawing.Color]::FromArgb(252, 219, 219) }
        default { [System.Drawing.Color]::White }
    }
    $Row.DefaultCellStyle.BackColor = $col
}

function ConvertTo-RtfText {
    <# Échappe un texte pour RTF (\ { } et caractères non ASCII en \uN?). #>
    param([string]$Text)
    $sb = New-Object System.Text.StringBuilder
    foreach ($ch in $Text.ToCharArray()) {
        $c = [int]$ch
        if ($ch -eq '\') { [void]$sb.Append('\\') }
        elseif ($ch -eq '{') { [void]$sb.Append('\{') }
        elseif ($ch -eq '}') { [void]$sb.Append('\}') }
        elseif ($c -gt 126) { $n = $c; if ($n -gt 32767) { $n -= 65536 }; [void]$sb.Append('\u' + $n + '?') }
        else { [void]$sb.Append($ch) }
    }
    $sb.ToString()
}

function Set-RichRuns {
    <# Repli : applique la mise en forme par sélection (SelectionFont / SelectionColor). Exige que le handle du contrôle existe. #>
    param($Rtb, $Runs)
    foreach ($r in $Runs) {
        if ($r.Len -le 0) { continue }
        $Rtb.Select($r.Start, $r.Len)
        $st = if ($r.Bold) { [System.Drawing.FontStyle]::Bold } else { [System.Drawing.FontStyle]::Regular }
        $Rtb.SelectionFont = New-Object System.Drawing.Font($r.Font, [single]$r.Size, $st)
        $Rtb.SelectionColor = [System.Drawing.Color]::FromArgb($r.R, $r.G, $r.B)
    }
    $Rtb.Select(0, 0)
}

function Initialize-RichContent {
    <# Affecte le RTF (Tag.Rtf) puis CONTRÔLE que la mise en forme est bien appliquée (premier titre en gras) ;
       sinon bascule sur la mise en forme par sélection. Appelée quand le handle du contrôle existe (événement HandleCreated). #>
    param($Rtb)
    $d = $Rtb.Tag
    if (-not $d -or -not $d.Rtf) { return }
    try { $Rtb.Rtf = $d.Rtf } catch { Write-GmsaLog "RTF refusé par le contrôle : $($_.Exception.Message)" 'WARN' }
    $ok = $true
    try {
        $first = @($d.Runs | Where-Object { $_.Bold -and $_.Len -gt 0 }) | Select-Object -First 1
        if ($first) {
            $Rtb.Select($first.Start, 1)
            $f = $Rtb.SelectionFont
            $ok = [bool]($f -and $f.Bold)
            $Rtb.Select(0, 0)
        }
    }
    catch { $ok = $false }
    if (-not $ok) {
        try { Set-RichRuns -Rtb $Rtb -Runs $d.Runs; Write-GmsaLog 'Mise en forme appliquée par sélection (repli).' 'INFO' }
        catch { Write-GmsaLog "Mise en forme impossible : $($_.Exception.Message)" 'WARN' }
    }
    try { $Rtb.SelectionStart = 0; $Rtb.ScrollToCaret() } catch { $null = $_ }
}

function Show-RichContent {
    <# Affiche le balisage simple (voir p5) dans un RichTextBox. Retourne la table des rubriques (titre, position, niveau).
       Balises : '# ' titre, '## ' sous-titre, '- ' puce, '> ' commande, '!! ' vigilance,
       et les libellés « Besoin : », « Impact : », « Risque : », « Bonne pratique : », « Exemple : » (mis en couleur).
       Le contenu est préparé en RTF + liste de « runs » (position, police, couleur) dans $Rtb.Tag. Il est appliqué quand le handle
       du contrôle existe (HandleCreated) : une mise en forme faite avant l'affichage est perdue sous Windows.
       Si le RTF ne produit pas le gras attendu, la mise en forme est refaite par sélection (repli contrôlé). #>
    param($Rtb, [string]$Text)
    $palette = @(
        '0;0;0', '31;58;95', '0;102;153', '60;60;60', '180;90;0',
        '0;84;166', '0;128;128', '192;0;0', '0;128;0', '110;110;110'
    )
    $labels = @{ 'Besoin' = 6; 'Impact' = 7; 'Risque' = 8; 'Bonne pratique' = 9; 'Exemple' = 10 }
    $ct = ($palette | ForEach-Object { $r, $g, $b = $_ -split ';'; "\red$r\green$g\blue$b;" }) -join ''
    $col = { param([int]$i) $x = $palette[$i - 1] -split ';'; @([int]$x[0], [int]$x[1], [int]$x[2]) }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('{\rtf1\ansi\deff0{\fonttbl{\f0\fnil\fcharset0 Segoe UI;}{\f1\fmodern\fcharset0 Consolas;}}')
    [void]$sb.Append('{\colortbl;' + $ct + '}')
    $toc = New-Object System.Collections.ArrayList
    $runs = New-Object System.Collections.ArrayList
    $addRun = {
        param([int]$St, [int]$Ln, [string]$Fn, [double]$Sz, [bool]$Bd, [int]$Ci)
        $c = & $col $Ci
        [void]$runs.Add([pscustomobject]@{ Start = $St; Len = $Ln; Font = $Fn; Size = $Sz; Bold = $Bd; R = $c[0]; G = $c[1]; B = $c[2] })
    }
    $pos = 0
    foreach ($l in ($Text -split "`r?`n")) {
        $fmt = '\f0\fs19\cf1\b0'; $t = $l; $label = $null
        $rf = 'Segoe UI'; $rs = 9.5; $rb = $false; $rc = 1
        if ($l -match '^# ') { $fmt = '\f0\fs26\cf2\b'; $t = $l.Substring(2); $rs = 13; $rb = $true; $rc = 2; [void]$toc.Add([pscustomobject]@{ Title = $t; Index = $pos; Level = 1 }) }
        elseif ($l -match '^## ') { $fmt = '\f0\fs21\cf3\b'; $t = $l.Substring(3); $rs = 10.5; $rb = $true; $rc = 3; [void]$toc.Add([pscustomobject]@{ Title = $t; Index = $pos; Level = 2 }) }
        elseif ($l -match '^- ') { $t = [string][char]0x2022 + ' ' + $l.Substring(2) }
        elseif ($l -match '^> ') { $fmt = '\f1\fs19\cf4\b0'; $t = '   ' + $l.Substring(2); $rf = 'Consolas'; $rc = 4 }
        elseif ($l -match '^!! ') { $fmt = '\f0\fs19\cf5\b0'; $t = [string][char]0x26A0 + ' ' + $l.Substring(3); $rc = 5 }
        elseif ($l -match '^(?<k>Besoin|Impact|Risque|Bonne pratique|Exemple) : (?<r>.*)$') { $label = $Matches['k']; $t = $Matches['r'] }
        [void]$sb.Append('\pard\sa60')
        if ($label) {
            $prefix = "   $label : "
            [void]$sb.Append('\f0\fs19\b\cf' + $labels[$label] + ' ' + (ConvertTo-RtfText $prefix) + '\b0\cf1 ')
            & $addRun $pos $prefix.Length 'Segoe UI' 9.5 $true $labels[$label]
            $pos += $prefix.Length
        }
        [void]$sb.Append($fmt + ' ' + (ConvertTo-RtfText $t) + '\par' + "`n")
        & $addRun $pos $t.Length $rf $rs $rb $rc
        $pos += $t.Length + 1
    }
    [void]$sb.Append('}')
    $Rtb.Tag = [pscustomobject]@{ Rtf = $sb.ToString(); Runs = @($runs) }
    if ($Rtb.IsHandleCreated -eq $false) { $Rtb.add_HandleCreated({ param($s) Initialize-RichContent -Rtb $s }) }
    else { Initialize-RichContent -Rtb $Rtb }
    ,@($toc)
}

function Move-RichTo {
    <# Fait défiler un RichTextBox pour placer la position demandée en haut de la zone visible. #>
    param($Rtb, [int]$Index)
    $Rtb.SelectionStart = $Rtb.TextLength; $Rtb.SelectionLength = 0; $Rtb.ScrollToCaret()   # va en bas, puis remonte : la rubrique se retrouve en haut
    $Rtb.SelectionStart = $Index; $Rtb.SelectionLength = 0; $Rtb.ScrollToCaret()
}

function New-HelpViewer {
    <# Aide / page de garde : sommaire cliquable à gauche + texte défilant (Dock = Fill : la barre de défilement reste toujours visible,
       quelle que soit la taille de l'écran). Retourne un objet { Rtb; Toc; List }. #>
    param($Parent, [string]$Text, [switch]$NoToc)
    $r = New-Object System.Windows.Forms.RichTextBox
    $r.ReadOnly = $true; $r.ScrollBars = 'Vertical'; $r.WordWrap = $true; $r.BackColor = [System.Drawing.Color]::White; $r.BorderStyle = 'FixedSingle'
    $r.Dock = 'Fill'
    $r.add_MouseEnter({ param($s) $null = $s.Focus() })
    $lst = $null
    $toc = Show-RichContent -Rtb $r -Text $Text
    $Parent.Controls.Add($r)
    if (-not $NoToc) {
        $lst = New-Object System.Windows.Forms.ListBox
        $lst.Dock = 'Left'; $lst.Width = 270; $lst.IntegralHeight = $false; $lst.HorizontalScrollbar = $true
        foreach ($e in $toc) { [void]$lst.Items.Add($(if ($e.Level -eq 1) { $e.Title } else { '      ' + $e.Title })) }
        $Parent.Controls.Add($lst)
        $viewer = [pscustomobject]@{ Rtb = $r; Toc = $toc; List = $lst }
        $lst.Tag = $viewer
        $lst.add_SelectedIndexChanged({
                param($s)
                $v = $s.Tag
                if ($s.SelectedIndex -ge 0 -and $s.SelectedIndex -lt $v.Toc.Count) { Move-RichTo -Rtb $v.Rtb -Index $v.Toc[$s.SelectedIndex].Index }
            })
        $r.BringToFront()   # ordre de docking : la liste à gauche, le texte occupe le reste
        return $viewer
    }
    [pscustomobject]@{ Rtb = $r; Toc = $toc; List = $null }
}

function Show-HelpTopic {
    <# Ouvre l'onglet Aide sur la rubrique dont le titre contient le texte demandé. #>
    param([string]$Topic)
    $script:tabs.SelectedIndex = $script:tabs.TabPages.Count - 1
    $v = $script:helpViewer
    if (-not $v) { return }
    for ($i = 0; $i -lt $v.Toc.Count; $i++) {
        if ($v.Toc[$i].Title -like "*$Topic*") { $v.List.SelectedIndex = $i; return }
    }
}

function New-RichBox {
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H)
    $r = New-Object System.Windows.Forms.RichTextBox
    $r.Location = New-Object System.Drawing.Point($X, $Y); $r.Size = New-Object System.Drawing.Size($W, $H)
    $r.ReadOnly = $true; $r.ScrollBars = 'Vertical'; $r.WordWrap = $true; $r.BackColor = [System.Drawing.Color]::White; $r.BorderStyle = 'FixedSingle'
    $r.Anchor = [System.Windows.Forms.AnchorStyles]'Top,Bottom,Left,Right'
    $r.add_MouseEnter({ param($s) $null = $s.Focus() })   # la molette de la souris n'agit que sur le contrôle ayant le focus
    $Parent.Controls.Add($r); $r
}

# --- Sélecteur d'hôtes (multi-domaines) ----------------------------------------
function Show-HostPicker {
    <# Boîte de dialogue : recherche d'ordinateurs dans un domaine de la forêt, sélection multiple. #>
    param([string]$DefaultDomain = '', [switch]$Single)
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = $(if ($Single) { 'Sélection du serveur cible' } else { "Sélection d'hôtes" }); $dlg.Size = New-Object System.Drawing.Size(760, 460); $dlg.StartPosition = 'CenterParent'
    $dlg.FormBorderStyle = 'FixedDialog'; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    [void](New-Lbl $dlg 'Domaine' 10 14 60)
    $names = @($script:ForestCtx.Domains | ForEach-Object { $_.Dns })
    $script:pkDom = New-Cmb $dlg 75 10 220 $names
    if ($DefaultDomain -and ($names -contains $DefaultDomain)) { $script:pkDom.SelectedItem = $DefaultDomain }
    [void](New-Lbl $dlg 'Nom contient' 305 14 80)
    $script:pkTxt = New-Txt $dlg 390 10 190 ''
    $script:pkBtn = New-Btn $dlg 'Rechercher' 590 8 140 26
    $script:pkGrid = New-Grid $dlg 10 45 725 320 @('Nom', 'Domaine', 'Tier', 'Système') -MultiSelect
    if ($Single) { $script:pkGrid.MultiSelect = $false }
    $script:pkTierLbl = New-Lbl $dlg 'Tier si inconnu (?) :' 10 386 130
    $script:pkTier = New-Cmb $dlg 142 383 150 @('Ne pas définir', '0', '1', '2')
    $script:pkTier.SelectedIndex = 0
    $script:pkTierHint = New-Lbl $dlg 'Définit le Tier des hôtes sélectionnés dont le Tier est inconnu (LAB).' 298 386 175
    $script:pkTierHint.ForeColor = [System.Drawing.Color]::DimGray; $script:pkTierHint.Font = New-Object System.Drawing.Font('Segoe UI', 7.5)
    if ($Single) { $script:pkTierLbl.Visible = $false; $script:pkTier.Visible = $false; $script:pkTierHint.Visible = $false }
    $script:pkOk = New-Btn $dlg $(if ($Single) { 'Choisir ce serveur' } else { 'Ajouter la sélection' }) 480 380 150 30
    $script:pkCancel = New-Btn $dlg 'Annuler' 640 380 95 30
    $script:pkFound = @()
    $script:pkResult = @()
    $script:pkBtn.add_Click({
            Invoke-Ui 'Recherche d''hôtes' {
                $d = Get-DomainByDns -Dns ([string]$script:pkDom.SelectedItem)
                $script:pkFound = @(Find-HostCandidates -Dom $d -Text $script:pkTxt.Text.Trim())
                $script:pkGrid.Rows.Clear()
                foreach ($h in $script:pkFound) {
                    $i = $script:pkGrid.Rows.Add($h.Name, $h.Domain, $(if ($h.Tier -lt 0) { '?' } else { "T$($h.Tier)" }), $h.Os)
                    $script:pkGrid.Rows[$i].Tag = $h
                }
            }
        })
    $script:pkOk.add_Click({
            $sel = @()
            foreach ($r in $script:pkGrid.SelectedRows) {
                $h = $r.Tag
                if ($h.Tier -lt 0 -and $script:pkTier.SelectedIndex -gt 0) { $h = Set-HostTier -HostObject $h -Tier ([int]$script:pkTier.SelectedItem) }
                $sel += $h
            }
            $script:pkResult = $sel
            $script:pkDialog.DialogResult = [System.Windows.Forms.DialogResult]::OK
        })
    $script:pkCancel.add_Click({ $script:pkDialog.DialogResult = [System.Windows.Forms.DialogResult]::Cancel })
    $script:pkDialog = $dlg
    $dlg.AcceptButton = $script:pkBtn
    if ($dlg.ShowDialog($script:form) -eq [System.Windows.Forms.DialogResult]::OK) { return @($script:pkResult) }
    @()
}

function Get-DomainNames { @($script:ForestCtx.Domains | ForEach-Object { $_.Dns }) }

function Resolve-GmsaInput {
    <# 'DOM\nom$', 'nom$' ou 'nom' -> Sam, nom complet DOMAINE\nom$, serveur AD du domaine. #>
    param([string]$Text, [string]$DefaultDomain = '')
    $t = $Text.Trim()
    if (-not $t) { throw 'Renseigner le gMSA (DOMAINE\nom$).' }
    $dom = $null
    if ($t -match '^(?<d>[^\\]+)\\(?<n>.+)$') {
        $dn = $Matches['d']; $t = $Matches['n']
        $dom = $script:Domains.Values | Where-Object { $_.NetBIOS -eq $dn -or $_.Dns -eq $dn } | Select-Object -First 1
    }
    if (-not $dom -and $DefaultDomain) { $dom = Get-DomainByDns -Dns $DefaultDomain }
    if (-not $dom -and $script:ForestCtx) { $dom = $script:ForestCtx.Domains | Select-Object -First 1 }
    $sam = if ($t.EndsWith('$')) { $t } else { $t + '$' }
    [pscustomobject]@{ Sam = $sam; Full = ('{0}\{1}' -f $(if ($dom) { $dom.NetBIOS } else { '' }), $sam); Server = $(if ($dom) { $dom.Server } else { '' }); Domain = $dom }
}


# --- Sélecteur de gMSA (onglet 4) --------------------------------------------------------
function Show-GmsaPicker {
    <# Liste les gMSA d'un domaine de la forêt. Retourne 'NETBIOS\nom$' ou $null. La saisie manuelle reste possible dans l'onglet. #>
    param([string]$DefaultDomain = '')
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = 'Sélection d''un gMSA'; $dlg.Size = New-Object System.Drawing.Size(760, 460); $dlg.StartPosition = 'CenterParent'
    $dlg.FormBorderStyle = 'FixedDialog'; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    [void](New-Lbl $dlg 'Domaine' 10 14 60)
    $names = @($script:ForestCtx.Domains | ForEach-Object { $_.Dns })
    $script:gpDom = New-Cmb $dlg 75 10 220 $names
    if ($DefaultDomain -and ($names -contains $DefaultDomain)) { $script:gpDom.SelectedItem = $DefaultDomain } elseif ($names.Count) { $script:gpDom.SelectedIndex = 0 }
    [void](New-Lbl $dlg 'Nom contient' 305 14 80)
    $script:gpTxt = New-Txt $dlg 390 10 190 ''
    $script:gpBtn = New-Btn $dlg 'Rechercher' 590 8 140 26
    $script:gpGrid = New-Grid $dlg 10 45 725 320 @('gMSA', 'Domaine', 'Tier', 'Actif', 'DN') -Scroll
    $script:gpGrid.MultiSelect = $false
    $script:gpOk = New-Btn $dlg 'Choisir ce gMSA' 480 380 150 30
    $script:gpCancel = New-Btn $dlg 'Annuler' 640 380 95 30
    $script:gpResult = $null
    $script:gpSearch = {
        Invoke-Ui 'Recherche de gMSA' {
            $d = Get-DomainByDns -Dns ([string]$script:gpDom.SelectedItem)
            $ad = Get-AdSplat -Dom $d
            $flt = $script:gpTxt.Text.Trim()
            $script:gpGrid.Rows.Clear()
            foreach ($g in @(Get-ADServiceAccount -Filter * @ad | Sort-Object Name)) {
                if ($flt -and ([string]$g.Name -notlike "*$flt*")) { continue }
                $dn = [string]$g.DistinguishedName
                $en = if ($g.PSObject.Properties['Enabled']) { $(if ([bool]$g.Enabled) { 'Oui' } else { 'Non' }) } else { '' }
                $t = Get-TierFromDn -Dn $dn
                $i = $script:gpGrid.Rows.Add([string]$g.SamAccountName, $d.Dns, $(if ($t -lt 0) { '?' } else { "T$t" }), $en, $dn)
                $script:gpGrid.Rows[$i].Tag = ('{0}\{1}' -f $d.NetBIOS, [string]$g.SamAccountName)
            }
        }
    }
    $script:gpBtn.add_Click({ & $script:gpSearch })
    $script:gpPick = {
        if ($script:gpGrid.SelectedRows.Count -gt 0) { $script:gpResult = [string]$script:gpGrid.SelectedRows[0].Tag; $script:gpDialog.DialogResult = [System.Windows.Forms.DialogResult]::OK }
    }
    $script:gpOk.add_Click({ & $script:gpPick })
    $script:gpGrid.add_CellDoubleClick({ & $script:gpPick })
    $script:gpCancel.add_Click({ $script:gpDialog.DialogResult = [System.Windows.Forms.DialogResult]::Cancel })
    $script:gpDialog = $dlg
    $dlg.AcceptButton = $script:gpBtn
    & $script:gpSearch
    if ($dlg.ShowDialog($script:form) -eq [System.Windows.Forms.DialogResult]::OK) { return $script:gpResult }
    $null
}

function Show-OwnerPicker {
    <# Liste les groupes et utilisateurs du domaine du gMSA (le responsable est recherché dans ce domaine). Retourne le SAM ou $null. #>
    param([Parameter(Mandatory)][object]$Dom, [string]$Current = '')
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Sélection du responsable ($($Dom.Dns))"; $dlg.Size = New-Object System.Drawing.Size(760, 460); $dlg.StartPosition = 'CenterParent'
    $dlg.FormBorderStyle = 'FixedDialog'; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    [void](New-Lbl $dlg 'Type' 10 14 40)
    $script:opType = New-Cmb $dlg 55 10 150 @('Groupes', 'Utilisateurs', 'Les deux')
    $script:opType.SelectedIndex = 0
    [void](New-Lbl $dlg 'Nom contient' 215 14 80)
    $script:opTxt = New-Txt $dlg 300 10 270 $Current
    $script:opBtn = New-Btn $dlg 'Rechercher' 590 8 140 26
    $script:opGrid = New-Grid $dlg 10 45 725 320 @('Nom (SAM)', 'Type', 'Tier (OU)', 'DN') -Scroll
    $script:opGrid.MultiSelect = $false
    $script:opOk = New-Btn $dlg 'Choisir ce responsable' 450 380 180 30
    $script:opCancel = New-Btn $dlg 'Annuler' 640 380 95 30
    $script:opResult = $null; $script:opDom = $Dom
    $script:opSearch = {
        Invoke-Ui 'Recherche du responsable' {
            $ad = Get-AdSplat -Dom $script:opDom
            $flt = $script:opTxt.Text.Trim()
            $kind = [string]$script:opType.SelectedItem
            $script:opGrid.Rows.Clear()
            $lf = '(|(&(objectCategory=person)(objectClass=user))(objectCategory=group))'
            $objs = @(Get-ADObject -LDAPFilter $lf -SearchBase $script:opDom.DN -SearchScope Subtree -Properties sAMAccountName @ad | Sort-Object Name)
            $n = 0
            foreach ($o in $objs) {
                $cls = [string]$o.ObjectClass
                if ($cls -notin @('user', 'group')) { continue }
                if ($kind -eq 'Groupes' -and $cls -ne 'group') { continue }
                if ($kind -eq 'Utilisateurs' -and $cls -ne 'user') { continue }
                $sam = [string]$o.SamAccountName
                if ([string]::IsNullOrWhiteSpace($sam)) { $sam = [string]$o.Name }
                if ($flt -and ($sam -notlike "*$flt*") -and ([string]$o.Name -notlike "*$flt*")) { continue }
                $t = Get-TierFromDn -Dn ([string]$o.DistinguishedName)
                [void]$script:opGrid.Rows.Add($sam, $(if ($cls -eq 'group') { 'Groupe' } else { 'Utilisateur' }), $(if ($t -lt 0) { '-' } else { "T$t" }), [string]$o.DistinguishedName)
                $script:opGrid.Rows[$script:opGrid.Rows.Count - 1].Tag = $sam
                $n++; if ($n -ge 500) { break }
            }
        }
    }
    $script:opBtn.add_Click({ & $script:opSearch })
    $script:opPick = {
        if ($script:opGrid.SelectedRows.Count -gt 0) { $script:opResult = [string]$script:opGrid.SelectedRows[0].Tag; $script:opDialog.DialogResult = [System.Windows.Forms.DialogResult]::OK }
    }
    $script:opOk.add_Click({ & $script:opPick })
    $script:opGrid.add_CellDoubleClick({ & $script:opPick })
    $script:opCancel.add_Click({ $script:opDialog.DialogResult = [System.Windows.Forms.DialogResult]::Cancel })
    $script:opDialog = $dlg
    $dlg.AcceptButton = $script:opBtn
    & $script:opSearch
    if ($dlg.ShowDialog($script:form) -eq [System.Windows.Forms.DialogResult]::OK) { return $script:opResult }
    $null
}

# --- Sélecteur d'OU ----------------------------------------------------------------
function Show-OuPicker {
    <# Liste les OU du domaine (arborescence indentée, filtre texte, Tier déduit). Retourne le DN choisi ou $null.
       L'utilisateur peut toujours saisir ou modifier une OU à la main (et cocher « Créer les OU manquantes »). #>
    param([Parameter(Mandatory)][object]$Dom, [int]$Tier = -1, [string]$Title = 'Sélection d''une OU')
    $ous = @(Find-OuCandidates -Dom $Dom)
    $baseCount = @(Split-Dn $Dom.DN).Count
    $rows = @($ous | ForEach-Object {
            $parts = @(Split-Dn $_.Dn); $rel = @($parts[0..($parts.Count - $baseCount - 1)])
            $key = (@($rel | ForEach-Object { $_.ToLowerInvariant() })[($rel.Count - 1)..0]) -join '\'
            [pscustomobject]@{ Ou = $_; Key = $key; Depth = $rel.Count }
        } | Sort-Object Key)
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "$Title - $($Dom.Dns)"; $dlg.Size = New-Object System.Drawing.Size(820, 520); $dlg.StartPosition = 'CenterParent'
    $dlg.FormBorderStyle = 'FixedDialog'; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    [void](New-Lbl $dlg 'Filtrer (nom ou DN)' 10 14 120)
    $script:ouFilter = New-Txt $dlg 135 10 260 ''
    $script:ouOnlyTier = New-Chk $dlg $(if ($Tier -ge 0) { "Seulement le Tier $Tier" } else { 'Seulement le Tier choisi' }) 410 10 200 ($Tier -ge 0)
    $script:ouOnlyTier.Enabled = ($Tier -ge 0)
    $script:ouGrid = New-Grid $dlg 10 40 790 370 @('OU', 'Tier', 'Chemin complet (DN)') -Scroll
    $script:ouGrid.MultiSelect = $false
    $legend = New-Lbl $dlg "Vert = OU du Tier $Tier ; rouge = OU d'un autre Tier (le plan de création la refusera) ; blanc = Tier non déterminé. Une OU absente de la liste peut être saisie à la main puis créée (case « Créer les OU manquantes »)." 10 416 790 36
    $legend.ForeColor = [System.Drawing.Color]::DimGray
    $script:ouOk = New-Btn $dlg 'Choisir cette OU' 560 456 150 28
    $script:ouCancel = New-Btn $dlg 'Annuler' 720 456 80 28
    $script:ouRows = $rows; $script:ouTier = $Tier; $script:ouResult = $null
    $fill = {
        $script:ouGrid.Rows.Clear()
        $flt = $script:ouFilter.Text.Trim()
        foreach ($r in $script:ouRows) {
            $o = $r.Ou
            if ($script:ouOnlyTier.Checked -and $o.Tier -ne $script:ouTier) { continue }
            if ($flt -and ($o.Dn -notlike "*$flt*")) { continue }
            $i = $script:ouGrid.Rows.Add(('    ' * ($r.Depth - 1)) + $o.Name, $(if ($o.Tier -lt 0) { '?' } else { "T$($o.Tier)" }), $o.Dn)
            $script:ouGrid.Rows[$i].Tag = $o.Dn
            $st = if ($script:ouTier -lt 0 -or $o.Tier -lt 0) { '' } elseif ($o.Tier -eq $script:ouTier) { 'OK' } else { 'KO' }
            Set-RowColor -Row $script:ouGrid.Rows[$i] -Status $st
        }
    }
    $script:ouFill = $fill
    $script:ouFilter.add_TextChanged({ & $script:ouFill })
    $script:ouOnlyTier.add_CheckedChanged({ & $script:ouFill })
    $pick = {
        if ($script:ouGrid.SelectedRows.Count -gt 0) { $script:ouResult = [string]$script:ouGrid.SelectedRows[0].Tag; $script:ouDialog.DialogResult = [System.Windows.Forms.DialogResult]::OK }
    }
    $script:ouPick = $pick
    $script:ouOk.add_Click({ & $script:ouPick })
    $script:ouGrid.add_CellDoubleClick({ & $script:ouPick })
    $script:ouCancel.add_Click({ $script:ouDialog.DialogResult = [System.Windows.Forms.DialogResult]::Cancel })
    $script:ouDialog = $dlg
    & $fill
    if ($dlg.ShowDialog($script:form) -eq [System.Windows.Forms.DialogResult]::OK) { return $script:ouResult }
    $null
}

# --- Sélecteur de silo -----------------------------------------------------------------
function Show-SiloPicker {
    <# Liste les silos d'authentification existants. Retourne { Name } (Name vide = « aucun silo ») ou $null si annulé. #>
    param([Parameter(Mandatory)][object]$Dom)
    $silos = @(Find-SiloCandidates -Dom $Dom)
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Sélection d'un silo d'authentification"; $dlg.Size = New-Object System.Drawing.Size(780, 440); $dlg.StartPosition = 'CenterParent'
    $dlg.FormBorderStyle = 'FixedDialog'; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    [void](New-Lbl $dlg 'Filtrer (nom)' 10 14 90)
    $script:siFilter = New-Txt $dlg 105 10 280 ''
    $script:siGrid = New-Grid $dlg 10 40 750 290 @('Silo', 'Appliqué (Enforced)', 'Description') -Scroll
    $script:siGrid.MultiSelect = $false
    $n = New-Lbl $dlg "Silo « Appliqué » = restrictions réellement imposées ; sinon mode audit (journalisation seule). Les silos se créent avec Manage-ADAuthenticationSilo.ps1. $($silos.Count) silo(s) trouvé(s) dans la forêt." 10 336 750 34
    $n.ForeColor = [System.Drawing.Color]::DimGray
    $script:siOk = New-Btn $dlg 'Choisir ce silo' 340 376 130 28
    $script:siNone = New-Btn $dlg 'Aucun silo' 480 376 130 28
    $script:siCancel = New-Btn $dlg 'Annuler' 620 376 130 28
    $script:siAll = $silos; $script:siResult = $null
    $fill = {
        $script:siGrid.Rows.Clear()
        $flt = $script:siFilter.Text.Trim()
        foreach ($s in $script:siAll) {
            if ($flt -and ($s.Name -notlike "*$flt*")) { continue }
            $i = $script:siGrid.Rows.Add($s.Name, $(if ($s.Enforced) { 'Oui' } else { 'Non (audit)' }), $s.Description)
            $script:siGrid.Rows[$i].Tag = $s.Name
        }
    }
    $script:siFill = $fill
    $script:siFilter.add_TextChanged({ & $script:siFill })
    $pick = {
        if ($script:siGrid.SelectedRows.Count -gt 0) { $script:siResult = [pscustomobject]@{ Name = [string]$script:siGrid.SelectedRows[0].Tag }; $script:siDialog.DialogResult = [System.Windows.Forms.DialogResult]::OK }
    }
    $script:siPick = $pick
    $script:siOk.add_Click({ & $script:siPick })
    $script:siGrid.add_CellDoubleClick({ & $script:siPick })
    $script:siNone.add_Click({ $script:siResult = [pscustomobject]@{ Name = '' }; $script:siDialog.DialogResult = [System.Windows.Forms.DialogResult]::OK })
    $script:siCancel.add_Click({ $script:siDialog.DialogResult = [System.Windows.Forms.DialogResult]::Cancel })
    $script:siDialog = $dlg
    & $fill
    if ($dlg.ShowDialog($script:form) -eq [System.Windows.Forms.DialogResult]::OK) { return $script:siResult }
    $null
}

# --- Sélecteur de groupe d'hôtes existant ----------------------------------------------
function Show-GroupPicker {
    <# Liste les groupes de sécurité du domaine ; retourne le nom SAM du groupe choisi ou $null.
       Un même groupe peut être l'objet PrincipalsAllowedToRetrieveManagedPassword de plusieurs gMSA (colonne « Utilisé par »). #>
    param([Parameter(Mandatory)][object]$Dom, [int]$Tier = -1)
    $groups = @(Find-GroupCandidates -Dom $Dom)
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Sélection d'un groupe d'hôtes existant - $($Dom.Dns)"; $dlg.Size = New-Object System.Drawing.Size(900, 500); $dlg.StartPosition = 'CenterParent'
    $dlg.FormBorderStyle = 'FixedDialog'; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    [void](New-Lbl $dlg 'Filtrer (nom ou DN)' 10 14 120)
    $script:grpFilter = New-Txt $dlg 135 10 260 ''
    $script:grpOnlyTier = New-Chk $dlg $(if ($Tier -ge 0) { "Seulement le Tier $Tier" } else { 'Seulement le Tier choisi' }) 410 10 200 $false
    $script:grpOnlyTier.Enabled = ($Tier -ge 0)
    $script:grpGrid = New-Grid $dlg 10 40 870 340 @('Groupe', 'Portée', 'Tier', 'Membres', 'Utilisé par (gMSA)', 'Chemin complet (DN)') -Scroll
    $script:grpGrid.MultiSelect = $false
    $n = New-Lbl $dlg "Un groupe peut être partagé par plusieurs gMSA, mais alors TOUS ses hôtes pourront récupérer le mot de passe de TOUS ces gMSA : à réserver à des gMSA de même Tier et de même population de serveurs. Vert = Tier $Tier ; rouge = autre Tier (le plan refusera) ; blanc = Tier inconnu." 10 386 870 38
    $n.ForeColor = [System.Drawing.Color]::DimGray
    $script:grpOk = New-Btn $dlg 'Choisir ce groupe' 640 430 140 28
    $script:grpCancel = New-Btn $dlg 'Annuler' 790 430 90 28
    $script:grpAll = $groups; $script:grpTier = $Tier; $script:grpResult = $null
    $fill = {
        $script:grpGrid.Rows.Clear()
        $flt = $script:grpFilter.Text.Trim()
        foreach ($g in $script:grpAll) {
            if ($script:grpOnlyTier.Checked -and $g.Tier -ne $script:grpTier) { continue }
            if ($flt -and ($g.Dn -notlike "*$flt*")) { continue }
            $i = $script:grpGrid.Rows.Add($g.Name, $g.Scope, $(if ($g.Tier -lt 0) { '?' } else { "T$($g.Tier)" }), $g.Members, (@($g.UsedBy) -join ', '), $g.Dn)
            $script:grpGrid.Rows[$i].Tag = $g.Name
            $st = if ($script:grpTier -lt 0 -or $g.Tier -lt 0) { '' } elseif ($g.Tier -eq $script:grpTier) { 'OK' } else { 'KO' }
            Set-RowColor -Row $script:grpGrid.Rows[$i] -Status $st
        }
    }
    $script:grpFill = $fill
    $script:grpFilter.add_TextChanged({ & $script:grpFill })
    $script:grpOnlyTier.add_CheckedChanged({ & $script:grpFill })
    $pick = {
        if ($script:grpGrid.SelectedRows.Count -gt 0) { $script:grpResult = [string]$script:grpGrid.SelectedRows[0].Tag; $script:grpDialog.DialogResult = [System.Windows.Forms.DialogResult]::OK }
    }
    $script:grpPick = $pick
    $script:grpOk.add_Click({ & $script:grpPick })
    $script:grpGrid.add_CellDoubleClick({ & $script:grpPick })
    $script:grpCancel.add_Click({ $script:grpDialog.DialogResult = [System.Windows.Forms.DialogResult]::Cancel })
    $script:grpDialog = $dlg
    & $fill
    if ($dlg.ShowDialog($script:form) -eq [System.Windows.Forms.DialogResult]::OK) { return $script:grpResult }
    $null
}

# ----------------------------------------------------------------------------
# Logique d'interface par onglet
# ----------------------------------------------------------------------------
function Update-DomainControls {
    $names = Get-DomainNames
    $script:lvDom.Items.Clear()
    foreach ($d in $script:ForestCtx.Domains) {
        $it = New-Object System.Windows.Forms.ListViewItem($d.Dns)
        [void]$it.SubItems.Add($d.NetBIOS); [void]$it.SubItems.Add($(if ($d.IsRoot) { 'Racine' } else { 'Enfant/arbre' }))
        [void]$it.SubItems.Add($d.Mode); [void]$it.SubItems.Add($d.Server)
        $it.Checked = $true
        [void]$script:lvDom.Items.Add($it)
    }
    foreach ($cmb in @($script:cmbCDom)) { $cmb.Items.Clear(); foreach ($n in $names) { [void]$cmb.Items.Add($n) }; if ($names.Count) { $cmb.SelectedIndex = [Math]::Min(1, $names.Count - 1) } }
    $script:cmbInvDom.Items.Clear(); [void]$script:cmbInvDom.Items.Add('(Tous les domaines)'); foreach ($n in $names) { [void]$script:cmbInvDom.Items.Add($n) }
    $script:cmbInvDom.SelectedIndex = 0
    $script:lblForest.Text = "Forêt : $($script:ForestCtx.Name) - racine : $($script:ForestCtx.RootDomain) - $($script:ForestCtx.Domains.Count) domaine(s)"
}

function Get-CheckedDomains {
    $sel = @()
    foreach ($it in $script:lvDom.Items) { if ($it.Checked) { $sel += (Get-DomainByDns -Dns $it.Text) } }
    $sel
}

function Invoke-DetectForest {
    Invoke-Ui 'Détection de la forêt' {
        $null = Get-ForestContext -ForestName $script:txtForest.Text.Trim() -OnlyDomains $Domain
        Update-DomainControls
        Write-GmsaLog ("Forêt {0} détectée : {1}" -f $script:ForestCtx.Name, (($script:ForestCtx.Domains | ForEach-Object { $_.Dns }) -join ', ')) 'INFO'
    }
}

function Invoke-PrereqChecks {
    Invoke-Ui 'Contrôle des prérequis' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt." }
        $doms = @(Get-CheckedDomains)
        $res = @(Test-GmsaPrerequisites -Domains $doms)
        $script:gridPre.Rows.Clear()
        foreach ($r in $res) {
            $i = $script:gridPre.Rows.Add($r.Domain, $r.Check, $r.Status, $r.Detail, $r.Remedy)
            Set-RowColor -Row $script:gridPre.Rows[$i] -Status $r.Status
        }
        $ko = @($res | Where-Object Status -eq 'KO').Count; $w = @($res | Where-Object Status -eq 'WARN').Count
        Write-GmsaLog "Contrôles terminés : $ko KO, $w avertissement(s)." $(if ($ko) { 'WARN' } else { 'INFO' })
    }
}

function Invoke-KdsCreate {
    param([bool]$Lab)
    Invoke-Ui 'KDS Root Key' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt." }
        $dry = Get-DryRun
        $forest = $script:ForestCtx.Name
        # Clés déjà présentes ? (une seule suffit pour toute la forêt)
        $existing = 0
        try { $existing = @(Get-KdsRootKey -ErrorAction Stop).Count } catch { $existing = 0 }
        $nl = [Environment]::NewLine
        $head = if ($dry) { "MODE SIMULATION : rien ne sera créé, l'action sera seulement journalisée.$nl$nl" } else { "ATTENTION : cette action MODIFIE réellement la forêt.$nl$nl" }
        if ($Lab) {
            $msg = $head + "Créer une KDS Root Key de LABORATOIRE (effective IMMÉDIATEMENT) dans la forêt « $forest » ?$nl$nl" +
            "- Date d'effet antidatée de 10 h : on saute le délai de réplication. Les mots de passe des gMSA deviennent utilisables tout de suite, SANS garantie que tous les contrôleurs de domaine aient la clé.$nl" +
            "- La clé est UNIQUE pour toute la forêt (racine + production) et n'est pas supprimable par le rollback.$nl" +
            "- Risque en production : gMSA inutilisables sur les DC qui n'ont pas encore répliqué, comportement non supporté par Microsoft.$nl$nl" +
            "À réserver à un lab / une maquette."
        }
        else {
            $msg = $head + "Créer la KDS Root Key de la forêt « $forest » (effective dans 10 heures) ?$nl$nl" +
            "- La clé est UNIQUE pour toute la forêt (racine + production) : elle sert à calculer tous les mots de passe de gMSA.$nl" +
            "- Délai de 10 h imposé pour que la clé soit répliquée sur tous les DC : aucun gMSA ne sera utilisable avant.$nl" +
            "- Elle n'est pas supprimable par le rollback de l'outil (opération de forêt irréversible).$nl" +
            "- Droits requis : Enterprise Admins."
        }
        if ($existing -gt 0) { $msg += "$nl${nl}ATTENTION : $existing KDS Root Key déjà présente(s) dans la forêt : en créer une de plus n'est normalement PAS nécessaire." }
        $title = if ($Lab) { 'Confirmation - KDS Root Key (LAB)' } else { 'Confirmation - KDS Root Key (production)' }
        if (-not (Confirm-Action -Text $msg -Title $title)) { Write-GmsaLog 'Création de la KDS Root Key annulée par l''utilisateur.' 'INFO'; return }
        if ($Lab -and -not $dry) {
            $msg2 = "Dernière confirmation : vous créez une clé IMMÉDIATE (lab) dans la forêt « $forest ».$nl$nl Êtes-vous certain qu'il ne s'agit PAS d'un environnement de production ?"
            if (-not (Confirm-Action -Text $msg2 -Title 'Dernière confirmation - KDS Root Key (LAB)')) { Write-GmsaLog 'Création de la KDS Root Key (lab) annulée à la 2e confirmation.' 'INFO'; return }
        }
        [void](Start-Journal -Operation 'Kds')
        New-KdsRootKey -Lab:$Lab -WhatIf:$dry -Confirm:$false
    }
}

function Get-SelectedTier { [int]([string]$script:cmbTier.SelectedItem) }

function Update-CreationFields {
    if ($script:Updating -or -not $script:ForestCtx) { return }
    $script:Updating = $true
    try {
        $dom = Get-DomainByDns -Dns ([string]$script:cmbCDom.SelectedItem)
        if (-not $dom) { return }
        $tier = Get-SelectedTier
        $app = ConvertTo-AsciiToken $script:txtApp.Text
        $role = ConvertTo-AsciiToken $script:txtRole.Text
        $name = Expand-Pattern -Pattern (Get-EffectivePattern -Pattern $NamePattern -Prefix $script:txtPrefG.Text) -Tier $tier -App $app -Role $role -Dom $dom
        $script:txtName.Text = $name
        if ($script:PickedGroup) { $script:txtGroupName.Text = $script:PickedGroup }
        else { $script:txtGroupName.Text = Expand-Pattern -Pattern (Get-EffectivePattern -Pattern $GroupPattern -Prefix $script:txtPrefGr.Text) -Tier $tier -App $app -Role $role -Dom $dom }
        $script:txtPrefGr.Enabled = -not $script:PickedGroup
        $script:txtDnsHost.Text = "$name.$($dom.Dns)"
        if (-not $script:GOuEdited) { $script:txtGOu.Text = Expand-OuPattern -Pattern $GmsaOuPattern -Tier $tier -Dom $dom }
        if (-not $script:GrOuEdited) { $script:txtGrOu.Text = Expand-OuPattern -Pattern $GroupOuPattern -Tier $tier -Dom $dom }
        Set-NameLengthIndicator -Name $name
    }
    finally { $script:Updating = $false }
    Update-HostGrid
    Set-PlanStale
}

function Set-NameLengthIndicator {
    <# Indicateur de longueur du SAM (15 caractères max hors « $ ») : très visible en cas de dépassement. #>
    param([string]$Name)
    $len = $Name.Length
    if ($len -gt 15) {
        $script:lblLen.Text = " $len/15 : $($len - 15) EN TROP !"
        $script:lblLen.BackColor = [System.Drawing.Color]::Firebrick; $script:lblLen.ForeColor = [System.Drawing.Color]::White
        $script:lblLen.Font = New-Object System.Drawing.Font('Segoe UI', 9.5, [System.Drawing.FontStyle]::Bold)
        $script:txtName.BackColor = [System.Drawing.Color]::FromArgb(255, 205, 205)
    }
    else {
        $script:lblLen.Text = "$len/15 car."
        $script:lblLen.BackColor = [System.Drawing.Color]::Transparent
        $script:lblLen.ForeColor = $(if ($len -eq 15) { [System.Drawing.Color]::FromArgb(180, 90, 0) } else { [System.Drawing.Color]::DimGray })
        $script:lblLen.Font = New-Object System.Drawing.Font('Segoe UI', 9)
        $script:txtName.BackColor = [System.Drawing.Color]::White
    }
}

function Update-HostGrid {
    $script:gridHosts.Rows.Clear()
    $tier = Get-SelectedTier
    foreach ($h in $script:CreateHosts) {
        $ok = ($h.Tier -eq $tier)
        $src = if ($h.PSObject.Properties['TierSource']) { [string]$h.TierSource } else { 'OU' }
        $state = if ($h.Tier -lt 0) { 'AVERTISSEMENT - Tier inconnu' } elseif ($ok) { 'OK' } else { "KO - Tier $($h.Tier) refusé" }
        $i = $script:gridHosts.Rows.Add($h.Name, $h.Domain, $(if ($h.Tier -lt 0) { '?' } else { "T$($h.Tier)" }), $src, $state)
        Set-RowColor -Row $script:gridHosts.Rows[$i] -Status $(if ($h.Tier -lt 0) { 'WARN' } elseif ($ok) { 'OK' } else { 'KO' })
    }
    Set-PlanStale
}

function Get-CreationRequest {
    $enc = @()
    if ($script:chkA128.Checked) { $enc += 'AES128' }
    if ($script:chkA256.Checked) { $enc += 'AES256' }
    if ($script:chkRc4.Checked) { $enc += 'RC4' }
    New-GmsaRequest -Override @{
        DomainDns = [string]$script:cmbCDom.SelectedItem; Tier = (Get-SelectedTier)
        App = $script:txtApp.Text; Role = $script:txtRole.Text; Description = $script:txtDesc.Text.Trim(); ManagedBy = $script:txtOwner.Text.Trim()
        Spns = @($script:txtSpn.Lines | Where-Object { $_ -and $_.Trim() }); Hosts = @($script:CreateHosts); AcceptUnknownTier = [bool]$script:chkAcceptUnk.Checked
        Silo = $script:txtSilo.Text.Trim(); GmsaPrefix = $script:txtPrefG.Text; GroupPrefix = $script:txtPrefGr.Text; GroupName = [string]$script:PickedGroup; GmsaOu = $script:txtGOu.Text.Trim(); GroupOu = $script:txtGrOu.Text.Trim()
        GroupScope = [string]$script:cmbScope.SelectedItem; Interval = [int]$script:numInt.Value; Enc = $enc; CreateOu = [bool]$script:chkCreateOu.Checked
    }
}

function Set-PlanStale {
    <# Signale que les paramètres ont changé depuis le dernier calcul du plan. #>
    if ($script:Updating -or -not $script:lblPlanStale) { return }
    $script:lblPlanStale.Text = [string][char]0x26A0 + ' Paramètres modifiés : cliquer sur « Actualiser le plan »'
}

function Invoke-ValidatePlan {
    Invoke-Ui 'Validation du plan' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
        $plan = New-GmsaPlan -Request (Get-CreationRequest)
        $script:txtPlan.Text = Format-GmsaPlan -Plan $plan
        $script:LastPlan = $plan
        if ($script:lblPlanStale) { $script:lblPlanStale.Text = '' }
        Write-GmsaLog ("Plan validé : {0} erreur(s), {1} avertissement(s)." -f $plan.Errors.Count, $plan.Warnings.Count) $(if ($plan.Errors.Count) { 'WARN' } else { 'INFO' })
    }
}

function Invoke-CreateGmsa {
    Invoke-Ui 'Création du gMSA' {
        Invoke-ValidatePlan
        $plan = $script:LastPlan
        if (-not $plan -or -not $plan.Valid) { Show-Message -Text 'Le plan contient des erreurs : corriger avant de créer.' -Icon 'Warning'; return }
        $dry = Get-DryRun
        if (@($plan.UnknownTierHosts).Count -gt 0 -and -not $plan.AcceptUnknownTier) {
            $lst = (@($plan.UnknownTierHosts | ForEach-Object { '  - ' + $_.Name + ' (' + $_.Domain + ')' }) -join "`n")
            if (-not (Confirm-Action "Le Tier de $(@($plan.UnknownTierHosts).Count) hôte(s) autorisé(s) est INCONNU :`n$lst`n`nLa règle « pas d'affectation inter-Tiers » ne peut pas être vérifiée pour eux (acceptable en LAB, risqué en production).`nContinuer malgré cet avertissement ?" 'Hôtes de Tier inconnu')) { return }
        }
        if (-not $dry -and -not (Confirm-Action "Créer le gMSA $($plan.Sam) (Tier $($plan.Tier), domaine $($plan.Dom.Dns)) et son groupe d'hôtes ?")) { return }
        $r = Invoke-GmsaCreation -Plan $plan -WhatIf:$dry -Confirm:$false
        if ($dry) { Show-Message -Text 'Simulation terminée (voir le journal). Aucune modification effectuée.' }
        else { Show-Message -Text "gMSA créé.`n`nÉtat de rollback : $($r.StateFile)`n`nÉtape suivante : onglet 4 (installation sur le serveur et affectation au service)." }
    }
}

# --- Gestion ------------------------------------------------------------------
function Get-SelectedInventory {
    if ($script:gridInv.SelectedRows.Count -eq 0) { return $null }
    $script:Inv[[int]$script:gridInv.SelectedRows[0].Tag]
}

function Update-InventoryDetail {
    $i = Get-SelectedInventory
    $script:lstHosts.Items.Clear(); $script:CurHosts = @()
    if (-not $i) { $script:txtDetail.Text = ''; return }
    $script:CurHosts = @($i.Hosts)
    foreach ($h in $i.Hosts) { [void]$script:lstHosts.Items.Add(("{0}  ({1}, {2}, {3})" -f $h.Name, $h.Domain, $(if ($h.Tier -lt 0) { 'Tier ?' } else { "Tier $($h.Tier)" }), $h.Source)) }
    $t = @("gMSA : $($i.Sam) - domaine $($i.Domain) - Tier $(if ($i.Tier -lt 0) { '?' } else { $i.Tier })", "DN : $($i.Dn)", '')
    if ($i.Findings.Count -eq 0) { $t += 'Aucun constat : conforme.' } else { foreach ($f in $i.Findings) { $t += ('[{0}] {1} : {2}' -f $f.Severity, $f.Code, $f.Message) } }
    $script:txtDetail.Text = $t -join [Environment]::NewLine
}

function Invoke-LoadInventory {
    Invoke-Ui "Chargement de l'inventaire" {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
        $sel = [string]$script:cmbInvDom.SelectedItem
        $doms = if ($sel -and $sel -notlike '(Tous*') { @(Get-DomainByDns -Dns $sel) } else { @($script:ForestCtx.Domains) }
        $script:Inv = @(Get-GmsaInventory -Domains $doms)
        $script:gridInv.Rows.Clear()
        for ($k = 0; $k -lt $script:Inv.Count; $k++) {
            $i = $script:Inv[$k]
            $row = $script:gridInv.Rows.Add($i.Domain, $i.Sam, $(if ($i.Tier -lt 0) { '?' } else { "T$($i.Tier)" }), $(if ($i.Enabled) { 'Oui' } else { 'Non' }), $i.Encryption, $i.HostCount, $(if ($i.PasswordLastSet) { ([datetime]$i.PasswordLastSet).ToString('yyyy-MM-dd') } else { '' }), $i.Status)
            $script:gridInv.Rows[$row].Tag = $k
            Set-RowColor -Row $script:gridInv.Rows[$row] -Status $i.Status
        }
        $ko = @($script:Inv | Where-Object Status -eq 'KO').Count
        Write-GmsaLog ("Inventaire : {0} gMSA, {1} non conforme(s)." -f $script:Inv.Count, $ko) 'INFO'
        Update-InventoryDetail
    }
}

function Invoke-ExportInventory {
    Invoke-Ui 'Export CSV' {
        if (-not $script:Inv -or $script:Inv.Count -eq 0) { throw "Charger d'abord l'inventaire." }
        $p = Join-Path $LogFolder ('GmsaAudit_{0}.csv' -f (Get-Date -Format 'yyyyMMdd_HHmmss'))
        Export-GmsaReport -Inventory $script:Inv -Path $p
        Show-Message -Text "Rapport exporté :`n$p"
    }
}

function Invoke-AddHostUi {
    Invoke-Ui "Ajout d'hôtes" {
        $i = Get-SelectedInventory
        if (-not $i) { throw 'Sélectionner un gMSA.' }
        $hosts = @(Show-HostPicker -DefaultDomain $i.Domain)
        if ($hosts.Count -eq 0) { return }
        $dry = Get-DryRun
        $unk = @($hosts | Where-Object { $_.Tier -lt 0 })
        if ($unk.Count -gt 0 -and -not (Confirm-Action "Le Tier de $($unk.Count) hôte(s) est INCONNU ($(($unk | ForEach-Object { $_.Name }) -join ', ')).`nLe contrôle inter-Tiers est impossible pour eux (acceptable en LAB).`nAjouter malgré cet avertissement ?" 'Hôtes de Tier inconnu')) { return }
        Add-GmsaHost -GmsaDn $i.Dn -Hosts $hosts -WhatIf:$dry -Confirm:$false
        if (-not $dry) { Invoke-LoadInventory; Show-Message -Text 'Hôtes ajoutés. Redémarrer ces hôtes (ou klist purge -li 0x3e7) avant Install-ADServiceAccount.' }
    }
}

function Invoke-RemoveHostUi {
    Invoke-Ui "Retrait d'hôtes" {
        $i = Get-SelectedInventory
        if (-not $i) { throw 'Sélectionner un gMSA.' }
        $hosts = @()
        foreach ($idx in $script:lstHosts.SelectedIndices) { $hosts += $script:CurHosts[[int]$idx] }
        if ($hosts.Count -eq 0) { throw 'Sélectionner au moins un hôte dans la liste.' }
        $dry = Get-DryRun
        if (-not $dry -and -not (Confirm-Action "Retirer $($hosts.Count) hôte(s) du gMSA $($i.Sam) ?")) { return }
        Remove-GmsaHost -GmsaDn $i.Dn -Hosts $hosts -WhatIf:$dry -Confirm:$false
        if (-not $dry) { Invoke-LoadInventory }
    }
}

function Invoke-SetStateUi {
    param([bool]$Enable)
    Invoke-Ui 'Changement d''état' {
        $i = Get-SelectedInventory
        if (-not $i) { throw 'Sélectionner un gMSA.' }
        $dry = Get-DryRun
        if (-not $dry -and -not (Confirm-Action "$(if ($Enable) { 'Activer' } else { 'Désactiver' }) le gMSA $($i.Sam) ?")) { return }
        Set-GmsaState -GmsaDn $i.Dn -Enabled $Enable -WhatIf:$dry -Confirm:$false
        if (-not $dry) { Invoke-LoadInventory }
    }
}

function Invoke-RemoveGmsaUi {
    Invoke-Ui 'Suppression du gMSA' {
        $i = Get-SelectedInventory
        if (-not $i) { throw 'Sélectionner un gMSA.' }
        $dry = Get-DryRun
        if (-not $dry -and -not (Confirm-Action "SUPPRIMER le gMSA $($i.Sam) ?`nLes services qui l'utilisent s'arrêteront. Le groupe d'hôtes est conservé.")) { return }
        Remove-Gmsa -GmsaDn $i.Dn -WhatIf:$dry -Confirm:$false
        if (-not $dry) { Invoke-LoadInventory }
    }
}

function Invoke-RollbackUi {
    Invoke-Ui 'Rollback' {
        $dlg = New-Object System.Windows.Forms.OpenFileDialog
        $dlg.Title = "Choisir le fichier d'état à annuler"; $dlg.Filter = 'États gMSA (GmsaState_*.json)|GmsaState_*.json|JSON|*.json'
        $dlg.InitialDirectory = $LogFolder
        $latest = Get-LatestStateFile
        if ($latest) { $dlg.FileName = $latest }
        if ($dlg.ShowDialog($script:form) -ne [System.Windows.Forms.DialogResult]::OK) { return }
        $dry = Get-DryRun
        if (-not $dry -and -not (Confirm-Action "Annuler l'opération décrite par :`n$($dlg.FileName) ?")) { return }
        Invoke-GmsaRollback -Path $dlg.FileName -WhatIf:$dry -Confirm:$false
    }
}

# --- Association service -------------------------------------------------------
function Get-AssocType {
    switch ($script:cmbAType.SelectedIndex) { 1 { 'Task' } 2 { 'IIS' } 3 { 'SQL' } default { 'Service' } }
}

function Get-AssocContext {
    $defDom = ''
    $i = Get-SelectedInventory
    if ($i) { $defDom = $i.Domain }
    Resolve-GmsaInput -Text $script:txtAGmsa.Text -DefaultDomain $defDom
}

function Invoke-GenerateCommands {
    Invoke-Ui 'Génération des commandes' {
        $g = Get-AssocContext
        $script:txtACmd.Text = Get-ServiceAssociationCommands -Gmsa $g.Full -GmsaSam $g.Sam -DcServer $g.Server -Type (Get-AssocType) -ServiceName $script:txtASvc.Text.Trim() -Computer $script:txtAComp.Text.Trim()
    }
}

function Invoke-AssocTest {
    Invoke-Ui 'Test sur le serveur' {
        $g = Get-AssocContext
        $r = Test-GmsaOnHost -Computer $script:txtAComp.Text.Trim() -GmsaSam $g.Sam -GmsaFull $g.Full -DcServer $g.Server -Service $script:txtASvc.Text.Trim()
        if ($r.Ok) { Show-Message -Text "Test-ADServiceAccount = True sur $($r.Computer)." } else { Show-Message -Text $r.Error -Title 'Test en échec' -Icon 'Warning' }
    }
}

function Invoke-AssocApply {
    Invoke-Ui 'Association au service' {
        if ((Get-AssocType) -ne 'Service') { throw "L'association automatique ne concerne que les services Windows ; utiliser « Générer les commandes » pour les autres usages." }
        $g = Get-AssocContext
        $svc = $script:txtASvc.Text.Trim()
        if (-not $svc) { throw 'Renseigner le nom du service.' }
        $dry = Get-DryRun
        if (-not $dry -and -not (Confirm-Action "Affecter $($g.Full) au service '$svc' sur $(if ($script:txtAComp.Text.Trim()) { $script:txtAComp.Text.Trim() } else { 'ce poste' }) ?`nLe service sera redémarré : $($script:chkRestart.Checked).")) { return }
        $r = Set-ServiceGmsa -Computer $script:txtAComp.Text.Trim() -GmsaSam $g.Sam -GmsaFull $g.Full -DcServer $g.Server -Service $svc -Restart ([bool]$script:chkRestart.Checked) -WhatIf:$dry -Confirm:$false
        if (-not $dry -and $r) { if ($r.Ok) { Show-Message -Text "Association réussie.`nCompte précédent : $($r.PreviousAccount)" } else { Show-Message -Text $r.Error -Title 'Échec' -Icon 'Warning' } }
    }
}

# --- Sélecteurs OU / silo -----------------------------------------------------------
function Invoke-PickOu {
    param([ValidateSet('Gmsa', 'Group')][string]$Kind)
    Invoke-Ui 'Sélection d''une OU' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
        $dom = Get-DomainByDns -Dns ([string]$script:cmbCDom.SelectedItem)
        if (-not $dom) { throw 'Choisir d''abord le domaine du gMSA.' }
        $title = if ($Kind -eq 'Gmsa') { 'OU des gMSA' } else { 'OU des groupes d''hôtes' }
        $dn = Show-OuPicker -Dom $dom -Tier (Get-SelectedTier) -Title $title
        if ($dn) {
            if ($Kind -eq 'Gmsa') { $script:txtGOu.Text = $dn } else { $script:txtGrOu.Text = $dn }   # le TextChanged marque la saisie comme « manuelle »
            Write-GmsaLog "$title sélectionnée : $dn" 'INFO'
        }
    }
}

function Clear-PickedGroup {
    $script:PickedGroup = ''
    if ($script:txtPrefGr) { $script:txtPrefGr.Enabled = $true }
}

function Invoke-PickGroup {
    Invoke-Ui 'Sélection d''un groupe d''hôtes' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
        $dom = Get-DomainByDns -Dns ([string]$script:cmbCDom.SelectedItem)
        if (-not $dom) { throw 'Choisir d''abord le domaine du gMSA.' }
        $r = Show-GroupPicker -Dom $dom -Tier (Get-SelectedTier)
        if ($r) {
            $script:PickedGroup = $r
            Update-CreationFields
            Write-GmsaLog "Groupe d'hôtes existant sélectionné : $r" 'INFO'
        }
    }
}

function Invoke-PickSilo {
    Invoke-Ui 'Sélection d''un silo' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
        $dom = Get-DomainByDns -Dns ([string]$script:cmbCDom.SelectedItem)
        if (-not $dom) { throw 'Choisir d''abord le domaine du gMSA.' }
        $r = Show-SiloPicker -Dom $dom
        if ($r) { $script:txtSilo.Text = $r.Name; Write-GmsaLog $(if ($r.Name) { "Silo sélectionné : $($r.Name)" } else { 'Aucun silo.' }) 'INFO' }
    }
}

function Invoke-PickOwner {
    Invoke-Ui 'Sélection du responsable' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
        $dom = Get-DomainByDns -Dns ([string]$script:cmbCDom.SelectedItem)
        if (-not $dom) { throw 'Choisir d''abord le domaine du gMSA.' }
        $r = Show-OwnerPicker -Dom $dom -Current $script:txtOwner.Text.Trim()
        if ($r) { $script:txtOwner.Text = $r; Write-GmsaLog "Responsable sélectionné : $r" 'INFO' }
    }
}

# --- Onglet 4 : sélecteurs gMSA / serveur (la saisie manuelle reste possible) ------------
function Invoke-PickGmsa {
    Invoke-Ui 'Sélection du gMSA' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
        $cur = $null; try { $cur = (Resolve-GmsaInput -Text $script:txtAGmsa.Text).Domain } catch { $null = $_ }
        $g = Show-GmsaPicker -DefaultDomain $(if ($cur) { $cur.Dns } else { '' })
        if ($g) { $script:txtAGmsa.Text = $g }
    }
}

function Invoke-PickServer {
    Invoke-Ui 'Sélection du serveur cible' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
        $h = @(Show-HostPicker -Single) | Select-Object -First 1
        if ($h) { $script:txtAComp.Text = $(if ($h.Domain) { '{0}.{1}' -f $h.Name, $h.Domain } else { $h.Name }) }
    }
}

# ----------------------------------------------------------------------------
# Construction de la fenêtre
# ----------------------------------------------------------------------------
function Build-Form {
    $script:PickedGroup = ''; $script:Updating = $false; $script:GOuEdited = $false; $script:GrOuEdited = $false
    $script:CreateHosts = New-Object System.Collections.ArrayList
    $script:Inv = @(); $script:CurHosts = @(); $script:LastPlan = $null
    $anchorAll = [System.Windows.Forms.AnchorStyles]'Top,Bottom,Left,Right'
    $anchorTop = [System.Windows.Forms.AnchorStyles]'Top,Left,Right'

    $f = New-Object System.Windows.Forms.Form
    $f.Text = "Gestion des gMSA - Tier Model (forêt multi-domaines) v$($script:ScriptVersion)"
    # Taille de conception 1200x900 ; elle est réduite à la zone de travail de l'écran à l'affichage (voir l'événement Shown),
    # pour qu'une fenêtre trop haute (portable 1366x768) ne masque pas les barres de défilement.
    $f.Size = New-Object System.Drawing.Size(1200, 900); $f.StartPosition = 'CenterScreen'; $f.MinimumSize = New-Object System.Drawing.Size(900, 600)
    $f.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $script:form = $f

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $f.Controls.Add($tabs)
    $script:tabs = $tabs
    $pages = @{}
    foreach ($n in 'Accueil', '1. Prérequis', '2. Création', '3. Gestion', '4. Association service', 'Aide') {
        $p = New-Object System.Windows.Forms.TabPage; $p.Text = $n; $p.UseVisualStyleBackColor = $true
        if ($n -match '^\d\.') { $p.AutoScroll = $true; $p.AutoScrollMinSize = New-Object System.Drawing.Size(1170, 590) }   # petit écran : défilement de l'onglet
        $tabs.TabPages.Add($p); $pages[$n] = $p
    }

    # ---- Bas : simulation + journal
    $bottom = New-Object System.Windows.Forms.Panel
    $bottom.Dock = 'Bottom'; $bottom.Height = 150
    $f.Controls.Add($bottom)
    $script:chkDry = New-Chk $bottom 'Mode simulation (-WhatIf) : aucune modification n''est faite' 10 6 420 $true
    $script:chkDry.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $btnLogs = New-Btn $bottom 'Ouvrir le dossier des journaux' 440 3 220 26
    $btnLogs.add_Click({ if (Test-Path -LiteralPath $LogFolder) { Start-Process -FilePath explorer.exe -ArgumentList $LogFolder } })
    $script:txtLog = New-Txt $bottom 10 34 1160 '' 106 -Multi -ReadOnly
    $script:txtLog.Font = New-Object System.Drawing.Font('Consolas', 9)
    $script:txtLog.Anchor = $anchorAll
    $script:GuiLog = $script:txtLog

    # ================= Accueil =================
    $pg0 = $pages['Accueil']
    # Le texte du process occupe tout l'espace restant (Dock = Fill) : sa barre de défilement est toujours visible.
    $script:homeViewer = New-HelpViewer -Parent $pg0 -Text $script:ProcessText -NoToc
    $script:rtbProcess = $script:homeViewer.Rtb
    $pg = New-Object System.Windows.Forms.Panel
    $pg.Dock = 'Top'; $pg.Height = 176
    $pg0.Controls.Add($pg)
    $banner = New-Object System.Windows.Forms.Panel
    $banner.Location = New-Object System.Drawing.Point(0, 0); $banner.Size = New-Object System.Drawing.Size(1180, 64)
    $banner.BackColor = [System.Drawing.Color]::FromArgb(31, 58, 95); $banner.Anchor = $anchorTop
    $pg.Controls.Add($banner)
    $t1 = New-Lbl $banner 'Gestion des gMSA en Tier Model' 14 6 700 30
    $t1.Font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold); $t1.ForeColor = [System.Drawing.Color]::White
    $t2 = New-Lbl $banner 'Prérequis  >  Création  >  Gestion  >  Association à un service  -  forêt multi-domaines (racine + production)' 16 38 900 20
    $t2.ForeColor = [System.Drawing.Color]::FromArgb(200, 220, 240)
    $t3 = New-Lbl $banner "v$($script:ScriptVersion) - $($script:ScriptDate)`r`nAuteur : $($script:ScriptAuthor) - Co-auteur : $($script:ScriptCoAuthor)" 880 8 290 40
    $t3.ForeColor = [System.Drawing.Color]::White; $t3.TextAlign = 'TopRight'; $t3.Anchor = [System.Windows.Forms.AnchorStyles]'Top,Right'
    $cards = @(
        @('1. Prérequis', 'Forêt, KDS Root Key, niveaux fonctionnels, OU de Tier, droits.', 1),
        @('2. Création', 'Nom, OU, groupe d''hôtes, AES, SPN, rotation, hôtes du même Tier.', 2),
        @('3. Gestion', 'Audit Tier/ANSSI, hôtes, activation, suppression, rollback.', 3),
        @('4. Association service', 'Install-ADServiceAccount, test, service / tâche / IIS / SQL.', 4)
    )
    $x = 10
    foreach ($c in $cards) {
        $card = New-GroupBox $pg $c[0] $x 74 280 92
        [void](New-Lbl $card $c[1] 8 20 262 36)
        $btn = New-Btn $card 'Ouvrir  >' 8 58 110 26
        $btn.Tag = [int]$c[2]
        $btn.add_Click({ param($s) $script:tabs.SelectedIndex = [int]$s.Tag })
        $x += 290
    }
    $script:rtbProcess.BringToFront()

    # ================= 1. Prérequis =================
    $pg = $pages['1. Prérequis']
    $g1 = New-GroupBox $pg 'Forêt et domaines' 10 8 1160 190
    $g1.Anchor = $anchorTop
    [void](New-Lbl $g1 'Forêt (vide = session)' 10 24 140)
    $script:txtForest = New-Txt $g1 155 21 260 $Forest
    $btnDetect = New-Btn $g1 'Détecter la forêt' 425 18 150 28
    $btnCred = New-Btn $g1 'Identifiants…' 585 18 130 28
    $script:lblCred = New-Lbl $g1 'Identifiants : session courante' 725 24 420
    $script:lblForest = New-Lbl $g1 'Forêt non détectée.' 10 52 1130
    $script:lblForest.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $lv = New-Object System.Windows.Forms.ListView
    $lv.Location = New-Object System.Drawing.Point(10, 76); $lv.Size = New-Object System.Drawing.Size(1140, 106)
    $lv.View = 'Details'; $lv.CheckBoxes = $true; $lv.FullRowSelect = $true; $lv.GridLines = $true; $lv.Anchor = $anchorTop
    foreach ($c in @(@('Domaine', 280), @('NetBIOS', 110), @('Rôle', 110), @('Niveau fonctionnel', 170), @('Contrôleur utilisé (PDC)', 330))) { [void]$lv.Columns.Add($c[0], $c[1]) }
    $g1.Controls.Add($lv); $script:lvDom = $lv
    $btnChk = New-Btn $pg 'Lancer les contrôles' 10 206 180 30
    $btnKds = New-Btn $pg 'Créer la KDS Root Key (production)' 200 206 240 30
    $btnKdsLab = New-Btn $pg 'KDS Root Key (LAB, immédiate)' 450 206 220 30
    $script:gridPre = New-Grid $pg 10 244 1160 340 @('Domaine', 'Contrôle', 'État', 'Détail', 'Action corrective') -Scroll
    $script:gridPre.Anchor = $anchorAll
    $btnDetect.add_Click({ Invoke-DetectForest })
    $btnCred.add_Click({
            Invoke-Ui 'Identifiants' {
                $c = Get-Credential -Message 'Compte utilisé pour tous les appels Active Directory de cette session (laisser Annuler pour revenir à la session courante)'
                $script:Credential = $c
                $script:lblCred.Text = $(if ($c) { "Identifiants : $($c.UserName)" } else { 'Identifiants : session courante' })
                Write-GmsaLog $script:lblCred.Text 'INFO'
            }
        })
    $btnChk.add_Click({ Invoke-PrereqChecks })
    $btnKds.add_Click({ Invoke-KdsCreate -Lab $false })
    $btnKdsLab.add_Click({ Invoke-KdsCreate -Lab $true })

    # ================= 2. Création =================
    $pg = $pages['2. Création']
    $gc = New-GroupBox $pg 'Identité du gMSA' 10 6 560 335
    [void](New-Lbl $gc 'Domaine du gMSA' 10 24 120)
    $script:cmbCDom = New-Cmb $gc 140 21 270 @()
    [void](New-Lbl $gc 'Tier' 420 24 30)
    $script:cmbTier = New-Cmb $gc 455 21 90 @('0', '1', '2'); $script:cmbTier.SelectedIndex = 1
    [void](New-Lbl $gc 'Application' 10 54 120)
    $script:txtApp = New-Txt $gc 140 51 200 ''
    [void](New-Lbl $gc 'Rôle (option)' 350 54 90)
    $script:txtRole = New-Txt $gc 445 51 100 ''
    [void](New-Lbl $gc 'Nom du gMSA' 10 84 120)
    $script:txtName = New-Txt $gc 140 81 200 '' 22 -ReadOnly
    $script:lblLen = New-Lbl $gc '' 350 82 195 24
    $script:lblLen.TextAlign = 'MiddleLeft'
    [void](New-Lbl $gc 'Préfixe gMSA' 10 114 120)
    $script:txtPrefG = New-Txt $gc 140 111 130 (Get-DefaultPrefix $NamePattern)
    [void](New-Lbl $gc 'Préfixe groupe' 285 114 100)
    $script:txtPrefGr = New-Txt $gc 385 111 160 (Get-DefaultPrefix $GroupPattern)
    [void](New-Lbl $gc 'Nom DNS' 10 144 120)
    $script:txtDnsHost = New-Txt $gc 140 141 405 '' 22 -ReadOnly
    [void](New-Lbl $gc "Groupe d'hôtes" 10 174 120)
    $script:txtGroupName = New-Txt $gc 140 171 285 '' 22 -ReadOnly
    $btnPickGroup = New-Btn $gc 'Sélectionner…' 430 170 85 24
    $btnAutoGroup = New-Btn $gc ([string][char]0x21BA) 520 170 25 24
    [void](New-Lbl $gc 'Description' 10 204 120)
    $script:txtDesc = New-Txt $gc 140 201 405 ''
    [void](New-Lbl $gc 'Responsable (SAM)' 10 234 125)
    $script:txtOwner = New-Txt $gc 140 231 285 ''
    $btnPickOwner = New-Btn $gc 'Sélectionner…' 430 230 85 24
    $btnHelpOwner = New-Btn $gc '?' 520 230 25 24
    [void](New-Lbl $gc 'SPN (1 par ligne)' 10 264 125)
    $script:txtSpn = New-Txt $gc 140 261 375 '' 62 -Multi
    $btnHelpSpn = New-Btn $gc '?' 520 260 25 24
    $ga = New-GroupBox $pg 'Emplacement et paramètres' 10 346 560 270
    [void](New-Lbl $ga 'OU des gMSA' 10 24 110)
    $script:txtGOu = New-Txt $ga 125 21 310 ''
    $btnPickGOu = New-Btn $ga 'Sélectionner…' 440 19 105 26
    [void](New-Lbl $ga 'OU des groupes' 10 54 110)
    $script:txtGrOu = New-Txt $ga 125 51 310 ''
    $btnPickGrOu = New-Btn $ga 'Sélectionner…' 440 49 105 26
    $script:chkCreateOu = New-Chk $ga 'Créer les OU manquantes' 125 80 250
    [void](New-Lbl $ga 'Portée du groupe' 10 112 110)
    $script:cmbScope = New-Cmb $ga 125 109 130 @('DomainLocal', 'Universal', 'Global'); $script:cmbScope.SelectedItem = $GroupScope
    [void](New-Lbl $ga 'Rotation (jours)' 270 112 100)
    $script:numInt = New-Object System.Windows.Forms.NumericUpDown
    $script:numInt.Location = New-Object System.Drawing.Point(375, 109); $script:numInt.Size = New-Object System.Drawing.Size(70, 22)
    $script:numInt.Minimum = 1; $script:numInt.Maximum = 365; $script:numInt.Value = $PasswordIntervalDays
    $ga.Controls.Add($script:numInt)
    [void](New-Lbl $ga 'Chiffrement' 10 144 110)
    $script:chkA128 = New-Chk $ga 'AES128' 125 142 80 ($EncryptionTypes -contains 'AES128')
    $script:chkA256 = New-Chk $ga 'AES256' 210 142 80 ($EncryptionTypes -contains 'AES256')
    $script:chkRc4 = New-Chk $ga 'RC4 (déconseillé)' 295 142 160 ($EncryptionTypes -contains 'RC4')
    [void](New-Lbl $ga 'Silo (option)' 10 176 110)
    $script:txtSilo = New-Txt $ga 125 173 310 ''
    $btnPickSilo = New-Btn $ga 'Sélectionner…' 440 171 105 26
    $nt = New-Lbl $ga "Le Tier est déduit de l'OU. Les OU proposées sont calculées à partir des modèles du script : « Sélectionner… » liste les OU existantes du domaine ; une OU peut aussi être saisie à la main et créée (case ci-dessus). Détails : onglet Aide." 10 204 535 56
    $nt.ForeColor = [System.Drawing.Color]::DimGray

    $gh = New-GroupBox $pg "Hôtes autorisés (tous domaines de la forêt, même Tier)" 580 6 590 225
    $gh.Anchor = $anchorTop
    $script:gridHosts = New-Grid $gh 10 20 570 124 @('Hôte', 'Domaine', 'Tier', 'Origine du Tier', 'Contrôle') -MultiSelect -Scroll
    $script:gridHosts.Anchor = $anchorTop
    $script:chkAcceptUnk = New-Chk $gh "Accepter les hôtes de Tier inconnu (avertissement non bloquant, ex. LAB)" 10 148 570 $false
    $btnAddH = New-Btn $gh 'Ajouter des hôtes…' 10 184 150 28
    $btnRemH = New-Btn $gh 'Retirer' 165 184 80 28
    [void](New-Lbl $gh 'Définir le Tier :' 255 189 100)
    $script:cmbHostTier = New-Cmb $gh 355 186 50 @('0', '1', '2'); $script:cmbHostTier.SelectedIndex = 1
    $btnSetTier = New-Btn $gh 'Appliquer à la sélection' 410 184 170 28
    $gp = New-GroupBox $pg 'Plan de création' 580 236 590 348
    $gp.Anchor = $anchorAll
    $script:txtPlan = New-Txt $gp 10 22 570 '' 260 -Multi -ReadOnly
    $script:txtPlan.Font = New-Object System.Drawing.Font('Consolas', 9); $script:txtPlan.Anchor = $anchorAll
    $script:txtPlan.Text = "Le plan de création n'est pas encore calculé.`r`n`r`nIl s'affiche quand vous cliquez sur « Actualiser le plan » (ou sur « Créer le gMSA », qui le recalcule toujours avant d'agir).`r`nIl liste les contrôles effectués (Tier, longueur du nom, OU, hôtes, SPN, doublons...) et les actions prévues, sans rien modifier.`r`nCliquez de nouveau sur « Actualiser le plan » après chaque changement de paramètre : un avertissement orange vous le rappelle."
    $btnVal = New-Btn $gp 'Actualiser le plan' 10 300 170 32
    $script:lblPlanStale = New-Lbl $gp '' 400 300 180 32
    $script:lblPlanStale.ForeColor = [System.Drawing.Color]::FromArgb(180, 90, 0)
    $script:lblPlanStale.Font = New-Object System.Drawing.Font('Segoe UI', 8.5, [System.Drawing.FontStyle]::Bold)
    $script:lblPlanStale.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom,Left'
    $btnVal.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom,Left'
    $btnCreate = New-Btn $gp 'Créer le gMSA' 190 300 200 32
    $btnCreate.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom,Left'
    $btnCreate.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

    $script:cmbCDom.add_SelectedIndexChanged({ $script:GOuEdited = $false; $script:GrOuEdited = $false; Clear-PickedGroup; Update-CreationFields })
    $script:txtPrefG.add_TextChanged({ Update-CreationFields })
    $script:txtPrefGr.add_TextChanged({ Update-CreationFields })
    $btnPickGroup.add_Click({ Invoke-PickGroup })
    $btnAutoGroup.add_Click({ Clear-PickedGroup; Update-CreationFields })
    $script:cmbTier.add_SelectedIndexChanged({ $script:GOuEdited = $false; $script:GrOuEdited = $false; Clear-PickedGroup; Update-CreationFields })
    $script:txtApp.add_TextChanged({ Update-CreationFields })
    $script:txtRole.add_TextChanged({ Update-CreationFields })
    $script:txtGOu.add_TextChanged({ if (-not $script:Updating) { $script:GOuEdited = $true } })
    $script:txtGrOu.add_TextChanged({ if (-not $script:Updating) { $script:GrOuEdited = $true } })
    $btnAddH.add_Click({
            Invoke-Ui "Ajout d'hôtes" {
                if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
                foreach ($h in @(Show-HostPicker -DefaultDomain ([string]$script:cmbCDom.SelectedItem))) {
                    if (-not ($script:CreateHosts | Where-Object { $_.Dn -eq $h.Dn })) { [void]$script:CreateHosts.Add($h) }
                }
                Update-HostGrid
            }
        })
    $btnSetTier.add_Click({
            Invoke-Ui 'Définition du Tier des hôtes' {
                $idx = @(); foreach ($r in $script:gridHosts.SelectedRows) { $idx += $r.Index }
                if ($idx.Count -eq 0) { throw 'Sélectionner au moins un hôte dans la liste.' }
                $t = [int]$script:cmbHostTier.SelectedItem
                foreach ($i in $idx) { $script:CreateHosts[$i] = Set-HostTier -HostObject $script:CreateHosts[$i] -Tier $t }
                Write-GmsaLog "Tier $t défini manuellement pour $($idx.Count) hôte(s)." 'INFO'
                Update-HostGrid
            }
        })
    $script:chkAcceptUnk.add_CheckedChanged({ Set-PlanStale })
    $btnRemH.add_Click({
            $dns = @(); foreach ($r in $script:gridHosts.SelectedRows) { $dns += $r.Index }
            foreach ($i in ($dns | Sort-Object -Descending)) { $script:CreateHosts.RemoveAt([int]$i) }
            Update-HostGrid
        })
    $btnPickGOu.add_Click({ Invoke-PickOu -Kind Gmsa })
    $btnPickGrOu.add_Click({ Invoke-PickOu -Kind Group })
    $btnPickSilo.add_Click({ Invoke-PickSilo })
    $btnPickOwner.add_Click({ Invoke-PickOwner })
    $btnHelpOwner.add_Click({ Show-HelpTopic -Topic 'Responsable' })
    $btnHelpSpn.add_Click({ Show-HelpTopic -Topic 'SPN' })
    $tt = New-Object System.Windows.Forms.ToolTip
    $tt.SetToolTip($script:txtPrefG, 'Préfixe du nom du gMSA (modifiable). Jetons : {N} = Tier. Le reste du nom (application, rôle) est ajouté automatiquement.')
    $tt.SetToolTip($script:txtPrefGr, 'Préfixe du nom du groupe d''hôtes (modifiable). Jetons : {N} = Tier, {Dom}.')
    $tt.SetToolTip($btnPickGroup, 'Choisir un groupe d''hôtes EXISTANT (un même groupe peut être utilisé par plusieurs gMSA).')
    $tt.SetToolTip($btnAutoGroup, 'Revenir au nom de groupe calculé (création d''un nouveau groupe).')
    $tt.SetToolTip($script:txtName, 'Nom SAM du gMSA (15 caractères maximum hors « $ »). Calculé à partir du modèle de nommage.')
    $tt.SetToolTip($script:txtOwner, 'Compte (SAM) ou groupe responsable du gMSA : renseigne l''attribut ManagedBy. Voir Aide > Responsable.')
    $tt.SetToolTip($script:txtSpn, 'Un SPN par ligne, uniquement si l''application utilise Kerberos (ex. HTTP/app.contoso.local). Voir Aide > SPN.')
    $tt.SetToolTip($script:txtSilo, 'Silo d''authentification (optionnel). Voir Aide > Silo.')
    $btnVal.add_Click({ Invoke-ValidatePlan })
    foreach ($ctl in @($script:txtGOu, $script:txtGrOu, $script:txtOwner, $script:txtSpn, $script:txtSilo)) { $ctl.add_TextChanged({ Set-PlanStale }) }
    $script:cmbScope.add_SelectedIndexChanged({ Set-PlanStale })
    $script:chkCreateOu.add_CheckedChanged({ Set-PlanStale })
    $btnCreate.add_Click({ Invoke-CreateGmsa })

    # ================= 3. Gestion =================
    $pg = $pages['3. Gestion']
    [void](New-Lbl $pg 'Domaine' 10 14 60)
    $script:cmbInvDom = New-Cmb $pg 75 10 260 @()
    $btnLoad = New-Btn $pg 'Charger / Auditer' 345 7 160 28
    $btnExp = New-Btn $pg 'Exporter CSV' 515 7 130 28
    $btnRoll = New-Btn $pg 'Annuler une opération (Rollback)…' 655 7 240 28
    $script:gridInv = New-Grid $pg 10 44 1160 250 @('Domaine', 'gMSA', 'Tier', 'Activé', 'Chiffrement', 'Hôtes', 'Mot de passe changé le', 'État') -Scroll
    $script:gridInv.Anchor = $anchorTop
    $script:gridInv.MultiSelect = $false
    $gd = New-GroupBox $pg 'Constats du gMSA sélectionné' 10 300 570 285
    $gd.Anchor = [System.Windows.Forms.AnchorStyles]'Top,Bottom,Left'
    $script:txtDetail = New-Txt $gd 10 20 550 '' 255 -Multi -ReadOnly
    $script:txtDetail.Font = New-Object System.Drawing.Font('Consolas', 9); $script:txtDetail.Anchor = $anchorAll
    $gx = New-GroupBox $pg 'Hôtes autorisés et actions' 590 300 580 285
    $gx.Anchor = $anchorAll
    $script:lstHosts = New-Object System.Windows.Forms.ListBox
    $script:lstHosts.Location = New-Object System.Drawing.Point(10, 20); $script:lstHosts.Size = New-Object System.Drawing.Size(560, 150)
    $script:lstHosts.SelectionMode = 'MultiExtended'; $script:lstHosts.Anchor = $anchorAll
    $gx.Controls.Add($script:lstHosts)
    $btnAH = New-Btn $gx 'Ajouter des hôtes…' 10 180 170 28
    $btnRH = New-Btn $gx 'Retirer la sélection' 190 180 170 28
    $btnEn = New-Btn $gx 'Activer le gMSA' 10 214 170 28
    $btnDis = New-Btn $gx 'Désactiver le gMSA' 190 214 170 28
    $btnDel = New-Btn $gx 'Supprimer le gMSA' 370 214 170 28
    $btnToSvc = New-Btn $gx 'Associer à un service  >' 370 180 170 28
    foreach ($b in @($btnAH, $btnRH, $btnEn, $btnDis, $btnDel, $btnToSvc)) { $b.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom,Left' }
    $btnLoad.add_Click({ Invoke-LoadInventory })
    $btnExp.add_Click({ Invoke-ExportInventory })
    $btnRoll.add_Click({ Invoke-RollbackUi })
    $script:gridInv.add_SelectionChanged({ Update-InventoryDetail })
    $btnAH.add_Click({ Invoke-AddHostUi })
    $btnRH.add_Click({ Invoke-RemoveHostUi })
    $btnEn.add_Click({ Invoke-SetStateUi -Enable $true })
    $btnDis.add_Click({ Invoke-SetStateUi -Enable $false })
    $btnDel.add_Click({ Invoke-RemoveGmsaUi })
    $btnToSvc.add_Click({
            $i = Get-SelectedInventory
            if ($i) { $d = Get-DomainByDns -Dns $i.Domain; $script:txtAGmsa.Text = ('{0}\{1}' -f $d.NetBIOS, $i.Sam); $script:tabs.SelectedIndex = 4 }
            else { Show-Message -Text 'Sélectionner un gMSA.' }
        })

    # ================= 4. Association service =================
    $pg = $pages['4. Association service']
    $gs = New-GroupBox $pg 'Cible' 10 6 1160 150
    $gs.Anchor = $anchorTop
    [void](New-Lbl $gs 'gMSA (DOMAINE\nom$)' 10 26 140)
    $script:txtAGmsa = New-Txt $gs 155 23 230 ''
    $btnPickGmsa = New-Btn $gs 'Sélectionner…' 390 21 100 26
    [void](New-Lbl $gs 'Serveur cible' 505 26 85)
    $script:txtAComp = New-Txt $gs 592 23 190 ''
    $btnPickSrv = New-Btn $gs 'Sélectionner…' 787 21 100 26
    $hint = New-Lbl $gs '(saisie libre possible ; vide = ce poste, sinon WinRM requis)' 895 26 260
    $hint.ForeColor = [System.Drawing.Color]::DimGray
    [void](New-Lbl $gs 'Type d''usage' 10 60 140)
    $script:cmbAType = New-Cmb $gs 155 57 300 @('Service Windows', 'Tâche planifiée', 'Pool IIS', 'SQL Server')
    [void](New-Lbl $gs 'Nom du service / tâche / pool' 480 60 190)
    $script:txtASvc = New-Txt $gs 675 57 240 ''
    $script:chkRestart = New-Chk $gs 'Redémarrer le service après affectation' 155 92 350 $true
    $btnGen = New-Btn $gs 'Générer les commandes' 10 116 190 28
    $btnTst = New-Btn $gs 'Tester sur le serveur' 210 116 190 28
    $btnApp = New-Btn $gs 'Associer (service Windows)' 410 116 210 28
    $btnApp.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $btnCopy = New-Btn $gs 'Copier les commandes' 630 116 190 28
    $script:txtACmd = New-Txt $pg 10 164 1160 '' 330 -Multi
    $script:txtACmd.Font = New-Object System.Drawing.Font('Consolas', 9.5); $script:txtACmd.Anchor = $anchorAll; $script:txtACmd.WordWrap = $false
    $nt2 = New-Lbl $pg "Ordre : 1) hôte dans le groupe + redémarrage  2) Install-ADServiceAccount  3) Test-ADServiceAccount = True  4) affectation au service (mot de passe VIDE)  5) redémarrage et vérification. Le rollback (onglet 3) restaure le compte précédent des comptes intégrés." 10 500 1160 40
    $nt2.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom,Left,Right'; $nt2.ForeColor = [System.Drawing.Color]::DimGray
    $btnPickGmsa.add_Click({ Invoke-PickGmsa })
    $btnPickSrv.add_Click({ Invoke-PickServer })
    $btnGen.add_Click({ Invoke-GenerateCommands })
    $btnTst.add_Click({ Invoke-AssocTest })
    $btnApp.add_Click({ Invoke-AssocApply })
    $btnCopy.add_Click({ if ($script:txtACmd.Text) { [System.Windows.Forms.Clipboard]::SetText($script:txtACmd.Text); Write-GmsaLog 'Commandes copiées dans le presse-papiers.' 'INFO' } })

    # ================= Aide =================
    # Sommaire cliquable à gauche, texte à droite en Dock = Fill (défilement toujours disponible, molette active au survol).
    $script:helpViewer = New-HelpViewer -Parent $pages['Aide'] -Text $script:HelpText
    $script:rtbHelp = $script:helpViewer.Rtb

    $f.add_Shown({
            $wa = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
            if ($script:form.Width -gt $wa.Width -or $script:form.Height -gt $wa.Height) {
                $script:form.Size = New-Object System.Drawing.Size([Math]::Min($script:form.Width, $wa.Width), [Math]::Min($script:form.Height, $wa.Height))
                $script:form.Location = New-Object System.Drawing.Point($wa.Left, $wa.Top)
            }
            Initialize-LogFile
            Write-GmsaLog "Gestion des gMSA - Tier Model v$($script:ScriptVersion) - journal : $($script:LogFile)" 'INFO'
            if (-not $script:AdAvailable) { Write-GmsaLog 'Module ActiveDirectory (RSAT) introuvable : installer RSAT pour utiliser les fonctions AD.' 'WARN'; return }
            Invoke-DetectForest
            Update-CreationFields
        })
    $f
}

function Start-Gui {
    Add-Type -AssemblyName System.Windows.Forms
    Add-Type -AssemblyName System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $f = Build-Form
    [void][System.Windows.Forms.Application]::Run($f)
}

# ============================================================================
# POINT D'ENTRÉE
# ============================================================================
function Invoke-HeadlessSetup {
    $InformationPreference = 'Continue'
    Initialize-LogFile
    Write-GmsaLog "Gestion des gMSA - Tier Model v$($script:ScriptVersion) - mode $Mode" 'INFO'
}

if ($MyInvocation.InvocationName -ne '.') {
    switch ($Mode) {
        'Gui' { Start-Gui }
        'Help' { ConvertTo-PlainHelp -Text ($script:ProcessText + [Environment]::NewLine + $script:HelpText) }
        'Prerequisites' {
            Invoke-HeadlessSetup
            $null = Get-ForestContext -ForestName $Forest -OnlyDomains $Domain
            $res = Test-GmsaPrerequisites -Domains @($script:ForestCtx.Domains)
            $res | Format-Table Domain, Check, Status, Detail -AutoSize -Wrap | Out-String | Write-Information
            Write-GmsaLog ("Prérequis : {0} KO, {1} avertissement(s)." -f @($res | Where-Object Status -eq 'KO').Count, @($res | Where-Object Status -eq 'WARN').Count) 'INFO'
            $res
        }
        'Audit' {
            Invoke-HeadlessSetup
            $null = Get-ForestContext -ForestName $Forest -OnlyDomains $Domain
            $inv = @(Get-GmsaInventory -Domains @($script:ForestCtx.Domains))
            if (-not $ReportPath) { $ReportPath = Join-Path $LogFolder ('GmsaAudit_{0}.csv' -f (Get-Date -Format 'yyyyMMdd_HHmmss')) }
            Export-GmsaReport -Inventory $inv -Path $ReportPath
            Write-GmsaLog ("Audit : {0} gMSA, {1} KO, {2} WARN." -f $inv.Count, @($inv | Where-Object Status -eq 'KO').Count, @($inv | Where-Object Status -eq 'WARN').Count) 'INFO'
            $inv | Select-Object Domain, Sam, Tier, Enabled, Encryption, HostCount, Status
        }
        'Rollback' {
            Invoke-HeadlessSetup
            $null = Get-ForestContext -ForestName $Forest -OnlyDomains $Domain
            $sf = if ($StateFile) { $StateFile } else { Get-LatestStateFile }
            if (-not $sf) { throw "Aucun fichier d'état GmsaState_*.json dans $LogFolder." }
            Invoke-GmsaRollback -Path $sf -WhatIf:$WhatIfPreference
        }
    }
}
