<#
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
    .\Manage-GmsaTierModel.ps1
    Ouvre l'interface graphique (mode simulation activé par défaut).

.EXAMPLE
    .\Manage-GmsaTierModel.ps1 -Mode Prerequisites
    Contrôle les prérequis de tous les domaines de la forêt, sans interface.

.EXAMPLE
    .\Manage-GmsaTierModel.ps1 -Mode Audit -Domain contoso.local,prod.contoso.local -ReportPath C:\Rapports\gmsa.csv
    Audite les gMSA des deux domaines et exporte les constats en CSV (lecture seule).

.EXAMPLE
    .\Manage-GmsaTierModel.ps1 -Mode Rollback -WhatIf
    Simule l'annulation de la dernière opération journalisée.

.EXAMPLE
    .\Manage-GmsaTierModel.ps1 -NamePattern 'sg{N}{Dom}-{App}' -GroupOuPattern 'OU=Grp,OU=Tier{N},{DomainDN}'
    Interface graphique avec une convention de nommage personnalisée.

.NOTES
    Version : 1.0.0 (2026-12-01)
    Prérequis : Windows PowerShell 5.1+ (ou PowerShell 7 sous Windows), module RSAT ActiveDirectory,
    contrôleurs de domaine Windows Server 2012+, session administrateur délégué sur les OU de service.
    Le script d'association de service complet (droit « Ouvrir une session en tant que service », ACL,
    pare-feu) reste New-GmsaMicroService.ps1.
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
$script:ScriptVersion = '1.0.0'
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
    <# Déduit le Tier d'un objet à partir de son DN (OU racine de Tier ; OU Domain Controllers = Tier 0). -1 = inconnu. #>
    param([string]$Dn, [string]$Pattern = $TierOuPattern)
    if (-not $Dn) { return -1 }
    $parts = $Pattern -split '\{N\}'
    $rx = '(?i)(?:^|,)OU=' + (($parts | ForEach-Object { [regex]::Escape($_) }) -join '(\d+)') + '(?:,|$)'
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
                Os = $(if ($_.PSObject.Properties['OperatingSystem']) { [string]$_.OperatingSystem } else { '' })
            }
        })
}

# ============================================================================
# PRÉREQUIS
# ============================================================================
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
                $ou = Expand-Pattern -Pattern $pair[1] -Tier $t -Dom $d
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
        GmsaName = ''; GroupName = ''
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

    $name = if ($Request.GmsaName) { $Request.GmsaName } else { Expand-Pattern -Pattern $NamePattern -Tier $tier -App $app -Role $role -Dom $dom }
    $group = if ($Request.GroupName) { $Request.GroupName } else { Expand-Pattern -Pattern $GroupPattern -Tier $tier -App $app -Role $role -Dom $dom }
    $gmsaOu = if ($Request.GmsaOu) { $Request.GmsaOu } else { Expand-Pattern -Pattern $GmsaOuPattern -Tier $tier -Dom $dom }
    $groupOu = if ($Request.GroupOu) { $Request.GroupOu } else { Expand-Pattern -Pattern $GroupOuPattern -Tier $tier -Dom $dom }

    if (-not (Test-GmsaSam $name)) { [void]$errs.Add("Nom de gMSA invalide : '$name' ($($name.Length) car.). SAM : 15 caractères max hors '$', lettres/chiffres/-/_/.") }
    if ($group.Length -gt 63) { [void]$errs.Add("Nom de groupe trop long ($($group.Length) > 63) : $group") }
    foreach ($ou in @($gmsaOu, $groupOu)) {
        if (-not $ou.EndsWith($dom.DN, [StringComparison]::OrdinalIgnoreCase)) { [void]$errs.Add("L'OU '$ou' n'appartient pas au domaine $($dom.Dns).") }
    }
    foreach ($pair in @(@('gMSA', $gmsaOu), @('groupes', $groupOu))) {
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
    $gname = ConvertTo-AdFilterValue $group
    $groupExists = $null
    $grp = @(Get-ADGroup -Filter "SamAccountName -eq '$gname'" -Properties GroupScope @ad -ErrorAction SilentlyContinue)
    if ($grp.Count -gt 0) {
        $groupExists = $grp[0]
        [void]$warns.Add("Le groupe $group existe déjà : il sera réutilisé (portée $($grp[0].GroupScope)).")
    }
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
        if ($o.Count -gt 0) { $managedByDn = [string]$o[0].DistinguishedName } else { [void]$errs.Add("Responsable (ManagedBy) introuvable dans $($dom.Dns) : $($Request.ManagedBy)") }
    }
    else { [void]$warns.Add('Aucun responsable (ManagedBy) : recommandé pour la revue périodique.') }

    # Silo
    if ($Request.Silo) {
        try { [void](Get-ADAuthenticationPolicySilo -Identity $Request.Silo @ad) } catch { [void]$errs.Add("Silo d'authentification introuvable : $($Request.Silo)") }
    }

    # Hôtes : refus inter-Tiers, portée du groupe pour les hôtes d'un autre domaine
    $hosts = @($Request.Hosts)
    if ($hosts.Count -eq 0) { [void]$warns.Add("Aucun hôte autorisé : le gMSA ne sera utilisable qu'après ajout d'hôtes (onglet Gestion).") }
    foreach ($h in $hosts) {
        if ($h.Tier -lt 0) { [void]$errs.Add("Hôte $($h.Name) ($($h.Domain)) : Tier inconnu (hors OU Tier). Refusé.") }
        elseif ($h.Tier -ne $tier) { [void]$errs.Add("Hôte $($h.Name) ($($h.Domain)) est en Tier $($h.Tier) : affectation inter-Tiers refusée (gMSA Tier $tier).") }
        if ($h.Domain -and ($h.Domain -ne $dom.Dns)) {
            if ($scope -eq 'Global') { [void]$errs.Add("Hôte $($h.Name) du domaine $($h.Domain) : un groupe Global ne peut pas contenir de membre d'un autre domaine (utiliser DomainLocal ou Universal).") }
            else { [void]$warns.Add("Hôte $($h.Name) du domaine $($h.Domain) (gMSA dans $($dom.Dns)) : valider avec Test-ADServiceAccount depuis l'hôte.") }
        }
    }

    $plan = [pscustomobject]@{
        Dom = $dom; Tier = $tier; Name = $name; Sam = $name + '$'; DnsHostName = ('{0}.{1}' -f $name, $dom.Dns)
        GroupName = $group; GroupExists = [bool]$groupExists; GroupScope = $scope
        GmsaOu = $gmsaOu; GroupOu = $groupOu; CreateOu = [bool]$Request.CreateOu
        Description = $Request.Description; ManagedByDn = $managedByDn; Spns = $spns
        Enc = $enc; Interval = [int]$Request.Interval; Hosts = $hosts; Silo = $Request.Silo
        Errors = @($errs); Warnings = @($warns); Valid = ($errs.Count -eq 0)
    }
    $plan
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
                Set-ADServiceAccount -Identity $gmsaDn -ManagedBy $Plan.ManagedByDn @ad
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
            if ($tier -ge 0 -and $h.Tier -ne $tier) {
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
    param([Parameter(Mandatory)][object[]]$Inventory, [Parameter(Mandatory)][string]$Path)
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
        if ($h.Tier -ne $tier) { $errors += "$($h.Name) : Tier $($h.Tier) ≠ Tier $tier du gMSA (refusé)."; continue }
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
                        if ($e.ManagedBy) { Set-ADServiceAccount -Identity $e.Dn -ManagedBy $e.ManagedBy @ad }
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
    $srv = if ($DcServer) { " -Server $DcServer" } else { '' }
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
        $srvArg = @{}; if ($DcServer) { $srvArg['Server'] = $DcServer }
        $already = $false
        try { $already = [bool](Test-ADServiceAccount -Identity $id @srvArg) } catch { $already = $false }
        $res.Steps += ("Test-ADServiceAccount initial : {0}" -f $already)
        if ($Mode -eq 'Associate' -and -not $already) {
            & klist.exe purge -li 0x3e7 | Out-Null
            Install-ADServiceAccount -Identity $id @srvArg
            $res.InstalledByUs = $true
            $res.Steps += 'Install-ADServiceAccount : OK'
            $already = [bool](Test-ADServiceAccount -Identity $id @srvArg)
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
- « Valider le plan » affiche noms, OU, avertissements et erreurs ; « Créer » exécute (mode simulation coché par défaut : décocher pour réellement créer).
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
# Aide d'utilisation
## Principe de l'interface
- Les onglets suivent le process : 1 Prérequis, 2 Création, 3 Gestion, 4 Association service.
- La case « Mode simulation » (en bas) est cochée par défaut : toutes les actions sont seulement journalisées (niveau SIMUL). Décochez-la pour modifier l'Active Directory.
- Le journal en bas (et le fichier .log) trace chaque action ; les fichiers GmsaState_*.json permettent le rollback.
## Onglet 1 - Prérequis
- « Détecter la forêt » : lit la forêt (champ vide = forêt de la session). Les domaines apparaissent avec leur niveau et leur contrôleur (PDC émulateur).
- « Identifiants… » : compte alternatif utilisé pour TOUS les appels AD de la session (utile entre domaine racine et production).
- « Lancer les contrôles » : KDS Root Key, niveau fonctionnel, contrôleur, OU de Tier, conteneur MSA pour les domaines cochés.
- « Créer la KDS Root Key » : production = effective dans 10 h ; lab = immédiate (ne jamais utiliser en production).
## Onglet 2 - Création
- Jetons de nommage : {N} = Tier, {App} = application, {Role} = rôle, {Dom} = 3 premières lettres du NetBIOS, {DomainDN} = DN du domaine.
- Nom du gMSA : 15 caractères maximum (hors $). Avec gmsa{N}-{App}, l'application peut faire 9 caractères.
- Groupe d'hôtes : DomainLocal (défaut) accepte des ordinateurs de tous les domaines ; Global = domaine unique.
- Chiffrement : AES128/AES256 cochés. RC4 provoque un avertissement.
- Silo d'authentification : optionnel, doit exister (voir Manage-ADAuthenticationSilo.ps1).
- « Créer les OU manquantes » : crée les OU protégées contre la suppression ; sinon la création est bloquée.
## Onglet 3 - Gestion
- Filtre de domaine puis « Charger / Auditer ». Cliquer sur une ligne affiche les hôtes autorisés et les constats.
- Gravités : KO = non conforme (à corriger), WARN = à examiner, INFO = information.
- Constats : CROSS_TIER (hôte d'un autre Tier), RC4_DES, ENC_UNSET, PRIV_GROUP, UNCONSTRAINED, NO_HOSTS, DIRECT_HOSTS, NO_OWNER, STALE, TIER_UNKNOWN, DISABLED.
- Limite : l'appartenance aux groupes privilégiés est contrôlée en direct (pas par imbrication).
## Onglet 4 - Association service
- Renseignez le gMSA (DOMAINE\nom$), le serveur cible (vide = poste local), le service et le type.
- « Générer les commandes » : bloc à copier sur le serveur. « Tester » : Test-ADServiceAccount à distance (WinRM). « Associer » : installation, test, sc.exe config, redémarrage.
## Utilisation en ligne de commande
> .\Manage-GmsaTierModel.ps1                                   (interface graphique)
> .\Manage-GmsaTierModel.ps1 -Mode Prerequisites                (contrôle des prérequis)
> .\Manage-GmsaTierModel.ps1 -Mode Audit -ReportPath C:\Rapports\gmsa.csv
> .\Manage-GmsaTierModel.ps1 -Mode Rollback -WhatIf             (simulation de l'annulation de la dernière opération)
> Get-Help .\Manage-GmsaTierModel.ps1 -Full
## Dépannage : Test-ADServiceAccount retourne False
- KDS Root Key absente ou pas encore effective (10 h) ; réplication entre domaines non terminée.
- L'hôte n'a pas été redémarré depuis son ajout au groupe (ou klist purge -li 0x3e7).
- Hôte d'un autre domaine : groupe Global (impossible) ; vérifier DomainLocal/Universal et la résolution DNS.
- Heure du serveur décalée de plus de 5 minutes (Kerberos).
- Hôte hors Tier ou absent du groupe : revoir l'onglet Gestion.
- Événements utiles : journal « Microsoft-Windows-Security-Netlogon » et « System » (sources Kerberos, NETLOGON).
## Dépannage : le service ne démarre pas sous le gMSA
- Erreur 1069 : droit « Ouvrir une session en tant que service » manquant (GPO) ou mot de passe non vide dans sc.exe.
- SPN dupliqué : setspn -F -Q service/hôte puis supprimer le doublon.
## Références
- Microsoft : Group Managed Service Accounts Overview ; Get-ADServiceAccount ; Install-ADServiceAccount.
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
    ([System.Windows.Forms.MessageBox]::Show($Text, $Title, 'YesNo', 'Warning') -eq 'Yes')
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
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H, [string[]]$Columns, [switch]$MultiSelect)
    $g = New-Object System.Windows.Forms.DataGridView
    $g.Location = New-Object System.Drawing.Point($X, $Y); $g.Size = New-Object System.Drawing.Size($W, $H)
    $g.ReadOnly = $true; $g.AllowUserToAddRows = $false; $g.AllowUserToDeleteRows = $false; $g.RowHeadersVisible = $false
    $g.SelectionMode = 'FullRowSelect'; $g.AutoSizeColumnsMode = 'Fill'; $g.MultiSelect = [bool]$MultiSelect
    $g.BackgroundColor = [System.Drawing.Color]::White
    foreach ($c in $Columns) { [void]$g.Columns.Add($c, $c) }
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

function Show-RichContent {
    <# Affiche le balisage simple (voir p5) dans un RichTextBox. #>
    param($Rtb, [string]$Text)
    $Rtb.Clear()
    $fonts = @{
        H1 = New-Object System.Drawing.Font('Segoe UI', 13, [System.Drawing.FontStyle]::Bold)
        H2 = New-Object System.Drawing.Font('Segoe UI', 10.5, [System.Drawing.FontStyle]::Bold)
        P = New-Object System.Drawing.Font('Segoe UI', 9.5)
        C = New-Object System.Drawing.Font('Consolas', 9.5)
    }
    foreach ($l in ($Text -split "`r?`n")) {
        $font = $fonts.P; $color = [System.Drawing.Color]::Black; $t = $l
        if ($l -match '^# ') { $font = $fonts.H1; $color = [System.Drawing.Color]::FromArgb(31, 58, 95); $t = $l.Substring(2) }
        elseif ($l -match '^## ') { $font = $fonts.H2; $color = [System.Drawing.Color]::FromArgb(0, 102, 153); $t = $l.Substring(3) }
        elseif ($l -match '^- ') { $t = [string][char]0x2022 + ' ' + $l.Substring(2) }
        elseif ($l -match '^> ') { $font = $fonts.C; $color = [System.Drawing.Color]::FromArgb(60, 60, 60); $t = '   ' + $l.Substring(2) }
        elseif ($l -match '^!! ') { $color = [System.Drawing.Color]::FromArgb(180, 90, 0); $t = [string][char]0x26A0 + ' ' + $l.Substring(3) }
        $Rtb.SelectionStart = $Rtb.TextLength
        $Rtb.SelectionFont = $font
        $Rtb.SelectionColor = $color
        $Rtb.AppendText($t + "`n")
    }
    $Rtb.SelectionStart = 0
    $Rtb.ScrollToCaret()
}

function New-RichBox {
    param($Parent, [int]$X, [int]$Y, [int]$W, [int]$H)
    $r = New-Object System.Windows.Forms.RichTextBox
    $r.Location = New-Object System.Drawing.Point($X, $Y); $r.Size = New-Object System.Drawing.Size($W, $H)
    $r.ReadOnly = $true; $r.BackColor = [System.Drawing.Color]::White; $r.BorderStyle = 'FixedSingle'
    $r.Anchor = [System.Windows.Forms.AnchorStyles]'Top,Bottom,Left,Right'
    $Parent.Controls.Add($r); $r
}

# --- Sélecteur d'hôtes (multi-domaines) ----------------------------------------
function Show-HostPicker {
    <# Boîte de dialogue : recherche d'ordinateurs dans un domaine de la forêt, sélection multiple. #>
    param([string]$DefaultDomain = '')
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = "Sélection d'hôtes"; $dlg.Size = New-Object System.Drawing.Size(760, 460); $dlg.StartPosition = 'CenterParent'
    $dlg.FormBorderStyle = 'FixedDialog'; $dlg.MaximizeBox = $false; $dlg.MinimizeBox = $false
    [void](New-Lbl $dlg 'Domaine' 10 14 60)
    $names = @($script:ForestCtx.Domains | ForEach-Object { $_.Dns })
    $script:pkDom = New-Cmb $dlg 75 10 220 $names
    if ($DefaultDomain -and ($names -contains $DefaultDomain)) { $script:pkDom.SelectedItem = $DefaultDomain }
    [void](New-Lbl $dlg 'Nom contient' 305 14 80)
    $script:pkTxt = New-Txt $dlg 390 10 190 ''
    $script:pkBtn = New-Btn $dlg 'Rechercher' 590 8 140 26
    $script:pkGrid = New-Grid $dlg 10 45 725 320 @('Nom', 'Domaine', 'Tier', 'Système') -MultiSelect
    $script:pkOk = New-Btn $dlg 'Ajouter la sélection' 480 380 150 30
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
            foreach ($r in $script:pkGrid.SelectedRows) { $sel += $r.Tag }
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
        $msg = if ($Lab) { "LAB : créer une KDS Root Key effective IMMÉDIATEMENT ?`nNe jamais faire cela en production." } else { "Créer la KDS Root Key de la forêt $($script:ForestCtx.Name) (effective dans 10 h) ?" }
        if (-not (Get-DryRun) -and -not (Confirm-Action $msg)) { return }
        [void](Start-Journal -Operation 'Kds')
        New-KdsRootKey -Lab:$Lab -WhatIf:(Get-DryRun) -Confirm:$false
    }
}

# --- Création -----------------------------------------------------------------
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
        $name = Expand-Pattern -Pattern $NamePattern -Tier $tier -App $app -Role $role -Dom $dom
        $script:txtName.Text = $name
        $script:txtGroupName.Text = Expand-Pattern -Pattern $GroupPattern -Tier $tier -App $app -Role $role -Dom $dom
        $script:txtDnsHost.Text = "$name.$($dom.Dns)"
        if (-not $script:GOuEdited) { $script:txtGOu.Text = Expand-Pattern -Pattern $GmsaOuPattern -Tier $tier -Dom $dom }
        if (-not $script:GrOuEdited) { $script:txtGrOu.Text = Expand-Pattern -Pattern $GroupOuPattern -Tier $tier -Dom $dom }
        $len = $name.Length
        $script:lblLen.Text = "$len/15 car."
        $script:lblLen.ForeColor = $(if ($len -gt 15) { [System.Drawing.Color]::Firebrick } else { [System.Drawing.Color]::DimGray })
    }
    finally { $script:Updating = $false }
    Update-HostGrid
}

function Update-HostGrid {
    $script:gridHosts.Rows.Clear()
    $tier = Get-SelectedTier
    foreach ($h in $script:CreateHosts) {
        $ok = ($h.Tier -eq $tier)
        $state = if ($h.Tier -lt 0) { 'KO - Tier inconnu' } elseif ($ok) { 'OK' } else { "KO - Tier $($h.Tier) refusé" }
        $i = $script:gridHosts.Rows.Add($h.Name, $h.Domain, $(if ($h.Tier -lt 0) { '?' } else { "T$($h.Tier)" }), $state)
        Set-RowColor -Row $script:gridHosts.Rows[$i] -Status $(if ($ok) { 'OK' } else { 'KO' })
    }
}

function Get-CreationRequest {
    $enc = @()
    if ($script:chkA128.Checked) { $enc += 'AES128' }
    if ($script:chkA256.Checked) { $enc += 'AES256' }
    if ($script:chkRc4.Checked) { $enc += 'RC4' }
    New-GmsaRequest -Override @{
        DomainDns = [string]$script:cmbCDom.SelectedItem; Tier = (Get-SelectedTier)
        App = $script:txtApp.Text; Role = $script:txtRole.Text; Description = $script:txtDesc.Text.Trim(); ManagedBy = $script:txtOwner.Text.Trim()
        Spns = @($script:txtSpn.Lines | Where-Object { $_ -and $_.Trim() }); Hosts = @($script:CreateHosts)
        Silo = $script:txtSilo.Text.Trim(); GmsaOu = $script:txtGOu.Text.Trim(); GroupOu = $script:txtGrOu.Text.Trim()
        GroupScope = [string]$script:cmbScope.SelectedItem; Interval = [int]$script:numInt.Value; Enc = $enc; CreateOu = [bool]$script:chkCreateOu.Checked
    }
}

function Invoke-ValidatePlan {
    Invoke-Ui 'Validation du plan' {
        if (-not $script:ForestCtx) { throw "Détecter d'abord la forêt (onglet 1)." }
        $plan = New-GmsaPlan -Request (Get-CreationRequest)
        $script:txtPlan.Text = Format-GmsaPlan -Plan $plan
        $script:LastPlan = $plan
        Write-GmsaLog ("Plan validé : {0} erreur(s), {1} avertissement(s)." -f $plan.Errors.Count, $plan.Warnings.Count) $(if ($plan.Errors.Count) { 'WARN' } else { 'INFO' })
    }
}

function Invoke-CreateGmsa {
    Invoke-Ui 'Création du gMSA' {
        Invoke-ValidatePlan
        $plan = $script:LastPlan
        if (-not $plan -or -not $plan.Valid) { Show-Message -Text 'Le plan contient des erreurs : corriger avant de créer.' -Icon 'Warning'; return }
        $dry = Get-DryRun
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

# ----------------------------------------------------------------------------
# Construction de la fenêtre
# ----------------------------------------------------------------------------
function Build-Form {
    $script:Updating = $false; $script:GOuEdited = $false; $script:GrOuEdited = $false
    $script:CreateHosts = New-Object System.Collections.ArrayList
    $script:Inv = @(); $script:CurHosts = @(); $script:LastPlan = $null
    $anchorAll = [System.Windows.Forms.AnchorStyles]'Top,Bottom,Left,Right'
    $anchorTop = [System.Windows.Forms.AnchorStyles]'Top,Left,Right'

    $f = New-Object System.Windows.Forms.Form
    $f.Text = "Gestion des gMSA - Tier Model (forêt multi-domaines) v$($script:ScriptVersion)"
    $f.Size = New-Object System.Drawing.Size(1200, 900); $f.StartPosition = 'CenterScreen'; $f.MinimumSize = New-Object System.Drawing.Size(1000, 760)
    $f.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $script:form = $f

    $tabs = New-Object System.Windows.Forms.TabControl
    $tabs.Dock = 'Fill'
    $f.Controls.Add($tabs)
    $script:tabs = $tabs
    $pages = @{}
    foreach ($n in 'Accueil', '1. Prérequis', '2. Création', '3. Gestion', '4. Association service', 'Aide') {
        $p = New-Object System.Windows.Forms.TabPage; $p.Text = $n; $p.UseVisualStyleBackColor = $true
        $tabs.TabPages.Add($p); $pages[$n] = $p
    }

    # ---- Bas : simulation + journal
    $bottom = New-Object System.Windows.Forms.Panel
    $bottom.Dock = 'Bottom'; $bottom.Height = 170
    $f.Controls.Add($bottom)
    $script:chkDry = New-Chk $bottom 'Mode simulation (-WhatIf) : aucune modification n''est faite' 10 6 420 $true
    $script:chkDry.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
    $btnLogs = New-Btn $bottom 'Ouvrir le dossier des journaux' 440 3 220 26
    $btnLogs.add_Click({ if (Test-Path -LiteralPath $LogFolder) { Start-Process -FilePath explorer.exe -ArgumentList $LogFolder } })
    $script:txtLog = New-Txt $bottom 10 34 1160 '' 126 -Multi -ReadOnly
    $script:txtLog.Font = New-Object System.Drawing.Font('Consolas', 9)
    $script:txtLog.Anchor = $anchorAll
    $script:GuiLog = $script:txtLog

    # ================= Accueil =================
    $pg = $pages['Accueil']
    $banner = New-Object System.Windows.Forms.Panel
    $banner.Location = New-Object System.Drawing.Point(0, 0); $banner.Size = New-Object System.Drawing.Size(1180, 64)
    $banner.BackColor = [System.Drawing.Color]::FromArgb(31, 58, 95); $banner.Anchor = $anchorTop
    $pg.Controls.Add($banner)
    $t1 = New-Lbl $banner 'Gestion des gMSA en Tier Model' 14 6 700 30
    $t1.Font = New-Object System.Drawing.Font('Segoe UI', 16, [System.Drawing.FontStyle]::Bold); $t1.ForeColor = [System.Drawing.Color]::White
    $t2 = New-Lbl $banner 'Prérequis  >  Création  >  Gestion  >  Association à un service  -  forêt multi-domaines (racine + production)' 16 38 900 20
    $t2.ForeColor = [System.Drawing.Color]::FromArgb(200, 220, 240)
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
    $script:rtbProcess = New-RichBox $pg 10 176 1160 580
    Show-RichContent -Rtb $script:rtbProcess -Text $script:ProcessText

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
    $script:gridPre = New-Grid $pg 10 244 1160 340 @('Domaine', 'Contrôle', 'État', 'Détail', 'Action corrective')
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
    $gc = New-GroupBox $pg 'Identité du gMSA' 10 6 560 305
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
    $script:lblLen = New-Lbl $gc '' 350 84 120
    [void](New-Lbl $gc 'Nom DNS' 10 114 120)
    $script:txtDnsHost = New-Txt $gc 140 111 405 '' 22 -ReadOnly
    [void](New-Lbl $gc "Groupe d'hôtes" 10 144 120)
    $script:txtGroupName = New-Txt $gc 140 141 405 '' 22 -ReadOnly
    [void](New-Lbl $gc 'Description' 10 174 120)
    $script:txtDesc = New-Txt $gc 140 171 405 ''
    [void](New-Lbl $gc 'Responsable (SAM)' 10 204 125)
    $script:txtOwner = New-Txt $gc 140 201 405 ''
    [void](New-Lbl $gc 'SPN (1 par ligne)' 10 234 125)
    $script:txtSpn = New-Txt $gc 140 231 405 '' 62 -Multi
    $ga = New-GroupBox $pg 'Emplacement et paramètres' 10 314 560 270
    [void](New-Lbl $ga 'OU des gMSA' 10 24 110)
    $script:txtGOu = New-Txt $ga 125 21 420 ''
    [void](New-Lbl $ga 'OU des groupes' 10 54 110)
    $script:txtGrOu = New-Txt $ga 125 51 420 ''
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
    $script:txtSilo = New-Txt $ga 125 173 420 ''
    $nt = New-Lbl $ga "Le Tier est déduit de l'OU. Les OU, noms et groupes sont calculés à partir des modèles du script (voir l'onglet Aide)." 10 206 535 50
    $nt.ForeColor = [System.Drawing.Color]::DimGray

    $gh = New-GroupBox $pg "Hôtes autorisés (tous domaines de la forêt, même Tier)" 580 6 590 225
    $gh.Anchor = $anchorTop
    $script:gridHosts = New-Grid $gh 10 22 570 155 @('Hôte', 'Domaine', 'Tier', 'Contrôle') -MultiSelect
    $script:gridHosts.Anchor = $anchorTop
    $btnAddH = New-Btn $gh 'Ajouter des hôtes…' 10 184 170 28
    $btnRemH = New-Btn $gh 'Retirer la sélection' 190 184 170 28
    $gp = New-GroupBox $pg 'Plan de création' 580 236 590 348
    $gp.Anchor = $anchorAll
    $script:txtPlan = New-Txt $gp 10 22 570 '' 260 -Multi -ReadOnly
    $script:txtPlan.Font = New-Object System.Drawing.Font('Consolas', 9); $script:txtPlan.Anchor = $anchorAll
    $btnVal = New-Btn $gp 'Valider le plan' 10 300 170 32
    $btnVal.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom,Left'
    $btnCreate = New-Btn $gp 'Créer le gMSA' 190 300 200 32
    $btnCreate.Anchor = [System.Windows.Forms.AnchorStyles]'Bottom,Left'
    $btnCreate.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)

    $script:cmbCDom.add_SelectedIndexChanged({ $script:GOuEdited = $false; $script:GrOuEdited = $false; Update-CreationFields })
    $script:cmbTier.add_SelectedIndexChanged({ $script:GOuEdited = $false; $script:GrOuEdited = $false; Update-CreationFields })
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
    $btnRemH.add_Click({
            $dns = @(); foreach ($r in $script:gridHosts.SelectedRows) { $dns += $r.Index }
            foreach ($i in ($dns | Sort-Object -Descending)) { $script:CreateHosts.RemoveAt([int]$i) }
            Update-HostGrid
        })
    $btnVal.add_Click({ Invoke-ValidatePlan })
    $btnCreate.add_Click({ Invoke-CreateGmsa })

    # ================= 3. Gestion =================
    $pg = $pages['3. Gestion']
    [void](New-Lbl $pg 'Domaine' 10 14 60)
    $script:cmbInvDom = New-Cmb $pg 75 10 260 @()
    $btnLoad = New-Btn $pg 'Charger / Auditer' 345 7 160 28
    $btnExp = New-Btn $pg 'Exporter CSV' 515 7 130 28
    $btnRoll = New-Btn $pg 'Annuler une opération (Rollback)…' 655 7 240 28
    $script:gridInv = New-Grid $pg 10 44 1160 250 @('Domaine', 'gMSA', 'Tier', 'Activé', 'Chiffrement', 'Hôtes', 'Mot de passe changé le', 'État')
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
    $script:txtAGmsa = New-Txt $gs 155 23 300 ''
    [void](New-Lbl $gs 'Serveur cible' 480 26 90)
    $script:txtAComp = New-Txt $gs 575 23 220 ''
    $hint = New-Lbl $gs '(vide = ce poste ; sinon WinRM requis)' 805 26 340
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
    $btnGen.add_Click({ Invoke-GenerateCommands })
    $btnTst.add_Click({ Invoke-AssocTest })
    $btnApp.add_Click({ Invoke-AssocApply })
    $btnCopy.add_Click({ if ($script:txtACmd.Text) { [System.Windows.Forms.Clipboard]::SetText($script:txtACmd.Text); Write-GmsaLog 'Commandes copiées dans le presse-papiers.' 'INFO' } })

    # ================= Aide =================
    $script:rtbHelp = New-RichBox $pages['Aide'] 10 10 1160 580
    Show-RichContent -Rtb $script:rtbHelp -Text $script:HelpText

    $f.add_Shown({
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
