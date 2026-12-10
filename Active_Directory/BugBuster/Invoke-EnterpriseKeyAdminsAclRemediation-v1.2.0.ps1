# =====================================================================================
# Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1 - Version 1.2.0 - 2026-12-09
# -------------------------------------------------------------------------------------
# Projet        : Generic AD - Remediation ciblee des permissions Enterprise Key Admins
# Auteur        : Jean-Michel EZES
# Co-auteur     : Agent IA "Generic AD" (plateforme LaPlace)
# Version       : 1.2.0
# Date          : 2026-12-09
# Compatibilite : Windows PowerShell 5.1 ; PowerShell 7.x sous Windows
# Prerequis     : RSAT / module ActiveDirectory ; repadmin.exe ; dcdiag.exe ; droits de lecture
#                 de la DACL et du SDDL complet, puis WriteDACL pour la remediation
# Encodage      : UTF-8 avec BOM
# Usage         : .\Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1             (interface graphique)
#                 .\Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1 -Mode Audit -Server <DC-FQDN>
# =====================================================================================
#Requires -Version 5.1
#Requires -Modules ActiveDirectory
<#
.SYNOPSIS
    Audite, corrige ou restaure de facon ciblee l'ACL de la racine du domaine pour Enterprise Key Admins.
.DESCRIPTION
    Trois modes : Audit (lecture seule), Remediation (ajout de l'ACE msDS-KeyCredentialLink puis
    retrait de l'ACE GenericAll exactement identifiee) et Rollback (restauration des seules ACE
    modifiees, sans remplacer la DACL complete). Le meme controleur de domaine inscriptible doit
    etre utilise pour toutes les operations d'une transaction.

    Lance sans -Mode (ou avec -Gui), le script ouvre une interface graphique WPF : saisie des
    parametres, attestations, execution dans un processus PowerShell separe avec journal en
    direct, edition de la checklist fonctionnelle et consultation du dernier rapport JSON.

    Aucune mise a jour du schema n'est effectuee. La sauvegarde System State doit etre realisee
    par le processus de sauvegarde de l'organisation ; le script demande une attestation explicite.
.PARAMETER Mode
    Audit, Remediation ou Rollback. Absent : ouverture de l'interface graphique.
.PARAMETER Server
    FQDN du DC inscriptible de la foret racine. Obligatoire en ligne de commande.
.PARAMETER WorkDirectory
    Repertoire securise Tier 0 des journaux, rapports, inventaires, SDDL et manifeste de transaction.
.PARAMETER ChangeTicket
    Identifiant du changement. Obligatoire pour Remediation et Rollback.
.PARAMETER ChangeApproved
    Atteste que la fenetre de changement et l'approbation de production sont valides.
.PARAMETER SystemStateBackupVerified
    Atteste qu'une sauvegarde System State recente et valide est disponible.
.PARAMETER WriteDACLVerified
    Atteste que le compte d'intervention est autorise a modifier la DACL de la racine du domaine.
.PARAMETER RollbackTestedInLab
    Atteste que le retour arriere a ete teste en laboratoire.
.PARAMETER FunctionalTestPlanApproved
    Atteste que les applications et tests fonctionnels pertinents ont ete identifies.
.PARAMETER FunctionalTestResultsPath
    CSV de resultats fonctionnels renseigne par l'exploitation (Audit et Remediation).
.PARAMETER ReplicationTimeoutMinutes
    Delai maximal d'attente de convergence des ACL sur les DC (1 a 120 minutes, defaut 10).
.PARAMETER MinimumSchemaVersion
    Version minimale du schema (defaut 87 = Windows Server 2016, introduction d'Enterprise Key Admins).
.PARAMETER RequireServer2016Only
    Rend bloquante l'exigence historique "tous les DC du domaine racine en Windows Server 2016".
.PARAMETER Gui
    Force l'ouverture de l'interface graphique.
.EXAMPLE
    .\Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1
.EXAMPLE
    .\Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1 -Mode Audit -Server dc01.contoso.com -WorkDirectory C:\Tier0\EKA-Change
.EXAMPLE
    .\Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1 -Mode Remediation -Server dc01.contoso.com -WorkDirectory C:\Tier0\EKA-Change -ChangeTicket CHG001234 -ChangeApproved -SystemStateBackupVerified -WriteDACLVerified -RollbackTestedInLab -FunctionalTestPlanApproved -ConfirmChange
.EXAMPLE
    .\Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1 -Mode Rollback -Server dc01.contoso.com -WorkDirectory C:\Tier0\EKA-Change -ChangeTicket CHG001234 -WriteDACLVerified -ConfirmChange
.NOTES
    Le dossier WorkDirectory doit etre place sur un volume/emplacement Tier 0 a acces restreint. Le SDDL
    et le manifeste constituent des elements sensibles ; conserver la sauvegarde selon la politique AD.

    HISTORIQUE
    1.0.0 - 2026-12-08 - Version initiale : Audit, Remediation, Rollback cible, sauvegarde SDDL,
                         controle des prerequis, validation AD/replication, journalisation et checklist.
    1.1.0 - 2026-12-09 - Corrections :
                         * RemoveAccessRuleSpecific retourne void : le retrait etait toujours refuse ;
                           verification remplacee par un recomptage des ACE explicites.
                         * Commandes natives : stderr + ErrorActionPreference=Stop provoquaient un arret
                           sous PS 5.1 ; capture isolee.
                         * repadmin /showrepl /errorsonly produit toujours des en-tetes (echec systematique) :
                           analyse CSV de la colonne "Number of Failures".
                         * repadmin /replsummary : les dates jj/mm/aaaa etaient lues comme des echecs.
                         * dcdiag executait les tests sur la machine locale : ajout de /s:<DC>, SystemLog exclu.
                         * -WhatIf creait le manifeste et bloquait l'execution reelle suivante ; les
                           ecritures de fichiers ignoraient le dossier de travail en simulation.
                         * Remediation ignorait -FunctionalTestResultsPath.
                         * Lecture de la SACL sans SeSecurityPrivilege : repli controle sans SACL.
                         * Schema : >= MinimumSchemaVersion (au lieu de = 87) ; OS des DC en avertissement.
                         Ajouts : interface graphique WPF, editeur de checklist, visionneuse de rapport.
    1.1.1 - 2026-12-09 - Correction : lance depuis PowerShell ISE, l'interface demarrait le moteur avec
                         powershell_ise.exe (erreur "There is no option with the following name:
                         NonInteractive"). L'hote console est desormais resolu via $PSHOME
                         (powershell.exe ou pwsh.exe).
    1.2.0 - 2026-12-09 - Ajouts : onglet Accueil (presentation, demarche, securites) et onglet Aide
                         (description de chaque option, contexte, usage, exemples en ligne de commande).
                         Boutons d'acces rapide vers l'Aide et vers le Journal.
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [ValidateSet('Audit', 'Remediation', 'Rollback')]
    [string]$Mode,

    [string]$Server,

    [ValidateNotNullOrEmpty()]
    [string]$WorkDirectory = (Join-Path -Path (Get-Location).Path -ChildPath 'EKA-ACL-Change'),

    [string]$ChangeTicket,
    [switch]$ConfirmChange,
    [switch]$ChangeApproved,
    [switch]$SystemStateBackupVerified,
    [switch]$WriteDACLVerified,
    [switch]$RollbackTestedInLab,
    [switch]$FunctionalTestPlanApproved,
    [string]$FunctionalTestResultsPath,

    [ValidateRange(1, 120)]
    [int]$ReplicationTimeoutMinutes = 10,

    [ValidateRange(87, 999)]
    [int]$MinimumSchemaVersion = 87,

    [switch]$RequireServer2016Only,
    [switch]$Gui
)

$ErrorActionPreference = 'Stop'
$script:AppVersion = '1.2.0'
$script:ScriptPath = $PSCommandPath
$script:ShouldProcessCmdlet = $PSCmdlet
$script:Checks = New-Object 'System.Collections.Generic.List[object]'
$script:Context = $null
$script:InitialSnapshot = $null
$script:AclFacts = $null
$script:Manifest = $null
$script:LogPath = $null
$script:ReportPath = $null
$script:RunError = $null
$script:StartedAt = Get-Date
$script:AttributeGuid = [guid]'5b47d60f-6090-40b2-9f37-2a4de88f3063'   # msDS-KeyCredentialLink
$script:WorkDirectoryFull = [System.IO.Path]::GetFullPath($WorkDirectory)
$script:ManifestPath = Join-Path -Path $script:WorkDirectoryFull -ChildPath 'Transaction-Manifest.json'
$script:ChecklistIds = @('T01','T02','T03','T04','T05','T06','T07','T08','T09','T10','T11','T12','T13','T14','T15')

if ([Console]::IsOutputRedirected) {
    try { [Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false) } catch { }
}

#region ----- Utilitaires ---------------------------------------------------------------

function Write-Log {
    param(
        [Parameter(Mandatory = $true)][string]$Message,
        [ValidateSet('INFO', 'PASS', 'WARN', 'FAIL', 'ACTION')][string]$Level = 'INFO'
    )
    $line = '{0} [{1}] {2}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss.fff'), $Level, $Message
    if (-not [string]::IsNullOrWhiteSpace($script:LogPath)) {
        Add-Content -LiteralPath $script:LogPath -Value $line -Encoding UTF8 -WhatIf:$false -Confirm:$false
    }
    Write-Host $line
}

function Add-Check {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][ValidateSet('PASS', 'WARN', 'FAIL', 'INFO')][string]$Status,
        [Parameter(Mandatory = $true)][string]$Details,
        [bool]$Blocking = $false
    )
    $item = [pscustomobject]@{
        Timestamp = (Get-Date).ToString('o')
        Name      = $Name
        Status    = $Status
        Blocking  = $Blocking
        Details   = $Details
    }
    [void]$script:Checks.Add($item)
    Write-Log -Level $Status -Message ("{0} - {1}{2}" -f $Name, $Details, $(if ($Blocking) { ' [bloquant]' } else { '' }))
}

function Write-Utf8File {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)][string]$Text)
    [System.IO.File]::WriteAllText($Path, $Text, [System.Text.UTF8Encoding]::new($true))
}

function Write-JsonFile {
    param([Parameter(Mandatory = $true)][string]$Path, [Parameter(Mandatory = $true)]$InputObject)
    $json = ConvertTo-Json -InputObject $InputObject -Depth 12
    $temporaryPath = $Path + '.tmp'
    Write-Utf8File -Path $temporaryPath -Text $json
    Move-Item -LiteralPath $temporaryPath -Destination $Path -Force -WhatIf:$false -Confirm:$false
}

function Get-TextSha256 {
    param([Parameter(Mandatory = $true)][AllowEmptyString()][string]$Text)
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($Text))
        return ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    }
    finally { $sha.Dispose() }
}

function Get-SidString {
    param([Parameter(Mandatory = $true)]$IdentityReference)
    try {
        if ($IdentityReference -is [System.Security.Principal.SecurityIdentifier]) { return $IdentityReference.Value }
        return $IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    }
    catch { return [string]$IdentityReference.Value }
}

function Get-AceFingerprint {
    param([Parameter(Mandatory = $true)]$Ace)
    $sid = Get-SidString -IdentityReference $Ace.IdentityReference
    $fields = @(
        $sid.ToUpperInvariant()
        ([string][int]$Ace.ActiveDirectoryRights)
        ([string]$Ace.AccessControlType)
        ([string]$Ace.IsInherited)
        ([string]$Ace.InheritanceType)
        ([string][int]$Ace.PropagationFlags)
        ([guid]$Ace.ObjectType).ToString('D').ToLowerInvariant()
        ([guid]$Ace.InheritedObjectType).ToString('D').ToLowerInvariant()
    )
    return [string]::Join('|', $fields)
}

function Get-FingerprintKey {
    param([AllowEmptyCollection()][string[]]$Fingerprints)
    $items = [string[]]@($Fingerprints)
    [System.Array]::Sort($items, [System.StringComparer]::Ordinal)
    return [string]::Join("`n", $items)
}

function New-ExpectedFingerprintSet {
    param([AllowEmptyCollection()][string[]]$Base, [string]$RemoveFingerprint, [string]$AddFingerprint)
    $items = New-Object 'System.Collections.Generic.List[string]'
    $removed = $false
    foreach ($fingerprint in @($Base)) {
        if (-not $removed -and -not [string]::IsNullOrWhiteSpace($RemoveFingerprint) -and $fingerprint -ceq $RemoveFingerprint) {
            $removed = $true
            continue
        }
        [void]$items.Add([string]$fingerprint)
    }
    if (-not [string]::IsNullOrWhiteSpace($RemoveFingerprint) -and -not $removed) {
        throw 'Impossible de construire l''ACL attendue : l''ACE a supprimer est absente de la reference.'
    }
    if (-not [string]::IsNullOrWhiteSpace($AddFingerprint)) { [void]$items.Add($AddFingerprint) }
    return [string[]]$items.ToArray()
}

function Test-FingerprintSet {
    param([AllowEmptyCollection()][string[]]$Actual, [AllowEmptyCollection()][string[]]$Expected)
    return ((Get-FingerprintKey -Fingerprints $Actual) -ceq (Get-FingerprintKey -Fingerprints $Expected))
}

function Test-ExactAce {
    param(
        [Parameter(Mandatory = $true)]$Ace,
        [Parameter(Mandatory = $true)][string]$Sid,
        [Parameter(Mandatory = $true)][System.DirectoryServices.ActiveDirectoryRights]$Rights,
        [Parameter(Mandatory = $true)][guid]$ObjectType,
        [Parameter(Mandatory = $true)][System.DirectoryServices.ActiveDirectorySecurityInheritance]$Inheritance
    )
    return (
        (Get-SidString -IdentityReference $Ace.IdentityReference) -eq $Sid -and
        $Ace.AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow -and
        [int]$Ace.ActiveDirectoryRights -eq [int]$Rights -and
        -not [bool]$Ace.IsInherited -and
        $Ace.InheritanceType -eq $Inheritance -and
        [guid]$Ace.ObjectType -eq $ObjectType -and
        [guid]$Ace.InheritedObjectType -eq [guid]::Empty -and
        $Ace.PropagationFlags -eq [System.Security.AccessControl.PropagationFlags]::None
    )
}

function New-RestrictedRule {
    param([Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier]$Sid)
    $rights = [System.DirectoryServices.ActiveDirectoryRights]::ReadProperty -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty
    return [System.DirectoryServices.ActiveDirectoryAccessRule]::new(
        $Sid, $rights, [System.Security.AccessControl.AccessControlType]::Allow,
        $script:AttributeGuid, [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All)
}

function New-OriginalFullControlRule {
    param([Parameter(Mandatory = $true)][System.Security.Principal.SecurityIdentifier]$Sid)
    return [System.DirectoryServices.ActiveDirectoryAccessRule]::new(
        $Sid, [System.DirectoryServices.ActiveDirectoryRights]::GenericAll,
        [System.Security.AccessControl.AccessControlType]::Allow,
        [guid]::Empty, [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All)
}

#endregion

#region ----- Lecture / ecriture de la DACL ---------------------------------------------

function Get-RootSnapshot {
    param(
        [Parameter(Mandatory = $true)][string]$DomainDN,
        [Parameter(Mandatory = $true)][string]$DirectoryServer
    )

    $sm = [System.DirectoryServices.SecurityMasks]
    $acs = [System.Security.AccessControl.AccessControlSections]
    $attempts = @(
        @{ Masks = ($sm::Owner -bor $sm::Group -bor $sm::Dacl -bor $sm::Sacl); Sacl = $true },
        @{ Masks = ($sm::Owner -bor $sm::Group -bor $sm::Dacl); Sacl = $false }
    )
    if ($script:SaclUnavailable) { $attempts = @($attempts[1]) }

    $lastError = $null
    foreach ($attempt in $attempts) {
        $entry = [System.DirectoryServices.DirectoryEntry]::new(('LDAP://{0}/{1}' -f $DirectoryServer, $DomainDN))
        try {
            $entry.psbase.Options.SecurityMasks = $attempt.Masks
            $entry.psbase.RefreshCache(@('nTSecurityDescriptor'))
            $security = $entry.psbase.ObjectSecurity
            if ($null -eq $security) { throw 'nTSecurityDescriptor non retourne.' }

            $allSections = $acs::Owner -bor $acs::Group -bor $acs::Access
            $nonDaclSections = $acs::Owner -bor $acs::Group
            if ($attempt.Sacl) {
                $allSections = $allSections -bor $acs::Audit
                $nonDaclSections = $nonDaclSections -bor $acs::Audit
            }
            $accessRules = @($security.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
            return [pscustomobject]@{
                Server       = $DirectoryServer
                Security     = $security
                Sddl         = $security.GetSecurityDescriptorSddlForm($allSections)
                NonDaclSddl  = $security.GetSecurityDescriptorSddlForm($nonDaclSections)
                SaclIncluded = [bool]$attempt.Sacl
                AccessRules  = $accessRules
                Fingerprints = [string[]]@($accessRules | ForEach-Object { Get-AceFingerprint -Ace $_ })
            }
        }
        catch {
            $lastError = $_
            if ($attempt.Sacl) {
                $script:SaclUnavailable = $true
                Write-Log -Level 'WARN' -Message ("Lecture de la SACL impossible sur {0} ({1}) ; poursuite sans SACL. Executer avec SeSecurityPrivilege pour une sauvegarde complete." -f $DirectoryServer, $_.Exception.Message)
            }
        }
        finally { $entry.Dispose() }
    }
    throw $lastError
}

function Set-RootDacl {
    param(
        [Parameter(Mandatory = $true)][string]$DomainDN,
        [Parameter(Mandatory = $true)][string]$DirectoryServer,
        [Parameter(Mandatory = $true)][System.DirectoryServices.ActiveDirectorySecurity]$Security
    )
    $entry = [System.DirectoryServices.DirectoryEntry]::new(('LDAP://{0}/{1}' -f $DirectoryServer, $DomainDN))
    try {
        # N'ecrire que la DACL ; le proprietaire, le groupe et la SACL ne sont jamais envoyes.
        $entry.psbase.Options.SecurityMasks = [System.DirectoryServices.SecurityMasks]::Dacl
        $entry.psbase.ObjectSecurity = $Security
        $entry.psbase.CommitChanges()
    }
    finally { $entry.Dispose() }
}

function Remove-ExactAccessRule {
    # v1.1.0 : RemoveAccessRuleSpecific() retourne void ; le resultat est verifie par recomptage.
    param(
        [Parameter(Mandatory = $true)][System.DirectoryServices.ActiveDirectorySecurity]$Security,
        [Parameter(Mandatory = $true)]$Rule
    )
    $target = Get-AceFingerprint -Ace $Rule
    $countOf = {
        @($Security.GetAccessRules($true, $false, [System.Security.Principal.SecurityIdentifier]) |
            Where-Object { (Get-AceFingerprint -Ace $_) -ceq $target }).Count
    }
    $before = & $countOf
    if ($before -ne 1) { throw ("ACE cible presente {0} fois dans le descripteur en memoire ; retrait annule." -f $before) }
    $Security.RemoveAccessRuleSpecific($Rule)
    $after = & $countOf
    if ($after -ne 0) { throw 'RemoveAccessRuleSpecific n a pas retire l ACE cible du descripteur en memoire.' }
}

function Get-EkaRules {
    param([Parameter(Mandatory = $true)]$Snapshot, [Parameter(Mandatory = $true)][string]$Sid)
    return @($Snapshot.AccessRules | Where-Object { (Get-SidString -IdentityReference $_.IdentityReference) -eq $Sid })
}

#endregion

#region ----- Contexte et controles de sante --------------------------------------------

function Initialize-Context {
    Import-Module ActiveDirectory -ErrorAction Stop

    $domain = Get-ADDomain -Server $Server -ErrorAction Stop
    $forest = Get-ADForest -Server $Server -ErrorAction Stop
    if ($domain.DNSRoot -ine $forest.RootDomain) {
        throw ("Le DC '{0}' appartient au domaine '{1}', alors que le script cible exclusivement la racine de foret '{2}'." -f $Server, $domain.DNSRoot, $forest.RootDomain)
    }

    $rootDomain = Get-ADDomain -Identity $forest.RootDomain -Server $Server -ErrorAction Stop
    $domainController = Get-ADDomainController -Identity $Server -Server $Server -ErrorAction Stop
    if ($domainController.IsReadOnly) {
        throw ("Le DC cible '{0}' est un RODC. Un DC inscriptible est obligatoire." -f $domainController.HostName)
    }

    $ekaSid = [System.Security.Principal.SecurityIdentifier]::new(('{0}-527' -f $rootDomain.DomainSID.Value))
    $ekaGroup = Get-ADGroup -Identity $ekaSid.Value -Server $Server -ErrorAction Stop
    if ($ekaGroup.SID.Value -ne $ekaSid.Value) {
        throw 'Le SID du groupe Enterprise Key Admins ne correspond pas au SID attendu se terminant par -527.'
    }

    $rootDse = Get-ADRootDSE -Server $Server -ErrorAction Stop
    $schemaObject = Get-ADObject -Identity $rootDse.schemaNamingContext -Server $Server -Properties objectVersion -ErrorAction Stop
    $domainControllers = @(Get-ADDomainController -Filter * -Server $Server -ErrorAction Stop | Sort-Object -Property HostName)
    if ($domainControllers.Count -lt 1) { throw 'Aucun controleur de domaine n''a ete retourne pour le domaine racine.' }

    $script:Context = [pscustomobject]@{
        Server            = [string]$domainController.HostName
        DomainDNSRoot     = [string]$rootDomain.DNSRoot
        DomainDN          = [string]$rootDomain.DistinguishedName
        DomainSID         = [string]$rootDomain.DomainSID.Value
        ForestRoot        = [string]$forest.RootDomain
        EKAGroupSID       = [string]$ekaSid.Value
        EKAGroupDN        = [string]$ekaGroup.DistinguishedName
        SchemaVersion     = [int]$schemaObject.objectVersion
        SchemaDN          = [string]$rootDse.schemaNamingContext
        DomainControllers = $domainControllers
    }

    Write-Log -Message ("DC explicite normalise : {0} ; domaine racine : {1} ; schema : {2}" -f $script:Context.Server, $script:Context.DomainDNSRoot, $script:Context.SchemaVersion)
    Write-Log -Message ("Enterprise Key Admins : SID {0} ; DN {1}" -f $script:Context.EKAGroupSID, $script:Context.EKAGroupDN)
    Write-Log -Message ("FSMO foret : SchemaMaster={0} ; DomainNamingMaster={1}" -f $forest.SchemaMaster, $forest.DomainNamingMaster)
    Write-Log -Message ("FSMO domaine : PDC={0} ; RID={1} ; Infrastructure={2}" -f $rootDomain.PDCEmulator, $rootDomain.RIDMaster, $rootDomain.InfrastructureMaster)
}

function Invoke-NativeCommand {
    # v1.1.0 : sous PS 5.1, stderr redirige + ErrorActionPreference=Stop leve une exception.
    param([Parameter(Mandatory = $true)][string]$Name, [Parameter(Mandatory = $true)][string[]]$Arguments)
    $command = Get-Command -Name $Name -CommandType Application -ErrorAction Stop | Select-Object -First 1
    $previous = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = @(& $command.Source @Arguments 2>&1 | ForEach-Object { [string]$_ })
        $exitCode = $LASTEXITCODE
    }
    finally { $ErrorActionPreference = $previous }
    return [pscustomobject]@{
        Name     = $Name
        ExitCode = $exitCode
        Lines    = [string[]]$output
        Output   = [string]::Join([Environment]::NewLine, [string[]]$output)
    }
}

function Add-HealthResult {
    param(
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)][bool]$Passed,
        [Parameter(Mandatory = $true)][string]$Details,
        [Parameter(Mandatory = $true)][bool]$Blocking
    )
    if ($Passed) { Add-Check -Name $Name -Status 'PASS' -Details $Details -Blocking $Blocking }
    elseif ($Blocking) { Add-Check -Name $Name -Status 'FAIL' -Details $Details -Blocking $true }
    else { Add-Check -Name $Name -Status 'WARN' -Details $Details -Blocking $false }
}

function Get-ShortOutput {
    param([string]$Text, [int]$Max = 1500)
    $flat = ($Text -replace '\s+', ' ').Trim()
    if ($flat.Length -gt $Max) { return $flat.Substring(0, $Max) + ' [...]' }
    return $flat
}

function Invoke-HealthChecks {
    param([Parameter(Mandatory = $true)][string]$Prefix, [Parameter(Mandatory = $true)][bool]$Blocking)

    # --- repadmin /replsummary : seules les lignes "<DC> <delta> <echecs> / <total> <erreur>" sont lues.
    try {
        $summary = Invoke-NativeCommand -Name 'repadmin.exe' -Arguments @('/replsummary', $script:Context.Server)
        $rowRegex = '^\s*(?<dc>\S+)\s+(?<delta>\S.*?)\s+(?<fails>\d+)\s*/\s*(?<total>\d+)\s+(?<err>\d+)\s*$'
        $rows = @($summary.Lines | ForEach-Object { [regex]::Match($_, $rowRegex) } | Where-Object { $_.Success })
        $failing = @($rows | Where-Object { [int]$_.Groups['fails'].Value -gt 0 -or [int]$_.Groups['err'].Value -gt 0 })
        $pass = ($summary.ExitCode -eq 0 -and $rows.Count -gt 0 -and $failing.Count -eq 0)
        $detail = "repadmin /replsummary ; code=$($summary.ExitCode) ; lignes DC=$($rows.Count) ; lignes en echec=$($failing.Count)"
        if (-not $pass) { $detail += " ; sortie: $(Get-ShortOutput $summary.Output)" }
        Add-HealthResult -Name ("{0} - Resume replication" -f $Prefix) -Passed $pass -Details $detail -Blocking $Blocking
    }
    catch {
        Add-HealthResult -Name ("{0} - Resume replication" -f $Prefix) -Passed $false -Details ("Controle impossible : {0}" -f $_.Exception.Message) -Blocking $Blocking
    }

    # --- repadmin /showrepl * /csv : analyse de la colonne "Number of Failures".
    try {
        $show = Invoke-NativeCommand -Name 'repadmin.exe' -Arguments @('/showrepl', '*', '/csv')
        $csvLines = @($show.Lines | Where-Object { $_ -match '^showrepl_' })
        $data = @()
        if ($csvLines.Count -gt 1) { $data = @($csvLines | ConvertFrom-Csv) }
        $errorRows = @($csvLines | Where-Object { $_ -match '^showrepl_ERROR' })
        $failedLinks = @($data | Where-Object { $_.'showrepl_COLUMNS' -eq 'showrepl_INFO' -and [int]("0" + $_.'Number of Failures') -gt 0 })
        $pass = ($show.ExitCode -eq 0 -and $data.Count -gt 0 -and $errorRows.Count -eq 0 -and $failedLinks.Count -eq 0)
        $detail = "repadmin /showrepl * /csv ; code=$($show.ExitCode) ; liens=$($data.Count) ; liens en echec=$($failedLinks.Count) ; DC injoignables=$($errorRows.Count)"
        if (-not $pass) {
            $sample = @($failedLinks | Select-Object -First 5 | ForEach-Object { '{0}<-{1} [{2}] {3}' -f $_.'Destination DSA', $_.'Source DSA', $_.'Naming Context', $_.'Last Failure Status' })
            $detail += " ; $($sample -join ' | ')"
            if ($errorRows.Count -gt 0) { $detail += " ; $(Get-ShortOutput ($errorRows -join ' ') 600)" }
        }
        Add-HealthResult -Name ("{0} - Liens de replication" -f $Prefix) -Passed $pass -Details $detail -Blocking $Blocking
    }
    catch {
        Add-HealthResult -Name ("{0} - Liens de replication" -f $Prefix) -Passed $false -Details ("Controle impossible : {0}" -f $_.Exception.Message) -Blocking $Blocking
    }

    # --- dcdiag cible explicitement le DC (et non la machine locale) ; SystemLog exclu (bruit non lie).
    try {
        $dcdiag = Invoke-NativeCommand -Name 'dcdiag.exe' -Arguments @(("/s:{0}" -f $script:Context.Server), '/e', '/q', '/skip:SystemLog')
        $hasErrors = -not [string]::IsNullOrWhiteSpace($dcdiag.Output)
        $pass = ($dcdiag.ExitCode -eq 0 -and -not $hasErrors)
        $detail = "dcdiag /s:$($script:Context.Server) /e /q /skip:SystemLog ; code=$($dcdiag.ExitCode) ; sortie non vide=$hasErrors"
        if ($hasErrors) { $detail += " ; sortie: $(Get-ShortOutput $dcdiag.Output)" }
        Add-HealthResult -Name ("{0} - DCDIAG" -f $Prefix) -Passed $pass -Details $detail -Blocking $Blocking
    }
    catch {
        Add-HealthResult -Name ("{0} - DCDIAG" -f $Prefix) -Passed $false -Details ("Controle impossible : {0}" -f $_.Exception.Message) -Blocking $Blocking
    }
}

function Test-DnsPrerequisites {
    param([Parameter(Mandatory = $true)][bool]$Blocking)
    try {
        $dcRecords = @(Resolve-DnsName -Name $script:Context.Server -Type A_AAAA -ErrorAction Stop | Where-Object { $_.IPAddress })
        $srvRecords = @(Resolve-DnsName -Name ("_ldap._tcp.dc._msdcs.{0}" -f $script:Context.ForestRoot) -Type SRV -ErrorAction Stop | Where-Object { $_.Type -eq 'SRV' })
        $targets = @($srvRecords | ForEach-Object { $_.NameTarget.TrimEnd('.').ToLowerInvariant() })
        $serverListed = $targets -contains $script:Context.Server.ToLowerInvariant()
        $pass = ($dcRecords.Count -gt 0 -and $srvRecords.Count -gt 0 -and $serverListed)
        $detail = "Adresses du DC=$($dcRecords.Count) ; SRV LDAP=$($srvRecords.Count) ; DC cible enregistre dans les SRV=$serverListed"
        Add-HealthResult -Name 'DNS AD' -Passed $pass -Details $detail -Blocking $Blocking
    }
    catch {
        Add-HealthResult -Name 'DNS AD' -Passed $false -Details ("Resolution DNS impossible : {0}" -f $_.Exception.Message) -Blocking $Blocking
    }
}

function Test-SchemaAndDcVersions {
    param([Parameter(Mandatory = $true)][bool]$Blocking)

    $schemaPass = ($script:Context.SchemaVersion -ge $MinimumSchemaVersion)
    Add-HealthResult -Name 'Version du schema AD' -Passed $schemaPass -Details ("objectVersion={0} ; minimum={1} ; aucune mise a jour du schema ne sera effectuee." -f $script:Context.SchemaVersion, $MinimumSchemaVersion) -Blocking $Blocking

    $non2016 = @($script:Context.DomainControllers | Where-Object { [string]$_.OperatingSystem -notmatch 'Windows Server 2016' })
    $dcSummary = @($script:Context.DomainControllers | ForEach-Object { '{0} [{1}]' -f $_.HostName, $_.OperatingSystem }) -join '; '
    $detail = "DC inventorie(s)=$($script:Context.DomainControllers.Count) ; hors 2016=$($non2016.Count) ; $dcSummary"
    if ($RequireServer2016Only) {
        Add-HealthResult -Name 'Systeme des DC du domaine racine' -Passed ($non2016.Count -eq 0) -Details $detail -Blocking $Blocking
    }
    else {
        Add-Check -Name 'Systeme des DC du domaine racine' -Status 'INFO' -Details $detail
    }
}

function Test-RootDomainAcl {
    $script:InitialSnapshot = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
    $saclNote = if ($script:InitialSnapshot.SaclIncluded) { 'SACL incluse' } else { 'SACL NON incluse (privilege manquant)' }
    Add-Check -Name 'Lecture de la DACL et sauvegarde SDDL' -Status $(if ($script:InitialSnapshot.SaclIncluded) { 'PASS' } else { 'WARN' }) -Details ("Lecture reussie sur {0} ; ACE inventoriees={1} ; {2}" -f $script:Context.Server, $script:InitialSnapshot.AccessRules.Count, $saclNote)

    $sid = $script:Context.EKAGroupSID
    $ekaRules = @(Get-EkaRules -Snapshot $script:InitialSnapshot -Sid $sid)
    $genericAll = [System.DirectoryServices.ActiveDirectoryRights]::GenericAll
    $inheritAll = [System.DirectoryServices.ActiveDirectorySecurityInheritance]::All
    $targetFull = @($ekaRules | Where-Object { Test-ExactAce -Ace $_ -Sid $sid -Rights $genericAll -ObjectType ([guid]::Empty) -Inheritance $inheritAll })
    $restrictedRule = New-RestrictedRule -Sid ([System.Security.Principal.SecurityIdentifier]::new($sid))
    $restrictedFingerprint = Get-AceFingerprint -Ace $restrictedRule
    $targetRestricted = @($ekaRules | Where-Object { (Get-AceFingerprint -Ace $_) -ceq $restrictedFingerprint })

    $fullMask = [int]$genericAll
    $requiredMask = [int]([System.DirectoryServices.ActiveDirectoryRights]::ReadProperty -bor [System.DirectoryServices.ActiveDirectoryRights]::WriteProperty)
    $overbroad = @($ekaRules | Where-Object {
        $v = [int]$_.ActiveDirectoryRights
        (($v -band $fullMask) -eq $fullMask) -and -not [bool]$_.IsInherited -and
        -not (Test-ExactAce -Ace $_ -Sid $sid -Rights $genericAll -ObjectType ([guid]::Empty) -Inheritance $inheritAll)
    })
    $broadAttribute = @($ekaRules | Where-Object {
        $v = [int]$_.ActiveDirectoryRights
        (($v -band $requiredMask) -eq $requiredMask) -and ([guid]$_.ObjectType -eq $script:AttributeGuid) -and
        ($_.InheritanceType -eq $inheritAll) -and ((Get-AceFingerprint -Ace $_) -cne $restrictedFingerprint) -and -not [bool]$_.IsInherited
    })

    $script:AclFacts = [pscustomobject]@{
        EKA                         = $ekaRules
        TargetFullControl           = $targetFull
        TargetRestricted            = $targetRestricted
        OverbroadFullControl        = $overbroad
        NonExactAttributeDelegation = $broadAttribute
        RestrictedRule              = $restrictedRule
        RestrictedFingerprint       = $restrictedFingerprint
    }

    foreach ($rule in $ekaRules) { Write-Log -Message ("ACE EKA : {0}" -f (Get-AceFingerprint -Ace $rule)) }

    if ($Mode -eq 'Remediation') {
        $fullPass = ($targetFull.Count -eq 1 -and $overbroad.Count -eq 0)
        Add-HealthResult -Name 'Identification exacte de l ACE GenericAll' -Passed $fullPass -Details ("ACE cible exacte=$($targetFull.Count) ; autre ACE explicite EKA couvrant GenericAll=$($overbroad.Count) ; attendu : exactement une ACE GenericAll, Allow, explicite, All, GUID vides") -Blocking $true
        $restrictedPass = ($targetRestricted.Count -le 1 -and $broadAttribute.Count -eq 0)
        Add-HealthResult -Name 'ACE restreinte existante / absence de doublon' -Passed $restrictedPass -Details ("ACE exacte ReadProperty+WriteProperty=$($targetRestricted.Count) ; delegation proche mais non equivalente=$($broadAttribute.Count)") -Blocking $true
    }
    else {
        Add-Check -Name 'Inventaire des ACE Enterprise Key Admins' -Status 'INFO' -Details ("ACE EKA=$($ekaRules.Count) ; GenericAll cible exacte=$($targetFull.Count) ; ACE restreinte exacte=$($targetRestricted.Count) ; autres GenericAll explicites=$($overbroad.Count)")
    }
}

function Test-DomainAclConvergence {
    param([Parameter(Mandatory = $true)][string]$ExpectedKey, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ExpectedNonDaclSddl)
    $mismatches = New-Object 'System.Collections.Generic.List[string]'
    foreach ($dc in $script:Context.DomainControllers) {
        try {
            $snapshot = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $dc.HostName
            if ((Get-FingerprintKey -Fingerprints $snapshot.Fingerprints) -cne $ExpectedKey) {
                [void]$mismatches.Add(("{0}: DACL differente" -f $dc.HostName))
            }
            if ($snapshot.NonDaclSddl -cne $ExpectedNonDaclSddl) {
                [void]$mismatches.Add(("{0}: proprietaire/groupe/SACL differents" -f $dc.HostName))
            }
        }
        catch { [void]$mismatches.Add(("{0}: lecture impossible ({1})" -f $dc.HostName, $_.Exception.Message)) }
    }
    return [pscustomobject]@{
        Converged  = ($mismatches.Count -eq 0)
        Details    = if ($mismatches.Count -eq 0) { 'DACL et proprietaire/groupe/SACL identiques sur tous les DC du domaine racine.' } else { $mismatches -join '; ' }
        Mismatches = $mismatches.ToArray()
    }
}

function Invoke-Preflight {
    $blockingHealth = ($Mode -eq 'Remediation')
    Test-SchemaAndDcVersions -Blocking $blockingHealth
    Test-DnsPrerequisites -Blocking $blockingHealth
    Invoke-HealthChecks -Prefix 'Pre-intervention' -Blocking $blockingHealth
    Test-RootDomainAcl

    if ($Mode -ne 'Rollback') {
        $initialKey = Get-FingerprintKey -Fingerprints $script:InitialSnapshot.Fingerprints
        $convergence = Test-DomainAclConvergence -ExpectedKey $initialKey -ExpectedNonDaclSddl $script:InitialSnapshot.NonDaclSddl
        Add-HealthResult -Name 'Coherence initiale de l ACL entre DC' -Passed $convergence.Converged -Details $convergence.Details -Blocking $true
    }

    if ($Mode -eq 'Audit') {
        $f = $script:AclFacts
        $fullCount = $f.TargetFullControl.Count
        $restrictedCount = $f.TargetRestricted.Count
        $clean = ($f.OverbroadFullControl.Count -eq 0 -and $f.NonExactAttributeDelegation.Count -eq 0)
        if ($clean -and $fullCount -eq 0 -and $restrictedCount -eq 1) {
            Add-Check -Name 'Conformite de la DACL racine' -Status 'PASS' -Details 'ACE GenericAll cible absente ; ACE restreinte unique presente ; aucune autre ACE EKA trop large detectee.'
        }
        elseif ($clean -and $fullCount -eq 1 -and $restrictedCount -le 1) {
            Add-Check -Name 'Conformite de la DACL racine' -Status 'WARN' -Details ("Etat pre-remediation : une ACE GenericAll exacte est presente et identifiable ; ACE restreinte exacte=$restrictedCount. Remediation applicable.")
        }
        else {
            Add-Check -Name 'Conformite de la DACL racine' -Status 'FAIL' -Details ("Etat inattendu : GenericAll cible=$fullCount ; ACE restreinte=$restrictedCount ; ACE EKA trop large supplementaire=$($f.OverbroadFullControl.Count) ; delegation proche non equivalente=$($f.NonExactAttributeDelegation.Count)")
        }
    }
}

function Get-BlockingFailures { return @($script:Checks | Where-Object { $_.Blocking -and $_.Status -eq 'FAIL' }) }

function Assert-NoBlockingFailures {
    $failures = @(Get-BlockingFailures)
    if ($failures.Count -gt 0) {
        throw ("Prerequis non satisfaits : {0}. Aucune ecriture AD effectuee." -f (($failures | ForEach-Object { $_.Name }) -join ', '))
    }
}

#endregion

#region ----- Checklist fonctionnelle et manifeste ---------------------------------------

function Save-TransactionManifest {
    if ($null -eq $script:Manifest) { return }
    $script:Manifest.UpdatedUtc = [DateTime]::UtcNow.ToString('o')
    Write-JsonFile -Path $script:ManifestPath -InputObject $script:Manifest
}

function New-FunctionalChecklist {
    param([string]$Directory = $script:WorkDirectoryFull)
    $path = Join-Path -Path $Directory -ChildPath 'Functional-Tests-Checklist.csv'
    if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    $defs = @(
        @('T01','Authentification utilisateur AD classique','Toujours'),
        @('T02','Authentification Kerberos','Toujours'),
        @('T03','Authentification d un compte privilegie Tier 0','Toujours'),
        @('T04','Application d une GPO','Toujours'),
        @('T05','Modification d un objet AD par un administrateur autorise','Toujours'),
        @('T06','Windows Hello for Business : authentification','Si deployee'),
        @('T07','Enregistrement d une nouvelle cle WHfB','Si utilise'),
        @('T08','Authentification hybride Entra ID','Si utilisee'),
        @('T09','Fonctionnalites utilisant msDS-KeyCredentialLink','Selon l environnement'),
        @('T10','Replication AD multisite','Toujours'),
        @('T11','Conformite de l ACL Enterprise Key Admins a la racine','Toujours'),
        @('T12','Non-regression des delegations AD','Toujours'),
        @('T13','Echantillon d objets descendants : OU, utilisateurs, ordinateurs, services et OU Tier 0 (DN dans la preuve)','Toujours'),
        @('T14','CN=Keys, AdminSDHolder et comptes proteges : permissions legitimes conservees','Toujours'),
        @('T15','Test negatif en laboratoire : EKA seul ne peut pas modifier arbitrairement un objet','Laboratoire uniquement')
    )
    $tests = foreach ($d in $defs) {
        [pscustomobject]@{ ID = $d[0]; Test = $d[1]; Applicabilite = $d[2]; ResultatAvant = ''; PreuveAvant = ''; ResultatApres = ''; PreuveApres = '' }
    }
    $tests | Export-Csv -LiteralPath $path -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
    return $path
}

function Test-FunctionalResults {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][ValidateSet('Avant', 'Apres')][string]$Phase,
        [bool]$RequireComplete = $false
    )
    $checkName = "Tests fonctionnels $Phase"
    $softStatus = if ($RequireComplete) { 'FAIL' } else { 'WARN' }
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        Add-Check -Name $checkName -Status $softStatus -Details ("Checklist absente : {0}" -f $Path) -Blocking $RequireComplete
        return $false
    }
    $resultField = "Resultat$Phase"
    $evidenceField = "Preuve$Phase"
    try {
        $rows = @(Import-Csv -LiteralPath $Path -ErrorAction Stop)
        if ($rows.Count -gt 0 -and -not ($rows[0].PSObject.Properties.Name -contains $resultField)) {
            throw ("colonne '{0}' absente" -f $resultField)
        }
        $value = { param($r, $f) ([string]$r.$f).Trim().ToUpperInvariant() }
        $ids = @($rows | ForEach-Object { [string]$_.ID })
        $missing = @($script:ChecklistIds | Where-Object { $ids -notcontains $_ })
        $duplicates = @($rows | Group-Object -Property ID | Where-Object { $_.Count -gt 1 })
        $invalid = @($rows | Where-Object { (& $value $_ $resultField) -notin @('', 'PASS', 'FAIL', 'N/A') })
        $failed = @($rows | Where-Object { (& $value $_ $resultField) -eq 'FAIL' })
        $pending = @($rows | Where-Object { (& $value $_ $resultField) -eq '' })
        $unjustifiedNA = @($rows | Where-Object { (& $value $_ $resultField) -eq 'N/A' -and [string]::IsNullOrWhiteSpace([string]$_.$evidenceField) })

        if ($failed.Count -gt 0 -or $duplicates.Count -gt 0 -or $invalid.Count -gt 0) {
            Add-Check -Name $checkName -Status 'FAIL' -Details ("Echecs={0} ; doublons ID={1} ; resultats invalides={2}. Evaluer le rollback." -f (($failed | ForEach-Object { $_.ID }) -join ','), $duplicates.Count, $invalid.Count) -Blocking $RequireComplete
            return $false
        }
        if ($missing.Count -gt 0 -or $pending.Count -gt 0 -or $unjustifiedNA.Count -gt 0) {
            Add-Check -Name $checkName -Status $softStatus -Details ("Validation incomplete ; manquants={0} ; en attente={1} ; N/A sans justification={2}. Valeurs autorisees : PASS, FAIL, N/A." -f ($missing -join ','), $pending.Count, $unjustifiedNA.Count) -Blocking $RequireComplete
            return $false
        }
        Add-Check -Name $checkName -Status 'PASS' -Details 'Tous les tests sont PASS ou N/A motive.' -Blocking $RequireComplete
        return $true
    }
    catch {
        Add-Check -Name $checkName -Status 'FAIL' -Details ("Lecture du CSV impossible : {0}" -f $_.Exception.Message) -Blocking $RequireComplete
        return $false
    }
}

function New-TransactionBackup {
    param([Parameter(Mandatory = $true)]$Snapshot, [Parameter(Mandatory = $true)]$TargetAce, [Parameter(Mandatory = $true)][bool]$RestrictedAceExisted)

    if (Test-Path -LiteralPath $script:ManifestPath) {
        throw ("Un manifeste existe deja dans '{0}'. Utiliser un nouveau WorkDirectory." -f $script:ManifestPath)
    }
    $sddlPath = Join-Path -Path $script:WorkDirectoryFull -ChildPath 'DomainRoot-SDDL.txt'
    $aceXmlPath = Join-Path -Path $script:WorkDirectoryFull -ChildPath 'DomainRoot-ACE.xml'
    foreach ($reservedPath in @($sddlPath, $aceXmlPath)) {
        if (Test-Path -LiteralPath $reservedPath) { throw ("Fichier de sauvegarde deja present : {0}. Utiliser un nouveau WorkDirectory." -f $reservedPath) }
    }

    $fullFingerprint = Get-AceFingerprint -Ace (New-OriginalFullControlRule -Sid ([System.Security.Principal.SecurityIdentifier]::new($script:Context.EKAGroupSID)))
    if ($fullFingerprint -cne (Get-AceFingerprint -Ace $TargetAce)) {
        throw 'L ACE sauvegardee ne correspond pas a la regle GenericAll attendue ; arret avant ecriture.'
    }

    Write-Utf8File -Path $sddlPath -Text $Snapshot.Sddl
    @($Snapshot.AccessRules) | Export-Clixml -LiteralPath $aceXmlPath -Depth 5 -WhatIf:$false -Confirm:$false

    $sddlHash = Get-TextSha256 -Text $Snapshot.Sddl
    if ((Get-TextSha256 -Text ([System.IO.File]::ReadAllText($sddlPath))) -cne $sddlHash) {
        throw 'La verification SHA-256 de la sauvegarde SDDL a echoue.'
    }

    $script:Manifest = [pscustomobject]@{
        ManifestVersion                = 1
        TransactionId                  = [guid]::NewGuid().ToString()
        State                          = 'Prepared'
        CreatedUtc                     = [DateTime]::UtcNow.ToString('o')
        UpdatedUtc                     = [DateTime]::UtcNow.ToString('o')
        ScriptVersion                  = $script:AppVersion
        ChangeTicket                   = $ChangeTicket
        Operator                       = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
        Server                         = $script:Context.Server
        DomainDNSRoot                  = $script:Context.DomainDNSRoot
        DomainDN                       = $script:Context.DomainDN
        DomainSID                      = $script:Context.DomainSID
        EKAGroupSID                    = $script:Context.EKAGroupSID
        SchemaVersionBefore            = $script:Context.SchemaVersion
        AttributeGUID                  = $script:AttributeGuid.ToString('D')
        SaclIncluded                   = [bool]$Snapshot.SaclIncluded
        InitialSddlFile                = 'DomainRoot-SDDL.txt'
        InitialSddlSha256              = $sddlHash
        AceInventoryFile               = 'DomainRoot-ACE.xml'
        InitialNonDaclSddl             = $Snapshot.NonDaclSddl
        InitialDaclFingerprints        = [string[]]$Snapshot.Fingerprints
        InitialDaclFingerprintSha256   = Get-TextSha256 -Text (Get-FingerprintKey -Fingerprints $Snapshot.Fingerprints)
        OriginalFullControlFingerprint = $fullFingerprint
        RestrictedAceFingerprint       = $script:AclFacts.RestrictedFingerprint
        RestrictedAceExistedBefore     = $RestrictedAceExisted
        OriginalRule                   = [pscustomobject]@{
            SID = $script:Context.EKAGroupSID; Rights = [int][System.DirectoryServices.ActiveDirectoryRights]::GenericAll
            AccessControlType = 'Allow'; IsInherited = $false; InheritanceType = 'All'; PropagationFlags = 'None'
            ObjectType = ([guid]::Empty).ToString('D'); InheritedObjectType = ([guid]::Empty).ToString('D')
        }
        ChangeApprovedByOperator       = [bool]$ChangeApproved
        SystemStateBackupAttested      = [bool]$SystemStateBackupVerified
        WriteDACLAttested              = [bool]$WriteDACLVerified
        RollbackLabTestAttested        = [bool]$RollbackTestedInLab
        FunctionalPlanAttested         = [bool]$FunctionalTestPlanApproved
    }
    Save-TransactionManifest
    Add-Check -Name 'Sauvegarde ACL avant changement' -Status 'PASS' -Details ("SDDL verifie (SHA-256 {0}) ; inventaire ACE XML ; manifeste ecrit dans {1}" -f $sddlHash, $script:WorkDirectoryFull) -Blocking $true
}

function Read-AndValidateManifest {
    if (-not (Test-Path -LiteralPath $script:ManifestPath -PathType Leaf)) {
        throw ("Manifeste absent : {0}. Le retour arriere exige les fichiers de la transaction originale." -f $script:ManifestPath)
    }
    $manifest = Get-Content -LiteralPath $script:ManifestPath -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ([int]$manifest.ManifestVersion -ne 1) { throw 'Version de manifeste non prise en charge.' }
    if ([string]$manifest.Server -ine $script:Context.Server) {
        throw ("DC different de celui de la transaction. Manifeste={0} ; demande={1}. Reutiliser le meme DC." -f $manifest.Server, $script:Context.Server)
    }
    if ([string]$manifest.DomainDN -ine $script:Context.DomainDN -or [string]$manifest.DomainSID -ine $script:Context.DomainSID -or [string]$manifest.EKAGroupSID -ine $script:Context.EKAGroupSID) {
        throw 'Le domaine ou le SID EKA ne correspond pas au manifeste ; rollback refuse.'
    }
    if ([string]$manifest.AttributeGUID -ine $script:AttributeGuid.ToString('D')) { throw 'Le GUID de msDS-KeyCredentialLink du manifeste ne correspond pas au script.' }

    $sddlPath = Join-Path -Path $script:WorkDirectoryFull -ChildPath ([string]$manifest.InitialSddlFile)
    if (-not (Test-Path -LiteralPath $sddlPath -PathType Leaf)) { throw ("Sauvegarde SDDL absente : {0}" -f $sddlPath) }
    if ((Get-TextSha256 -Text ([System.IO.File]::ReadAllText($sddlPath))) -cne [string]$manifest.InitialSddlSha256) {
        throw 'La sauvegarde SDDL ne correspond plus au SHA-256 du manifeste ; rollback refuse.'
    }
    $initialFingerprints = [string[]]@($manifest.InitialDaclFingerprints)
    if ([string]::IsNullOrWhiteSpace([string]$manifest.OriginalFullControlFingerprint) -or $initialFingerprints.Count -lt 1) {
        throw 'Les donnees ACL de reference du manifeste sont incompletes.'
    }
    if ((Get-TextSha256 -Text (Get-FingerprintKey -Fingerprints $initialFingerprints)) -cne [string]$manifest.InitialDaclFingerprintSha256) {
        throw 'Les fingerprints de la DACL initiale ne correspondent pas au hash du manifeste.'
    }
    $fullCount = @($initialFingerprints | Where-Object { $_ -ceq [string]$manifest.OriginalFullControlFingerprint }).Count
    $restrictedCount = @($initialFingerprints | Where-Object { $_ -ceq [string]$manifest.RestrictedAceFingerprint }).Count
    $expectedRestrictedCount = if ([bool]$manifest.RestrictedAceExistedBefore) { 1 } else { 0 }
    if ($fullCount -ne 1 -or $restrictedCount -ne $expectedRestrictedCount) {
        throw 'Les fingerprints EKA du manifeste ne correspondent pas a la sauvegarde declaree.'
    }
    $sidObj = [System.Security.Principal.SecurityIdentifier]::new([string]$manifest.EKAGroupSID)
    if ((Get-AceFingerprint -Ace (New-OriginalFullControlRule -Sid $sidObj)) -cne [string]$manifest.OriginalFullControlFingerprint -or
        (Get-AceFingerprint -Ace (New-RestrictedRule -Sid $sidObj)) -cne [string]$manifest.RestrictedAceFingerprint) {
        throw 'Les fingerprints sauvegardes ne correspondent pas aux ACE attendues pour le SID et l attribut cibles.'
    }
    $o = $manifest.OriginalRule
    $valid = ([string]$o.SID -eq [string]$manifest.EKAGroupSID -and [int]$o.Rights -eq [int][System.DirectoryServices.ActiveDirectoryRights]::GenericAll -and
        [string]$o.AccessControlType -eq 'Allow' -and -not [bool]$o.IsInherited -and [string]$o.InheritanceType -eq 'All' -and
        [string]$o.PropagationFlags -eq 'None' -and [guid]$o.ObjectType -eq [guid]::Empty -and [guid]$o.InheritedObjectType -eq [guid]::Empty)
    if (-not $valid) { throw 'Les proprietes de l ACE initiale sauvegardee sont invalides ; rollback refuse.' }

    if ($null -ne $manifest.PSObject.Properties['SaclIncluded'] -and [bool]$manifest.SaclIncluded -ne [bool]$script:InitialSnapshot.SaclIncluded) {
        throw 'La SACL etait lisible lors de la transaction mais pas maintenant (ou inversement) : relancer avec le meme niveau de privilege.'
    }
    $script:Manifest = $manifest
    Add-Check -Name 'Integrite du manifeste et du SDDL' -Status 'PASS' -Details ("Transaction {0} ; etat enregistre={1} ; SDDL SHA-256 valide." -f $manifest.TransactionId, $manifest.State) -Blocking $true
}

#endregion

#region ----- Validation post-ecriture ---------------------------------------------------

function Invoke-ReplicationWait {
    param([Parameter(Mandatory = $true)][string]$ExpectedKey, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ExpectedNonDaclSddl, [Parameter(Mandatory = $true)][string]$Label)
    $deadline = (Get-Date).AddMinutes($ReplicationTimeoutMinutes)
    while ($true) {
        $convergence = Test-DomainAclConvergence -ExpectedKey $ExpectedKey -ExpectedNonDaclSddl $ExpectedNonDaclSddl
        if ($convergence.Converged) {
            Add-Check -Name ("{0} - Convergence ACL multi-DC" -f $Label) -Status 'PASS' -Details $convergence.Details -Blocking $true
            return $true
        }
        if ((Get-Date) -ge $deadline) { break }
        Write-Log -Level 'WARN' -Message ("{0} - convergence en attente : {1}" -f $Label, $convergence.Details)
        Start-Sleep -Seconds 15
    }
    Add-Check -Name ("{0} - Convergence ACL multi-DC" -f $Label) -Status 'FAIL' -Details ("Delai de {0} minute(s) depasse : {1}" -f $ReplicationTimeoutMinutes, $convergence.Details) -Blocking $true
    return $false
}

function Invoke-PostValidation {
    param([Parameter(Mandatory = $true)][string[]]$ExpectedFingerprints, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ExpectedNonDaclSddl, [Parameter(Mandatory = $true)][string]$Label)

    $failuresBefore = @(Get-BlockingFailures).Count
    $localSnapshot = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
    $localPass = ((Test-FingerprintSet -Actual $localSnapshot.Fingerprints -Expected $ExpectedFingerprints) -and ($localSnapshot.NonDaclSddl -ceq $ExpectedNonDaclSddl))
    Add-HealthResult -Name ("{0} - Verification ACL locale" -f $Label) -Passed $localPass -Details ("DACL attendue et proprietaire/groupe/SACL inchanges sur {0}." -f $script:Context.Server) -Blocking $true

    $schemaObject = Get-ADObject -Identity $script:Context.SchemaDN -Server $script:Context.Server -Properties objectVersion -ErrorAction Stop
    $schemaPass = ([int]$schemaObject.objectVersion -eq [int]$script:Manifest.SchemaVersionBefore)
    Add-HealthResult -Name ("{0} - Schema AD inchange" -f $Label) -Passed $schemaPass -Details ("objectVersion avant={0} ; apres={1}" -f $script:Manifest.SchemaVersionBefore, $schemaObject.objectVersion) -Blocking $true

    $converged = Invoke-ReplicationWait -ExpectedKey (Get-FingerprintKey -Fingerprints $ExpectedFingerprints) -ExpectedNonDaclSddl $ExpectedNonDaclSddl -Label $Label
    Invoke-HealthChecks -Prefix ("{0} - Post" -f $Label) -Blocking $true
    return ($converged -and @(Get-BlockingFailures).Count -eq $failuresBefore)
}

function Assert-CurrentDaclEquals {
    param([Parameter(Mandatory = $true)]$Snapshot, [Parameter(Mandatory = $true)][string[]]$ExpectedFingerprints, [Parameter(Mandatory = $true)][AllowEmptyString()][string]$ExpectedNonDaclSddl, [Parameter(Mandatory = $true)][string]$Stage)
    if (-not (Test-FingerprintSet -Actual $Snapshot.Fingerprints -Expected $ExpectedFingerprints)) {
        throw ("La DACL a change depuis la derniere lecture ({0}) ; ecriture annulee pour prevenir l ecrasement d une modification concurrente." -f $Stage)
    }
    if ($Snapshot.NonDaclSddl -cne $ExpectedNonDaclSddl) {
        throw ("Le proprietaire, le groupe ou la SACL ont change ({0}) ; ecriture annulee." -f $Stage)
    }
}

#endregion

#region ----- Remediation ----------------------------------------------------------------

function Invoke-Remediation {
    if ([string]::IsNullOrWhiteSpace($ChangeTicket)) { throw '-ChangeTicket est obligatoire en mode Remediation.' }
    if (-not $ConfirmChange) { throw 'Mode Remediation exige -ConfirmChange en plus de la confirmation ShouldProcess.' }
    foreach ($req in @(
        @{ Ok = $ChangeApproved; Name = '-ChangeApproved (fenetre et approbation)' },
        @{ Ok = $SystemStateBackupVerified; Name = '-SystemStateBackupVerified (sauvegarde System State)' },
        @{ Ok = $WriteDACLVerified; Name = '-WriteDACLVerified (droits WriteDACL)' },
        @{ Ok = $RollbackTestedInLab; Name = '-RollbackTestedInLab' },
        @{ Ok = $FunctionalTestPlanApproved; Name = '-FunctionalTestPlanApproved' })) {
        if (-not $req.Ok) { throw ("Mode Remediation exige {0}." -f $req.Name) }
    }

    Assert-NoBlockingFailures
    $f = $script:AclFacts
    if ($f.TargetFullControl.Count -ne 1) { throw 'L ACE GenericAll cible doit exister exactement une fois ; aucune modification effectuee.' }
    if ($f.OverbroadFullControl.Count -gt 0 -or $f.NonExactAttributeDelegation.Count -gt 0) { throw 'Des ACE EKA explicites proches ou trop larges ont ete detectees ; analyse manuelle requise.' }
    if ($f.TargetRestricted.Count -gt 1) { throw 'Plus d une ACE restreinte exacte existe ; arret pour eviter les doublons.' }

    $targetAce = $f.TargetFullControl[0]
    $restrictedExisted = ($f.TargetRestricted.Count -eq 1)
    $checklistPath = New-FunctionalChecklist
    $resultsPath = if ($FunctionalTestResultsPath) { [System.IO.Path]::GetFullPath($FunctionalTestResultsPath) } else { $checklistPath }
    if (-not (Test-FunctionalResults -Path $resultsPath -Phase 'Avant' -RequireComplete $true)) {
        throw ("Les tests fonctionnels Avant doivent tous etre PASS ou N/A justifie avant la modification. Renseigner {0}, relancer Audit, puis Remediation." -f $resultsPath)
    }

    if ($WhatIfPreference) {
        Add-Check -Name 'Simulation (WhatIf)' -Status 'INFO' -Details ("Tous les prerequis sont valides. Actions prevues sur {0} : {1}retrait de l ACE GenericAll EKA. Aucun manifeste ni ecriture AD." -f $script:Context.Server, $(if ($restrictedExisted) { '' } else { 'ajout de l ACE ReadProperty/WriteProperty sur msDS-KeyCredentialLink, puis ' }))
        return
    }

    New-TransactionBackup -Snapshot $script:InitialSnapshot -TargetAce $targetAce -RestrictedAceExisted $restrictedExisted

    $initialFingerprints = [string[]]$script:InitialSnapshot.Fingerprints
    $initialNonDacl = $script:InitialSnapshot.NonDaclSddl
    $fullFingerprint = [string]$script:Manifest.OriginalFullControlFingerprint
    $restrictedFingerprint = [string]$script:Manifest.RestrictedAceFingerprint
    $afterAdd = if ($restrictedExisted) { $initialFingerprints } else { New-ExpectedFingerprintSet -Base $initialFingerprints -AddFingerprint $restrictedFingerprint }
    $target = ("DACL de {0} sur {1}" -f $script:Context.DomainDN, $script:Context.Server)

    if (-not $restrictedExisted) {
        if (-not $script:ShouldProcessCmdlet.ShouldProcess($target, 'Ajouter l ACE EKA ReadProperty/WriteProperty sur msDS-KeyCredentialLink')) {
            Add-Check -Name 'Ajout de l ACE restreinte' -Status 'WARN' -Details 'Action refusee dans la confirmation ; aucune modification AD.'
            return
        }
        $current = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
        Assert-CurrentDaclEquals -Snapshot $current -ExpectedFingerprints $initialFingerprints -ExpectedNonDaclSddl $initialNonDacl -Stage 'avant ajout de l ACE restreinte'
        $current.Security.AddAccessRule($f.RestrictedRule)
        Write-Log -Level 'ACTION' -Message 'Ecriture DACL : ajout de l ACE restreinte.'
        Set-RootDacl -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server -Security $current.Security

        $afterWrite = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
        if (-not (Test-FingerprintSet -Actual $afterWrite.Fingerprints -Expected $afterAdd)) {
            $script:Manifest.State = 'RestrictedAceWriteUnverified'; Save-TransactionManifest
            throw 'L ajout de l ACE restreinte ne produit pas exactement la DACL attendue. Ne pas poursuivre ; Audit puis evaluer le rollback.'
        }
        if ($afterWrite.NonDaclSddl -cne $initialNonDacl) {
            $script:Manifest.State = 'RestrictedAceWriteNonDaclChanged'; Save-TransactionManifest
            throw 'Le proprietaire/groupe/SACL a change apres l ajout ; arret immediat et analyse requise.'
        }
        $script:Manifest.State = 'RestrictedAceAdded'; Save-TransactionManifest
        Add-Check -Name 'Ajout et verification de l ACE restreinte' -Status 'PASS' -Details ("ACE ReadProperty+WriteProperty sur {0}, inheritance All ; DACL = reference + cette ACE." -f $script:AttributeGuid) -Blocking $true
    }
    else {
        $script:Manifest.State = 'RestrictedAceAlreadyPresent'; Save-TransactionManifest
        Add-Check -Name 'ACE restreinte existante' -Status 'PASS' -Details 'L ACE equivalente exacte etait deja presente ; aucun doublon ajoute.' -Blocking $true
    }

    if (-not $script:ShouldProcessCmdlet.ShouldProcess($target, 'Supprimer uniquement l ACE GenericAll explicite exactement identifiee')) {
        Add-Check -Name 'Suppression de l ACE GenericAll' -Status 'WARN' -Details 'Remediation incomplete : GenericAll reste present. Rollback cible disponible via le manifeste.'
        return
    }

    $currentBeforeRemoval = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
    Assert-CurrentDaclEquals -Snapshot $currentBeforeRemoval -ExpectedFingerprints $afterAdd -ExpectedNonDaclSddl $initialNonDacl -Stage 'avant retrait de GenericAll'
    $currentFull = @(Get-EkaRules -Snapshot $currentBeforeRemoval -Sid $script:Context.EKAGroupSID | Where-Object {
        Test-ExactAce -Ace $_ -Sid $script:Context.EKAGroupSID -Rights ([System.DirectoryServices.ActiveDirectoryRights]::GenericAll) -ObjectType ([guid]::Empty) -Inheritance ([System.DirectoryServices.ActiveDirectorySecurityInheritance]::All)
    })
    if ($currentFull.Count -ne 1) { throw 'Relecture : l ACE GenericAll cible est absente ou ambigue ; suppression annulee.' }

    Remove-ExactAccessRule -Security $currentBeforeRemoval.Security -Rule $currentFull[0]
    Write-Log -Level 'ACTION' -Message 'Ecriture DACL : retrait de l ACE GenericAll EKA.'
    Set-RootDacl -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server -Security $currentBeforeRemoval.Security

    $expectedFinal = New-ExpectedFingerprintSet -Base $initialFingerprints -RemoveFingerprint $fullFingerprint -AddFingerprint $(if ($restrictedExisted) { $null } else { $restrictedFingerprint })
    $afterRemoval = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
    if (-not (Test-FingerprintSet -Actual $afterRemoval.Fingerprints -Expected $expectedFinal)) {
        $script:Manifest.State = 'GenericAllRemovalUnverified'; Save-TransactionManifest
        throw 'La DACL post-ecriture ne correspond pas a la DACL initiale moins l ACE cible plus l ACE restreinte ; rollback/audit immediat requis.'
    }
    if ($afterRemoval.NonDaclSddl -cne $initialNonDacl) {
        $script:Manifest.State = 'GenericAllRemovedNonDaclChanged'; Save-TransactionManifest
        throw 'Le proprietaire/groupe/SACL differe du snapshot initial apres suppression ; rollback/analyse requis.'
    }
    $script:Manifest.State = 'Remediated-ValidationPending'; Save-TransactionManifest
    Add-Check -Name 'Suppression ciblee de GenericAll' -Status 'PASS' -Details 'Une seule ACE exacte retiree ; toutes les autres ACE correspondent a la reference, plus l ACE restreinte.' -Blocking $true

    if (Invoke-PostValidation -ExpectedFingerprints $expectedFinal -ExpectedNonDaclSddl $initialNonDacl -Label 'Remediation') {
        $script:Manifest.State = 'Remediated-TechnicalValidationPassed'; Save-TransactionManifest
        Add-Check -Name 'Etat technique de la transaction' -Status 'PASS' -Details 'ACL locale, ACL sur tous les DC et controles techniques AD valides.'
    }
    else {
        $script:Manifest.State = 'Remediated-ValidationFailed'; Save-TransactionManifest
        throw 'La remediation est appliquee sur le DC cible mais la validation technique n est pas complete. Examiner le rapport ; le rollback cible reste disponible.'
    }
    Add-Check -Name 'Tests fonctionnels Apres' -Status 'WARN' -Details ("A renseigner dans {0} (colonnes Apres), puis relancer Audit." -f $resultsPath)
}

#endregion

#region ----- Rollback -------------------------------------------------------------------

function Get-RollbackStateKeys {
    param([Parameter(Mandatory = $true)]$Manifest)
    $base = [string[]]@($Manifest.InitialDaclFingerprints)
    $full = [string]$Manifest.OriginalFullControlFingerprint
    $restricted = [string]$Manifest.RestrictedAceFingerprint
    $keys = New-Object 'System.Collections.Generic.List[object]'
    [void]$keys.Add([pscustomobject]@{ Name = 'AlreadyRolledBack'; Key = (Get-FingerprintKey -Fingerprints $base) })
    if ([bool]$Manifest.RestrictedAceExistedBefore) {
        [void]$keys.Add([pscustomobject]@{ Name = 'Remediated'; Key = (Get-FingerprintKey -Fingerprints (New-ExpectedFingerprintSet -Base $base -RemoveFingerprint $full)) })
    }
    else {
        [void]$keys.Add([pscustomobject]@{ Name = 'RestrictedPresentWithFullControl'; Key = (Get-FingerprintKey -Fingerprints (New-ExpectedFingerprintSet -Base $base -AddFingerprint $restricted)) })
        [void]$keys.Add([pscustomobject]@{ Name = 'Remediated'; Key = (Get-FingerprintKey -Fingerprints (New-ExpectedFingerprintSet -Base $base -RemoveFingerprint $full -AddFingerprint $restricted)) })
    }
    return $keys.ToArray()
}

function Invoke-Rollback {
    if ([string]::IsNullOrWhiteSpace($ChangeTicket)) { throw '-ChangeTicket est obligatoire en mode Rollback.' }
    if (-not $ConfirmChange) { throw 'Mode Rollback exige -ConfirmChange en plus de la confirmation ShouldProcess.' }
    if (-not $WriteDACLVerified) { throw 'Mode Rollback exige -WriteDACLVerified (attestation droits d ecriture de DACL).' }

    Read-AndValidateManifest
    if ([string]$script:Manifest.ChangeTicket -ne $ChangeTicket) {
        Add-Check -Name 'Ticket de changement' -Status 'WARN' -Details ("Ticket initial={0} ; ticket du rollback={1}" -f $script:Manifest.ChangeTicket, $ChangeTicket)
    }

    $initial = [string[]]@($script:Manifest.InitialDaclFingerprints)
    $initialNonDacl = [string]$script:Manifest.InitialNonDaclSddl
    $current = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
    if ($current.NonDaclSddl -cne $initialNonDacl) {
        throw 'Le proprietaire, le groupe ou la SACL ont change depuis le snapshot. Rollback refuse pour ne pas ecraser une modification concurrente.'
    }
    $currentKey = Get-FingerprintKey -Fingerprints $current.Fingerprints
    $state = @(Get-RollbackStateKeys -Manifest $script:Manifest) | Where-Object { $_.Key -ceq $currentKey } | Select-Object -First 1
    if ($null -eq $state) {
        throw 'La DACL courante ne correspond a aucun etat connu de la transaction. Rollback automatique refuse ; comparer SDDL et changements concurrents.'
    }
    Add-Check -Name 'Etat ACL avant rollback' -Status 'PASS' -Details ("Etat reconnu={0} ; aucun changement concurrent detectable." -f $state.Name) -Blocking $true

    $target = ("DACL de {0} sur {1}" -f $script:Context.DomainDN, $script:Context.Server)
    if ($state.Name -eq 'AlreadyRolledBack') {
        Add-Check -Name 'Rollback cible' -Status 'PASS' -Details 'La DACL est deja identique a l etat initial ; aucune ecriture AD effectuee.' -Blocking $true
    }
    else {
        $restrictedExistedBefore = [bool]$script:Manifest.RestrictedAceExistedBefore
        $expectedBeforeRestrictedRemoval = if ($restrictedExistedBefore) { $initial } else { New-ExpectedFingerprintSet -Base $initial -AddFingerprint $script:Manifest.RestrictedAceFingerprint }

        $currentFull = @(Get-EkaRules -Snapshot $current -Sid $script:Context.EKAGroupSID | Where-Object {
            Test-ExactAce -Ace $_ -Sid $script:Context.EKAGroupSID -Rights ([System.DirectoryServices.ActiveDirectoryRights]::GenericAll) -ObjectType ([guid]::Empty) -Inheritance ([System.DirectoryServices.ActiveDirectorySecurityInheritance]::All)
        })
        if ($currentFull.Count -gt 1) { throw 'Plusieurs ACE GenericAll exactes sont presentes ; rollback refuse.' }

        if ($currentFull.Count -eq 0) {
            if (-not $script:ShouldProcessCmdlet.ShouldProcess($target, 'Restaurer l ACE GenericAll initiale exacte depuis le manifeste')) {
                Add-Check -Name 'Restauration de GenericAll' -Status 'WARN' -Details 'Rollback non execute (simulation ou refus) : aucune ecriture AD effectuee.'
                return
            }
            $fresh = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
            Assert-CurrentDaclEquals -Snapshot $fresh -ExpectedFingerprints $current.Fingerprints -ExpectedNonDaclSddl $initialNonDacl -Stage 'avant restauration de GenericAll'
            $originalRule = New-OriginalFullControlRule -Sid ([System.Security.Principal.SecurityIdentifier]::new($script:Context.EKAGroupSID))
            if ((Get-AceFingerprint -Ace $originalRule) -cne [string]$script:Manifest.OriginalFullControlFingerprint) { throw 'L ACE reconstruite ne correspond pas au fingerprint du manifeste.' }
            $fresh.Security.AddAccessRule($originalRule)
            Write-Log -Level 'ACTION' -Message 'Ecriture DACL : restauration de l ACE GenericAll EKA.'
            Set-RootDacl -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server -Security $fresh.Security

            $afterRestore = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
            if (-not (Test-FingerprintSet -Actual $afterRestore.Fingerprints -Expected $expectedBeforeRestrictedRemoval)) {
                $script:Manifest.State = 'RollbackFullControlRestoreUnverified'; Save-TransactionManifest
                throw 'La restauration de l ACE initiale n a pas produit l etat ACL attendu ; l ACE restreinte n est pas supprimee.'
            }
            if ($afterRestore.NonDaclSddl -cne $initialNonDacl) {
                $script:Manifest.State = 'RollbackFullControlRestoreNonDaclChanged'; Save-TransactionManifest
                throw 'Proprietaire/groupe/SACL modifies apres restauration ; ne pas poursuivre.'
            }
            $script:Manifest.State = 'Rollback-OriginalFullControlRestored'; Save-TransactionManifest
            Add-Check -Name 'Restauration de GenericAll' -Status 'PASS' -Details 'ACE initiale reconstruite depuis le manifeste ; verification DACL reussie.' -Blocking $true
        }
        else {
            if (-not (Test-FingerprintSet -Actual $current.Fingerprints -Expected $expectedBeforeRestrictedRemoval)) {
                throw 'L ACE GenericAll est presente mais la DACL ne correspond pas a l etat attendu avant retrait de l ACE restreinte.'
            }
            Add-Check -Name 'ACE GenericAll initiale' -Status 'PASS' -Details 'L ACE initiale est deja presente ; aucun doublon ajoute.' -Blocking $true
        }

        if (-not $restrictedExistedBefore) {
            if (-not $script:ShouldProcessCmdlet.ShouldProcess($target, 'Supprimer uniquement l ACE restreinte ajoutee par cette transaction')) {
                Add-Check -Name 'Retrait de l ACE restreinte' -Status 'WARN' -Details 'Rollback partiel : GenericAll restauree, ACE restreinte toujours presente. Relancer Rollback.'
                return
            }
            $freshForRestricted = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
            Assert-CurrentDaclEquals -Snapshot $freshForRestricted -ExpectedFingerprints $expectedBeforeRestrictedRemoval -ExpectedNonDaclSddl $initialNonDacl -Stage 'avant retrait de l ACE restreinte'
            $restricted = @(Get-EkaRules -Snapshot $freshForRestricted -Sid $script:Context.EKAGroupSID | Where-Object { (Get-AceFingerprint -Ace $_) -ceq [string]$script:Manifest.RestrictedAceFingerprint })
            if ($restricted.Count -ne 1) { throw 'L ACE restreinte de la transaction est absente ou ambigue ; elle n est pas supprimee.' }
            Remove-ExactAccessRule -Security $freshForRestricted.Security -Rule $restricted[0]
            Write-Log -Level 'ACTION' -Message 'Ecriture DACL : retrait de l ACE restreinte ajoutee par la transaction.'
            Set-RootDacl -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server -Security $freshForRestricted.Security
        }

        $afterRollback = Get-RootSnapshot -DomainDN $script:Context.DomainDN -DirectoryServer $script:Context.Server
        if (-not (Test-FingerprintSet -Actual $afterRollback.Fingerprints -Expected $initial)) {
            $script:Manifest.State = 'RollbackFinalStateUnverified'; Save-TransactionManifest
            throw 'La DACL finale differe de la reference initiale ; validation de rollback en echec.'
        }
        if ($afterRollback.NonDaclSddl -cne $initialNonDacl) {
            $script:Manifest.State = 'RollbackFinalNonDaclChanged'; Save-TransactionManifest
            throw 'Le proprietaire/groupe/SACL final differe du snapshot initial.'
        }
        $script:Manifest.State = 'Rollback-ValidationPending'; Save-TransactionManifest
        Add-Check -Name 'Retour cible sur le DC' -Status 'PASS' -Details 'La DACL correspond exactement aux fingerprints de reference ; aucune ACE non ciblee remplacee.' -Blocking $true
    }

    if (Invoke-PostValidation -ExpectedFingerprints $initial -ExpectedNonDaclSddl $initialNonDacl -Label 'Rollback') {
        $script:Manifest.State = 'RolledBack'; Save-TransactionManifest
        Add-Check -Name 'Etat final du rollback' -Status 'PASS' -Details 'Etat ACL initial restaure et verifie sur tous les DC. Rejouer les tests fonctionnels.'
    }
    else {
        $script:Manifest.State = 'Rollback-ValidationFailed'; Save-TransactionManifest
        throw 'L ACL initiale est restauree sur le DC cible, mais la validation multi-DC/sante AD n est pas complete.'
    }
}

#endregion

#region ----- Rapport --------------------------------------------------------------------

function Write-RunReport {
    if ([string]::IsNullOrWhiteSpace($script:WorkDirectoryFull)) { return }
    try {
        if (-not (Test-Path -LiteralPath $script:WorkDirectoryFull -PathType Container)) {
            New-Item -Path $script:WorkDirectoryFull -ItemType Directory -Force -WhatIf:$false -Confirm:$false | Out-Null
        }
        $statuses = @($script:Checks | ForEach-Object { $_.Status })
        $overall = if ($null -ne $script:RunError -or $statuses -contains 'FAIL') { 'FAIL' } elseif ($statuses -contains 'WARN') { 'WARN' } else { 'PASS' }
        $report = [pscustomobject]@{
            ScriptVersion = $script:AppVersion
            Mode          = $Mode
            WhatIf        = [bool]$WhatIfPreference
            Server        = if ($null -ne $script:Context) { $script:Context.Server } else { $Server }
            ChangeTicket  = $ChangeTicket
            Operator      = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
            Started       = $script:StartedAt.ToString('o')
            Completed     = (Get-Date).ToString('o')
            OverallStatus = $overall
            Error         = if ($null -ne $script:RunError) { $script:RunError.Exception.Message } else { $null }
            ManifestState = if ($null -ne $script:Manifest) { $script:Manifest.State } else { $null }
            LogFile       = $script:LogPath
            Checks        = $script:Checks.ToArray()
        }
        $script:ReportPath = Join-Path -Path $script:WorkDirectoryFull -ChildPath ('EKA-{0}-{1}-report.json' -f $Mode, (Get-Date -Format 'yyyyMMdd-HHmmss'))
        Write-JsonFile -Path $script:ReportPath -InputObject $report
        Write-Log -Message ("Rapport JSON : {0} ; etat global={1}" -f $script:ReportPath, $overall)
    }
    catch { Write-Host ("Impossible d'ecrire le rapport final : {0}" -f $_.Exception.Message) }
}

#endregion

#region ----- Interface graphique (WPF) --------------------------------------------------

function Get-PowerShellHostPath {
    # v1.1.1 : (Get-Process -Id $PID).Path renvoie powershell_ise.exe sous ISE (ou l'hote VS Code) ;
    # le moteur doit toujours etre lance avec l'executable console de la meme edition.
    $exe = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
    $path = Join-Path -Path $PSHOME -ChildPath $exe
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        $cmd = Get-Command -Name $exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($null -eq $cmd) { throw ("Executable PowerShell console introuvable : {0}" -f $exe) }
        $path = $cmd.Source
    }
    return $path
}

function ConvertTo-PsLiteral { param([string]$Value) return "'" + $Value.Replace("'", "''") + "'" }

function Show-EkaGui {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms

    [xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Enterprise Key Admins - Remediation ACL" Height="820" Width="1120" MinHeight="640" MinWidth="900"
        WindowStartupLocation="CenterScreen" FontFamily="Segoe UI" FontSize="12" Background="#F3F4F6">
  <Window.Resources>
    <Style TargetType="GroupBox"><Setter Property="Margin" Value="0,0,0,8"/><Setter Property="Padding" Value="6"/><Setter Property="Background" Value="White"/></Style>
    <Style TargetType="FlowDocumentScrollViewer"><Setter Property="Background" Value="White"/><Setter Property="VerticalScrollBarVisibility" Value="Auto"/></Style>
    <Style TargetType="Button"><Setter Property="Padding" Value="12,4"/><Setter Property="Margin" Value="4,0,0,0"/></Style>
    <Style TargetType="CheckBox"><Setter Property="Margin" Value="0,3"/></Style>
    <Style TargetType="TextBox"><Setter Property="Padding" Value="3"/><Setter Property="VerticalContentAlignment" Value="Center"/></Style>
  </Window.Resources>
  <DockPanel Margin="10">
    <Border DockPanel.Dock="Top" Background="#1F2937" CornerRadius="4" Padding="12,8" Margin="0,0,0,8">
      <DockPanel>
        <TextBlock x:Name="lblVersion" DockPanel.Dock="Right" Foreground="#9CA3AF" VerticalAlignment="Center"/>
        <StackPanel>
          <TextBlock Text="Remediation ciblee - Enterprise Key Admins (racine du domaine)" Foreground="White" FontSize="16" FontWeight="SemiBold"/>
          <TextBlock Text="GenericAll -&gt; ReadProperty/WriteProperty sur msDS-KeyCredentialLink, avec sauvegarde, verification multi-DC et rollback cible." Foreground="#D1D5DB"/>
        </StackPanel>
      </DockPanel>
    </Border>
    <Border DockPanel.Dock="Bottom" Background="White" BorderBrush="#D1D5DB" BorderThickness="1" Padding="8,4" Margin="0,8,0,0">
      <DockPanel>
        <TextBlock x:Name="lblManifest" DockPanel.Dock="Right" Foreground="#374151"/>
        <TextBlock x:Name="lblStatus" Text="Pret." FontWeight="SemiBold"/>
      </DockPanel>
    </Border>
    <Grid>
      <Grid.ColumnDefinitions><ColumnDefinition Width="370"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <ScrollViewer Grid.Column="0" VerticalScrollBarVisibility="Auto" Margin="0,0,8,0">
        <StackPanel>
          <GroupBox Header="Mode">
            <StackPanel>
              <RadioButton x:Name="rbAudit" Content="Audit (lecture seule)" IsChecked="True" Margin="0,2"/>
              <RadioButton x:Name="rbRemediation" Content="Remediation" Margin="0,2"/>
              <RadioButton x:Name="rbRollback" Content="Rollback cible" Margin="0,2"/>
              <CheckBox x:Name="chkWhatIf" Content="Simulation (WhatIf) : aucune ecriture AD" Margin="0,6,0,0"/>
            </StackPanel>
          </GroupBox>
          <GroupBox Header="Cible">
            <StackPanel>
              <TextBlock Text="DC inscriptible de la racine de foret (FQDN)"/>
              <DockPanel Margin="0,2,0,6">
                <Button x:Name="btnDiscover" DockPanel.Dock="Right" Content="Detecter"/>
                <ComboBox x:Name="cbServer" IsEditable="True"/>
              </DockPanel>
              <TextBlock Text="Dossier de travail Tier 0"/>
              <DockPanel Margin="0,2,0,6">
                <Button x:Name="btnBrowseWork" DockPanel.Dock="Right" Content="..."/>
                <TextBox x:Name="txtWork"/>
              </DockPanel>
              <TextBlock Text="Ticket de changement"/>
              <TextBox x:Name="txtTicket" Margin="0,2,0,6"/>
              <TextBlock Text="CSV de resultats fonctionnels (optionnel)"/>
              <DockPanel Margin="0,2,0,6">
                <Button x:Name="btnBrowseCsv" DockPanel.Dock="Right" Content="..."/>
                <TextBox x:Name="txtCsv"/>
              </DockPanel>
              <StackPanel Orientation="Horizontal">
                <TextBlock Text="Delai de convergence (min)" VerticalAlignment="Center"/>
                <TextBox x:Name="txtTimeout" Text="10" Width="50" Margin="8,0,0,0"/>
              </StackPanel>
              <CheckBox x:Name="chkRequire2016" Content="Exiger des DC exclusivement Windows Server 2016" Margin="0,6,0,0"/>
            </StackPanel>
          </GroupBox>
          <GroupBox Header="Attestations">
            <StackPanel>
              <CheckBox x:Name="chkApproved" Content="Changement approuve, fenetre ouverte"/>
              <CheckBox x:Name="chkBackup" Content="Sauvegarde System State recente et valide"/>
              <CheckBox x:Name="chkWriteDacl" Content="Compte autorise a modifier la DACL racine"/>
              <CheckBox x:Name="chkLab" Content="Rollback teste en laboratoire"/>
              <CheckBox x:Name="chkPlan" Content="Plan de tests fonctionnels approuve"/>
            </StackPanel>
          </GroupBox>
          <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
            <Button x:Name="btnHelp" Content="Aide"/>
            <Button x:Name="btnOpenFolder" Content="Ouvrir le dossier"/>
            <Button x:Name="btnRun" Content="Executer" FontWeight="Bold" Background="#2563EB" Foreground="White" BorderBrush="#1D4ED8"/>
          </StackPanel>
        </StackPanel>
      </ScrollViewer>
      <TabControl Grid.Column="1" x:Name="tabs">
        <TabItem x:Name="tabHome" Header="Accueil">
<FlowDocumentScrollViewer><FlowDocument FontFamily="Segoe UI" FontSize="12.5" PagePadding="18" TextAlignment="Left">
 <FlowDocument.Resources>
  <Style TargetType="Paragraph" x:Key="H1"><Setter Property="FontSize" Value="20"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#1F2937"/><Setter Property="Margin" Value="0,0,0,6"/></Style>
  <Style TargetType="Paragraph" x:Key="H2"><Setter Property="FontSize" Value="15"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#1D4ED8"/><Setter Property="Margin" Value="0,14,0,4"/></Style>
  <Style TargetType="Paragraph" x:Key="Code"><Setter Property="FontFamily" Value="Consolas"/><Setter Property="FontSize" Value="11.5"/><Setter Property="Background" Value="#F3F4F6"/><Setter Property="Padding" Value="8"/></Style>
  <Style TargetType="Paragraph" x:Key="Note"><Setter Property="Background" Value="#FEF3C7"/><Setter Property="Padding" Value="8"/><Setter Property="BorderBrush" Value="#F59E0B"/><Setter Property="BorderThickness" Value="3,0,0,0"/></Style>
 </FlowDocument.Resources>
<Paragraph Style="{StaticResource H1}">Bienvenue</Paragraph>
<Paragraph>Cet outil corrige une delegation excessive heritee de Windows Server 2016 : lors de l introduction du schema 2016 (objectVersion 87), le groupe <Bold>Enterprise Key Admins</Bold> (SID &lt;domaine racine&gt;-527) peut recevoir le droit <Bold>GenericAll</Bold> (controle total) sur la racine du domaine, herite par tous les objets. Le besoin reel de ce groupe se limite a la lecture et l ecriture de l attribut <Bold>msDS-KeyCredentialLink</Bold> (Windows Hello for Business, cles d authentification).</Paragraph>
<Paragraph Style="{StaticResource Note}">Un membre d Enterprise Key Admins disposant de GenericAll peut prendre le controle de tout objet du domaine : il s agit d un chemin d escalade vers le Tier 0.</Paragraph>
<Paragraph Style="{StaticResource H2}">Ce que fait l outil</Paragraph>
<List MarkerStyle="Decimal">
 <ListItem><Paragraph><Bold>Audit</Bold> : inventorie les ACE EKA de la racine, controle schema, DNS, replication, DCDIAG et coherence de l ACL sur tous les DC. Aucune ecriture.</Paragraph></ListItem>
 <ListItem><Paragraph><Bold>Remediation</Bold> : sauvegarde le SDDL et cree un manifeste de transaction, ajoute l ACE ReadProperty/WriteProperty sur msDS-KeyCredentialLink, puis retire uniquement l ACE GenericAll identifiee. Verifie ensuite la DACL locale, la convergence sur tous les DC et la sante AD.</Paragraph></ListItem>
 <ListItem><Paragraph><Bold>Rollback</Bold> : restaure uniquement les ACE modifiees a partir du manifeste, sans reecrire la DACL complete.</Paragraph></ListItem>
</List>
<Paragraph Style="{StaticResource H2}">Demarche recommandee</Paragraph>
<List MarkerStyle="Decimal">
 <ListItem><Paragraph>Choisir un <Bold>nouveau dossier de travail</Bold> Tier 0 dedie a ce changement.</Paragraph></ListItem>
 <ListItem><Paragraph>Lancer un <Bold>Audit</Bold> : il cree la checklist fonctionnelle et signale l etat de la DACL.</Paragraph></ListItem>
 <ListItem><Paragraph>Renseigner les colonnes <Bold>Avant</Bold> de la checklist (onglet Checklist fonctionnelle), puis relancer l Audit.</Paragraph></ListItem>
 <ListItem><Paragraph>Executer la <Bold>Remediation</Bold> en simulation (WhatIf), puis en reel dans la fenetre de changement.</Paragraph></ListItem>
 <ListItem><Paragraph>Renseigner les colonnes <Bold>Apres</Bold>, relancer l Audit. En cas de regression : <Bold>Rollback</Bold> avec le meme DC et le meme dossier.</Paragraph></ListItem>
</List>
<Paragraph Style="{StaticResource H2}">Securites integrees</Paragraph>
<List>
 <ListItem><Paragraph>Refus si le DC est un RODC, s il n appartient pas au domaine racine ou si l ACE cible est absente, dupliquee ou ambigue.</Paragraph></ListItem>
 <ListItem><Paragraph>Detection des modifications concurrentes avant chaque ecriture (empreintes de toutes les ACE, proprietaire, groupe, SACL).</Paragraph></ListItem>
 <ListItem><Paragraph>Seule la DACL est ecrite ; le schema n est jamais modifie.</Paragraph></ListItem>
 <ListItem><Paragraph>Manifeste horodate, SDDL verifie par SHA-256, journal et rapport JSON a chaque execution.</Paragraph></ListItem>
</List>
<BlockUIContainer Margin="0,12,0,0"><StackPanel Orientation="Horizontal"><Button x:Name="btnStartAudit" Content="Commencer par un audit" Padding="14,6" Background="#2563EB" Foreground="White"/></StackPanel></BlockUIContainer>
</FlowDocument></FlowDocumentScrollViewer></TabItem>
        <TabItem x:Name="tabLog" Header="Journal d execution">
          <DockPanel>
            <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,4,0,0">
              <Button x:Name="btnCopyLog" Content="Copier"/>
              <Button x:Name="btnClearLog" Content="Effacer"/>
            </StackPanel>
            <RichTextBox x:Name="rtbLog" IsReadOnly="True" FontFamily="Consolas" FontSize="11.5" Background="#0F172A" Foreground="#E5E7EB" VerticalScrollBarVisibility="Auto" HorizontalScrollBarVisibility="Auto">
              <RichTextBox.Document><FlowDocument PageWidth="4000"><Paragraph x:Name="paraLog"/></FlowDocument></RichTextBox.Document>
            </RichTextBox>
          </DockPanel>
        </TabItem>
        <TabItem Header="Checklist fonctionnelle">
          <DockPanel>
            <TextBlock DockPanel.Dock="Top" TextWrapping="Wrap" Margin="0,0,0,4" Foreground="#374151"
                       Text="Valeurs autorisees pour Resultat* : PASS, FAIL, N/A (justifier tout N/A dans la colonne Preuve). La phase Avant doit etre complete avant la remediation."/>
            <StackPanel DockPanel.Dock="Bottom" Orientation="Horizontal" HorizontalAlignment="Right" Margin="0,4,0,0">
              <Button x:Name="btnNewChecklist" Content="Creer le modele"/>
              <Button x:Name="btnLoadChecklist" Content="Recharger"/>
              <Button x:Name="btnSaveChecklist" Content="Enregistrer"/>
            </StackPanel>
            <DataGrid x:Name="dgChecklist" AutoGenerateColumns="True" CanUserAddRows="False" CanUserDeleteRows="False" HeadersVisibility="Column" AlternatingRowBackground="#F9FAFB"/>
          </DockPanel>
        </TabItem>
        <TabItem x:Name="tabReport" Header="Dernier rapport">
          <DockPanel>
            <DockPanel DockPanel.Dock="Top" Margin="0,0,0,4">
              <Button x:Name="btnLoadReport" DockPanel.Dock="Right" Content="Recharger"/>
              <TextBlock x:Name="lblReport" VerticalAlignment="Center" TextWrapping="Wrap"/>
            </DockPanel>
            <DataGrid x:Name="dgReport" AutoGenerateColumns="False" IsReadOnly="True" HeadersVisibility="Column">
              <DataGrid.RowStyle>
                <Style TargetType="DataGridRow">
                  <Style.Triggers>
                    <DataTrigger Binding="{Binding Status}" Value="FAIL"><Setter Property="Background" Value="#FEE2E2"/></DataTrigger>
                    <DataTrigger Binding="{Binding Status}" Value="WARN"><Setter Property="Background" Value="#FEF3C7"/></DataTrigger>
                    <DataTrigger Binding="{Binding Status}" Value="PASS"><Setter Property="Background" Value="#DCFCE7"/></DataTrigger>
                  </Style.Triggers>
                </Style>
              </DataGrid.RowStyle>
              <DataGrid.Columns>
                <DataGridTextColumn Header="Statut" Binding="{Binding Status}" Width="60"/>
                <DataGridTextColumn Header="Bloquant" Binding="{Binding Blocking}" Width="65"/>
                <DataGridTextColumn Header="Controle" Binding="{Binding Name}" Width="230"/>
                <DataGridTextColumn Header="Details" Binding="{Binding Details}" Width="*">
                  <DataGridTextColumn.ElementStyle><Style TargetType="TextBlock"><Setter Property="TextWrapping" Value="Wrap"/></Style></DataGridTextColumn.ElementStyle>
                </DataGridTextColumn>
              </DataGrid.Columns>
            </DataGrid>
          </DockPanel>
        </TabItem>
        <TabItem x:Name="tabHelp" Header="Aide">
<FlowDocumentScrollViewer><FlowDocument FontFamily="Segoe UI" FontSize="12.5" PagePadding="18" TextAlignment="Left">
 <FlowDocument.Resources>
  <Style TargetType="Paragraph" x:Key="H1"><Setter Property="FontSize" Value="20"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#1F2937"/><Setter Property="Margin" Value="0,0,0,6"/></Style>
  <Style TargetType="Paragraph" x:Key="H2"><Setter Property="FontSize" Value="15"/><Setter Property="FontWeight" Value="SemiBold"/><Setter Property="Foreground" Value="#1D4ED8"/><Setter Property="Margin" Value="0,14,0,4"/></Style>
  <Style TargetType="Paragraph" x:Key="Code"><Setter Property="FontFamily" Value="Consolas"/><Setter Property="FontSize" Value="11.5"/><Setter Property="Background" Value="#F3F4F6"/><Setter Property="Padding" Value="8"/></Style>
  <Style TargetType="Paragraph" x:Key="Note"><Setter Property="Background" Value="#FEF3C7"/><Setter Property="Padding" Value="8"/><Setter Property="BorderBrush" Value="#F59E0B"/><Setter Property="BorderThickness" Value="3,0,0,0"/></Style>
 </FlowDocument.Resources>
<Paragraph Style="{StaticResource H1}">Aide - options et utilisation</Paragraph>
<Paragraph>Chaque option de l interface correspond a un parametre de la ligne de commande (indique entre parentheses).</Paragraph>
<Paragraph Style="{StaticResource H2}">Modes</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Audit (-Mode Audit)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> lecture seule, utilisable a tout moment, y compris hors fenetre de changement.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> a executer avant et apres toute intervention. Les echecs de sante y sont des avertissements, sauf l incoherence de l ACL entre DC. Code de sortie 1 si un controle est en FAIL.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Remediation (-Mode Remediation)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> modification de production de la DACL racine ; exige ticket, toutes les attestations et la phase Avant de la checklist complete.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> un seul passage par dossier de travail : si un manifeste existe deja, l execution est refusee. Les controles de sante deviennent bloquants.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Rollback (-Mode Rollback)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> retour arriere apres une remediation, totale ou partielle.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> utiliser exactement le meme DC et le meme dossier de travail que la remediation. Le rollback reconnait les etats intermediaires et refuse si la DACL a ete modifiee par un tiers.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Simulation (-WhatIf)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> controle a blanc d une Remediation ou d un Rollback.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> tous les prerequis sont verifies, aucune ecriture AD ni manifeste. Recommande juste avant l execution reelle.</Paragraph>
<Paragraph Style="{StaticResource H2}">Cible</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">DC cible (-Server)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> FQDN d un DC inscriptible du domaine racine de la foret ; toutes les ecritures et relectures s y font.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> bouton Detecter : liste les DC inscriptibles et propose le PDC. Conserver ce DC pour toute la transaction.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Dossier de travail (-WorkDirectory)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> contient journaux, rapports, SDDL, inventaire XML, checklist et manifeste. Donnees sensibles.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> emplacement Tier 0 a acces restreint, un dossier par changement. Le manifeste sert au Rollback : ne pas le deplacer ni le modifier.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Ticket de changement (-ChangeTicket)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> reference du changement, inscrite dans le manifeste et les rapports.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> obligatoire en Remediation et Rollback. Un ticket de rollback different est accepte mais signale.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">CSV de resultats fonctionnels (-FunctionalTestResultsPath)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> checklist renseignee ailleurs que dans le dossier de travail.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> optionnel. Par defaut : Functional-Tests-Checklist.csv du dossier de travail.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Delai de convergence (-ReplicationTimeoutMinutes)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> temps maximal d attente pour que tous les DC presentent la meme ACL (1 a 120 min, defaut 10).</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> augmenter pour une topologie multisite avec intervalles de replication longs.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">DC exclusivement 2016 (-RequireServer2016Only)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> reprend l exigence initiale du projet.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> par defaut, les DC d une autre version sont seulement signales.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Version minimale du schema (-MinimumSchemaVersion)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> ligne de commande uniquement ; defaut 87 (Windows Server 2016).</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> a relever si la politique interne impose un niveau superieur.</Paragraph>
<Paragraph Style="{StaticResource H2}">Attestations</Paragraph>
<Paragraph>Les attestations ne sont pas verifiees techniquement : elles engagent l operateur et sont enregistrees dans le manifeste.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Changement approuve (-ChangeApproved)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> fenetre ouverte et validation CAB obtenue.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> Remediation.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Sauvegarde System State (-SystemStateBackupVerified)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> derniere solution en cas d incident AD.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> Remediation ; sauvegarde recente, valide et restaurable.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Droits WriteDACL (-WriteDACLVerified)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> le compte doit pouvoir modifier la DACL de la racine du domaine.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> Remediation et Rollback. Lire la SACL demande en plus le privilege SeSecurityPrivilege (sinon sauvegarde sans SACL, signalee).</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Rollback teste en laboratoire (-RollbackTestedInLab)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> la procedure de retour a ete rejouee hors production.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> Remediation.</Paragraph>
<Paragraph Margin="0,8,0,0"><Bold Foreground="#111827">Plan de tests approuve (-FunctionalTestPlanApproved)</Bold></Paragraph><Paragraph Margin="12,2,0,0"><Italic>Contexte :</Italic> les applications concernees (WHfB, Entra ID hybride, delegations) sont identifiees.</Paragraph><Paragraph Margin="12,2,0,0"><Italic>Utilisation :</Italic> Remediation.</Paragraph>
<Paragraph Style="{StaticResource H2}">Checklist fonctionnelle</Paragraph>
<Paragraph>Quinze tests T01 a T15. Valeurs admises dans ResultatAvant / ResultatApres : <Bold>PASS</Bold>, <Bold>FAIL</Bold>, <Bold>N/A</Bold>. Tout N/A doit etre justifie dans la colonne Preuve correspondante. Un FAIL bloque la Remediation et invite a evaluer un Rollback apres intervention.</Paragraph>
<Paragraph Style="{StaticResource H2}">Etats du manifeste</Paragraph>
<Paragraph>Prepared, RestrictedAceAdded / RestrictedAceAlreadyPresent, Remediated-TechnicalValidationPassed, Remediated-ValidationFailed, Rollback-OriginalFullControlRestored, RolledBack. Un etat se terminant par Unverified ou NonDaclChanged impose une analyse manuelle avant toute nouvelle action.</Paragraph>
<Paragraph Style="{StaticResource H2}">Ligne de commande</Paragraph>
<Paragraph Style="{StaticResource Code}">.\Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1 -Mode Audit -Server dc01.contoso.com -WorkDirectory C:\Tier0\EKA-CHG001234<LineBreak/><LineBreak/>.\Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1 -Mode Remediation -Server dc01.contoso.com -WorkDirectory C:\Tier0\EKA-CHG001234 -ChangeTicket CHG001234 -ChangeApproved -SystemStateBackupVerified -WriteDACLVerified -RollbackTestedInLab -FunctionalTestPlanApproved -ConfirmChange -WhatIf<LineBreak/><LineBreak/>.\Invoke-EnterpriseKeyAdminsAclRemediation-v1.2.0.ps1 -Mode Rollback -Server dc01.contoso.com -WorkDirectory C:\Tier0\EKA-CHG001234 -ChangeTicket CHG001234 -WriteDACLVerified -ConfirmChange</Paragraph>
<Paragraph>-ConfirmChange est requis en ligne de commande pour Remediation et Rollback, en plus de la confirmation PowerShell ; l interface les remplace par sa propre fenetre de confirmation.</Paragraph>
</FlowDocument></FlowDocumentScrollViewer></TabItem>
      </TabControl>
    </Grid>
  </DockPanel>
</Window>
'@

    $window = [Windows.Markup.XamlReader]::Load([System.Xml.XmlNodeReader]::new($xaml))
    $ui = @{}
    foreach ($name in @('lblVersion','lblManifest','lblStatus','rbAudit','rbRemediation','rbRollback','chkWhatIf','btnDiscover','cbServer',
                        'btnBrowseWork','txtWork','txtTicket','btnBrowseCsv','txtCsv','txtTimeout','chkRequire2016','chkApproved','chkBackup',
                        'chkWriteDacl','chkLab','chkPlan','btnOpenFolder','btnRun','tabs','rtbLog','paraLog','btnCopyLog','btnClearLog',
                        'btnNewChecklist','btnLoadChecklist','btnSaveChecklist','dgChecklist','btnLoadReport','lblReport','dgReport','tabHome','tabLog','tabReport','tabHelp','btnHelp','btnStartAudit')) {
        $ui[$name] = $window.FindName($name)
    }
    $state = @{ Process = $null; OutTask = $null; ErrTask = $null; OutDone = $false; ErrDone = $false; Checklist = $null; ChecklistPath = $null }

    $ui.lblVersion.Text = "v$($script:AppVersion) - $([System.Security.Principal.WindowsIdentity]::GetCurrent().Name)"
    $ui.txtWork.Text = $script:WorkDirectoryFull
    if ($Server) { $ui.cbServer.Text = $Server }
    if ($ChangeTicket) { $ui.txtTicket.Text = $ChangeTicket }
    switch ($Mode) { 'Remediation' { $ui.rbRemediation.IsChecked = $true } 'Rollback' { $ui.rbRollback.IsChecked = $true } }

    $brushes = @{
        FAIL = [Windows.Media.Brushes]::Salmon; WARN = [Windows.Media.Brushes]::Gold; PASS = [Windows.Media.Brushes]::LightGreen
        ACTION = [Windows.Media.Brushes]::DeepSkyBlue; INFO = [Windows.Media.Brushes]::Gainsboro; GUI = [Windows.Media.Brushes]::Plum
    }
    $appendLog = {
        param([string]$Line, [string]$Kind)
        if (-not $Kind) {
            $Kind = 'INFO'
            if ($Line -match '\[(FAIL|WARN|PASS|ACTION|INFO)\]') { $Kind = $Matches[1] }
            elseif ($Line -match '^(ARRET|.*Exception)') { $Kind = 'FAIL' }
        }
        $run = [Windows.Documents.Run]::new($Line + "`n")
        $run.Foreground = $brushes[$Kind]
        $ui.paraLog.Inlines.Add($run)
        $ui.rtbLog.ScrollToEnd()
    }
    $setStatus = { param([string]$Text, [string]$Color = '#111827') $ui.lblStatus.Text = $Text; $ui.lblStatus.Foreground = [Windows.Media.BrushConverter]::new().ConvertFromString($Color) }
    $getWork = { [System.IO.Path]::GetFullPath($ui.txtWork.Text.Trim()) }
    $getMode = { if ($ui.rbRemediation.IsChecked) { 'Remediation' } elseif ($ui.rbRollback.IsChecked) { 'Rollback' } else { 'Audit' } }

    $refreshManifest = {
        try {
            $mp = Join-Path (& $getWork) 'Transaction-Manifest.json'
            if (Test-Path -LiteralPath $mp) {
                $m = Get-Content -LiteralPath $mp -Raw -Encoding UTF8 | ConvertFrom-Json
                $ui.lblManifest.Text = "Transaction : $($m.State) | ticket $($m.ChangeTicket) | DC $($m.Server)"
                if (-not $ui.cbServer.Text) { $ui.cbServer.Text = $m.Server }
            }
            else { $ui.lblManifest.Text = 'Aucun manifeste dans ce dossier.' }
        }
        catch { $ui.lblManifest.Text = "Manifeste illisible : $($_.Exception.Message)" }
    }

    $loadReport = {
        try {
            $dir = & $getWork
            $file = Get-ChildItem -LiteralPath $dir -Filter 'EKA-*-report.json' -File -ErrorAction Stop | Sort-Object LastWriteTime -Descending | Select-Object -First 1
            if (-not $file) { $ui.lblReport.Text = 'Aucun rapport dans le dossier de travail.'; $ui.dgReport.ItemsSource = $null; return }
            $r = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8 | ConvertFrom-Json
            $dt = [System.Data.DataTable]::new()
            foreach ($c in 'Status','Blocking','Name','Details') { [void]$dt.Columns.Add($c) }
            foreach ($c in @($r.Checks)) { [void]$dt.Rows.Add([string]$c.Status, [string]$c.Blocking, [string]$c.Name, [string]$c.Details) }
            $ui.dgReport.ItemsSource = $dt.DefaultView
            $ui.lblReport.Text = "{0} | mode {1}{2} | etat {3} | {4}{5}" -f $file.Name, $r.Mode, $(if ($r.WhatIf) { ' (WhatIf)' } else { '' }), $r.OverallStatus, $r.Completed, $(if ($r.Error) { " | $($r.Error)" } else { '' })
        }
        catch { $ui.lblReport.Text = "Lecture du rapport impossible : $($_.Exception.Message)" }
    }

    $loadChecklist = {
        param([bool]$Create = $false)
        try {
            $dir = & $getWork
            $path = if ($ui.txtCsv.Text.Trim()) { [System.IO.Path]::GetFullPath($ui.txtCsv.Text.Trim()) } else { Join-Path $dir 'Functional-Tests-Checklist.csv' }
            if (-not (Test-Path -LiteralPath $path)) {
                if (-not $Create) { $ui.dgChecklist.ItemsSource = $null; & $setStatus "Checklist absente : $path" '#B45309'; return }
                if (-not (Test-Path -LiteralPath $dir)) { New-Item -Path $dir -ItemType Directory -Force | Out-Null }
                $path = New-FunctionalChecklist -Directory $dir
            }
            $rows = @(Import-Csv -LiteralPath $path)
            $dt = [System.Data.DataTable]::new()
            $columns = if ($rows.Count) { $rows[0].PSObject.Properties.Name } else { @('ID','Test','Applicabilite','ResultatAvant','PreuveAvant','ResultatApres','PreuveApres') }
            foreach ($c in $columns) { [void]$dt.Columns.Add($c) }
            foreach ($row in $rows) { $dr = $dt.NewRow(); foreach ($c in $columns) { $dr[$c] = [string]$row.$c }; [void]$dt.Rows.Add($dr) }
            foreach ($c in 'ID','Test','Applicabilite') { if ($dt.Columns.Contains($c)) { $dt.Columns[$c].ReadOnly = $true } }
            $state.Checklist = $dt; $state.ChecklistPath = $path
            $ui.dgChecklist.ItemsSource = $dt.DefaultView
            & $setStatus "Checklist chargee : $path"
        }
        catch { [System.Windows.MessageBox]::Show("Chargement impossible : $($_.Exception.Message)", 'Checklist', 'OK', 'Error') | Out-Null }
    }

    $saveChecklist = {
        if ($null -eq $state.Checklist) { return }
        [void]$ui.dgChecklist.CommitEdit([System.Windows.Controls.DataGridEditingUnit]::Row, $true)
        $bad = New-Object System.Collections.Generic.List[string]
        foreach ($dr in $state.Checklist.Rows) {
            foreach ($col in @('ResultatAvant','ResultatApres')) {
                if (-not $state.Checklist.Columns.Contains($col)) { continue }
                $v = ([string]$dr[$col]).Trim().ToUpperInvariant()
                if ($v -eq 'NA') { $v = 'N/A' }
                if ($v -notin @('', 'PASS', 'FAIL', 'N/A')) { $bad.Add("$($dr['ID']).$col='$($dr[$col])'") } else { $dr[$col] = $v }
            }
        }
        if ($bad.Count) { [System.Windows.MessageBox]::Show("Valeurs invalides : $($bad -join ', ')", 'Checklist', 'OK', 'Warning') | Out-Null; return }
        $out = foreach ($dr in $state.Checklist.Rows) {
            $o = [ordered]@{}; foreach ($c in $state.Checklist.Columns) { $o[$c.ColumnName] = [string]$dr[$c.ColumnName] }; [pscustomobject]$o
        }
        $out | Export-Csv -LiteralPath $state.ChecklistPath -NoTypeInformation -Encoding UTF8 -WhatIf:$false -Confirm:$false
        & $setStatus "Checklist enregistree : $($state.ChecklistPath)" '#15803D'
    }

    $updateModeUi = {
        $m = & $getMode
        $ui.chkApproved.IsEnabled = $ui.chkBackup.IsEnabled = $ui.chkLab.IsEnabled = $ui.chkPlan.IsEnabled = ($m -eq 'Remediation')
        $ui.chkWriteDacl.IsEnabled = ($m -ne 'Audit')
        $ui.txtTicket.IsEnabled = ($m -ne 'Audit')
        $ui.chkWhatIf.IsEnabled = ($m -ne 'Audit')
        $ui.btnRun.Content = switch ($m) { 'Audit' { 'Lancer l audit' } 'Remediation' { 'Appliquer la remediation' } 'Rollback' { 'Lancer le rollback' } }
        $ui.btnRun.Background = [Windows.Media.BrushConverter]::new().ConvertFromString($(if ($m -eq 'Audit') { '#2563EB' } else { '#B91C1C' }))
    }
    foreach ($rb in @($ui.rbAudit, $ui.rbRemediation, $ui.rbRollback)) { $rb.Add_Checked($updateModeUi) }

    $ui.btnDiscover.Add_Click({
        $window.Cursor = [System.Windows.Input.Cursors]::Wait
        try {
            $hint = $ui.cbServer.Text.Trim()
            $forest = if ($hint) { Get-ADForest -Server $hint } else { Get-ADForest }
            $dcs = @(Get-ADDomainController -Filter { IsReadOnly -eq $false } -Server $forest.RootDomain | Sort-Object HostName)
            $ui.cbServer.Items.Clear()
            foreach ($dc in $dcs) { [void]$ui.cbServer.Items.Add($dc.HostName) }
            $pdc = (Get-ADDomain -Identity $forest.RootDomain -Server $forest.RootDomain).PDCEmulator
            $ui.cbServer.Text = if ($pdc) { $pdc } elseif ($dcs) { $dcs[0].HostName } else { '' }
            & $setStatus ("{0} DC inscriptible(s) dans {1} ; PDC propose par defaut." -f $dcs.Count, $forest.RootDomain) '#15803D'
        }
        catch { & $setStatus "Detection impossible : $($_.Exception.Message)" '#B91C1C' }
        finally { $window.Cursor = $null }
    })

    $ui.btnBrowseWork.Add_Click({
        $d = [System.Windows.Forms.FolderBrowserDialog]::new()
        $d.Description = 'Dossier de travail Tier 0 (journaux, SDDL, manifeste)'
        if ($d.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) { $ui.txtWork.Text = $d.SelectedPath; & $refreshManifest; & $loadReport; & $loadChecklist $false }
    })
    $ui.txtWork.Add_LostFocus({ & $refreshManifest })
    $ui.btnBrowseCsv.Add_Click({
        $d = [Microsoft.Win32.OpenFileDialog]::new(); $d.Filter = 'CSV (*.csv)|*.csv'
        if ($d.ShowDialog()) { $ui.txtCsv.Text = $d.FileName; & $loadChecklist $false }
    })
    $ui.btnOpenFolder.Add_Click({ $p = & $getWork; if (Test-Path -LiteralPath $p) { Start-Process explorer.exe -ArgumentList "`"$p`"" } })
    $ui.btnCopyLog.Add_Click({ $r = [Windows.Documents.TextRange]::new($ui.rtbLog.Document.ContentStart, $ui.rtbLog.Document.ContentEnd); [System.Windows.Clipboard]::SetText($r.Text) })
    $ui.btnClearLog.Add_Click({ $ui.paraLog.Inlines.Clear() })
    $ui.btnNewChecklist.Add_Click({ & $loadChecklist $true })
    $ui.btnLoadChecklist.Add_Click({ & $loadChecklist $false })
    $ui.btnSaveChecklist.Add_Click($saveChecklist)
    $ui.btnLoadReport.Add_Click($loadReport)
    $ui.btnHelp.Add_Click({ $ui.tabHelp.IsSelected = $true })
    if ($ui.btnStartAudit) { $ui.btnStartAudit.Add_Click({ $ui.rbAudit.IsChecked = $true; $ui.cbServer.Focus() | Out-Null; & $setStatus 'Mode Audit selectionne : renseigner le DC (ou cliquer Detecter) puis Lancer l audit.' '#1D4ED8' }) }

    $timer = [System.Windows.Threading.DispatcherTimer]::new()
    $timer.Interval = [TimeSpan]::FromMilliseconds(150)
    $timer.Add_Tick({
        $p = $state.Process
        if ($null -eq $p) { $timer.Stop(); return }
        foreach ($s in @(@{ T = 'OutTask'; D = 'OutDone'; R = $p.StandardOutput }, @{ T = 'ErrTask'; D = 'ErrDone'; R = $p.StandardError })) {
            $n = 0
            while (-not $state[$s.D] -and $state[$s.T].IsCompleted -and $n -lt 200) {
                $line = $state[$s.T].Result
                if ($null -eq $line) { $state[$s.D] = $true; break }
                & $appendLog $line $(if ($s.T -eq 'ErrTask') { 'FAIL' } else { $null })
                $state[$s.T] = $s.R.ReadLineAsync(); $n++
            }
        }
        if ($state.OutDone -and $state.ErrDone -and $p.HasExited) {
            $timer.Stop()
            $code = $p.ExitCode; $p.Dispose(); $state.Process = $null
            $ui.btnRun.IsEnabled = $true
            if ($code -eq 0) { & $setStatus 'Execution terminee sans erreur bloquante.' '#15803D' }
            else { & $setStatus "Execution terminee en ECHEC (code $code). Consulter le rapport." '#B91C1C' }
            & $appendLog ("==== Fin du processus (code {0}) ====" -f $code) 'GUI'
            & $refreshManifest; & $loadReport
            $ui.tabReport.IsSelected = $true
        }
    })

    $ui.btnRun.Add_Click({
        $m = & $getMode
        $srv = $ui.cbServer.Text.Trim()
        $work = $ui.txtWork.Text.Trim()
        $ticket = $ui.txtTicket.Text.Trim()
        $whatIf = ($m -ne 'Audit' -and $ui.chkWhatIf.IsChecked)
        $timeout = 0
        $errors = New-Object System.Collections.Generic.List[string]
        if (-not $srv) { $errors.Add('Le DC cible est obligatoire.') }
        if (-not $work) { $errors.Add('Le dossier de travail est obligatoire.') }
        if (-not [int]::TryParse($ui.txtTimeout.Text, [ref]$timeout) -or $timeout -lt 1 -or $timeout -gt 120) { $errors.Add('Delai de convergence : 1 a 120 minutes.') }
        if ($m -ne 'Audit') {
            if (-not $ticket) { $errors.Add('Le ticket de changement est obligatoire.') }
            if (-not $ui.chkWriteDacl.IsChecked) { $errors.Add('Attestation WriteDACL requise.') }
        }
        if ($m -eq 'Remediation') {
            foreach ($c in @(@($ui.chkApproved, 'approbation'), @($ui.chkBackup, 'sauvegarde System State'), @($ui.chkLab, 'rollback teste'), @($ui.chkPlan, 'plan de tests'))) {
                if (-not $c[0].IsChecked) { $errors.Add("Attestation requise : $($c[1]).") }
            }
        }
        if ($errors.Count) { [System.Windows.MessageBox]::Show(($errors -join "`n"), 'Parametres incomplets', 'OK', 'Warning') | Out-Null; return }

        if ($m -ne 'Audit' -and -not $whatIf) {
            $msg = "Mode : $m`nDC : $srv`nTicket : $ticket`nDossier : $work`n`nCette operation MODIFIE la DACL de la racine du domaine en production.`nConfirmer l'execution ?"
            if ([System.Windows.MessageBox]::Show($msg, 'Confirmation de changement', 'YesNo', 'Warning', 'No') -ne 'Yes') { return }
        }

        $cmdArgs = New-Object System.Collections.Generic.List[string]
        $cmdArgs.Add('& ' + (ConvertTo-PsLiteral $script:ScriptPath))
        $cmdArgs.Add('-Mode ' + $m); $cmdArgs.Add('-Server ' + (ConvertTo-PsLiteral $srv)); $cmdArgs.Add('-WorkDirectory ' + (ConvertTo-PsLiteral $work))
        $cmdArgs.Add('-ReplicationTimeoutMinutes ' + $timeout)
        if ($ticket) { $cmdArgs.Add('-ChangeTicket ' + (ConvertTo-PsLiteral $ticket)) }
        if ($ui.txtCsv.Text.Trim()) { $cmdArgs.Add('-FunctionalTestResultsPath ' + (ConvertTo-PsLiteral $ui.txtCsv.Text.Trim())) }
        if ($ui.chkRequire2016.IsChecked) { $cmdArgs.Add('-RequireServer2016Only') }
        if ($m -ne 'Audit') { $cmdArgs.Add('-ConfirmChange'); $cmdArgs.Add('-Confirm:$false') }
        if ($ui.chkWriteDacl.IsChecked -and $m -ne 'Audit') { $cmdArgs.Add('-WriteDACLVerified') }
        if ($m -eq 'Remediation') { foreach ($sw in '-ChangeApproved','-SystemStateBackupVerified','-RollbackTestedInLab','-FunctionalTestPlanApproved') { $cmdArgs.Add($sw) } }
        if ($whatIf) { $cmdArgs.Add('-WhatIf') }

        $psi = [System.Diagnostics.ProcessStartInfo]::new()
        $psi.FileName = (Get-PowerShellHostPath)
        $psi.Arguments = '-NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "' + (($cmdArgs -join ' ') -replace '"', '\"') + '"'
        $psi.UseShellExecute = $false; $psi.CreateNoWindow = $true
        $psi.RedirectStandardOutput = $true; $psi.RedirectStandardError = $true
        $psi.StandardOutputEncoding = [System.Text.Encoding]::UTF8; $psi.StandardErrorEncoding = [System.Text.Encoding]::UTF8

        try {
            $p = [System.Diagnostics.Process]::Start($psi)
            $state.Process = $p; $state.OutDone = $false; $state.ErrDone = $false
            $state.OutTask = $p.StandardOutput.ReadLineAsync(); $state.ErrTask = $p.StandardError.ReadLineAsync()
            $ui.btnRun.IsEnabled = $false; $ui.tabLog.IsSelected = $true
            & $appendLog ("==== {0} {1}{2} sur {3} - {4} ====" -f (Get-Date -Format 'HH:mm:ss'), $m, $(if ($whatIf) { ' (WhatIf)' } else { '' }), $srv, $work) 'GUI'
            & $setStatus "Execution en cours ($m)..." '#1D4ED8'
            $timer.Start()
        }
        catch { & $setStatus "Lancement impossible : $($_.Exception.Message)" '#B91C1C' }
    })

    $window.Add_Closing({
        param($sender, $e)
        if ($null -ne $state.Process -and -not $state.Process.HasExited) {
            $r = [System.Windows.MessageBox]::Show("Une execution est en cours. Fermer quand meme ? Le processus continuera en arriere-plan jusqu'a sa fin.", 'Execution en cours', 'YesNo', 'Warning', 'No')
            if ($r -ne 'Yes') { $e.Cancel = $true }
        }
    })

    & $updateModeUi; & $refreshManifest; & $loadReport; & $loadChecklist $false
    [void]$window.ShowDialog()
}

#endregion

#region ----- Point d'entree -------------------------------------------------------------

if ($Gui -or [string]::IsNullOrWhiteSpace($Mode)) {
    if ([System.Threading.Thread]::CurrentThread.GetApartmentState() -ne [System.Threading.ApartmentState]::STA) {
        $relaunch = @('-NoProfile', '-STA', '-ExecutionPolicy', 'Bypass', '-File', $script:ScriptPath, '-Gui', '-WorkDirectory', $script:WorkDirectoryFull)
        if ($Server) { $relaunch += @('-Server', $Server) }
        Start-Process -FilePath (Get-PowerShellHostPath) -ArgumentList ($relaunch | ForEach-Object { if ($_ -match '\s') { "`"$_`"" } else { $_ } })
        return
    }
    Show-EkaGui
    return
}

if ([string]::IsNullOrWhiteSpace($Server)) { throw '-Server est obligatoire en ligne de commande.' }

try {
    New-Item -Path $script:WorkDirectoryFull -ItemType Directory -Force -WhatIf:$false -Confirm:$false | Out-Null
    $safeServerName = $Server -replace '[^A-Za-z0-9._-]', '_'
    $script:LogPath = Join-Path -Path $script:WorkDirectoryFull -ChildPath ("EKA-{0}-{1}-{2}.log" -f $Mode, $safeServerName, (Get-Date -Format 'yyyyMMdd-HHmmss'))
    Write-Log -Message ("Demarrage version {0} ; Mode={1}{2} ; DC demande={3} ; operateur={4} ; dossier={5}" -f $script:AppVersion, $Mode, $(if ($WhatIfPreference) { ' (WhatIf)' } else { '' }), $Server, [System.Security.Principal.WindowsIdentity]::GetCurrent().Name, $script:WorkDirectoryFull)
    Write-Log -Level 'WARN' -Message 'Conserver ce dossier (SDDL, manifeste, journaux) sur un emplacement Tier 0 a acces restreint.'

    if ($Mode -eq 'Remediation' -and (Test-Path -LiteralPath $script:ManifestPath)) {
        throw ("Un manifeste existe deja : {0}. Utiliser un nouveau WorkDirectory pour une nouvelle transaction." -f $script:ManifestPath)
    }

    Initialize-Context
    Invoke-Preflight

    switch ($Mode) {
        'Audit' {
            $checklistPath = New-FunctionalChecklist
            $resultsPath = if ($FunctionalTestResultsPath) { [System.IO.Path]::GetFullPath($FunctionalTestResultsPath) } else { $checklistPath }
            $phase = if ($script:AclFacts.TargetFullControl.Count -eq 0) { 'Apres' } else { 'Avant' }
            [void](Test-FunctionalResults -Path $resultsPath -Phase $phase -RequireComplete $false)
            Add-Check -Name 'Checklist de tests manuels' -Status 'INFO' -Details ("Modele Avant/Apres : {0} ; phase evaluee : {1}" -f $checklistPath, $phase)
            if (@($script:Checks | Where-Object { $_.Status -eq 'FAIL' }).Count -gt 0) {
                throw 'Audit termine avec un ou plusieurs resultats FAIL ; aucune modification AD effectuee. Consulter le rapport JSON et le journal.'
            }
            Add-Check -Name 'Mode Audit' -Status 'PASS' -Details 'Mode lecture seule ; aucune ecriture AD effectuee.'
        }
        'Remediation' { Invoke-Remediation }
        'Rollback' { Invoke-Rollback }
    }
}
catch {
    $script:RunError = $_
    if (-not [string]::IsNullOrWhiteSpace($script:LogPath)) { Write-Log -Level 'FAIL' -Message ("ARRET : {0}" -f $_.Exception.Message) }
    else { Write-Host ("ARRET : {0}" -f $_.Exception.Message) }
}
finally {
    Write-RunReport
}

if ($null -ne $script:RunError) { exit 1 }
exit 0

#endregion
