# =====================================================================================
# Manage-ADAuthSilo.ps1 - Version 1.8.2 - 2026-12-01
# -------------------------------------------------------------------------------------
# Projet        : Generic AD - Gestion graphique des silos d'authentification AD
# Auteur        : Jean-Michel EZES
# Co-auteur     : Agent IA "Generic AD" (plateforme LaPlace)
# Version       : 1.8.2
# Date          : 2026-12-01 (creation : 2026-11-19, version 1.0.0)
# Compatibilite : Windows PowerShell 5.1 (recommande) ; PowerShell 7.x sous Windows
# Prerequis     : module ActiveDirectory (RSAT), session graphique, thread STA
# Encodage      : UTF-8 avec BOM
# Usage         : .\Manage-ADAuthSilo.ps1   (aucun parametre, interface graphique)
# =====================================================================================
#Requires -Version 5.1
<#
.SYNOPSIS
    Gestionnaire GRAPHIQUE de silos d'authentification Active Directory.

.DESCRIPTION
    *** OUTIL A INTERFACE GRAPHIQUE (Windows Forms) ***
    Ce script ne prend AUCUN parametre : il s'utilise exclusivement via sa fenetre.
    Lancez-le (clic droit > Executer avec PowerShell, ou  .\Manage-ADAuthSilo.ps1  depuis une
    console PowerShell) puis renseignez les onglets. Il ne s'execute pas en mode
    non interactif (tache planifiee, session sans bureau, Server Core sans session graphique).

    Il permet de declarer un silo d'authentification et sa politique associee, d'y rattacher
    des utilisateurs, des ordinateurs et des comptes de service, et surtout de verifier la
    configuration AVANT application afin d'eviter les blocages classiques (comptes verrouilles
    hors de leurs machines, assignation sans droit d'acces, enforcement premature, etc.).

    ------------------------------------------------------------------------------------
    PREREQUIS
    ------------------------------------------------------------------------------------
    Poste d'execution
      - Windows joint au domaine (ou ayant une ligne de vue sur un controleur de domaine),
        avec une session graphique interactive.
      - Windows PowerShell 5.1 (recommande). Le thread doit etre STA (valeur par defaut de
        powershell.exe).
      - Module PowerShell ActiveDirectory (RSAT : "Outils AD DS et AD LDS" /
        RSAT-AD-PowerShell), cmdlets *-ADAuthenticationPolicy* et *-ADAuthenticationPolicySilo*.
    Domaine / infrastructure
      - Niveau fonctionnel du domaine : Windows Server 2012 R2 minimum.
      - Controleurs de domaine sous Windows Server 2012 R2 ou ulterieur.
      - Pour la restriction de connexion (UserAllowedToAuthenticateFrom) : GPO activees sur
        les DC ("Prise en charge KDC des revendications, de l'authentification composee et du
        blindage Kerberos") ET sur les clients ("Prise en charge client Kerberos des
        revendications, de l'authentification composee et du blindage Kerberos").
      - Machines concernees : Windows 8 / Windows Server 2012 minimum.
    Droits
      - Pour l'onglet 8 : droit de lecture des journaux d'evenements a distance sur les DC
        (groupe "Lecteurs des journaux d'evenements" ou administrateur) et pare-feu autorisant
        "Administration a distance du journal d'evenements" ; journal d'audit actif sur les DC.
      - Droits suffisants pour creer/modifier des objets dans le conteneur
        "CN=AuthN Policy Configuration,CN=Services,CN=Configuration" (Domain Admins /
        Enterprise Admins ou delegation equivalente) et pour modifier les comptes cibles.

    ------------------------------------------------------------------------------------
    CAPACITES ET FONCTIONNALITES (par onglet)
    ------------------------------------------------------------------------------------
    1. Silo et politique : bouton pour CHARGER un silo existant (silo, politique, mode et membres
       pre-remplis dans les onglets 1 a 4) ; nom du silo, description, nom de la politique (propose
       automatiquement <silo>-Policy), duree de vie du TGT des utilisateurs, restriction
       optionnelle de la connexion aux seuls ordinateurs du silo, mode Audit (defaut) ou Enforce.
    2. Utilisateurs / 3. Ordinateurs / 4. Comptes de service (gMSA/MSA) : recherche dans l'AD
       (jusqu'a 200 resultats, jokers * acceptes), ajout unitaire ou par groupe
       (expansion recursive des membres), retrait de la liste.
    5. Verifications : controles automatiques classes OK / INFO / AVERT / ERREUR, notamment
         - niveau fonctionnel du domaine et validite des noms ;
         - duree de vie du TGT (45 minutes minimum) ;
         - compte deja assigne a un autre silo (un compte = un seul silo) ;
         - comptes desactives ;
         - restriction de connexion sans ordinateur dans le silo ;
         - ordinateurs trop anciens ou non Windows (revendications non prises en charge) ;
         - absence de controleur de domaine dans le silo ;
         - risque de verrouillage de l'administrateur courant (son poste n'est pas dans le silo) ;
         - passage direct en Enforce sans phase d'Audit.
       L'application est REFUSEE tant qu'une ERREUR subsiste.
    6. Commandes : apercu des cmdlets exactes qui seront executees, regeneration et
       enregistrement en fichier .ps1 (reutilisable / auditable / rejouable).
    7. Silos existants : liste des silos, mode, politique, comptes autorises ; diagnostic par
       compte (acces accorde / silo assigne) ; bascule Audit <-> Enforce (refusee s'il existe
       des comptes assignes sans droit d'acces) ; retrait de comptes ; reparation des
       incoherences ; suppression propre d'un silo, avec en option la suppression de sa
       politique dans la meme operation (conservee automatiquement si un autre silo ou un
       compte l'utilise encore).
    8. Journaux DC : bouton pour ACTIVER le journal sur tous les DC (wevtutil a distance),
       puis, apres creation du silo, lit le journal
       "Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController" de
       TOUS les controleurs de domaine, ne retient que les echecs de politique (refus simules
       en Audit : ID 305/306 ; refus reels en Enforce : ID 105/106, NTLM : 101), filtre sur les comptes du
       silo et sur la periode choisie, puis rend un verdict "pret / a corriger" avant le
       passage en Enforce. Signale les DC injoignables et les journaux desactives (analyse
       incomplete) ; export CSV.
    9. Diagnostic : confronte le silo choisi aux prerequis documentes par Microsoft et affiche un
       PLAN DE CORRECTION priorise (commandes incluses), exportable en .txt. Controles : niveau
       fonctionnel et version des DC ; GPO KDC (claims / authentification composee / blindage) et
       GPO client Kerberos sur DC et machines (lecture du registre a distance) ; journal d'audit
       actif ; liaison silo-politique et mode ; condition UserAllowedToAuthenticateFrom (nom du
       silo) ; coherence acces/assignation ; Protected Users, RID 500, assignation directe ;
       version de Windows ; replication du silo entre DC ; machines redemarrees APRES leur
       assignation ; evenements 305/306/105/106/101 rapproches de l'appartenance des appareils.
    Ordre d'application : politique, silo, puis pour chaque compte (ordinateurs, services,
    utilisateurs) droit d'acces PUIS assignation. Un journal est affiche en bas de fenetre.

    ------------------------------------------------------------------------------------
    CONTRAINTES A CONNAITRE
    ------------------------------------------------------------------------------------
      - Un compte ne peut appartenir qu'a un seul silo.
      - Un silo n'accepte pas de groupes : les groupes sont convertis en comptes au moment de
        l'ajout (instantane). Les futurs membres du groupe ne sont PAS ajoutes automatiquement.
      - Une assignation sans droit d'acces bloque l'authentification du compte en Enforce.
      - Si la restriction de connexion est activee, tous les ordinateurs utilises par les
        utilisateurs du silo (postes, serveurs d'administration, DC si connexion RDP/console)
        doivent etre membres du silo.
      - Les comptes du silo doivent s'authentifier en Kerberos.
      - Conservez toujours un compte d'urgence (break-glass) HORS silo.

    ------------------------------------------------------------------------------------
    LIMITES DE L'OUTIL
    ------------------------------------------------------------------------------------
      - Interface graphique uniquement : pas de mode ligne de commande, pas de simulation
        (-WhatIf) ; utilisez l'onglet "Commandes" pour relire ce qui sera execute.
      - Un seul domaine / une seule foret a la fois (celui du contexte de l'utilisateur).
      - Seuls sont geres : la duree de vie du TGT des utilisateurs et la restriction
        "utilisateurs autorises a se connecter depuis les ordinateurs du silo". Non geres :
        durees de vie TGT des ordinateurs/services, UserAllowedToAuthenticateTo, conditions
        de revendications personnalisees, groupe Protected Users.
      - La mise a jour d'un silo existant ajoute des comptes mais ne retire pas ceux absents
        de la liste (utiliser l'onglet 7).
      - La suppression d'un silo conserve sa politique d'authentification, sauf si l'option
        "Supprimer aussi la politique" est cochee (et seulement si plus aucun autre silo ni
        compte ne l'utilise).
      - Les GPO Kerberos (revendications / blindage) et l'etat reel des clients ne sont pas
        verifies automatiquement : un rappel et une explication du blindage sont affiches
        (onglet 1) ; leurs effets se constatent dans les journaux (onglet 8).
      - Onglet 9 : le diagnostic lit l'etat EFFECTIF (registre) des GPO Kerberos sur les DC et les
        machines via WinRM ou WMI/DCOM (droits administrateur et pare-feu requis) ; il ne lit pas
        les objets GPO. Machines non joignables = controles partiels. L'identification de
        l'appareil dans un evenement depend des champs fournis par Windows : en cas d'echec,
        consulter le detail dans l'onglet 8. Il n'etablit pas la cause avec certitude : il liste
        les ecarts connus par rapport a la documentation Microsoft.
      - Onglet 8 : l'interpretation des evenements repose sur la documentation Microsoft
        (305/306 = Audit ; 101/105/106 = Enforce) ; au plus 5000 evenements par DC ; la
        fenetre est occupee pendant l'interrogation des DC ; seuls les evenements encore
        presents dans les journaux (taille/rotation) sont visibles ; l'absence d'evenement
        ne prouve pas qu'un compte s'est authentifie.
      - Le developpement des groupes et la recherche sont limites aux objets lisibles par
        le compte qui execute l'outil.

.NOTES
    AUTEUR      Jean-Michel EZES
    CO-AUTEUR   Agent IA "Generic AD" (plateforme LaPlace)
    PROJET      Generic AD

    VERSION 1.8.2 - 2026-11-30   (a mettre a jour a chaque modification : ici, ligne 2 du
    fichier et variable $script:AppVersion)

    HISTORIQUE
      1.8.2 2026-11-30  AIDE (co-auteur : agent Generic AD) : onglet 1, explication detaillee des
                        DEUX GPO de blindage Kerberos (KDC et client), de leurs valeurs, de leurs
                        cles de registre, de leur cible (DC / machines du silo) et du message
                        "DC : client Kerberos blindage active - NON actif" du diagnostic.
      1.8.1 2026-11-30  CORRECTIONS (co-auteur : agent Generic AD) :
                        - Onglet 1, "Selectionner un silo existant..." : erreur "Cannot find an
                          overload for Add and the argument count: 2" (la virgule de -replace
                          etait lue comme 2e argument de SubItems.Add).
                        - Onglet 9, diagnostic : echec final "Argument types do not match"
                          (@() sur une List creee par New-Object, PowerShell 7.4+). Listes
                          creees avec ::new() et resultat copie avec .ToArray().
                        - Lecture de msDS-AssignedAuthNPolicy par propriete (et non indexeur).
                        - Journal : les erreurs indiquent la ligne du script en cause.
      1.8.0 2026-11-30  Onglet 1 : bouton "Selectionner un silo existant..." (charge le silo, sa
                        politique, son mode et ses membres dans les onglets 1 a 4 pour l'editer).
      1.7.0 2026-11-30  CORRECTION : identifiants d'evenements inverses (Microsoft : 305/306 = AUDIT,
                        105/106/101 = ENFORCE). Nouvel onglet 9 "Diagnostic" : controle des
                        prerequis Microsoft (DFL, DC, GPO KDC et client, journal, politique et
                        condition du silo, comptes, replication, OS, redemarrage, evenements)
                        et plan de correction.
      1.6.0 2026-11-25  Onglet 8 : resultats enrichis (appareil, source, politique, champs bruts,
                        synthese par compte, repartition par DC/ID), zone de verdict defilante
                        et volet de detail complet de l'evenement selectionne.
      1.5.0 2026-11-25  Onglet 8 : bouton "Activer le journal sur les DC" (wevtutil a distance,
                        verification apres activation).
      1.4.0 2026-11-25  Zone d'information de l'onglet 1 : cadre ancre dans l'onglet avec
                        defilement (plus de texte coupe) ; versioning ajoute.
      1.3.0 2026-11-25  Onglet 8 "Journaux DC" ; option de suppression de la politique avec le
                        silo ; explication de la GPO Kerberos armoring (onglet 1).
      1.2.0 2026-11-19  En-tete detaille (prerequis, contraintes, capacites, limites).
      1.1.0 2026-11-19  Correctif : -Enforce est un switch sur New-ADAuthenticationPolicy[Silo].
      1.0.0 2026-11-19  Version initiale (interface graphique, verifications, silos existants).

    Commencez TOUJOURS en mode Audit, analysez les evenements d'audit sur les controleurs de
    domaine, testez avec un compte pilote, puis seulement passez en Enforce.
    Fichier encode en UTF-8 avec BOM (necessaire a PowerShell 5.1 pour les accents).

.EXAMPLE
    .\Manage-ADAuthSilo.ps1
    Ouvre la fenetre de gestion des silos (aucun parametre).
#>

Set-StrictMode -Off
$script:AppVersion = '1.8.2'   # a tenir a jour avec l'en-tete et l'historique
Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    [void][System.Windows.Forms.MessageBox]::Show("Le module PowerShell ActiveDirectory (RSAT) est introuvable.`r`nInstallez RSAT-AD-PowerShell puis relancez le script.", "Module manquant", 'OK', 'Error')
    exit 1
}
Import-Module ActiveDirectory -ErrorAction Stop

$script:polEdited = $false
$script:picked    = @()

# ---------------------------------------------------------------- Helpers generiques
function P($x, $y) { New-Object System.Drawing.Point($x, $y) }
function Z($w, $h) { New-Object System.Drawing.Size($w, $h) }

function New-Label([string]$text, $x, $y, $w = 290) {
    $l = New-Object System.Windows.Forms.Label
    $l.Text = $text; $l.Location = (P $x $y); $l.Size = (Z $w 22)
    $l.TextAlign = 'MiddleLeft'
    $l
}
function New-TextBox($x, $y, $w = 380) {
    $t = New-Object System.Windows.Forms.TextBox
    $t.Location = (P $x $y); $t.Size = (Z $w 24)
    $t
}
function New-Button([string]$text, $x, $y, $w = 150, $h = 28) {
    $b = New-Object System.Windows.Forms.Button
    $b.Text = $text; $b.Location = (P $x $y); $b.Size = (Z $w $h)
    $b
}
function New-ListView {
    $lv = New-Object System.Windows.Forms.ListView
    $lv.View = 'Details'; $lv.FullRowSelect = $true; $lv.GridLines = $true; $lv.MultiSelect = $true
    $lv
}

function Q([string]$s) { "'" + ($s -replace "'", "''") + "'" }

function Escape-Ldap([string]$s, [switch]$KeepWildcard) {
    $s = $s -replace '\\', '\5c'
    $s = $s -replace '\(', '\28'
    $s = $s -replace '\)', '\29'
    if (-not $KeepWildcard) { $s = $s -replace '\*', '\2a' }
    $s
}

function Log([string]$m) {
    $script:txtLog.AppendText(("[{0}] {1}`r`n" -f (Get-Date -Format 'HH:mm:ss'), $m))
    [System.Windows.Forms.Application]::DoEvents()
}

# Message d'erreur + ligne du script en cause (facilite l'analyse des journaux)
function Format-Err($er) {
    $msg = [string]$er.Exception.Message
    try {
        $ii = $er.InvocationInfo
        if ($ii -and $ii.ScriptLineNumber -gt 0) { $msg += (" [ligne {0} : {1}]" -f $ii.ScriptLineNumber, ([string]$ii.Line).Trim()) }
    } catch { }
    return $msg
}

function Step([string]$text, [string]$kind) { [pscustomobject]@{ Text = $text; Kind = $kind } }

# ---------------------------------------------------------------- Recherche AD
function Find-AD([string]$Kind, [string]$Query) {
    $q = Escape-Ldap $Query -KeepWildcard
    switch ($Kind) {
        'User'     { Get-ADUser -LDAPFilter "(&(objectCategory=person)(objectClass=user)(anr=$q))" -Properties Enabled, Description -ResultSetSize 200 }
        'Computer' { Get-ADComputer -LDAPFilter "(anr=$q)" -Properties Enabled, OperatingSystem, PrimaryGroupID, Description -ResultSetSize 200 }
        'Service'  { Get-ADServiceAccount -LDAPFilter "(anr=$q)" -Properties Enabled, Description -ResultSetSize 200 }
        'Group'    { Get-ADGroup -LDAPFilter "(anr=$q)" -Properties Description -ResultSetSize 200 }
    }
}

function New-Acct($o, [string]$kind) {
    [pscustomobject]@{
        Kind = $kind; Name = $o.Name; Sam = $o.SamAccountName; Dn = $o.DistinguishedName
        Enabled = $o.Enabled; OS = $o.OperatingSystem; Pgid = $o.PrimaryGroupID
    }
}

function Show-SearchDialog([string]$Kind, [string]$Title) {
    $script:picked = @()
    $script:sdKind = $Kind
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = $Title; $dlg.Size = (Z 800 500); $dlg.StartPosition = 'CenterParent'
    $dlg.MinimizeBox = $false; $dlg.MaximizeBox = $false

    $dlg.Controls.Add((New-Label "Nom (les * sont acceptes) :" 10 12 170))
    $script:sdTb = New-TextBox 185 12 420
    $btnS = New-Button "Rechercher" 615 10 150 26
    $script:sdLv = New-ListView
    $script:sdLv.Location = (P 10 48); $script:sdLv.Size = (Z 765 360)
    $script:sdLv.Anchor = 'Top,Bottom,Left,Right'
    [void]$script:sdLv.Columns.Add('Nom', 230); [void]$script:sdLv.Columns.Add('SAM', 150); [void]$script:sdLv.Columns.Add('Info', 380)
    $btnOk = New-Button "Ajouter la selection" 520 420 150 28
    $btnOk.Anchor = 'Bottom,Right'
    $btnCancel = New-Button "Annuler" 680 420 95 28
    $btnCancel.Anchor = 'Bottom,Right'
    $btnCancel.DialogResult = 'Cancel'
    $dlg.CancelButton = $btnCancel
    $dlg.AcceptButton = $btnS

    $btnS.Add_Click({
        $script:sdLv.Items.Clear()
        if ([string]::IsNullOrWhiteSpace($script:sdTb.Text)) { return }
        try {
            $res = @(Find-AD $script:sdKind $script:sdTb.Text.Trim())
            foreach ($o in $res) {
                $it = New-Object System.Windows.Forms.ListViewItem([string]$o.Name)
                [void]$it.SubItems.Add([string]$o.SamAccountName)
                $info = if ($o.OperatingSystem) { $o.OperatingSystem } elseif ($o.Description) { $o.Description } else { $o.DistinguishedName }
                [void]$it.SubItems.Add([string]$info)
                $it.Tag = $o
                [void]$script:sdLv.Items.Add($it)
            }
            if ($res.Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show("Aucun resultat.", "Recherche") }
        } catch {
            [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Erreur de recherche", 'OK', 'Error')
        }
    })
    $btnOk.Add_Click({
        $script:picked = @($script:sdLv.SelectedItems | ForEach-Object { $_.Tag })
        $dlg.DialogResult = 'OK'
        $dlg.Close()
    })
    $dlg.Controls.AddRange(@($script:sdTb, $btnS, $script:sdLv, $btnOk, $btnCancel))
    [void]$dlg.ShowDialog()
    $dlg.Dispose()
    return , @($script:picked)
}

function Expand-Groups([string]$Kind, $groups) {
    foreach ($g in $groups) {
        try {
            $members = @(Get-ADGroupMember -Identity $g.DistinguishedName -Recursive -ErrorAction Stop)
            Log ("Groupe '{0}' : {1} objet(s) trouves (recursif)." -f $g.Name, $members.Count)
            foreach ($m in $members) {
                if ($Kind -eq 'User' -and $m.objectClass -eq 'user') {
                    Get-ADUser -Identity $m.DistinguishedName -Properties Enabled
                } elseif ($Kind -eq 'Computer' -and $m.objectClass -eq 'computer') {
                    Get-ADComputer -Identity $m.DistinguishedName -Properties Enabled, OperatingSystem, PrimaryGroupID
                }
            }
        } catch {
            Log ("ERREUR lecture du groupe '{0}' : {1}" -f $g.Name, $_.Exception.Message)
        }
    }
}

function Add-ToList($lv, $a) {
    if ($lv.Items.ContainsKey($a.Dn)) { return }
    $it = New-Object System.Windows.Forms.ListViewItem([string]$a.Name)
    $it.Name = $a.Dn
    [void]$it.SubItems.Add([string]$a.Sam)
    $st = if ($a.Enabled -eq $false) { 'Desactive' } else { 'Actif' }
    [void]$it.SubItems.Add($st)
    [void]$it.SubItems.Add([string]$a.OS)
    [void]$it.SubItems.Add([string]$a.Dn)
    if ($a.Enabled -eq $false) { $it.ForeColor = [System.Drawing.Color]::Gray }
    $it.Tag = $a
    [void]$lv.Items.Add($it)
}

function Get-Accts($lv) { @($lv.Items | ForEach-Object { $_.Tag }) }

# ---------------------------------------------------------------- Fenetre principale
$form = New-Object System.Windows.Forms.Form
$form.Text = "Gestionnaire de silos d'authentification Active Directory - v$script:AppVersion"
$form.Size = (Z 1100 800); $form.StartPosition = 'CenterScreen'
$form.Font = New-Object System.Drawing.Font('Segoe UI', 9)

$tabs = New-Object System.Windows.Forms.TabControl
$tabs.Dock = 'Fill'

# ---- Onglet Configuration
$tpCfg = New-Object System.Windows.Forms.TabPage; $tpCfg.Text = '1. Silo et politique'
$tpCfg.Controls.Add((New-Label 'Nom du silo :' 20 20))
$txtSilo = New-TextBox 320 20 380
$tpCfg.Controls.Add($txtSilo)
$btnPickSilo = New-Button 'Selectionner un silo existant...' 715 18 250 28
$tpCfg.Controls.Add($btnPickSilo)
$tpCfg.Controls.Add((New-Label 'Description :' 20 55))
$txtDesc = New-TextBox 320 55 380
$tpCfg.Controls.Add($txtDesc)
$tpCfg.Controls.Add((New-Label "Nom de la politique d'authentification :" 20 90))
$txtPol = New-TextBox 320 90 380
$tpCfg.Controls.Add($txtPol)
$tpCfg.Controls.Add((New-Label 'Duree de vie du TGT des utilisateurs (min, 45 mini) :' 20 125))
$numTgt = New-Object System.Windows.Forms.NumericUpDown
$numTgt.Location = (P 320 125); $numTgt.Size = (Z 100 24)
$numTgt.Minimum = 1; $numTgt.Maximum = 100000; $numTgt.Value = 600
$tpCfg.Controls.Add($numTgt)

$chkRestrict = New-Object System.Windows.Forms.CheckBox
$chkRestrict.Text = "Limiter la connexion des utilisateurs du silo aux ordinateurs du silo (UserAllowedToAuthenticateFrom)"
$chkRestrict.Location = (P 20 165); $chkRestrict.Size = (Z 900 24)
$tpCfg.Controls.Add($chkRestrict)

$gbMode = New-Object System.Windows.Forms.GroupBox
$gbMode.Text = 'Mode'; $gbMode.Location = (P 20 200); $gbMode.Size = (Z 700 62)
$rbAudit = New-Object System.Windows.Forms.RadioButton
$rbAudit.Text = "Audit (recommande : journalise sans bloquer)"; $rbAudit.Checked = $true
$rbAudit.Location = (P 15 24); $rbAudit.Size = (Z 320 24)
$rbEnforce = New-Object System.Windows.Forms.RadioButton
$rbEnforce.Text = "Enforce (applique et bloque)"; $rbEnforce.Location = (P 350 24); $rbEnforce.Size = (Z 300 24)
$gbMode.Controls.AddRange(@($rbAudit, $rbEnforce))
$tpCfg.Controls.Add($gbMode)

$lblInfo = New-Object System.Windows.Forms.RichTextBox
$lblInfo.ReadOnly = $true; $lblInfo.WordWrap = $true; $lblInfo.ScrollBars = 'Vertical'
$lblInfo.BorderStyle = 'FixedSingle'; $lblInfo.BackColor = [System.Drawing.SystemColors]::Window
$lblInfo.DetectUrls = $false
$infoText = @"
Bonnes pratiques pour eviter les blocages :

  - Commencez TOUJOURS en mode Audit. Analysez le journal "Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController" sur les controleurs de domaine (onglet 8 "Journaux DC" : il lit les DC et ne garde que les entrees utiles), puis passez en Enforce.
  - Un silo n'accepte pas de groupes : les groupes sont developpes en comptes (instantane). Les futurs membres des groupes devront etre ajoutes au silo.
  - Si vous limitez la connexion aux ordinateurs du silo, TOUS les ordinateurs utilises par ces comptes (postes, serveurs d'administration, controleurs de domaine si connexion RDP/console) doivent etre dans le silo.
  - Prerequis : niveau fonctionnel du domaine 2012 R2 minimum ; GPO Kerberos armoring (voir ci-dessous) sur les DC et les clients.
  - Un compte ne peut appartenir qu'a un seul silo. Conservez un compte d'urgence (break-glass) hors silo.
  - Ordre applique par l'outil : politique, silo, puis pour chaque compte : droit d'acces PUIS assignation (une assignation sans droit d'acces bloque le compte).

GPO "Kerberos armoring" (blindage Kerberos / FAST) - DEUX parametres DIFFERENTS, tous deux OBLIGATOIRES :

  Role : le blindage protege la demande Kerberos dans un tunnel chiffre (avec le ticket de l'ordinateur) et transmet au KDC l'identite de l'utilisateur ET de l'ordinateur ("authentification composee"). C'est ce qui permet au DC d'evaluer la condition "connexion depuis un ordinateur du silo". Sans blindage : refus en Enforce, echecs journalises en Audit (ID 305/306).

  1) GPO KDC  -> cote SERVEUR Kerberos (le DC qui DELIVRE les tickets)
     - Chemin : Configuration ordinateur > Modeles d'administration > Systeme > KDC > "Prise en charge KDC des revendications, de l'authentification composee et du blindage Kerberos" = Active.
     - A lier a l'OU "Domain Controllers" (s'applique a TOUS les DC).
     - Option a choisir :
         . "Pris en charge" (recommande pour commencer) : le DC accepte et fournit les revendications et le blindage quand le client les demande ;
         . "Toujours fournir les revendications" : idem, et fournit les revendications meme aux clients qui ne les demandent pas (equivalent pour les silos, le DFL etant 2012 R2 minimum) ;
         . "Echec des demandes d'authentification non blindees" : REFUSE tout client sans blindage, y compris hors silo. A n'activer qu'a la toute fin, quand TOUS les clients du domaine sont valides ;
         . "Non pris en charge" : interdit - les silos avec restriction de connexion ne fonctionnent pas.
     - Registre : HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters
         EnableCbacAndArmor = 1 ; CbacAndArmorLevel = 1 (Pris en charge), 2 (Toujours fournir), 3 (Echec non blindees).
     - La GPO KDC n'est PAS inutile : sans elle le DC ne sait pas lire le blindage ni les revendications d'appareil et ne peut pas evaluer la condition du silo. Elle ne suffit pas non plus : elle ne concerne que le role KDC (delivrance des tickets), pas le DC lorsqu'il DEMANDE lui-meme un ticket.

  2) GPO client Kerberos -> cote CLIENT (toute machine qui DEMANDE un ticket)
     - Chemin : Configuration ordinateur > Modeles d'administration > Systeme > Kerberos > "Prise en charge client Kerberos des revendications, de l'authentification composee et du blindage Kerberos" = Active.
     - A appliquer sur TOUTES les machines du silo ET sur les DC (lier aussi la GPO, ou ajouter le parametre, sur l'OU "Domain Controllers").
     - Registre : HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters
         EnableCbacAndArmor = 1.
     - Le parametre voisin "Echec des demandes d'authentification quand le blindage Kerberos n'est pas disponible" est facultatif : a laisser Non configure (risque de blocage si un DC n'est pas pret).

  Pourquoi les DC ont besoin des DEUX GPO :
     Un DC est aussi un client Kerberos : ouverture de session console/RDP sur le DC, outils d'administration (ADUC, PowerShell, MMC) qui contactent un autre DC, comptes de service executes sur le DC... Dans ces cas le DC DEMANDE un ticket comme n'importe quel poste : sans la GPO client, sa demande part NON blindee et un compte du silo y est refuse (ou journalise en Audit).
     -> GPO KDC (role serveur) + GPO client (role client) sur l'OU "Domain Controllers". Une seule GPO contenant les deux parametres convient.
     -> Si des comptes du silo se connectent sur un DC, ce DC doit aussi etre MEMBRE du silo (onglet Ordinateurs).

  Remontee du diagnostic (onglet 9) et correction :
     . "GPO KDC - NON actif (EnableCbacAndArmor different de 1) sur : <DC>"
         -> GPO KDC ci-dessus manquante ou non appliquee sur ce DC.
     . "DC : client Kerberos blindage active - NON actif sur : <DC>"
         -> la GPO KDC est peut-etre bien en place, mais la GPO CLIENT ne s'applique pas a ce DC. Ajouter le parametre client (point 2) a une GPO liee a l'OU "Domain Controllers".
     . "Machines : client Kerberos blindage active - NON actif sur : <machine>"
         -> GPO client absente sur un ordinateur du silo : la lier a son OU.
     . "KDC : option 'Echec des demandes non blindees'"
         -> repasser sur "Pris en charge" tant que tous les clients ne sont pas valides.

  Application et verification :
     - gpupdate /force puis REDEMARRER la machine (le ticket de l'ordinateur obtenu avant la GPO ne porte pas le blindage ; a defaut : klist purge -li 0x3e7), puis nouvelle session utilisateur.
     - Verifier : reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters /v EnableCbacAndArmor (sur les DC : 1)
                  reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters /v EnableCbacAndArmor (DC ET machines du silo : 1)
     - Precedence des GPO : gpresult /r ou gpresult /h rapport.html.
     - Systemes : Windows 8 / Windows Server 2012 minimum.
"@
$lblInfo.Text = ($infoText -replace "`r?`n", "`r`n")
# Les champs vont dans un panneau haut de hauteur fixe ; la zone d'information occupe tout le reste
# de l'onglet (Dock = Fill) : elle ne peut donc jamais deborder du cadre.
$pnlCfg = New-Object System.Windows.Forms.Panel
$pnlCfg.Dock = 'Top'; $pnlCfg.Height = 275
foreach ($ctl in @($tpCfg.Controls)) { $pnlCfg.Controls.Add($ctl) }
$lblInfo.Dock = 'Fill'
$tpCfg.Padding = New-Object System.Windows.Forms.Padding(8)
$tpCfg.Controls.Add($lblInfo); $tpCfg.Controls.Add($pnlCfg); $lblInfo.BringToFront()

$txtSilo.Add_TextChanged({ if (-not $script:polEdited) { $txtPol.Text = ($txtSilo.Text.Trim() + '-Policy') } })
$txtPol.Add_KeyPress({ $script:polEdited = $true })

# ---- Onglets membres
function New-MemberTab([string]$Title, [string]$Kind, [bool]$Groups, [string]$Help) {
    $tp = New-Object System.Windows.Forms.TabPage; $tp.Text = $Title
    $lbl = New-Object System.Windows.Forms.Label
    $lbl.Text = $Help; $lbl.Dock = 'Top'; $lbl.Height = 46
    $lbl.Padding = New-Object System.Windows.Forms.Padding(6)
    $lv = New-ListView; $lv.Dock = 'Fill'
    foreach ($c in @(@('Nom', 200), @('SAM', 150), @('Etat', 80), @('Systeme', 200), @('DN', 500))) { [void]$lv.Columns.Add($c[0], $c[1]) }
    $pnl = New-Object System.Windows.Forms.Panel; $pnl.Dock = 'Bottom'; $pnl.Height = 42
    $ctx = @{ Kind = $Kind; List = $lv; Title = $Title }

    $b1 = New-Button 'Ajouter des comptes...' 10 7 170
    $b1.Tag = $ctx
    $b1.Add_Click({
        param($s, $e)
        $t = $s.Tag
        $sel = Show-SearchDialog $t.Kind ("Rechercher - " + $t.Title)
        foreach ($o in $sel) { Add-ToList $t.List (New-Acct $o $t.Kind) }
    })
    $pnl.Controls.Add($b1)

    $x = 190
    if ($Groups) {
        $b2 = New-Button 'Ajouter un groupe (expansion)...' 190 7 220
        $b2.Tag = $ctx
        $b2.Add_Click({
            param($s, $e)
            $t = $s.Tag
            $grp = Show-SearchDialog 'Group' "Rechercher un groupe"
            if (@($grp).Count -eq 0) { return }
            $n = 0
            foreach ($o in @(Expand-Groups $t.Kind $grp)) { Add-ToList $t.List (New-Acct $o $t.Kind); $n++ }
            Log ("{0} compte(s) ajoute(s) depuis les groupes selectionnes." -f $n)
        })
        $pnl.Controls.Add($b2)
        $x = 420
    }
    $b3 = New-Button 'Retirer la selection' $x 7 150
    $b3.Tag = $ctx
    $b3.Add_Click({
        param($s, $e)
        $t = $s.Tag
        foreach ($i in @($t.List.SelectedItems)) { $t.List.Items.Remove($i) }
    })
    $pnl.Controls.Add($b3)

    $tp.Controls.Add($lv); $tp.Controls.Add($pnl); $tp.Controls.Add($lbl)
    $lv.BringToFront()
    return [pscustomobject]@{ Page = $tp; List = $lv }
}

$tUsers = New-MemberTab '2. Utilisateurs' 'User' $true "Comptes utilisateurs soumis au silo. Les groupes sont developpes en comptes (instantane)."
$tComps = New-MemberTab '3. Ordinateurs' 'Computer' $true "Ordinateurs du silo. Si la restriction de connexion est activee, incluez tous les postes/serveurs utilises par les utilisateurs (et les DC si necessaire)."
$tSvc   = New-MemberTab '4. Comptes de service' 'Service' $false "Comptes de service geres (gMSA / MSA) membres du silo (optionnel)."
$lvUsers = $tUsers.List; $lvComps = $tComps.List; $lvSvc = $tSvc.List

# ---- Onglet Verifications
$tpCheck = New-Object System.Windows.Forms.TabPage; $tpCheck.Text = '5. Verifications'
$lvCheck = New-ListView; $lvCheck.Dock = 'Fill'; $lvCheck.MultiSelect = $false
[void]$lvCheck.Columns.Add('Niveau', 90); [void]$lvCheck.Columns.Add('Message', 1300)
$tpCheck.Controls.Add($lvCheck)

# ---- Onglet Apercu
$tpPrev = New-Object System.Windows.Forms.TabPage; $tpPrev.Text = '6. Commandes'
$txtPrev = New-Object System.Windows.Forms.TextBox
$txtPrev.Multiline = $true; $txtPrev.ReadOnly = $true; $txtPrev.ScrollBars = 'Both'; $txtPrev.WordWrap = $false
$txtPrev.Font = New-Object System.Drawing.Font('Consolas', 9); $txtPrev.Dock = 'Fill'
$pnlPrev = New-Object System.Windows.Forms.Panel; $pnlPrev.Dock = 'Bottom'; $pnlPrev.Height = 42
$btnPrevRef = New-Button 'Regenerer' 10 7 120
$btnPrevSave = New-Button 'Enregistrer en .ps1...' 140 7 170
$pnlPrev.Controls.AddRange(@($btnPrevRef, $btnPrevSave))
$tpPrev.Controls.Add($txtPrev); $tpPrev.Controls.Add($pnlPrev); $txtPrev.BringToFront()

# ---- Onglet Silos existants
$tpSilos = New-Object System.Windows.Forms.TabPage; $tpSilos.Text = '7. Silos existants'
$split = New-Object System.Windows.Forms.SplitContainer
$split.Dock = 'Fill'; $split.Orientation = 'Horizontal'; $split.SplitterDistance = 170
$lvS = New-ListView; $lvS.Dock = 'Fill'; $lvS.MultiSelect = $false
foreach ($c in @(@('Silo', 220), @('Mode', 80), @('Politique utilisateurs', 420), @('Comptes autorises', 120))) { [void]$lvS.Columns.Add($c[0], $c[1]) }
$lvD = New-ListView; $lvD.Dock = 'Fill'
foreach ($c in @(@('Compte (DN)', 450), @('Acces accorde', 100), @('Assigne', 80), @('Diagnostic', 500))) { [void]$lvD.Columns.Add($c[0], $c[1]) }
$split.Panel1.Controls.Add($lvS); $split.Panel2.Controls.Add($lvD)
$pnlS = New-Object System.Windows.Forms.Panel; $pnlS.Dock = 'Top'; $pnlS.Height = 42
$bRef = New-Button 'Actualiser' 10 7 100
$bTog = New-Button 'Basculer Audit/Enforce' 120 7 170
$bRem = New-Button 'Retirer le compte selectionne' 300 7 200
$bFix = New-Button 'Reparer les incoherences' 510 7 180
$bDel = New-Button 'Supprimer le silo' 700 7 140
$chkDelPol = New-Object System.Windows.Forms.CheckBox
$chkDelPol.Text = 'Supprimer aussi la politique'
$chkDelPol.Location = (P 850 10); $chkDelPol.Size = (Z 220 24)
$pnlS.Controls.AddRange(@($bRef, $bTog, $bRem, $bFix, $bDel, $chkDelPol))
$tpSilos.Controls.Add($split); $tpSilos.Controls.Add($pnlS); $split.BringToFront()

# ---- Onglet Journaux des controleurs de domaine
$tpLog = New-Object System.Windows.Forms.TabPage; $tpLog.Text = '8. Journaux DC'
$pnlL = New-Object System.Windows.Forms.Panel; $pnlL.Dock = 'Top'; $pnlL.Height = 80
$cbLogSilo = New-Object System.Windows.Forms.ComboBox
$cbLogSilo.DropDownStyle = 'DropDownList'; $cbLogSilo.Location = (P 60 10); $cbLogSilo.Size = (Z 260 24)
$numDays = New-Object System.Windows.Forms.NumericUpDown
$numDays.Location = (P 460 10); $numDays.Size = (Z 60 24); $numDays.Minimum = 1; $numDays.Maximum = 365; $numDays.Value = 7
$cbLogKind = New-Object System.Windows.Forms.ComboBox
$cbLogKind.DropDownStyle = 'DropDownList'; $cbLogKind.Location = (P 540 10); $cbLogKind.Size = (Z 300 24)
[void]$cbLogKind.Items.AddRange(@('Tous les refus de politique', 'Audit uniquement (refus simules)', 'Enforce uniquement (refus reels)'))
$cbLogKind.SelectedIndex = 0
$chkLogScope = New-Object System.Windows.Forms.CheckBox
$chkLogScope.Text = 'Uniquement les comptes du silo'; $chkLogScope.Checked = $true
$chkLogScope.Location = (P 850 10); $chkLogScope.Size = (Z 220 24)
$btnLogSilos = New-Button 'Actualiser les silos' 10 42 150 28
$btnLogRun = New-Button 'Analyser les controleurs de domaine' 170 42 250 28
$btnLogCsv = New-Button 'Exporter en CSV...' 430 42 160 28
$btnLogEnable = New-Button 'Activer le journal sur les DC' 600 42 230 28
$pnlL.Controls.AddRange(@((New-Label 'Silo :' 10 10 45), $cbLogSilo, (New-Label 'Jours :' 400 10 55), $numDays, $cbLogKind, $chkLogScope, $btnLogSilos, $btnLogRun, $btnLogCsv, $btnLogEnable))
$txtVerdict = New-Object System.Windows.Forms.RichTextBox
$txtVerdict.ReadOnly = $true; $txtVerdict.WordWrap = $true; $txtVerdict.ScrollBars = 'Vertical'
$txtVerdict.DetectUrls = $false; $txtVerdict.BorderStyle = 'FixedSingle'
$txtVerdict.Dock = 'Top'; $txtVerdict.Height = 170
$txtVerdict.Text = ("Choisissez un silo, la periode, puis lancez l'analyse." + [Environment]::NewLine + "L'outil lit le journal Authentication\AuthenticationPolicyFailures-DomainController de CHAQUE controleur de domaine, ne retient que les echecs de politique d'authentification et rend un verdict avant le passage en Enforce." + [Environment]::NewLine + "Selectionnez ensuite une ligne du tableau pour afficher le detail complet de l'evenement.")
$splitLog = New-Object System.Windows.Forms.SplitContainer
$splitLog.Dock = 'Fill'; $splitLog.Orientation = 'Horizontal'
$lvLog = New-ListView; $lvLog.Dock = 'Fill'; $lvLog.MultiSelect = $false
foreach ($c in @(@('Heure', 130), @('DC', 150), @('ID', 45), @('Nature', 230), @('Compte concerne', 160), @('Appareil', 150), @('Source', 110), @('Politique / silo', 170), @('Details', 700))) { [void]$lvLog.Columns.Add($c[0], $c[1]) }
$txtDetail = New-Object System.Windows.Forms.RichTextBox
$txtDetail.ReadOnly = $true; $txtDetail.WordWrap = $true; $txtDetail.ScrollBars = 'Vertical'
$txtDetail.DetectUrls = $false; $txtDetail.BorderStyle = 'FixedSingle'; $txtDetail.Dock = 'Fill'
$txtDetail.Font = New-Object System.Drawing.Font('Consolas', 9)
$splitLog.Panel1.Controls.Add($lvLog); $splitLog.Panel2.Controls.Add($txtDetail)
$tpLog.Controls.Add($splitLog); $tpLog.Controls.Add($txtVerdict); $tpLog.Controls.Add($pnlL); $splitLog.BringToFront()

# ---- Onglet Diagnostic (prerequis Microsoft)
$tpDiag = New-Object System.Windows.Forms.TabPage; $tpDiag.Text = '9. Diagnostic'
$pnlD = New-Object System.Windows.Forms.Panel; $pnlD.Dock = 'Top'; $pnlD.Height = 80
$cbDiagSilo = New-Object System.Windows.Forms.ComboBox
$cbDiagSilo.DropDownStyle = 'DropDownList'; $cbDiagSilo.Location = (P 60 10); $cbDiagSilo.Size = (Z 260 24)
$numDiagDays = New-Object System.Windows.Forms.NumericUpDown
$numDiagDays.Location = (P 390 10); $numDiagDays.Size = (Z 55 24); $numDiagDays.Minimum = 1; $numDiagDays.Maximum = 365; $numDiagDays.Value = 7
$numDiagMax = New-Object System.Windows.Forms.NumericUpDown
$numDiagMax.Location = (P 575 10); $numDiagMax.Size = (Z 60 24); $numDiagMax.Minimum = 1; $numDiagMax.Maximum = 1000; $numDiagMax.Value = 50
$chkDiagRemote = New-Object System.Windows.Forms.CheckBox
$chkDiagRemote.Text = 'Sonder les machines du silo a distance'; $chkDiagRemote.Checked = $true
$chkDiagRemote.Location = (P 200 45); $chkDiagRemote.Size = (Z 260 24)
$chkDiagEvents = New-Object System.Windows.Forms.CheckBox
$chkDiagEvents.Text = 'Analyser les evenements des DC'; $chkDiagEvents.Checked = $true
$chkDiagEvents.Location = (P 470 45); $chkDiagEvents.Size = (Z 230 24)
$btnDiagRun = New-Button 'Lancer le diagnostic' 10 42 180 28
$btnDiagSave = New-Button 'Exporter le rapport...' 710 42 170 28
$pnlD.Controls.AddRange(@((New-Label 'Silo :' 10 10 45), $cbDiagSilo, (New-Label 'Jours :' 335 10 50), $numDiagDays, (New-Label 'Machines max :' 460 10 110), $numDiagMax, $btnDiagRun, $chkDiagRemote, $chkDiagEvents, $btnDiagSave))
$splitDiag = New-Object System.Windows.Forms.SplitContainer
$splitDiag.Dock = 'Fill'; $splitDiag.Orientation = 'Horizontal'
$lvDiag = New-ListView; $lvDiag.Dock = 'Fill'; $lvDiag.MultiSelect = $false
foreach ($c in @(@('Niveau', 70), @('Categorie', 130), @('Controle', 330), @('Resultat', 700))) { [void]$lvDiag.Columns.Add($c[0], $c[1]) }
$txtPlan = New-Object System.Windows.Forms.RichTextBox
$txtPlan.ReadOnly = $true; $txtPlan.WordWrap = $true; $txtPlan.ScrollBars = 'Vertical'
$txtPlan.DetectUrls = $false; $txtPlan.BorderStyle = 'FixedSingle'; $txtPlan.Dock = 'Fill'
$txtPlan.Font = New-Object System.Drawing.Font('Consolas', 9)
$txtPlan.Text = ("Le diagnostic compare votre configuration aux prerequis documentes par Microsoft (niveau fonctionnel, DC, GPO KDC et client Kerberos armoring, journal d'audit, politique et condition du silo, appartenance des comptes, coherence acces/assignation, replication, OS, redemarrage des machines, evenements 305/306...)." + [Environment]::NewLine + "A la fin, le PLAN DE CORRECTION apparait ici, par ordre de priorite, avec les commandes a executer.")
$splitDiag.Panel1.Controls.Add($lvDiag); $splitDiag.Panel2.Controls.Add($txtPlan)
$tpDiag.Controls.Add($splitDiag); $tpDiag.Controls.Add($pnlD); $splitDiag.BringToFront()

$tabs.TabPages.AddRange(@($tpCfg, $tUsers.Page, $tComps.Page, $tSvc.Page, $tpCheck, $tpPrev, $tpSilos, $tpLog, $tpDiag))

# ---- Panneau bas : actions + journal
$pnlBottom = New-Object System.Windows.Forms.Panel
$pnlBottom.Dock = 'Bottom'; $pnlBottom.Height = 190
$btnCheck = New-Button 'Verifier la configuration' 10 6 200 30
$btnApply = New-Button 'Creer / Appliquer' 220 6 200 30
$btnApply.BackColor = [System.Drawing.Color]::FromArgb(220, 235, 250)
$txtLog = New-Object System.Windows.Forms.TextBox
$txtLog.Multiline = $true; $txtLog.ReadOnly = $true; $txtLog.ScrollBars = 'Vertical'
$txtLog.Font = New-Object System.Drawing.Font('Consolas', 9)
$txtLog.Location = (P 10 42); $txtLog.Size = (Z 1060 140); $txtLog.Anchor = 'Top,Bottom,Left,Right'
$pnlBottom.Controls.AddRange(@($btnCheck, $btnApply, $txtLog))
$script:txtLog = $txtLog

$form.Controls.Add($tabs)
$form.Controls.Add($pnlBottom)
$tabs.BringToFront()

# ---------------------------------------------------------------- Verifications
function Test-Config {
    $r = [System.Collections.Generic.List[object]]::new()
    $sevEnf = if ($rbEnforce.Checked) { 'ERREUR' } else { 'AVERT' }
    $silo = $txtSilo.Text.Trim(); $pol = $txtPol.Text.Trim()
    $u = Get-Accts $lvUsers; $c = Get-Accts $lvComps; $sv = Get-Accts $lvSvc
    $restrict = $chkRestrict.Checked

    function Add-R($lvl, $msg) { $r.Add([pscustomobject]@{ Level = $lvl; Message = $msg }) }

    # Domaine
    try {
        $d = Get-ADDomain
        if ([int]$d.DomainMode -ge 6) { Add-R 'OK' ("Niveau fonctionnel du domaine : {0} (>= 2012 R2)." -f $d.DomainMode) }
        else { Add-R 'ERREUR' ("Niveau fonctionnel du domaine insuffisant : {0}. Les silos exigent 2012 R2 minimum." -f $d.DomainMode) }
    } catch { Add-R 'ERREUR' ("Impossible de contacter le domaine : {0}" -f $_.Exception.Message) }

    # Noms
    $existingSilo = $null
    if ([string]::IsNullOrWhiteSpace($silo)) { Add-R 'ERREUR' 'Le nom du silo est vide.' }
    elseif ($silo -match '[\\/\[\]:;|=,+*?<>"]') { Add-R 'ERREUR' 'Le nom du silo contient des caracteres interdits.' }
    else {
        try {
            $esc = $silo -replace "'", "''"
            $existingSilo = Get-ADAuthenticationPolicySilo -Filter "Name -eq '$esc'" -Properties Enforce -ErrorAction Stop
            if ($existingSilo) { Add-R 'INFO' ("Le silo '{0}' existe deja : il sera mis a jour (pas recree). Mode actuel : {1}." -f $silo, $(if ($existingSilo.Enforce) { 'Enforce' } else { 'Audit' })) }
            else { Add-R 'OK' ("Le silo '{0}' n'existe pas : il sera cree." -f $silo) }
        } catch { Add-R 'AVERT' ("Lecture des silos impossible : {0}" -f $_.Exception.Message) }
    }
    if ([string]::IsNullOrWhiteSpace($pol)) { Add-R 'ERREUR' "Le nom de la politique est vide." }
    else {
        try {
            $escp = $pol -replace "'", "''"
            if (Get-ADAuthenticationPolicy -Filter "Name -eq '$escp'" -ErrorAction Stop) { Add-R 'INFO' ("La politique '{0}' existe deja : elle sera mise a jour." -f $pol) }
        } catch { }
    }
    if ($numTgt.Value -lt 45) { Add-R 'ERREUR' "La duree de vie du TGT doit etre d'au moins 45 minutes." }
    else { Add-R 'OK' ("Duree de vie du TGT : {0} min." -f $numTgt.Value) }

    # Mode
    if ($rbEnforce.Checked) { Add-R 'AVERT' "Mode Enforce selectionne : privilegiez d'abord le mode Audit et analysez les evenements avant de bloquer." }
    else { Add-R 'OK' "Mode Audit : aucun blocage, les echecs sont uniquement journalises." }

    # Membres
    if ($u.Count -eq 0) { Add-R 'ERREUR' "Aucun compte utilisateur dans le silo." } else { Add-R 'OK' ("{0} utilisateur(s), {1} ordinateur(s), {2} compte(s) de service." -f $u.Count, $c.Count, $sv.Count) }

    $dis = @($u + $c + $sv | Where-Object { $_.Enabled -eq $false })
    if ($dis.Count -gt 0) { Add-R 'AVERT' ("{0} compte(s) desactive(s) dans la liste (ex. {1})." -f $dis.Count, $dis[0].Sam) }

    # Compte deja dans un autre silo
    foreach ($a in @($u + $c + $sv)) {
        try {
            $o = Get-ADObject -Identity $a.Dn -Properties 'msDS-AssignedAuthNPolicySilo' -ErrorAction Stop
            $cur = $o.'msDS-AssignedAuthNPolicySilo'
            if ($cur -and ((-not $existingSilo) -or ($cur -ne $existingSilo.DistinguishedName))) {
                Add-R 'ERREUR' ("{0} est deja assigne a un autre silo ({1}). Un compte ne peut appartenir qu'a un seul silo." -f $a.Sam, $cur)
            }
        } catch { Add-R 'ERREUR' ("Compte introuvable ou illisible : {0}" -f $a.Dn) }
    }

    # Restriction de connexion
    if ($restrict) {
        if ($c.Count -eq 0) { Add-R $sevEnf "Restriction de connexion activee mais AUCUN ordinateur dans le silo : les utilisateurs ne pourront se connecter nulle part." }
        else {
            $bad = @($c | Where-Object { $_.OS -and $_.OS -match 'Windows (XP|Vista|7|2000)|Server 2003|Server 2008' })
            foreach ($b in $bad) { Add-R $sevEnf ("{0} ({1}) ne gere pas les revendications/authentification composee : les utilisateurs seront refuses dessus." -f $b.Sam, $b.OS) }
            $unk = @($c | Where-Object { -not $_.OS -or $_.OS -notlike 'Windows*' })
            if ($unk.Count -gt 0) { Add-R 'AVERT' ("{0} ordinateur(s) sans systeme Windows connu (ex. {1}) : verifiez la prise en charge Kerberos des revendications." -f $unk.Count, $unk[0].Sam) }
            if (-not @($c | Where-Object { $_.Pgid -eq 516 })) {
                Add-R 'AVERT' "Aucun controleur de domaine dans le silo : si ces comptes se connectent aux DC (RDP/console/outils), ils seront refuses."
            }
        }
        $me = "$($env:COMPUTERNAME)$"
        $meU = @($u | Where-Object { $_.Sam -ieq $env:USERNAME })
        if ($meU.Count -gt 0 -and -not @($c | Where-Object { $_.Sam -ieq $me })) {
            Add-R $sevEnf ("Votre compte ({0}) est dans le silo mais cet ordinateur ({1}) n'y est pas : risque de vous verrouiller." -f $env:USERNAME, $env:COMPUTERNAME)
        }
        Add-R 'INFO' "Restriction de connexion : exige des GPO 'Prise en charge des revendications / authentification composee / blindage Kerberos' actives sur DC et clients."
    }
    Add-R 'INFO' "Gardez un compte d'urgence (break-glass) HORS du silo, et testez avec un compte pilote avant de generaliser."
    return , $r
}

function Run-Checks {
    $r = Test-Config
    $lvCheck.Items.Clear()
    foreach ($x in $r) {
        $it = New-Object System.Windows.Forms.ListViewItem([string]$x.Level)
        [void]$it.SubItems.Add([string]$x.Message)
        switch ($x.Level) {
            'ERREUR' { $it.ForeColor = [System.Drawing.Color]::Firebrick }
            'AVERT'  { $it.ForeColor = [System.Drawing.Color]::DarkOrange }
            'OK'     { $it.ForeColor = [System.Drawing.Color]::ForestGreen }
            default  { $it.ForeColor = [System.Drawing.Color]::DimGray }
        }
        [void]$lvCheck.Items.Add($it)
    }
    $tabs.SelectedTab = $tpCheck
    return , $r
}

# ---------------------------------------------------------------- Plan de commandes
function Get-Plan {
    $plan = [System.Collections.Generic.List[object]]::new()
    $silo = $txtSilo.Text.Trim(); $pol = $txtPol.Text.Trim(); $desc = $txtDesc.Text.Trim()
    $enf = if ($rbEnforce.Checked) { '$true' } else { '$false' }
    $tgt = [int]$numTgt.Value
    $u = Get-Accts $lvUsers; $c = Get-Accts $lvComps; $sv = Get-Accts $lvSvc

    $polExists = $false; $siloExists = $false
    try { $e1 = $pol -replace "'", "''"; $polExists = [bool](Get-ADAuthenticationPolicy -Filter "Name -eq '$e1'" -ErrorAction Stop) } catch { }
    try { $e2 = $silo -replace "'", "''"; $siloExists = [bool](Get-ADAuthenticationPolicySilo -Filter "Name -eq '$e2'" -ErrorAction Stop) } catch { }

    $plan.Add((Step "# --- 1. Politique d'authentification ---" 'comment'))
    $verb = if ($polExists) { 'Set-ADAuthenticationPolicy -Identity' } else { 'New-ADAuthenticationPolicy -Name' }
    # New-* : -Enforce est un switch (absent = Audit). Set-* : -Enforce attend un booleen.
    $enfArg = if ($polExists) { " -Enforce $enf" } elseif ($rbEnforce.Checked) { ' -Enforce' } else { '' }
    $cmd = "$verb $(Q $pol) -UserTGTLifetimeMins $tgt$enfArg"
    if ($desc) { $cmd += " -Description $(Q $desc)" }
    if ($chkRestrict.Checked) {
        $sddl = 'O:SYG:SYD:(XA;OICI;CR;;;WD;(@USER.ad://ext/AuthenticationSilo == "' + $silo + '"))'
        $cmd += " -UserAllowedToAuthenticateFrom $(Q $sddl)"
    }
    if (-not $polExists) { $cmd += ' -ProtectedFromAccidentalDeletion $true' }
    $plan.Add((Step $cmd 'crit'))

    $plan.Add((Step "# --- 2. Silo ---" 'comment'))
    $verb = if ($siloExists) { 'Set-ADAuthenticationPolicySilo -Identity' } else { 'New-ADAuthenticationPolicySilo -Name' }
    $enfArg = if ($siloExists) { " -Enforce $enf" } elseif ($rbEnforce.Checked) { ' -Enforce' } else { '' }
    $cmd = "$verb $(Q $silo)$enfArg -UserAuthenticationPolicy $(Q $pol)"
    if ($c.Count -gt 0) { $cmd += " -ComputerAuthenticationPolicy $(Q $pol)" }
    if ($sv.Count -gt 0) { $cmd += " -ServiceAuthenticationPolicy $(Q $pol)" }
    if ($desc) { $cmd += " -Description $(Q $desc)" }
    if (-not $siloExists) { $cmd += ' -ProtectedFromAccidentalDeletion $true' }
    $plan.Add((Step $cmd 'crit'))

    $plan.Add((Step "# --- 3. Comptes : droit d'acces PUIS assignation (ordinateurs, services, utilisateurs) ---" 'comment'))
    foreach ($a in @($c) + @($sv) + @($u)) {
        $plan.Add((Step "Grant-ADAuthenticationPolicySiloAccess -Identity $(Q $silo) -Account $(Q $a.Dn)" 'cmd'))
        $plan.Add((Step "Set-ADAccountAuthenticationPolicySilo -Identity $(Q $a.Dn) -AuthenticationPolicySilo $(Q $silo)" 'cmd'))
    }
    $plan.Add((Step "# --- Controle ---" 'comment'))
    $plan.Add((Step "# Get-ADAuthenticationPolicySilo -Identity $(Q $silo) -Properties *" 'comment'))
    return , $plan
}

function Update-Preview {
    $lines = @("# Genere par Manage-ADAuthSilo.ps1 le $(Get-Date -Format 'yyyy-MM-dd HH:mm')", 'Import-Module ActiveDirectory', '$ErrorActionPreference = ''Stop''', '')
    $lines += @(Get-Plan | ForEach-Object { $_.Text })
    $txtPrev.Text = ($lines -join "`r`n")
}

function Invoke-Plan {
    $plan = Get-Plan
    $ErrorActionPreference = 'Stop'
    $err = 0
    foreach ($st in $plan) {
        if ($st.Kind -eq 'comment') { Log $st.Text; continue }
        try {
            [void](& ([scriptblock]::Create($st.Text)))
            Log ("  OK     " + $st.Text)
        } catch {
            $err++
            Log ("  ECHEC  " + $st.Text)
            Log ("         " + $_.Exception.Message)
            if ($st.Kind -eq 'crit') { Log "Etape critique en echec : arret."; break }
        }
    }
    if ($err -eq 0) { Log "Termine sans erreur." } else { Log ("Termine avec {0} erreur(s)." -f $err) }
}

# ---------------------------------------------------------------- Silos existants
function Refresh-Silos {
    $lvS.Items.Clear(); $lvD.Items.Clear()
    try {
        foreach ($s in @(Get-ADAuthenticationPolicySilo -Filter * -Properties *)) {
            $it = New-Object System.Windows.Forms.ListViewItem([string]$s.Name)
            [void]$it.SubItems.Add($(if ($s.Enforce) { 'Enforce' } else { 'Audit' }))
            [void]$it.SubItems.Add([string]$s.UserAuthenticationPolicy)
            $m = @($s.Members | Where-Object { $_ })
            [void]$it.SubItems.Add([string]$m.Count)
            if ($s.Enforce) { $it.ForeColor = [System.Drawing.Color]::Firebrick }
            $it.Tag = $s
            [void]$lvS.Items.Add($it)
        }
        Log ("{0} silo(s) charge(s)." -f $lvS.Items.Count)
    } catch { Log ("ERREUR lecture des silos : " + $_.Exception.Message) }
}

function Get-SiloState($s) {
    $granted  = @($s.Members | Where-Object { $_ })
    $assigned = @(Get-ADObject -LDAPFilter "(msDS-AssignedAuthNPolicySilo=$(Escape-Ldap $s.DistinguishedName))" | ForEach-Object { $_.DistinguishedName })
    $all = @($granted + $assigned | Sort-Object -Unique)
    foreach ($dn in $all) {
        [pscustomobject]@{ Dn = $dn; Granted = ($granted -contains $dn); Assigned = ($assigned -contains $dn) }
    }
}

function Show-SiloDetail {
    $lvD.Items.Clear()
    if ($lvS.SelectedItems.Count -eq 0) { return }
    $s = $lvS.SelectedItems[0].Tag
    try {
        foreach ($a in @(Get-SiloState $s)) {
            $it = New-Object System.Windows.Forms.ListViewItem([string]$a.Dn)
            [void]$it.SubItems.Add($(if ($a.Granted) { 'Oui' } else { 'NON' }))
            [void]$it.SubItems.Add($(if ($a.Assigned) { 'Oui' } else { 'NON' }))
            if ($a.Granted -and $a.Assigned) { [void]$it.SubItems.Add('OK'); $it.ForeColor = [System.Drawing.Color]::ForestGreen }
            elseif ($a.Assigned -and -not $a.Granted) { [void]$it.SubItems.Add("Assigne SANS droit d'acces : authentification REFUSEE (blocage en Enforce)"); $it.ForeColor = [System.Drawing.Color]::Firebrick }
            else { [void]$it.SubItems.Add("Acces accorde mais silo non assigne : le compte n'est pas protege"); $it.ForeColor = [System.Drawing.Color]::DarkOrange }
            $it.Tag = $a
            [void]$lvD.Items.Add($it)
        }
    } catch { Log ("ERREUR detail du silo : " + $_.Exception.Message) }
}

function Remove-AccountFromSilo($s, $a) {
    if ($a.Granted) {
        try { Revoke-ADAuthenticationPolicySiloAccess -Identity $s.DistinguishedName -Account $a.Dn -Confirm:$false -ErrorAction Stop; Log ("Acces revoque : " + $a.Dn) }
        catch { Log ("ECHEC revocation {0} : {1}" -f $a.Dn, $_.Exception.Message) }
    }
    if ($a.Assigned) {
        try { Set-ADObject -Identity $a.Dn -Clear 'msDS-AssignedAuthNPolicySilo' -ErrorAction Stop; Log ("Assignation supprimee : " + $a.Dn) }
        catch { Log ("ECHEC desassignation {0} : {1}" -f $a.Dn, $_.Exception.Message) }
    }
}

$lvS.Add_SelectedIndexChanged({ Show-SiloDetail })
$bRef.Add_Click({ Refresh-Silos })

$bTog.Add_Click({
    if ($lvS.SelectedItems.Count -eq 0) { return }
    $s = $lvS.SelectedItems[0].Tag
    $new = -not [bool]$s.Enforce
    if ($new) {
        $bad = @(Get-SiloState $s | Where-Object { $_.Assigned -and -not $_.Granted })
        if ($bad.Count -gt 0) {
            [void][System.Windows.Forms.MessageBox]::Show("Impossible de passer en Enforce : $($bad.Count) compte(s) sont assignes SANS droit d'acces (ils seraient bloques).`r`nUtilisez 'Reparer les incoherences' d'abord.", "Blocage evite", 'OK', 'Warning')
            return
        }
        if ([System.Windows.Forms.MessageBox]::Show("Passer le silo '$($s.Name)' en mode ENFORCE ?", "Confirmation", 'YesNo', 'Warning') -ne 'Yes') { return }
    }
    try {
        Set-ADAuthenticationPolicySilo -Identity $s.DistinguishedName -Enforce $new -ErrorAction Stop
        if ($s.UserAuthenticationPolicy) { Set-ADAuthenticationPolicy -Identity $s.UserAuthenticationPolicy -Enforce $new -ErrorAction Stop }
        Log ("Silo '{0}' passe en mode {1}." -f $s.Name, $(if ($new) { 'Enforce' } else { 'Audit' }))
    } catch { Log ("ECHEC bascule : " + $_.Exception.Message) }
    Refresh-Silos
})

$bRem.Add_Click({
    if ($lvS.SelectedItems.Count -eq 0 -or $lvD.SelectedItems.Count -eq 0) { return }
    $s = $lvS.SelectedItems[0].Tag
    if ([System.Windows.Forms.MessageBox]::Show("Retirer $($lvD.SelectedItems.Count) compte(s) du silo '$($s.Name)' ?", "Confirmation", 'YesNo', 'Question') -ne 'Yes') { return }
    foreach ($i in @($lvD.SelectedItems)) { Remove-AccountFromSilo $s $i.Tag }
    Refresh-Silos
})

$bFix.Add_Click({
    if ($lvS.SelectedItems.Count -eq 0) { return }
    $s = $lvS.SelectedItems[0].Tag
    $bad = @(Get-SiloState $s | Where-Object { -not ($_.Granted -and $_.Assigned) })
    if ($bad.Count -eq 0) { Log "Aucune incoherence."; return }
    if ([System.Windows.Forms.MessageBox]::Show("$($bad.Count) incoherence(s) : les comptes assignes sans acces recevront l'acces, les comptes avec acces mais non assignes seront assignes au silo. Continuer ?", "Reparation", 'YesNo', 'Question') -ne 'Yes') { return }
    foreach ($a in $bad) {
        try {
            if (-not $a.Granted) { Grant-ADAuthenticationPolicySiloAccess -Identity $s.DistinguishedName -Account $a.Dn -ErrorAction Stop; Log ("Acces accorde : " + $a.Dn) }
            if (-not $a.Assigned) { Set-ADAccountAuthenticationPolicySilo -Identity $a.Dn -AuthenticationPolicySilo $s.DistinguishedName -ErrorAction Stop; Log ("Assigne : " + $a.Dn) }
        } catch { Log ("ECHEC {0} : {1}" -f $a.Dn, $_.Exception.Message) }
    }
    Refresh-Silos
})

function Remove-PolicyIfUnused([string]$polDn) {
    $pname = (($polDn -split ',')[0]) -replace '^CN=', ''
    try {
        $users = @(Get-ADAuthenticationPolicySilo -Filter * -Properties UserAuthenticationPolicy, ComputerAuthenticationPolicy, ServiceAuthenticationPolicy -ErrorAction Stop |
            Where-Object { @([string]$_.UserAuthenticationPolicy, [string]$_.ComputerAuthenticationPolicy, [string]$_.ServiceAuthenticationPolicy) -contains $polDn })
        if ($users.Count -gt 0) {
            Log ("Politique '{0}' CONSERVEE : encore utilisee par le(s) silo(s) {1}." -f $pname, (($users | ForEach-Object { $_.Name }) -join ', '))
            return
        }
        $direct = @(Get-ADObject -LDAPFilter "(msDS-AssignedAuthNPolicy=$(Escape-Ldap $polDn))" -ErrorAction Stop)
        if ($direct.Count -gt 0) {
            Log ("Politique '{0}' CONSERVEE : directement assignee a {1} compte(s)." -f $pname, $direct.Count)
            return
        }
        Set-ADAuthenticationPolicy -Identity $polDn -ProtectedFromAccidentalDeletion $false -ErrorAction Stop
        Remove-ADAuthenticationPolicy -Identity $polDn -Confirm:$false -ErrorAction Stop
        Log ("Politique '{0}' supprimee." -f $pname)
    } catch { Log ("ECHEC suppression de la politique '{0}' : {1}" -f $pname, $_.Exception.Message) }
}

$bDel.Add_Click({
    if ($lvS.SelectedItems.Count -eq 0) { return }
    $s = $lvS.SelectedItems[0].Tag
    $delPol = $chkDelPol.Checked
    $polDns = @(@([string]$s.UserAuthenticationPolicy, [string]$s.ComputerAuthenticationPolicy, [string]$s.ServiceAuthenticationPolicy) | Where-Object { $_ } | Sort-Object -Unique)
    $polTxt = if ($delPol) {
        if ($polDns.Count -gt 0) { "La politique associee sera ensuite SUPPRIMEE (sauf si un autre silo ou un compte l'utilise encore)." } else { "Aucune politique n'est associee a ce silo." }
    } else { "La politique associee est conservee." }
    if ([System.Windows.Forms.MessageBox]::Show("Supprimer le silo '$($s.Name)' ?`r`nTous les comptes seront d'abord retires (acces + assignation).`r`n$polTxt", "Suppression", 'YesNo', 'Warning') -ne 'Yes') { return }
    foreach ($a in @(Get-SiloState $s)) { Remove-AccountFromSilo $s $a }
    $siloDeleted = $false
    try {
        Set-ADAuthenticationPolicySilo -Identity $s.DistinguishedName -ProtectedFromAccidentalDeletion $false -ErrorAction Stop
        Remove-ADAuthenticationPolicySilo -Identity $s.DistinguishedName -Confirm:$false -ErrorAction Stop
        $siloDeleted = $true
        Log ("Silo '{0}' supprime." -f $s.Name)
    } catch { Log ("ECHEC suppression : " + $_.Exception.Message) }
    if ($siloDeleted -and $delPol) {
        foreach ($pdn in $polDns) { Remove-PolicyIfUnused $pdn }
    } elseif ($delPol) {
        Log "Suppression du silo en echec : la politique n'est pas supprimee."
    }
    Refresh-Silos
})

# ---------------------------------------------------------------- Journaux des controleurs de domaine
$script:LogName    = 'Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController'
$script:siloByName = @{}
$script:logRows    = @()

function Get-EventClass([int]$id) {
    # Source : Microsoft (Authentication Policies and Authentication Policy Silos)
    if (@(305, 306) -contains $id) { return 'AUDIT' }
    if (@(101, 105, 106) -contains $id) { return 'ENFORCE' }
    return 'AUTRE'
}
function Get-EventNature([int]$id) {
    switch ($id) {
        101 { return 'ENFORCE - NTLM refuse (restriction d acces)' }
        105 { return 'ENFORCE - TGT refuse (appareil non conforme)' }
        106 { return 'ENFORCE - ticket de service refuse' }
        305 { return 'AUDIT - TGT aurait ete refuse' }
        306 { return 'AUDIT - ticket de service aurait ete refuse' }
        default { return 'Autre evenement de politique' }
    }
}

function Load-LogSilos {
    $prevL = [string]$cbLogSilo.SelectedItem
    $prevD = [string]$cbDiagSilo.SelectedItem
    $cbLogSilo.Items.Clear(); $cbDiagSilo.Items.Clear(); $script:siloByName = @{}
    try {
        foreach ($s in @(Get-ADAuthenticationPolicySilo -Filter * -Properties * -ErrorAction Stop | Sort-Object Name)) {
            $script:siloByName[$s.Name] = $s
            [void]$cbLogSilo.Items.Add($s.Name); [void]$cbDiagSilo.Items.Add($s.Name)
        }
    } catch { Log ("ERREUR lecture des silos : " + $_.Exception.Message) }
    foreach ($pair in @(@($cbLogSilo, $prevL), @($cbDiagSilo, $prevD))) {
        $cb = $pair[0]; $prev = [string]$pair[1]
        $want = if ($prev) { $prev } elseif ($lvS.SelectedItems.Count -gt 0) { [string]$lvS.SelectedItems[0].Tag.Name } else { $txtSilo.Text.Trim() }
        $i = $cb.Items.IndexOf($want)
        if ($i -ge 0) { $cb.SelectedIndex = $i } elseif ($cb.Items.Count -gt 0) { $cb.SelectedIndex = 0 }
    }
}

function Get-SiloSamNames($s) {
    $set = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($a in @(Get-SiloState $s)) {
        try {
            $o = Get-ADObject -Identity $a.Dn -Properties sAMAccountName -ErrorAction Stop
            if ($o.sAMAccountName) {
                [void]$set.Add([string]$o.sAMAccountName)
                [void]$set.Add(([string]$o.sAMAccountName).TrimEnd('$'))
            }
        } catch { Log ("Compte illisible : " + $a.Dn) }
    }
    return , $set
}

function Read-DcLog([string]$dc, [datetime]$since) {
    $res = @{ Events = @(); Error = $null; Enabled = $true }
    try {
        $lg = Get-WinEvent -ListLog $script:LogName -ComputerName $dc -ErrorAction Stop
        $res.Enabled = [bool]$lg.IsEnabled
    } catch { $res.Error = $_.Exception.Message; return $res }
    try {
        $res.Events = @(Get-WinEvent -ComputerName $dc -FilterHashtable @{ LogName = $script:LogName; StartTime = $since } -MaxEvents 5000 -ErrorAction Stop)
    } catch {
        if ($_.FullyQualifiedErrorId -notlike '*NoMatchingEventsFound*') { $res.Error = $_.Exception.Message }
    }
    return $res
}

function Get-FieldValue($fields, [string]$pattern) {
    foreach ($k in @($fields.Keys)) { if ($k -match $pattern -and $fields[$k]) { return [string]$fields[$k] } }
    return ''
}
function Get-EventHelp([int]$id) {
    switch ($id) {
        101 { return "Refus REEL (Enforce) d'une authentification NTLM : une politique impose des restrictions d'acces qui ne peuvent pas s'appliquer a NTLM. Faire utiliser Kerberos (nom DNS, pas d'IP)." }
        105 { return "Refus REEL (Enforce) d'une demande de TGT : l'appareil d'ou l'utilisateur se connecte ne remplit pas la condition de la politique (ordinateur hors silo, pas de claim, authentification non blindee...)." }
        106 { return "Refus REEL (Enforce) d'une demande de ticket de service : l'utilisateur, l'appareil ou les deux ne remplissent pas les restrictions." }
        305 { return "Refus SIMULE (Audit) d'une demande de TGT : en Enforce, cette authentification serait BLOQUEE. A corriger avant la bascule : ordinateur a ajouter au silo, GPO Kerberos armoring (DC et client), machine non redemarree depuis l'assignation, OS trop ancien. Voir l'onglet 9 Diagnostic." }
        306 { return "Refus SIMULE (Audit) d'une demande de ticket de service : en Enforce, cet acces serait bloque (utilisateur, appareil ou les deux non conformes)." }
        default { return "Evenement de politique d'authentification non classe par l'outil : lisez le message et les champs ci-dessous." }
    }
}

function Convert-PolicyEvent($ev, [string]$dc, $names, $rx) {
    $fields = [ordered]@{}
    $vals = @()
    $i = 0
    try {
        $x = [xml]$ev.ToXml()
        foreach ($n in @($x.SelectNodes("//*[local-name()='Data']"))) {
            $i++
            $k = [string]$n.GetAttribute('Name'); if (-not $k) { $k = "Champ$i" }
            if ($fields.Contains($k)) { $k = "$k#$i" }
            $val = [string]$n.InnerText
            $fields[$k] = $val
            if ($val) { $vals += $val }
        }
    } catch { }
    $full = ''
    try { $full = [string]$ev.Message } catch { }
    if ([string]::IsNullOrWhiteSpace($full)) { $full = ($vals -join ' | ') }
    $msg = ($full -replace '\s+', ' ').Trim()
    if ($msg.Length -gt 400) { $msg = $msg.Substring(0, 400) + '...' }

    $matched = $null
    foreach ($v in $vals) {
        foreach ($cand in @($v, ($v -split '\\')[-1], ($v -split '@')[0])) {
            if ($cand -and $names.Contains($cand)) { $matched = $cand; break }
        }
        if ($matched) { break }
    }
    if (-not $matched -and $rx) {
        $m = $rx.Match(($vals -join ' ') + ' ' + $msg)
        if ($m.Success) { $matched = $m.Groups[1].Value }
    }
    $acct = if ($matched) { $matched } else { Get-FieldValue $fields 'Account|User|Client|Target' }
    if (-not $acct -and $vals.Count -gt 0) { $acct = $vals[0] }
    $lines = @($fields.Keys | ForEach-Object { '{0} = {1}' -f $_, $fields[$_] })
    [pscustomobject]@{
        Heure = $ev.TimeCreated; DC = $dc; Id = [int]$ev.Id; Classe = (Get-EventClass $ev.Id)
        Nature = (Get-EventNature $ev.Id); Compte = $acct; DansSilo = [bool]$matched
        Appareil = (Get-FieldValue $fields 'Device|Computer|Machine|Workstation')
        Source = (Get-FieldValue $fields 'Address|IP|Source')
        Politique = (Get-FieldValue $fields 'Polic|Silo')
        RecordId = $ev.RecordId; Details = $msg; Message = $full; Valeurs = $vals
        Champs = ($lines -join ' ; '); ChampsTxt = ($lines -join "`r`n")
    }
}

function Invoke-LogAnalysis {
    $name = [string]$cbLogSilo.SelectedItem
    if (-not $name) { [void][System.Windows.Forms.MessageBox]::Show("Selectionnez un silo (bouton 'Actualiser les silos' si la liste est vide).", "Journaux DC"); return }
    $s = $script:siloByName[$name]
    $since = (Get-Date).AddDays(-[double]$numDays.Value)
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $lvLog.Items.Clear(); $script:logRows = @()
    try {
        Log ("Analyse des journaux DC - silo '{0}' - depuis le {1}." -f $name, $since.ToString('yyyy-MM-dd HH:mm'))
        $names = Get-SiloSamNames $s
        $rx = $null
        if ($names.Count -gt 0 -and $names.Count -le 2000) {
            $alt = (@($names | ForEach-Object { [regex]::Escape($_) }) -join '|')
            $rx = New-Object System.Text.RegularExpressions.Regex(('(?<![\w$.-])(' + $alt + ')(?![\w.-])'), 'IgnoreCase')
        }
        $dcs = @(Get-ADDomainController -Filter * -ErrorAction Stop | ForEach-Object { [string]$_.HostName })
        $all = [System.Collections.Generic.List[object]]::new()
        $errs = @(); $off = @()
        foreach ($dc in $dcs) {
            Log ("  Lecture de {0}..." -f $dc)
            $r = Read-DcLog $dc $since
            if ($r.Error) { $errs += ("{0} ({1})" -f $dc, $r.Error); Log ("  ECHEC {0} : {1}" -f $dc, $r.Error); continue }
            if (-not $r.Enabled) { $off += $dc }
            foreach ($ev in $r.Events) { $all.Add((Convert-PolicyEvent $ev $dc $names $rx)) }
            Log ("  {0} : {1} evenement(s) de politique." -f $dc, @($r.Events).Count)
        }

        $scoped = @($all | Where-Object { (-not $chkLogScope.Checked) -or $_.DansSilo })
        $aud = @($scoped | Where-Object { $_.Classe -eq 'AUDIT' })
        $enf = @($scoped | Where-Object { $_.Classe -eq 'ENFORCE' })
        $view = switch ($cbLogKind.SelectedIndex) { 1 { $aud } 2 { $enf } default { $scoped } }
        $view = @($view | Sort-Object Heure -Descending)
        $script:logRows = $view

        foreach ($row in ($view | Select-Object -First 3000)) {
            $it = New-Object System.Windows.Forms.ListViewItem(([datetime]$row.Heure).ToString('yyyy-MM-dd HH:mm:ss'))
            foreach ($sub in @($row.DC, [string]$row.Id, $row.Nature, $row.Compte, $row.Appareil, $row.Source, $row.Politique, $row.Details)) { [void]$it.SubItems.Add([string]$sub) }
            if ($row.Classe -eq 'AUDIT') { $it.ForeColor = [System.Drawing.Color]::DarkOrange }
            elseif ($row.Classe -eq 'ENFORCE') { $it.ForeColor = [System.Drawing.Color]::Firebrick }
            $it.Tag = $row
            [void]$lvLog.Items.Add($it)
        }
        $txtDetail.Text = ''

        $mode = if ($s.Enforce) { 'Enforce' } else { 'Audit' }
        $v = [System.Collections.Generic.List[string]]::new()
        $v.Add(("Silo '{0}' (mode actuel : {1}) - {2} jour(s) - {3}/{4} DC interroge(s) - {5} evenement(s) retenu(s) sur {6} lu(s)." -f $name, $mode, $numDays.Value, ($dcs.Count - $errs.Count), $dcs.Count, $scoped.Count, $all.Count))
        $incomplete = $false
        if ($errs.Count -gt 0) {
            $incomplete = $true
            $v.Add("ATTENTION - analyse INCOMPLETE : DC non interrogeable(s) (droits 'Lecteurs des journaux d'evenements', pare-feu 'Administration a distance du journal d'evenements', DC arrete) :")
            foreach ($e in $errs) { $v.Add("   - " + $e) }
        }
        if ($off.Count -gt 0) {
            $incomplete = $true
            $v.Add("ATTENTION - journal DESACTIVE sur : " + ($off -join ', ') + " (aucun evenement n'est enregistre : utilisez le bouton 'Activer le journal sur les DC', puis laissez des authentifications se produire avant de conclure).")
        }
        $color = 'ok'
        if ($aud.Count -gt 0) {
            $color = 'bad'
            $v.Add(("A CORRIGER AVANT ENFORCE : {0} refus simule(s) en Audit ({1} compte(s)). Ces authentifications seraient BLOQUEES en Enforce :" -f $aud.Count, @($aud | Group-Object Compte).Count))
            foreach ($g in @($aud | Group-Object Compte | Sort-Object Count -Descending | Select-Object -First 15)) {
                $srt = @($g.Group | Sort-Object Heure)
                $dcx = (@($g.Group | ForEach-Object { $_.DC } | Sort-Object -Unique) -join ', ')
                $idx = (@($g.Group | ForEach-Object { $_.Id } | Sort-Object -Unique) -join '/')
                $dvx = (@($g.Group | ForEach-Object { $_.Appareil } | Where-Object { $_ } | Sort-Object -Unique) -join ', ')
                $v.Add(("   - {0} : {1} fois, du {2} au {3} ; DC : {4} ; ID : {5}{6}" -f $g.Name, $g.Count, ([datetime]$srt[0].Heure).ToString('dd/MM HH:mm'), ([datetime]$srt[-1].Heure).ToString('dd/MM HH:mm'), $dcx, $idx, $(if ($dvx) { " ; appareil(s) : $dvx" } else { '' })))
            }
            $v.Add("Pistes : ordinateur utilise non membre du silo, GPO Kerberos armoring absente (DC ou client), machine non redemarree depuis son assignation, OS trop ancien, compte non assigne. Lancez l'onglet 9 Diagnostic pour un controle complet et un plan de correction.")
        }
        if ($enf.Count -gt 0) {
            $color = 'bad'
            $v.Add(("{0} refus REEL(S) (Enforce) : des authentifications sont deja bloquees par le silo." -f $enf.Count))
        }
        if ($aud.Count -eq 0 -and $enf.Count -eq 0) {
            if ($incomplete) { $color = 'warn'; $v.Add("Verdict : INDETERMINE (aucun refus vu, mais l'analyse est incomplete).") }
            else {
                $v.Add("Verdict : aucun refus simule ni reel sur la periode, sur tous les DC.")
                $v.Add("Avant de passer en Enforce, verifiez que la periode couvre un cycle d'usage complet (connexions des comptes pilotes, taches, services) : une absence d'evenement peut aussi signifier que le compte ne s'est pas authentifie.")
            }
        }
        if ($scoped.Count -gt 0) {
            $srt = @($scoped | Sort-Object Heure)
            $v.Add('')
            $v.Add('Repartition par DC : ' + ((@($scoped | Group-Object DC | Sort-Object Name | ForEach-Object { '{0} ({1})' -f $_.Name, $_.Count })) -join ', '))
            $v.Add('Repartition par evenement : ' + ((@($scoped | Group-Object Id | Sort-Object Name | ForEach-Object { '{0} = {1} ({2})' -f $_.Name, $_.Group[0].Nature, $_.Count })) -join ' ; '))
            $v.Add(('Evenements du {0} au {1}.' -f ([datetime]$srt[0].Heure).ToString('dd/MM/yyyy HH:mm'), ([datetime]$srt[-1].Heure).ToString('dd/MM/yyyy HH:mm')))
        }
        $txtVerdict.Text = ($v -join "`r`n")
        $txtVerdict.BackColor = switch ($color) { 'bad' { [System.Drawing.Color]::MistyRose } 'warn' { [System.Drawing.Color]::LemonChiffon } default { [System.Drawing.Color]::Honeydew } }
        Log ("Analyse terminee : {0} refus simule(s), {1} refus reel(s)." -f $aud.Count, $enf.Count)
    } catch {
        Log ("ERREUR analyse des journaux : " + (Format-Err $_))
        [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Erreur d'analyse", 'OK', 'Error')
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
}

function Enable-DcLogs {
    if ([System.Windows.Forms.MessageBox]::Show("Activer le journal '$($script:LogName)' sur TOUS les controleurs de domaine ?", "Activation des journaux", 'YesNo', 'Question') -ne 'Yes') { return }
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        $dcs = @(Get-ADDomainController -Filter * -ErrorAction Stop | ForEach-Object { [string]$_.HostName })
        $ok = 0
        foreach ($dc in $dcs) {
            $out = (& wevtutil.exe sl $script:LogName /e:true "/r:$dc" 2>&1 | Out-String).Trim()
            if ($LASTEXITCODE -ne 0) { Log ("  ECHEC {0} : {1}" -f $dc, $out); continue }
            try {
                $lg = Get-WinEvent -ListLog $script:LogName -ComputerName $dc -ErrorAction Stop
                if ($lg.IsEnabled) { $ok++; Log ("  {0} : journal ACTIF." -f $dc) } else { Log ("  {0} : commande acceptee mais journal toujours inactif." -f $dc) }
            } catch { Log ("  {0} : activation envoyee, verification impossible : {1}" -f $dc, $_.Exception.Message) }
        }
        Log ("Activation du journal : {0}/{1} DC actif(s)." -f $ok, $dcs.Count)
    } catch {
        Log ("ERREUR activation des journaux : " + $_.Exception.Message)
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
}

$lvLog.Add_SelectedIndexChanged({
    if ($lvLog.SelectedItems.Count -eq 0) { $txtDetail.Text = ''; return }
    $r = $lvLog.SelectedItems[0].Tag
    $d = @(
        ("Heure      : {0}" -f ([datetime]$r.Heure).ToString('yyyy-MM-dd HH:mm:ss')),
        ("DC         : {0}" -f $r.DC),
        ("Evenement  : {0} - {1} (enregistrement {2})" -f $r.Id, $r.Nature, $r.RecordId),
        ("Compte     : {0}{1}" -f $r.Compte, $(if ($r.DansSilo) { '  [membre du silo]' } else { '  [hors silo / non identifie]' })),
        ("Appareil   : {0}" -f $r.Appareil),
        ("Source     : {0}" -f $r.Source),
        ("Politique  : {0}" -f $r.Politique),
        '',
        'Signification :',
        (Get-EventHelp $r.Id),
        '',
        'Message complet :',
        [string]$r.Message,
        '',
        "Champs de l'evenement :",
        [string]$r.ChampsTxt
    )
    $txtDetail.Text = ($d -join "`r`n")
})
$btnLogEnable.Add_Click({ Enable-DcLogs })
$btnLogSilos.Add_Click({ Load-LogSilos })
$btnLogRun.Add_Click({ Invoke-LogAnalysis })
$btnLogCsv.Add_Click({
    if (@($script:logRows).Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show("Rien a exporter : lancez d'abord une analyse.", "Export CSV"); return }
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = 'CSV (*.csv)|*.csv'
    $sfd.FileName = ("Journaux-{0}-{1}.csv" -f $cbLogSilo.SelectedItem, (Get-Date -Format 'yyyyMMdd'))
    if ($sfd.ShowDialog() -eq 'OK') {
        $script:logRows | Select-Object Heure, DC, Id, Classe, Nature, Compte, DansSilo, Appareil, Source, Politique, RecordId, Details, Champs | Export-Csv -Path $sfd.FileName -NoTypeInformation -Encoding UTF8
        Log ("Export CSV : " + $sfd.FileName)
    }
})

# ---------------------------------------------------------------- Diagnostic (prerequis Microsoft)
$script:KdcKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters'
$script:CliKey = 'Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters'
$script:diagFindings = @()
$script:diagPlan = ''
$script:diagSilo = ''
$script:cimErr = ''
$script:compCache = @{}

function Add-Finding($list, [string]$level, [string]$cat, [string]$check, [string]$result, [string]$fix = '') {
    $list.Add([pscustomobject]@{ Level = $level; Cat = $cat; Check = $check; Result = $result; Fix = $fix })
}

function Get-OsVer([string]$s) {
    if ($s -match '^\s*(\d+)\.(\d+)') { return [version]('{0}.{1}' -f $Matches[1], $Matches[2]) }
    return $null
}

function Get-ShortName([string]$v) {
    $x = ($v -split '\\')[-1]
    $x = ($x -split '@')[0]
    $x = ($x -split '\.')[0]
    return $x.TrimEnd('$')
}

function Get-NameRegex($names) {
    if ($names.Count -gt 0 -and $names.Count -le 2000) {
        $alt = (@($names | ForEach-Object { [regex]::Escape($_) }) -join '|')
        return (New-Object System.Text.RegularExpressions.Regex(('(?<![\w$.-])(' + $alt + ')(?![\w.-])'), 'IgnoreCase'))
    }
    return $null
}

function Open-CimTo([string]$computer) {
    foreach ($proto in @('Wsman', 'Dcom')) {
        $sess = $null
        try {
            $sess = New-CimSession -ComputerName $computer -SessionOption (New-CimSessionOption -Protocol $proto) -OperationTimeoutSec 15 -ErrorAction Stop
            [void](Get-CimInstance -CimSession $sess -ClassName Win32_OperatingSystem -ErrorAction Stop)
            return $sess
        } catch {
            if ($sess) { Remove-CimSession $sess -ErrorAction SilentlyContinue }
            $script:cimErr = $_.Exception.Message
        }
    }
    return $null
}

function Get-RemoteDword($sess, [string]$key, [string]$name) {
    try {
        $r = Invoke-CimMethod -CimSession $sess -Namespace 'root/default' -ClassName StdRegProv -MethodName GetDWORDValue -Arguments @{ hDefKey = [uint32]2147483650; sSubKeyName = $key; sValueName = $name } -ErrorAction Stop
        if ($r.ReturnValue -eq 0) { return [int64]$r.uValue }
    } catch { }
    return $null
}

function Get-MachineProbe([string]$computer, [bool]$isDc) {
    $p = [pscustomobject]@{ Name = $computer; Ok = $false; Error = ''; Os = ''; Boot = $null; Cbac = $null; KdcCbac = $null; KdcLevel = $null }
    $sess = Open-CimTo $computer
    if (-not $sess) { $p.Error = $script:cimErr; return $p }
    try {
        $os = Get-CimInstance -CimSession $sess -ClassName Win32_OperatingSystem -ErrorAction Stop
        $p.Os = ('{0} ({1})' -f $os.Caption, $os.Version)
        $p.Boot = $os.LastBootUpTime
        $p.Cbac = Get-RemoteDword $sess $script:CliKey 'EnableCbacAndArmor'
        if ($isDc) {
            $p.KdcCbac = Get-RemoteDword $sess $script:KdcKey 'EnableCbacAndArmor'
            $p.KdcLevel = Get-RemoteDword $sess $script:KdcKey 'CbacAndArmorLevel'
        }
        $p.Ok = $true
    } catch { $p.Error = $_.Exception.Message }
    finally { Remove-CimSession $sess -ErrorAction SilentlyContinue }
    return $p
}

function Test-AdComputer([string]$short) {
    if ($script:compCache.ContainsKey($short)) { return $script:compCache[$short] }
    $found = $false
    if ($script:compCache.Count -lt 300 -and $short -match '^[\w-]{2,15}$') {
        try {
            $flt = ('SamAccountName -eq ''{0}$''' -f ($short -replace "'", "''"))
            $found = [bool](Get-ADComputer -Filter $flt -ErrorAction Stop)
        } catch { }
    }
    $script:compCache[$short] = $found
    return $found
}

function Get-EventDevice($e, $compShort) {
    $dev = ''; $in = $false
    if ($e.Appareil) {
        $dev = Get-ShortName ([string]$e.Appareil)
        if ($dev) { $in = $compShort.Contains($dev) }
    }
    if (-not $dev) {
        foreach ($v in @($e.Valeurs)) {
            $sn = Get-ShortName ([string]$v)
            if ($sn -and $compShort.Contains($sn)) { $dev = $sn; $in = $true; break }
        }
    }
    if (-not $dev) {
        $acct = Get-ShortName ([string]$e.Compte)
        foreach ($v in @($e.Valeurs)) {
            $sn = Get-ShortName ([string]$v)
            if ($sn -and ($sn -ne $acct) -and (Test-AdComputer $sn)) { $dev = $sn; $in = $compShort.Contains($sn); break }
        }
    }
    return [pscustomobject]@{ Name = $dev; InSilo = $in }
}

$script:FixDfl   = "Verifier que TOUS les DC sont en Windows Server 2012 R2 ou plus, puis relever le niveau : Set-ADDomainMode -Identity <domaine> -DomainMode Windows2012R2Domain (operation irreversible : a valider avec l'equipe AD)."
$script:FixKdc   = "GPO liee a l'OU Domain Controllers : Configuration ordinateur > Modeles d'administration > Systeme > KDC > 'Prise en charge KDC des revendications, de l'authentification composee et du blindage Kerberos' = Active, option 'Toujours fournir les revendications' (ou 'Pris en charge'). Puis gpupdate /force sur CHAQUE DC et verification : reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\KDC\Parameters /v EnableCbacAndArmor (doit valoir 1). Verifier la precedence des GPO : gpresult /h rapport.html."
$script:FixCli   = "GPO : Configuration ordinateur > Modeles d'administration > Systeme > Kerberos > 'Prise en charge client Kerberos des revendications, de l'authentification composee et du blindage Kerberos' = Active. A appliquer sur TOUTES les machines du silo ET sur les DC (un DC est aussi un client Kerberos). Puis gpupdate /force et REDEMARRER. Verification : reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters /v EnableCbacAndArmor (doit valoir 1)."
$script:FixLog   = "Bouton 'Activer le journal sur les DC' (onglet 8), ou : wevtutil sl Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController /e:true /r:<DC>. De facon durable : GPO Preferences > Registre : HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\WINEVT\Channels\Microsoft-Windows-Authentication/AuthenticationPolicyFailures-DomainController, valeur Enabled (REG_DWORD) = 1."
$script:FixProbe = "Autoriser WinRM / WMI (DCOM) depuis ce poste ou verifier a la main sur la machine : reg query (cles ci-dessus), gpresult /r, systeminfo (date de demarrage)."

function Invoke-Diagnostic {
    $name = [string]$cbDiagSilo.SelectedItem
    if (-not $name) { [void][System.Windows.Forms.MessageBox]::Show("Selectionnez un silo (bouton 'Actualiser les silos' de l'onglet 8 si la liste est vide).", "Diagnostic"); return }
    $s = $script:siloByName[$name]
    $FL = [System.Collections.Generic.List[object]]::new()
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    $lvDiag.Items.Clear(); $txtPlan.Text = ''
    try {
        Log ("Diagnostic du silo '{0}'..." -f $name)
        $siloQ = Q $name
        $dom = Get-ADDomain
        $pdc = [string]$dom.PDCEmulator
        $dcs = @(Get-ADDomainController -Filter * -ErrorAction Stop)

        # ---------- 1. Domaine et controleurs de domaine
        if ([int]$dom.DomainMode -ge 6) { Add-Finding $FL 'OK' 'Domaine' 'Niveau fonctionnel >= 2012 R2' ("Niveau actuel : {0}." -f $dom.DomainMode) }
        else { Add-Finding $FL 'ERREUR' 'Domaine' 'Niveau fonctionnel >= 2012 R2' ("Niveau actuel : {0} (insuffisant)." -f $dom.DomainMode) $script:FixDfl }

        $oldDc = @($dcs | Where-Object { $ov = Get-OsVer ([string]$_.OperatingSystemVersion); (-not $ov) -or ($ov -lt [version]'6.3') })
        if ($oldDc.Count -eq 0) { Add-Finding $FL 'OK' 'Domaine' 'Tous les DC en Windows Server 2012 R2 ou plus' ("{0} DC conforme(s)." -f $dcs.Count) }
        else { Add-Finding $FL 'ERREUR' 'Domaine' 'Tous les DC en Windows Server 2012 R2 ou plus' ("Non conforme(s) : " + (($oldDc | ForEach-Object { '{0} ({1})' -f $_.HostName, $_.OperatingSystem }) -join ', ')) "Mettre a niveau ou retirer ces DC : les politiques et silos exigent des DC Windows Server 2012 R2 minimum (le controleur PDC emulator compris : $pdc)." }

        $kdcBad = @(); $kdcFail = @(); $cliBad = @(); $logOff = @(); $unreach = @(); $kdcOk = 0; $cliOk = 0; $logOk = 0
        $probed = @{}
        foreach ($dc in $dcs) {
            $hn = [string]$dc.HostName
            Log ("  Sonde du DC {0}..." -f $hn)
            $probed[$hn.ToLower()] = 1
            $p = Get-MachineProbe $hn $true
            if (-not $p.Ok) { $unreach += ("{0} ({1})" -f $hn, $p.Error) }
            else {
                if ($p.KdcCbac -eq 1) { $kdcOk++; if ($p.KdcLevel -eq 3) { $kdcFail += $hn } } else { $kdcBad += $hn }
                if ($p.Cbac -eq 1) { $cliOk++ } else { $cliBad += $hn }
            }
            try {
                $lg = Get-WinEvent -ListLog $script:LogName -ComputerName $hn -ErrorAction Stop
                if ($lg.IsEnabled) { $logOk++ } else { $logOff += $hn }
            } catch { $logOff += ("{0} (illisible)" -f $hn) }
        }
        if ($unreach.Count -gt 0) { Add-Finding $FL 'AVERT' 'DC' 'DC joignables (WinRM / WMI)' ("Non sondable(s), controles GPO impossibles : " + ($unreach -join ' ; ')) $script:FixProbe }
        if ($kdcBad.Count -eq 0 -and $kdcOk -gt 0) { Add-Finding $FL 'OK' 'GPO KDC' 'KDC : claims / authentification composee / blindage' ("Actif sur {0}/{1} DC." -f $kdcOk, $dcs.Count) }
        elseif ($kdcBad.Count -gt 0) { Add-Finding $FL 'ERREUR' 'GPO KDC' 'KDC : claims / authentification composee / blindage' ("NON actif (EnableCbacAndArmor different de 1) sur : " + ($kdcBad -join ', ') + ". Sans cela le DC ne sait pas evaluer la condition d'appareil.") $script:FixKdc }
        if ($kdcFail.Count -gt 0) { Add-Finding $FL 'AVERT' 'GPO KDC' "KDC : option 'Echec des demandes non blindees'" ("Niveau 'impose le blindage' detecte sur : " + ($kdcFail -join ', ') + ". Tout client sans blindage est refuse.") "Tant que tous les clients ne sont pas valides, repasser l'option sur 'Toujours fournir les revendications' (ou 'Pris en charge')." }
        if ($cliBad.Count -eq 0 -and $cliOk -gt 0) { Add-Finding $FL 'OK' 'GPO client' 'DC : client Kerberos blindage active' ("Actif sur {0}/{1} DC." -f $cliOk, $dcs.Count) }
        elseif ($cliBad.Count -gt 0) { Add-Finding $FL 'ERREUR' 'GPO client' 'DC : client Kerberos blindage active' ("NON actif sur : " + ($cliBad -join ', ') + ". Les DC sont aussi des clients Kerberos (connexions a un DC, outils d'administration) : la GPO client doit leur etre appliquee en plus de la GPO KDC.") $script:FixCli }
        if ($logOff.Count -eq 0) { Add-Finding $FL 'OK' 'Journal' "Journal d'audit des politiques actif" ("Actif sur {0}/{1} DC." -f $logOk, $dcs.Count) }
        else { Add-Finding $FL 'ERREUR' 'Journal' "Journal d'audit des politiques actif" ("Desactive sur : " + ($logOff -join ', ') + ". Le journal est desactive par defaut : sans lui aucun echec n'est visible (et un audit 'propre' ne prouve rien).") $script:FixLog }

        # ---------- 2. Silo et politiques
        $polDns = @(@([string]$s.UserAuthenticationPolicy, [string]$s.ComputerAuthenticationPolicy, [string]$s.ServiceAuthenticationPolicy) | Where-Object { $_ } | Sort-Object -Unique)
        if (-not [string]$s.UserAuthenticationPolicy) {
            Add-Finding $FL 'ERREUR' 'Silo' "Politique 'utilisateurs' liee au silo" "Aucune politique utilisateur n'est liee au silo." "Set-ADAuthenticationPolicySilo -Identity $siloQ -UserAuthenticationPolicy '<politique>'"
        } else { Add-Finding $FL 'OK' 'Silo' "Politique 'utilisateurs' liee au silo" (($polDns | ForEach-Object { ($_ -split ',')[0] -replace '^CN=', '' }) -join ', ') }

        foreach ($pdn in $polDns) {
            try { $pol = Get-ADAuthenticationPolicy -Identity $pdn -Properties * -ErrorAction Stop } catch { Add-Finding $FL 'AVERT' 'Politique' 'Lecture de la politique' ("Illisible : " + $pdn); continue }
            $pn = [string]$pol.Name; $pq = Q $pn
            if ([bool]$pol.Enforce -ne [bool]$s.Enforce) {
                Add-Finding $FL 'AVERT' 'Politique' ("Mode de la politique '{0}' = mode du silo" -f $pn) ("Silo : {0} / politique : {1}." -f $(if ($s.Enforce) { 'Enforce' } else { 'Audit' }), $(if ($pol.Enforce) { 'Enforce' } else { 'Audit' })) "Aligner les deux : Set-ADAuthenticationPolicy -Identity $pq -Enforce `$$(if ($s.Enforce) { 'true' } else { 'false' })  (bouton 'Basculer Audit/Enforce', onglet 7, fait les deux)."
            } else { Add-Finding $FL 'OK' 'Politique' ("Mode de la politique '{0}' = mode du silo" -f $pn) $(if ($s.Enforce) { 'Enforce' } else { 'Audit' }) }

            $sddl = [string]$pol.UserAllowedToAuthenticateFrom
            if ($sddl) {
                $found = @([regex]::Matches($sddl, 'AuthenticationSilo\s*==\s*"([^"]*)"') | ForEach-Object { $_.Groups[1].Value })
                if ($found.Count -eq 0) { Add-Finding $FL 'INFO' 'Politique' ("Condition UserAllowedToAuthenticateFrom de '{0}'" -f $pn) ("Condition presente mais sans reference a AuthenticationSilo : " + $sddl) }
                elseif ($found -notcontains $name) {
                    $good = 'O:SYG:SYD:(XA;OICI;CR;;;WD;(@USER.ad://ext/AuthenticationSilo == "' + $name + '"))'
                    Add-Finding $FL 'ERREUR' 'Politique' ("Condition UserAllowedToAuthenticateFrom de '{0}'" -f $pn) ("La condition cible le(s) silo(s) '{0}' et PAS '{1}' (nom modifie ou faute de frappe) : tous les appareils du silo sont refuses." -f ($found -join ', '), $name) "Set-ADAuthenticationPolicy -Identity $pq -UserAllowedToAuthenticateFrom $(Q $good)"
                } else { Add-Finding $FL 'OK' 'Politique' ("Condition UserAllowedToAuthenticateFrom de '{0}'" -f $pn) ("Cible bien le silo '{0}'." -f $name) }
            } else {
                Add-Finding $FL 'INFO' 'Politique' ("Condition UserAllowedToAuthenticateFrom de '{0}'" -f $pn) "Aucune restriction d'appareil : les evenements 105/305 (TGT refuse a cause de l'appareil) ne peuvent pas provenir de cette politique."
            }
            if ($pol.ComputerTGTLifetimeMins) {
                Add-Finding $FL 'AVERT' 'Politique' ("Duree de vie TGT ordinateurs de '{0}'" -f $pn) ("Configuree a {0} min : Microsoft deconseille de configurer une duree de vie de TGT pour les ordinateurs." -f $pol.ComputerTGTLifetimeMins) "Set-ADAuthenticationPolicy -Identity $pq -ComputerTGTLifetimeMins `$null"
            }
        }

        # ---------- 3. Comptes membres
        $state = @(Get-SiloState $s)
        $props = @('objectClass', 'objectSid', 'sAMAccountName', 'userAccountControl', 'operatingSystem', 'operatingSystemVersion', 'dNSHostName', 'msDS-AssignedAuthNPolicy')
        $mem = [System.Collections.Generic.List[object]]::new()
        foreach ($a in $state) {
            try { $o = Get-ADObject -Identity $a.Dn -Properties $props -ErrorAction Stop }
            catch { Add-Finding $FL 'AVERT' 'Comptes' 'Lecture du compte' ("Compte introuvable ou illisible : " + $a.Dn) ("Retirer la reference orpheline : Revoke-ADAuthenticationPolicySiloAccess -Identity $siloQ -Account " + (Q $a.Dn)); continue }
            $cls = [string]$o.ObjectClass
            $type = switch -Regex ($cls) { '^computer$' { 'Ordinateur' } '^user$' { 'Utilisateur' } 'ManagedServiceAccount' { 'Service' } default { $cls } }
            $sid = ''; try { $sid = [string]$o.objectSid.Value } catch { }
            $mem.Add([pscustomobject]@{
                Dn = $a.Dn; Granted = $a.Granted; Assigned = $a.Assigned; Type = $type; Sam = [string]$o.sAMAccountName
                Disabled = [bool](([int]$o.userAccountControl) -band 2); Sid = $sid
                OsName = [string]$o.operatingSystem; OsVer = [string]$o.operatingSystemVersion; Dns = [string]$o.dNSHostName
                Direct = [string]$o.'msDS-AssignedAuthNPolicy'
            })
        }
        $nU = @($mem | Where-Object { $_.Type -eq 'Utilisateur' }).Count
        $nC = @($mem | Where-Object { $_.Type -eq 'Ordinateur' }).Count
        $nS = @($mem | Where-Object { $_.Type -eq 'Service' }).Count
        if ($mem.Count -eq 0) { Add-Finding $FL 'ERREUR' 'Comptes' 'Le silo contient des comptes' "Aucun compte (ni acces accorde, ni assignation)." "Ajoutez utilisateurs et ordinateurs (onglets 2 a 4) puis appliquez." }
        else { Add-Finding $FL 'OK' 'Comptes' 'Le silo contient des comptes' ("{0} utilisateur(s), {1} ordinateur(s), {2} compte(s) de service." -f $nU, $nC, $nS) }

        $restricted = $false
        foreach ($pdn in $polDns) { try { if ([string](Get-ADAuthenticationPolicy -Identity $pdn -Properties UserAllowedToAuthenticateFrom).UserAllowedToAuthenticateFrom) { $restricted = $true } } catch { } }
        if ($restricted -and $nC -eq 0) {
            Add-Finding $FL 'ERREUR' 'Comptes' "Ordinateurs dans le silo (restriction d'appareil active)" "Aucun ordinateur dans le silo : aucun appareil ne peut porter le claim 'Authentication Policy Silo', donc toute connexion est refusee (ou echoue en audit)." "Ajoutez TOUS les postes/serveurs utilises par ces comptes (onglet 3), puis redemarrez-les."
        } elseif ($restricted) { Add-Finding $FL 'OK' 'Comptes' "Ordinateurs dans le silo (restriction d'appareil active)" ("{0} ordinateur(s)." -f $nC) }

        $gNoA = @($mem | Where-Object { $_.Granted -and -not $_.Assigned })
        $aNoG = @($mem | Where-Object { $_.Assigned -and -not $_.Granted })
        if ($gNoA.Count -eq 0 -and $aNoG.Count -eq 0) { Add-Finding $FL 'OK' 'Comptes' "Coherence droit d'acces / assignation" "Tous les comptes ont a la fois l'acces et l'assignation." }
        if ($gNoA.Count -gt 0) {
            Add-Finding $FL 'ERREUR' 'Comptes' "Droit d'acces SANS assignation" ("{0} compte(s) : {1}. Sans assignation le compte ne recoit pas le claim silo : un ordinateur ainsi configure fait echouer la condition d'appareil." -f $gNoA.Count, (($gNoA | Select-Object -First 15 | ForEach-Object { $_.Sam }) -join ', ')) ("Pour chaque compte : Set-ADAccountAuthenticationPolicySilo -Identity '<DN>' -AuthenticationPolicySilo $siloQ  (ou bouton 'Reparer les incoherences', onglet 7).")
        }
        if ($aNoG.Count -gt 0) {
            Add-Finding $FL 'ERREUR' 'Comptes' "Assignation SANS droit d'acces" ("{0} compte(s) : {1}. Ces comptes sont bloques en Enforce." -f $aNoG.Count, (($aNoG | Select-Object -First 15 | ForEach-Object { $_.Sam }) -join ', ')) ("Pour chaque compte : Grant-ADAuthenticationPolicySiloAccess -Identity $siloQ -Account '<DN>'  (ou bouton 'Reparer les incoherences', onglet 7).")
        }

        # Protected Users, RID 500, assignation directe, OS, desactives
        $puDns = @()
        try {
            $pug = Get-ADGroup -Identity ('{0}-525' -f $dom.DomainSID.Value) -ErrorAction Stop
            $puDns = @(Get-ADGroupMember -Identity $pug -Recursive -ErrorAction Stop | ForEach-Object { $_.DistinguishedName })
        } catch { }
        $badPu = @($mem | Where-Object { ($_.Type -eq 'Ordinateur' -or $_.Type -eq 'Service') -and ($puDns -contains $_.Dn) })
        if ($badPu.Count -gt 0) { Add-Finding $FL 'ERREUR' 'Comptes' 'Ordinateurs / services hors du groupe Protected Users' ("Membres de Protected Users : " + (($badPu | ForEach-Object { $_.Sam }) -join ', ')) "Remove-ADGroupMember -Identity 'Protected Users' -Members '<DN>' -Confirm:`$false  (Microsoft : les comptes d'ordinateur et de service ne doivent jamais etre dans Protected Users)." }
        elseif ($nC + $nS -gt 0) { Add-Finding $FL 'OK' 'Comptes' 'Ordinateurs / services hors du groupe Protected Users' 'Conforme.' }

        $rid500 = @($mem | Where-Object { $_.Sid -match '-500$' })
        if ($rid500.Count -gt 0) { Add-Finding $FL 'AVERT' 'Comptes' 'Compte RID 500 (Administrateur integre) hors silo' ("Present dans le silo : " + (($rid500 | ForEach-Object { $_.Sam }) -join ', ') + ". Il est de toute facon exempte des politiques.") "Le conserver comme compte d'urgence (break-glass) HORS silo : Revoke-ADAuthenticationPolicySiloAccess -Identity $siloQ -Account '<DN>' ; Set-ADObject -Identity '<DN>' -Clear msDS-AssignedAuthNPolicySilo" }
        $direct = @($mem | Where-Object { $_.Direct })
        if ($direct.Count -gt 0) { Add-Finding $FL 'AVERT' 'Comptes' 'Pas de politique assignee directement EN PLUS du silo' ("{0} compte(s) : {1}." -f $direct.Count, (($direct | Select-Object -First 15 | ForEach-Object { $_.Sam }) -join ', ')) "Choisir un seul modele par compte : Set-ADObject -Identity '<DN>' -Clear msDS-AssignedAuthNPolicy  (la precedence silo/assignation directe n'est pas validee par Microsoft)." }

        $oldOs = @(); $unkOs = @()
        foreach ($c in @($mem | Where-Object { $_.Type -eq 'Ordinateur' })) {
            $ver = Get-OsVer $c.OsVer
            if (-not $c.OsName -and -not $c.OsVer) { $unkOs += $c.Sam }
            elseif ($c.OsName -notlike 'Windows*') { $oldOs += ("{0} ({1})" -f $c.Sam, $c.OsName) }
            elseif ($ver -and $ver -lt [version]'6.2') { $oldOs += ("{0} ({1})" -f $c.Sam, $c.OsName) }
        }
        if ($oldOs.Count -gt 0) { Add-Finding $FL 'ERREUR' 'Machines' 'Systemes compatibles (Windows 8 / Server 2012 minimum)' ("Non compatible(s) : " + ($oldOs -join ', ') + ". Pas de blindage Kerberos : refus garanti pour toute condition d'appareil.") "Retirer ces ordinateurs du silo (et les utilisateurs ne doivent plus s'y connecter) ou les mettre a niveau." }
        elseif ($nC -gt 0) { Add-Finding $FL 'OK' 'Machines' 'Systemes compatibles (Windows 8 / Server 2012 minimum)' 'Conforme (d apres l attribut operatingSystemVersion).' }
        if ($unkOs.Count -gt 0) { Add-Finding $FL 'AVERT' 'Machines' "Systeme d'exploitation connu dans l'AD" ("Jamais connecte / OS inconnu : " + (($unkOs | Select-Object -First 15) -join ', ')) "Verifier que ces machines existent et se connectent au domaine (Test-ComputerSecureChannel sur la machine)." }
        $dis = @($mem | Where-Object { $_.Disabled })
        if ($dis.Count -gt 0) { Add-Finding $FL 'INFO' 'Comptes' 'Comptes desactives' ("{0} compte(s) desactive(s) : {1}." -f $dis.Count, (($dis | Select-Object -First 15 | ForEach-Object { $_.Sam }) -join ', ')) }

        # ---------- 4. Replication AD
        $repl = @()
        foreach ($dc in $dcs) {
            $hn = [string]$dc.HostName
            try {
                $sd = Get-ADAuthenticationPolicySilo -Identity $s.DistinguishedName -Server $hn -Properties Members -ErrorAction Stop
                $ca = @(Get-ADObject -Server $hn -LDAPFilter ("(msDS-AssignedAuthNPolicySilo={0})" -f (Escape-Ldap $s.DistinguishedName)) -ErrorAction Stop).Count
                $repl += [pscustomobject]@{ Dc = $hn; Granted = @($sd.Members | Where-Object { $_ }).Count; Assigned = $ca }
            } catch { $repl += [pscustomobject]@{ Dc = $hn; Granted = -1; Assigned = -1 } }
        }
        $okRepl = @($repl | Where-Object { $_.Granted -ge 0 })
        $groups = @($okRepl | Group-Object { '{0}/{1}' -f $_.Granted, $_.Assigned })
        if ($groups.Count -gt 1) {
            Add-Finding $FL 'AVERT' 'Replication' 'Silo identique sur tous les DC' ("Vues differentes (acces/assignations) : " + (($okRepl | ForEach-Object { '{0} = {1}/{2}' -f $_.Dc, $_.Granted, $_.Assigned }) -join ' ; ')) "repadmin /replsummary ; repadmin /syncall /AdeP puis relancer le diagnostic. Un DC en retard evalue la condition sans voir le claim."
        } elseif ($okRepl.Count -gt 0) { Add-Finding $FL 'OK' 'Replication' 'Silo identique sur tous les DC' ("{0} DC consultes : {1} acces / {2} assignation(s) partout." -f $okRepl.Count, $okRepl[0].Granted, $okRepl[0].Assigned) }

        # ---------- 5. Machines du silo (distant)
        if ($chkDiagRemote.Checked -and $nC -gt 0) {
            $maxN = [int]$numDiagMax.Value
            $comps = @($mem | Where-Object { $_.Type -eq 'Ordinateur' })
            if ($comps.Count -gt $maxN) { Add-Finding $FL 'INFO' 'Machines' 'Sondage des machines' ("{0} ordinateurs dans le silo : seuls les {1} premiers sont sondes (reglage 'Machines max')." -f $comps.Count, $maxN) }
            $mUnreach = @(); $mCliBad = @(); $mBoot = @(); $mOk = 0
            foreach ($c in @($comps | Select-Object -First $maxN)) {
                $hn = if ($c.Dns) { $c.Dns } else { $c.Sam.TrimEnd('$') }
                if ($probed.ContainsKey($hn.ToLower())) { continue }
                Log ("  Sonde de {0}..." -f $hn)
                $p = Get-MachineProbe $hn $false
                if (-not $p.Ok) { $mUnreach += $c.Sam.TrimEnd('$'); continue }
                if ($p.Cbac -ne 1) { $mCliBad += $c.Sam.TrimEnd('$') } else { $mOk++ }
                try {
                    $md = Get-ADReplicationAttributeMetadata -Object $c.Dn -Server $pdc -ErrorAction Stop | Where-Object { $_.AttributeName -eq 'msDS-AssignedAuthNPolicySilo' } | Select-Object -First 1
                    if ($md -and $p.Boot -and ([datetime]$p.Boot -lt [datetime]$md.LastOriginatingChangeTime)) { $mBoot += ("{0} (demarree le {1}, assignee le {2})" -f $c.Sam.TrimEnd('$'), ([datetime]$p.Boot).ToString('dd/MM HH:mm'), ([datetime]$md.LastOriginatingChangeTime).ToString('dd/MM HH:mm')) }
                } catch { }
            }
            if ($mCliBad.Count -gt 0) { Add-Finding $FL 'ERREUR' 'GPO client' 'Machines : client Kerberos blindage active' ("NON actif sur : " + (($mCliBad | Select-Object -First 20) -join ', ') + ".") $script:FixCli }
            elseif ($mOk -gt 0) { Add-Finding $FL 'OK' 'GPO client' 'Machines : client Kerberos blindage active' ("Actif sur {0} machine(s) sondee(s)." -f $mOk) }
            if ($mBoot.Count -gt 0) { Add-Finding $FL 'ERREUR' 'Machines' 'Machines redemarrees APRES leur assignation au silo' ("Pas de redemarrage depuis l'assignation : " + (($mBoot | Select-Object -First 15) -join ' ; ') + ". Leur TGT machine a ete emis avant et ne porte pas le claim silo.") "Redemarrer ces machines (pas une simple fermeture de session) puis demander aux utilisateurs de fermer / rouvrir leur session pour obtenir un nouveau TGT." }
            elseif ($mOk -gt 0) { Add-Finding $FL 'OK' 'Machines' 'Machines redemarrees APRES leur assignation au silo' 'Conforme pour les machines sondees.' }
            if ($mUnreach.Count -gt 0) { Add-Finding $FL 'AVERT' 'Machines' 'Machines joignables (WinRM / WMI)' ("Non sondable(s) : " + (($mUnreach | Select-Object -First 30) -join ', ') + " (eteintes ? pare-feu ?).") $script:FixProbe }
        } elseif ($nC -gt 0) { Add-Finding $FL 'INFO' 'Machines' 'Sondage distant des machines' "Non demande (case decochee) : GPO client et redemarrage des machines non verifies." }

        # ---------- 6. Evenements des DC
        if ($chkDiagEvents.Checked) {
            Log "  Lecture des evenements des DC..."
            $since = (Get-Date).AddDays(-[double]$numDiagDays.Value)
            $names = Get-SiloSamNames $s
            $rx = Get-NameRegex $names
            $rows = [System.Collections.Generic.List[object]]::new()
            foreach ($dc in $dcs) {
                $hn = [string]$dc.HostName
                $r = Read-DcLog $hn $since
                if ($r.Error) { continue }
                foreach ($ev in $r.Events) { $rows.Add((Convert-PolicyEvent $ev $hn $names $rx)) }
            }
            $mine = @($rows | Where-Object { $_.DansSilo })
            $aud = @($mine | Where-Object { $_.Classe -eq 'AUDIT' })
            $enf = @($mine | Where-Object { $_.Classe -eq 'ENFORCE' })
            $ntlm = @($mine | Where-Object { $_.Id -eq 101 })
            $compShort = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            foreach ($c in @($mem | Where-Object { $_.Type -eq 'Ordinateur' })) { [void]$compShort.Add((Get-ShortName $c.Sam)) }

            if ($aud.Count -eq 0 -and $enf.Count -eq 0) {
                Add-Finding $FL 'INFO' 'Evenements' ("Echecs de politique sur {0} jour(s)" -f $numDiagDays.Value) ("Aucun refus (305/306/105/106/101) pour les comptes du silo parmi {0} evenement(s) lu(s). Microsoft recommande un TEST POSITIF : demander un TGT depuis un appareil volontairement hors silo et verifier qu'un evenement 305 apparait ; un journal vide peut aussi signifier que rien n'est applique." -f $rows.Count)
            } else {
                Add-Finding $FL 'ERREUR' 'Evenements' ("Echecs de politique sur {0} jour(s)" -f $numDiagDays.Value) ("{0} refus simule(s) (305/306) et {1} refus reel(s) (105/106/101) concernant des comptes du silo." -f $aud.Count, $enf.Count)
                $byDev = @{}
                foreach ($e in @($aud + $enf | Where-Object { $_.Id -ne 101 })) {
                    $d = Get-EventDevice $e $compShort
                    $key = if ($d.Name) { $d.Name } else { '(appareil non identifie)' }
                    if (-not $byDev.ContainsKey($key)) { $byDev[$key] = [pscustomobject]@{ Name = $key; Known = [bool]$d.Name; InSilo = $d.InSilo; N = 0; Users = @{}; Ids = @{} } }
                    $x = $byDev[$key]; $x.N++; $x.Users[[string]$e.Compte] = 1; $x.Ids[[string]$e.Id] = 1
                }
                foreach ($x in @($byDev.Values | Sort-Object N -Descending | Select-Object -First 25)) {
                    $who = (@($x.Users.Keys | Where-Object { $_ } | Sort-Object) -join ', '); $ids = (@($x.Ids.Keys | Sort-Object) -join '/')
                    if (-not $x.Known) {
                        Add-Finding $FL 'AVERT' 'Evenements' "Refus : appareil non identifie" ("{0} refus (ID {1}) pour : {2}. Les champs de l'evenement n'ont pas permis d'identifier l'appareil : ouvrez l'onglet 8 et lisez le detail." -f $x.N, $ids, $who) "Onglet 8 > selectionner une ligne > 'Champs de l'evenement' : reperer l'appareil, puis le comparer a la liste des ordinateurs du silo."
                    } elseif (-not $x.InSilo) {
                        $cq = Q $x.Name
                        Add-Finding $FL 'ERREUR' 'Evenements' ("Refus : appareil '{0}' HORS du silo" -f $x.Name) ("{0} refus (ID {1}) pour : {2}. Cet ordinateur n'est pas membre du silo : il ne porte pas le claim attendu." -f $x.N, $ids, $who) ("Si l'usage est legitime, l'ajouter : Grant-ADAuthenticationPolicySiloAccess -Identity $siloQ -Account (Get-ADComputer $cq) ; Set-ADAccountAuthenticationPolicySilo -Identity (Get-ADComputer $cq) -AuthenticationPolicySilo $siloQ ; puis redemarrer $($x.Name). Sinon ces utilisateurs ne doivent pas s'y connecter.")
                    } else {
                        Add-Finding $FL 'ERREUR' 'Evenements' ("Refus : appareil '{0}' DEJA dans le silo" -f $x.Name) ("{0} refus (ID {1}) pour : {2}. Le poste est membre du silo mais le DC ne voit pas de claim / de blindage valide." -f $x.N, $ids, $who) ("Sur $($x.Name) : (1) redemarrer (TGT machine emis avant l'assignation, sans claim) puis nouvelle session ; (2) verifier la GPO client : reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters /v EnableCbacAndArmor (=1) et gpresult /r ; (3) OS Windows 8 / Server 2012 minimum ; (4) assignation + acces presents et repliques (controles ci-dessus) ; (5) la connexion passe-t-elle par Kerberos (nom DNS, pas IP) ? NTLM ne peut pas etre evalue.")
                    }
                }
            }
            if ($ntlm.Count -gt 0) {
                Add-Finding $FL 'AVERT' 'Evenements' 'Authentifications NTLM refusees (ID 101)' ("{0} evenement(s) : NTLM ne peut pas satisfaire une restriction d'appareil." -f $ntlm.Count) "Faire utiliser Kerberos aux applications concernees (nom DNS / FQDN et SPN corrects, pas d'adresse IP) ou les exclure du perimetre."
            }
        } else { Add-Finding $FL 'INFO' 'Evenements' 'Analyse des evenements' 'Non demandee (case decochee).' }

        # ---------- Synthese et plan
        $script:diagFindings = $FL.ToArray()
        $script:diagSilo = $name
        foreach ($fd in $FL) {
            $it = New-Object System.Windows.Forms.ListViewItem([string]$fd.Level)
            [void]$it.SubItems.Add($fd.Cat); [void]$it.SubItems.Add($fd.Check); [void]$it.SubItems.Add($fd.Result)
            switch ($fd.Level) {
                'ERREUR' { $it.ForeColor = [System.Drawing.Color]::Firebrick }
                'AVERT'  { $it.ForeColor = [System.Drawing.Color]::DarkOrange }
                'OK'     { $it.ForeColor = [System.Drawing.Color]::ForestGreen }
                default  { $it.ForeColor = [System.Drawing.Color]::DimGray }
            }
            $it.Tag = $fd
            [void]$lvDiag.Items.Add($it)
        }
        $script:diagPlan = Build-DiagPlan $FL $name
        $txtPlan.Text = $script:diagPlan
        Log ("Diagnostic termine : {0} erreur(s), {1} avertissement(s)." -f @($FL | Where-Object { $_.Level -eq 'ERREUR' }).Count, @($FL | Where-Object { $_.Level -eq 'AVERT' }).Count)
    } catch {
        Log ("ERREUR diagnostic : " + (Format-Err $_))
        [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Erreur de diagnostic", 'OK', 'Error')
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
}

function Build-DiagPlan($FL, [string]$name) {
    $L = [System.Collections.Generic.List[string]]::new()
    $nl = [Environment]::NewLine
    $L.Add(("PLAN DE CORRECTION - silo '{0}' - {1}" -f $name, (Get-Date -Format 'yyyy-MM-dd HH:mm')))
    $L.Add('')
    $todo = @($FL | Where-Object { $_.Level -eq 'ERREUR' -or $_.Level -eq 'AVERT' })
    if ($todo.Count -eq 0) {
        $L.Add("Aucun point bloquant detecte par les controles automatiques.")
        $L.Add("Si des refus persistent : lisez le detail des evenements (onglet 8), verifiez que les utilisateurs ont rouvert leur session apres redemarrage des machines, et effectuez le test positif (appareil hors silo -> evenement 305).")
    } else {
        $ord = @($todo | Sort-Object @{ Expression = { if ($_.Level -eq 'ERREUR') { 0 } else { 1 } } })
        $n = 0
        foreach ($fd in $ord) {
            $n++
            $L.Add(("{0}. [{1}] {2} - {3}" -f $n, $fd.Level, $fd.Check, $fd.Result))
            if ($fd.Fix) { $L.Add("   Correction : " + $fd.Fix) } else { $L.Add("   Correction : voir le resultat ci-dessus.") }
            $L.Add('')
        }
        $L.Add("APRES CORRECTION")
        $L.Add("  1. gpupdate /force sur les DC puis sur les machines ; REDEMARRER les machines du silo.")
        $L.Add("  2. Les utilisateurs ferment puis rouvrent leur session (nouveau TGT blinde, avec claim).")
        $L.Add("  3. Attendre la replication AD, relancer ce diagnostic puis l'analyse de l'onglet 8 apres un cycle d'usage complet.")
        $L.Add("  4. Ne passer en Enforce qu'apres : zero evenement 305/306 non justifie ET test positif reussi.")
    }
    $L.Add('')
    $L.Add("References Microsoft :")
    $L.Add("  - https://learn.microsoft.com/windows-server/security/credentials-protection-and-management/authentication-policies-and-authentication-policy-silos")
    $L.Add("  - https://learn.microsoft.com/windows-server/identity/ad-ds/manage/how-to-configure-protected-accounts")
    $L.Add("  - https://microsoft.github.io/ActiveDirectoryTierModel/auth-silos-operations-guide/")
    return ($L -join $nl)
}

$btnDiagRun.Add_Click({ Invoke-Diagnostic })
$btnDiagSave.Add_Click({
    if (@($script:diagFindings).Count -eq 0) { [void][System.Windows.Forms.MessageBox]::Show("Lancez d'abord un diagnostic.", "Export du rapport"); return }
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = 'Rapport texte (*.txt)|*.txt'
    $sfd.FileName = ("Diagnostic-{0}-{1}.txt" -f $script:diagSilo, (Get-Date -Format 'yyyyMMdd-HHmm'))
    if ($sfd.ShowDialog() -eq 'OK') {
        $nl = [Environment]::NewLine
        $head = @(("Diagnostic du silo '{0}' - Manage-ADAuthSilo v{1} - {2}" -f $script:diagSilo, $script:AppVersion, (Get-Date -Format 'yyyy-MM-dd HH:mm')), '', 'RESULTATS', '')
        $body = @($script:diagFindings | ForEach-Object { '[{0}] ({1}) {2} : {3}' -f $_.Level, $_.Cat, $_.Check, $_.Result })
        [System.IO.File]::WriteAllText($sfd.FileName, (($head + $body + @('', $script:diagPlan)) -join $nl), (New-Object System.Text.UTF8Encoding($true)))
        Log ("Rapport enregistre : " + $sfd.FileName)
    }
})

# ---------------------------------------------------------------- Selection d'un silo existant (onglet 1)
function Show-SiloPicker {
    $script:pickedSilo = $null
    $dlg = New-Object System.Windows.Forms.Form
    $dlg.Text = 'Selectionner un silo existant'; $dlg.Size = (Z 900 420); $dlg.StartPosition = 'CenterParent'
    $dlg.MinimizeBox = $false; $dlg.MaximizeBox = $false
    $lv = New-ListView; $lv.MultiSelect = $false
    $lv.Location = (P 10 10); $lv.Size = (Z 865 320); $lv.Anchor = 'Top,Bottom,Left,Right'
    foreach ($c in @(@('Silo', 200), @('Mode', 70), @('Politique utilisateurs', 230), @('Comptes', 70), @('Description', 270))) { [void]$lv.Columns.Add($c[0], $c[1]) }
    try {
        foreach ($s in @(Get-ADAuthenticationPolicySilo -Filter * -Properties * -ErrorAction Stop | Sort-Object Name)) {
            $it = New-Object System.Windows.Forms.ListViewItem([string]$s.Name)
            [void]$it.SubItems.Add($(if ($s.Enforce) { 'Enforce' } else { 'Audit' }))
            # 1.8.1 : expression calculee AVANT l'appel (sinon la virgule de -replace devient un 2e argument)
            $polName = ((([string]$s.UserAuthenticationPolicy -split ',')[0]) -replace '^CN=', '')
            [void]$it.SubItems.Add([string]$polName)
            $nMembers = @($s.Members | Where-Object { $_ }).Count
            [void]$it.SubItems.Add([string]$nMembers)
            [void]$it.SubItems.Add([string]$s.Description)
            $it.Tag = $s
            [void]$lv.Items.Add($it)
        }
    } catch { [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Lecture des silos impossible", 'OK', 'Error') }
    $btnOk = New-Button 'Charger ce silo' 640 345 150 28; $btnOk.Anchor = 'Bottom,Right'
    $btnCancel = New-Button 'Annuler' 800 345 75 28; $btnCancel.Anchor = 'Bottom,Right'; $btnCancel.DialogResult = 'Cancel'
    $dlg.CancelButton = $btnCancel
    $script:pkLv = $lv
    $pick = {
        if ($script:pkLv.SelectedItems.Count -eq 0) { return }
        $script:pickedSilo = $script:pkLv.SelectedItems[0].Tag
        $dlg.DialogResult = 'OK'; $dlg.Close()
    }
    $btnOk.Add_Click($pick)
    $lv.Add_DoubleClick($pick)
    $dlg.Controls.AddRange(@($lv, $btnOk, $btnCancel))
    [void]$dlg.ShowDialog()
    $dlg.Dispose()
    return $script:pickedSilo
}

function Load-ExistingSilo($s) {
    $form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    try {
        Log ("Chargement du silo '{0}'..." -f $s.Name)
        # Onglet 1 : le nom de politique ne doit plus etre recalcule automatiquement
        $script:polEdited = $true
        $txtSilo.Text = [string]$s.Name
        $txtDesc.Text = [string]$s.Description
        if ($s.Enforce) { $rbEnforce.Checked = $true } else { $rbAudit.Checked = $true }

        $polDn = [string]$s.UserAuthenticationPolicy
        $chkRestrict.Checked = $false
        if ($polDn) {
            $pol = Get-ADAuthenticationPolicy -Identity $polDn -Properties * -ErrorAction Stop
            $txtPol.Text = [string]$pol.Name
            if ($pol.UserTGTLifetimeMins) { $numTgt.Value = [decimal][math]::Min([math]::Max([int]$pol.UserTGTLifetimeMins, [int]$numTgt.Minimum), [int]$numTgt.Maximum) }
            $sddl = [string]$pol.UserAllowedToAuthenticateFrom
            if ($sddl) {
                $chkRestrict.Checked = $true
                $gen = 'O:SYG:SYD:(XA;OICI;CR;;;WD;(@USER.ad://ext/AuthenticationSilo == "' + $s.Name + '"))'
                if ($sddl -ne $gen) { Log "ATTENTION : la condition UserAllowedToAuthenticateFrom de la politique est PERSONNALISEE ; si la case reste cochee, l'application la remplacera par la condition standard du silo." }
            }
        } else {
            $txtPol.Text = ([string]$s.Name + '-Policy')
            Log "Ce silo n'a pas de politique utilisateur liee : un nom de politique est propose."
        }

        # Onglets 2 a 4 : membres (droit d'acces et/ou assignation)
        $lvUsers.Items.Clear(); $lvComps.Items.Clear(); $lvSvc.Items.Clear()
        $props = @('name', 'objectClass', 'sAMAccountName', 'userAccountControl', 'operatingSystem', 'primaryGroupID')
        $nU = 0; $nC = 0; $nS = 0
        foreach ($m in @(Get-SiloState $s)) {
            try { $o = Get-ADObject -Identity $m.Dn -Properties $props -ErrorAction Stop }
            catch { Log ("  Compte illisible, ignore : " + $m.Dn); continue }
            $acc = [pscustomobject]@{
                Name = [string]$o.Name; SamAccountName = [string]$o.sAMAccountName; DistinguishedName = [string]$o.DistinguishedName
                Enabled = (-not [bool](([int]$o.userAccountControl) -band 2)); OperatingSystem = [string]$o.operatingSystem; PrimaryGroupID = $o.primaryGroupID
            }
            $cls = [string]$o.ObjectClass
            if ($cls -eq 'computer') { Add-ToList $lvComps (New-Acct $acc 'Computer'); $nC++ }
            elseif ($cls -eq 'user') { Add-ToList $lvUsers (New-Acct $acc 'User'); $nU++ }
            elseif ($cls -like '*ManagedServiceAccount') { Add-ToList $lvSvc (New-Acct $acc 'Service'); $nS++ }
            else { Log ("  Type non gere ({0}) : {1}" -f $cls, $m.Dn) }
            if ($m.Assigned -and -not $m.Granted) { Log ("  Incoherence : {0} est assigne sans droit d'acces (sera corrige a l'application)." -f $acc.SamAccountName) }
            elseif ($m.Granted -and -not $m.Assigned) { Log ("  Incoherence : {0} a le droit d'acces mais n'est pas assigne (sera corrige a l'application)." -f $acc.SamAccountName) }
        }
        Log ("Silo '{0}' charge : {1} utilisateur(s), {2} ordinateur(s), {3} compte(s) de service. Modifiez puis 'Verifier' / 'Creer / Appliquer'." -f $s.Name, $nU, $nC, $nS)
        Log "Rappel : l'application ajoute/met a jour mais ne retire pas les comptes absents de la liste (utilisez l'onglet 7 pour retirer)."
    } catch {
        Log ("ERREUR chargement du silo : " + (Format-Err $_))
        [void][System.Windows.Forms.MessageBox]::Show($_.Exception.Message, "Chargement du silo", 'OK', 'Error')
    } finally {
        $form.Cursor = [System.Windows.Forms.Cursors]::Default
    }
}

$btnPickSilo.Add_Click({
    $s = Show-SiloPicker
    if ($s) { Load-ExistingSilo $s }
})

# ---------------------------------------------------------------- Evenements globaux
$script:silosLoaded = $false
$tabs.Add_SelectedIndexChanged({
    if ($tabs.SelectedTab -eq $tpPrev) { Update-Preview }
    if ($tabs.SelectedTab -eq $tpSilos -and -not $script:silosLoaded) { $script:silosLoaded = $true; Refresh-Silos }
    if ($tabs.SelectedTab -eq $tpLog) {
        Load-LogSilos
        try { $splitLog.SplitterDistance = [int]($splitLog.Height * 0.6) } catch { }
    }
    if ($tabs.SelectedTab -eq $tpDiag) {
        Load-LogSilos
        try { $splitDiag.SplitterDistance = [int]($splitDiag.Height * 0.5) } catch { }
    }
})
$btnPrevRef.Add_Click({ Update-Preview })
$btnPrevSave.Add_Click({
    Update-Preview
    $sfd = New-Object System.Windows.Forms.SaveFileDialog
    $sfd.Filter = 'Script PowerShell (*.ps1)|*.ps1'
    $sfd.FileName = ("Silo-{0}.ps1" -f $txtSilo.Text.Trim())
    if ($sfd.ShowDialog() -eq 'OK') {
        [System.IO.File]::WriteAllText($sfd.FileName, $txtPrev.Text, (New-Object System.Text.UTF8Encoding($true)))
        Log ("Script enregistre : " + $sfd.FileName)
    }
})

$btnCheck.Add_Click({
    $r = Run-Checks
    Log ("Verification : {0} erreur(s), {1} avertissement(s)." -f @($r | Where-Object Level -eq 'ERREUR').Count, @($r | Where-Object Level -eq 'AVERT').Count)
})

$btnApply.Add_Click({
    $r = Run-Checks
    $nErr = @($r | Where-Object Level -eq 'ERREUR').Count
    $nWarn = @($r | Where-Object Level -eq 'AVERT').Count
    if ($nErr -gt 0) {
        [void][System.Windows.Forms.MessageBox]::Show("$nErr erreur(s) detectee(s). Corrigez-les avant d'appliquer (voir l'onglet Verifications).", "Application refusee", 'OK', 'Error')
        return
    }
    $mode = if ($rbEnforce.Checked) { 'ENFORCE (blocage reel)' } else { 'AUDIT (sans blocage)' }
    $msg = "Appliquer le silo '$($txtSilo.Text.Trim())' en mode $mode ?"
    if ($nWarn -gt 0) { $msg += "`r`n`r`n$nWarn avertissement(s) en cours (voir l'onglet Verifications)." }
    if ([System.Windows.Forms.MessageBox]::Show($msg, "Confirmation", 'YesNo', 'Question') -ne 'Yes') { return }
    Invoke-Plan
    $script:silosLoaded = $false
})

Log ("Gestionnaire de silos v{0}." -f $script:AppVersion)
Log "Pret. Renseignez le silo (onglet 1), les comptes (onglets 2 a 4), puis lancez 'Verifier la configuration'."
[void]$form.ShowDialog()
