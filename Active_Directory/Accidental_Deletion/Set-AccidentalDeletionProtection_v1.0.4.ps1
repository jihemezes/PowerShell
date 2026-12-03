<#
=====================================================================================
 Nom du script : Set-AccidentalDeletionProtection_v1.0.4.ps1
 Version       : 1.0.4
 Date          : 2026-12-02
 Auteur        : Jean-Michel EZES
 Co-auteur     : Agent GCAM (assistant IA, LaPlace)
 Projet        : GCAM
 Plateforme    : Windows PowerShell 5.1 (WPF) + module ActiveDirectory (RSAT)
 Licence/Usage : Usage interne - à tester en lab avant toute exécution en production

 Historique des versions
   1.0.4 - 2026-12-02 - Colonne « Protégé » colorée (Oui = vert, Non = rouge) ; case à cocher
                        active en un seul clic ; option « lignes surlignées » supprimée.
   1.0.3 - 2026-12-02 - Mode simulation (WhatIf) activé par défaut.
   1.0.2 - 2026-12-02 - Ajout de l'en-tête (auteur, co-auteur, versions) ; version
                        reportée dans le nom du fichier.
   1.0.1 - 2026-12-02 - bug01 : encodage UTF-8 avec BOM (accents).
                        bug02 : dépliage de l'arborescence des UO à tous les niveaux.
   1.0.0 - 2026-12-02 - Version initiale (GUI WPF, recherche, activation/désactivation
                        de la protection, simulation WhatIf, journal CSV, export CSV).
=====================================================================================
#>
<#
.SYNOPSIS
    Interface graphique pour activer / désactiver la "Protection contre la suppression accidentelle"
    des objets Active Directory sélectionnés.

.DESCRIPTION
    - Recherche d'objets (UO, utilisateurs, ordinateurs, groupes, gMSA, conteneurs, tous) sous une base de recherche.
    - Affichage de l'état courant (ProtectedFromAccidentalDeletion).
    - Sélection multiple, puis Activer / Désactiver la protection.
    - Mode simulation (WhatIf), journalisation CSV, export de la liste.

    Prérequis : Windows PowerShell 5.1, module ActiveDirectory (RSAT), droits sur les objets
    (Domain Admins ou délégation sur la modification de ntSecurityDescriptor).
    La protection correspond à un ACE Deny "Everyone" (Delete / DeleteTree) ajouté ou retiré
    via Set-ADObject -ProtectedFromAccidentalDeletion.

.NOTES
    Version : 1.0.4 - Auteur : Jean-Michel EZES - Co-auteur : Agent GCAM

.PARAMETER Server
    Contrôleur de domaine (optionnel). Par défaut : DC découvert automatiquement.

.PARAMETER LogPath
    Dossier des journaux. Défaut : %ProgramData%\ADProtectionTool (repli sur %TEMP%).

.EXAMPLE
    .\Set-AccidentalDeletionProtection_v1.0.4.ps1
    .\Set-AccidentalDeletionProtection_v1.0.4.ps1 -Server dc01.contoso.local
#>
[CmdletBinding()]
param(
    [string]$Server,
    [string]$LogPath = (Join-Path $env:ProgramData 'ADProtectionTool')
)

$ErrorActionPreference = 'Stop'

if ($PSVersionTable.PSEdition -eq 'Core') {
    Write-Warning "WPF nécessite Windows PowerShell 5.1 ou PowerShell 7 sous Windows."
}
if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
    Write-Error "Module ActiveDirectory introuvable. Installez RSAT : Add-WindowsCapability -Online -Name Rsat.ActiveDirectory.DS-LDS.Tools~~~~0.0.1.0"
    return
}
Import-Module ActiveDirectory
Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms

# ---------- Journalisation ----------
try { $null = New-Item -ItemType Directory -Path $LogPath -Force } catch { $LogPath = $env:TEMP }
$script:LogFile = Join-Path $LogPath ("ProtectionChanges_{0:yyyyMMdd}.csv" -f (Get-Date))

function Write-ChangeLog {
    param($Dn, $Action, $Result, $Message)
    [pscustomobject]@{
        Date    = (Get-Date).ToString('s')
        Admin   = "$env:USERDOMAIN\$env:USERNAME"
        Action  = $Action
        DN      = $Dn
        Result  = $Result
        Message = $Message
    } | Export-Csv -Path $script:LogFile -Append -NoTypeInformation -Encoding UTF8 -Delimiter ';'
}

# ---------- Paramètres AD communs ----------
$script:AdParams = @{}
if ($Server) { $script:AdParams.Server = $Server }

try {
    $script:Domain = Get-ADDomain @script:AdParams
} catch {
    [System.Windows.MessageBox]::Show("Impossible de contacter le domaine :`n$($_.Exception.Message)", 'Erreur', 'OK', 'Error') | Out-Null
    return
}

# ---------- Interface ----------
[xml]$xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Protection contre la suppression accidentelle - Active Directory - v1.0.4"
        Height="720" Width="1100" WindowStartupLocation="CenterScreen">
  <Grid Margin="10">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <GroupBox Header="Recherche" Grid.Row="0" Padding="6">
      <Grid>
        <Grid.ColumnDefinitions>
          <ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/>
        </Grid.ColumnDefinitions>
        <Grid.RowDefinitions>
          <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
        </Grid.RowDefinitions>

        <TextBlock Text="Base de recherche :" Grid.Row="0" VerticalAlignment="Center" Margin="0,0,8,4"/>
        <TextBox x:Name="txtBase" Grid.Row="0" Grid.Column="1" Margin="0,0,6,4"/>
        <Button x:Name="btnBrowse" Grid.Row="0" Grid.Column="2" Content="Parcourir..." Width="100" Margin="0,0,0,4"/>

        <TextBlock Text="Type d'objet :" Grid.Row="1" VerticalAlignment="Center" Margin="0,0,8,4"/>
        <StackPanel Grid.Row="1" Grid.Column="1" Orientation="Horizontal" Margin="0,0,0,4">
          <ComboBox x:Name="cmbType" Width="220"/>
          <TextBlock Text="Nom contient :" VerticalAlignment="Center" Margin="16,0,6,0"/>
          <TextBox x:Name="txtName" Width="200"/>
          <ComboBox x:Name="cmbScope" Width="150" Margin="16,0,0,0"/>
          <ComboBox x:Name="cmbState" Width="170" Margin="10,0,0,0"/>
        </StackPanel>
        <Button x:Name="btnSearch" Grid.Row="1" Grid.Column="2" Content="Rechercher" Width="100" IsDefault="True" Margin="0,0,0,4"/>

        <TextBlock Text="Filtre LDAP (optionnel) :" Grid.Row="2" VerticalAlignment="Center" Margin="0,0,8,0"/>
        <TextBox x:Name="txtLdap" Grid.Row="2" Grid.Column="1" Margin="0,0,6,0" ToolTip="Ex : (&amp;(objectClass=user)(department=IT)). Remplace le type et le nom."/>
      </Grid>
    </GroupBox>

    <DockPanel Grid.Row="1" Margin="0,8,0,4">
      <TextBlock Text="Filtrer la liste :" VerticalAlignment="Center" Margin="0,0,6,0"/>
      <TextBox x:Name="txtFilter" Width="250"/>
      <Button x:Name="btnAll" Content="Tout cocher" Width="90" Margin="16,0,0,0"/>
      <Button x:Name="btnNone" Content="Tout décocher" Width="100" Margin="6,0,0,0"/>
      <Button x:Name="btnExport" Content="Exporter CSV" Width="100" Margin="6,0,0,0"/>
      <TextBlock x:Name="lblCount" HorizontalAlignment="Right" VerticalAlignment="Center" DockPanel.Dock="Right"/>
    </DockPanel>

    <DataGrid x:Name="grid" Grid.Row="2" AutoGenerateColumns="False" CanUserAddRows="False"
              SelectionMode="Single" SelectionUnit="FullRow" IsReadOnly="True" GridLinesVisibility="Horizontal" AlternatingRowBackground="#F5F7FA">
      <DataGrid.Columns>
        <DataGridTemplateColumn Header="" Width="30">
          <DataGridTemplateColumn.CellTemplate>
            <DataTemplate>
              <CheckBox IsChecked="{Binding Checked, UpdateSourceTrigger=PropertyChanged}" HorizontalAlignment="Center" VerticalAlignment="Center"/>
            </DataTemplate>
          </DataGridTemplateColumn.CellTemplate>
        </DataGridTemplateColumn>
        <DataGridTemplateColumn Header="Protégé" Width="70" IsReadOnly="True">
          <DataGridTemplateColumn.CellTemplate>
            <DataTemplate>
              <TextBlock Text="{Binding Protected}" HorizontalAlignment="Stretch" TextAlignment="Center" FontWeight="SemiBold" Padding="4,2">
                <TextBlock.Style>
                  <Style TargetType="TextBlock">
                    <Setter Property="Background" Value="#FFE0B2"/>
                    <Style.Triggers>
                      <DataTrigger Binding="{Binding Protected}" Value="Oui"><Setter Property="Background" Value="#C8E6C9"/><Setter Property="Foreground" Value="#1B5E20"/></DataTrigger>
                      <DataTrigger Binding="{Binding Protected}" Value="Non"><Setter Property="Background" Value="#FFCDD2"/><Setter Property="Foreground" Value="#B71C1C"/></DataTrigger>
                    </Style.Triggers>
                  </Style>
                </TextBlock.Style>
              </TextBlock>
            </DataTemplate>
          </DataGridTemplateColumn.CellTemplate>
        </DataGridTemplateColumn>
        <DataGridTextColumn Header="Nom" Binding="{Binding Name}" Width="200" IsReadOnly="True"/>
        <DataGridTextColumn Header="Type" Binding="{Binding Type}" Width="130" IsReadOnly="True"/>
        <DataGridTextColumn Header="DistinguishedName" Binding="{Binding DN}" Width="*" IsReadOnly="True"/>
      </DataGrid.Columns>
    </DataGrid>

    <StackPanel Grid.Row="3" Orientation="Horizontal" Margin="0,8,0,4">
      <Button x:Name="btnEnable" Content="Activer la protection" Width="170" Height="30" Background="#C8E6C9"/>
      <Button x:Name="btnDisable" Content="Désactiver la protection" Width="170" Height="30" Margin="8,0,0,0" Background="#FFCDD2"/>
      <Button x:Name="btnRefresh" Content="Relire l'état" Width="110" Height="30" Margin="8,0,0,0"/>
      <CheckBox x:Name="chkWhatIf" Content="Mode simulation (WhatIf)" IsChecked="True" VerticalAlignment="Center" Margin="20,0,0,0"/>
    </StackPanel>

    <StatusBar Grid.Row="4"><TextBlock x:Name="lblStatus" Text="Prêt."/></StatusBar>
  </Grid>
</Window>
'@

$reader = New-Object System.Xml.XmlNodeReader $xaml
$win = [Windows.Markup.XamlReader]::Load($reader)
$ui = @{}
foreach ($n in 'txtBase','btnBrowse','cmbType','txtName','cmbScope','cmbState','btnSearch','txtLdap','txtFilter',
              'btnAll','btnNone','btnExport','lblCount','grid','btnEnable','btnDisable','btnRefresh',
              'chkWhatIf','lblStatus') {
    $ui[$n] = $win.FindName($n)
}

# ---------- Données ----------
Add-Type -TypeDefinition @'
using System.ComponentModel;
public class AdItem : INotifyPropertyChanged {
    public event PropertyChangedEventHandler PropertyChanged;
    private bool _checked; private string _protected;
    public bool Checked { get { return _checked; } set { _checked = value; Notify("Checked"); } }
    public string Protected { get { return _protected; } set { _protected = value; Notify("Protected"); } }
    public string Name { get; set; }
    public string Type { get; set; }
    public string DN { get; set; }
    void Notify(string p) { if (PropertyChanged != null) PropertyChanged(this, new PropertyChangedEventArgs(p)); }
}
'@ -ErrorAction SilentlyContinue

$script:Items = New-Object System.Collections.ObjectModel.ObservableCollection[AdItem]
$view = [System.Windows.Data.CollectionViewSource]::GetDefaultView($script:Items)
$ui.grid.ItemsSource = $view

$types = [ordered]@{
    'Unités d''organisation' = '(objectClass=organizationalUnit)'
    'Utilisateurs'           = '(&(objectCategory=person)(objectClass=user))'
    'Ordinateurs'            = '(objectClass=computer)'
    'Groupes'                = '(objectClass=group)'
    'Comptes gMSA'           = '(objectClass=msDS-GroupManagedServiceAccount)'
    'Conteneurs'             = '(objectClass=container)'
    'Tous les objets'        = '(objectClass=*)'
}
$types.Keys | ForEach-Object { [void]$ui.cmbType.Items.Add($_) }
$ui.cmbType.SelectedIndex = 0
'Sous-arborescence','Un niveau' | ForEach-Object { [void]$ui.cmbScope.Items.Add($_) }
$ui.cmbScope.SelectedIndex = 0
'Tous les états','Non protégés seulement','Protégés seulement' | ForEach-Object { [void]$ui.cmbState.Items.Add($_) }
$ui.cmbState.SelectedIndex = 0
$ui.txtBase.Text = $script:Domain.DistinguishedName

function Set-Status($t) { $ui.lblStatus.Text = $t; [System.Windows.Forms.Application]::DoEvents() }
function Update-Count {
    $checked = @($script:Items | Where-Object Checked).Count
    $ui.lblCount.Text = "$($script:Items.Count) objet(s) - $checked coché(s)"
}
function Escape-Ldap([string]$s) {
    $s.Replace('\','\5c').Replace('*','\2a').Replace('(','\28').Replace(')','\29')
}

# Objets à traiter
function Get-Targets {
    $t = @($script:Items | Where-Object Checked)
    return @($t)
}

# ---------- Actions ----------
function Invoke-Search {
    $win.Cursor = [System.Windows.Input.Cursors]::Wait
    try {
        $script:Items.Clear()
        $base = $ui.txtBase.Text.Trim()
        if (-not $base) { throw "Base de recherche vide." }

        if ($ui.txtLdap.Text.Trim()) {
            $filter = $ui.txtLdap.Text.Trim()
        } else {
            $filter = $types[$ui.cmbType.SelectedItem]
            if ($ui.txtName.Text.Trim()) {
                $filter = "(&$filter(name=*$(Escape-Ldap $ui.txtName.Text.Trim())*))"
            }
        }
        $scope = if ($ui.cmbScope.SelectedIndex -eq 1) { 'OneLevel' } else { 'Subtree' }
        Set-Status "Recherche en cours..."
        $res = Get-ADObject @script:AdParams -SearchBase $base -SearchScope $scope -LDAPFilter $filter `
                -Properties ProtectedFromAccidentalDeletion, objectClass -ResultPageSize 500
        foreach ($o in $res) {
            if ($o.DistinguishedName -eq $base) { continue }
            $prot = [bool]$o.ProtectedFromAccidentalDeletion
            if ($ui.cmbState.SelectedIndex -eq 1 -and $prot)     { continue }
            if ($ui.cmbState.SelectedIndex -eq 2 -and -not $prot) { continue }
            $it = New-Object AdItem
            $it.Name = $o.Name; $it.Type = $o.ObjectClass; $it.DN = $o.DistinguishedName
            $it.Protected = if ($prot) { 'Oui' } else { 'Non' }
            $it.add_PropertyChanged({ Update-Count })
            $script:Items.Add($it)
        }
        Update-Count
        Set-Status "$($script:Items.Count) objet(s) trouvé(s)."
    } catch {
        Set-Status "Erreur : $($_.Exception.Message)"
        [System.Windows.MessageBox]::Show($_.Exception.Message, 'Erreur de recherche', 'OK', 'Error') | Out-Null
    } finally { $win.Cursor = $null }
}

function Invoke-Change([bool]$Enable) {
    $targets = Get-Targets
    if ($targets.Count -eq 0) {
        [System.Windows.MessageBox]::Show("Aucun objet sélectionné (cochez des lignes).", 'Information', 'OK', 'Information') | Out-Null
        return
    }
    $verb  = if ($Enable) { 'ACTIVER' } else { 'DÉSACTIVER' }
    $whatIf = [bool]$ui.chkWhatIf.IsChecked
    $msg = "Vous allez $verb la protection contre la suppression accidentelle sur $($targets.Count) objet(s)."
    if ($whatIf) { $msg += "`n`n(Mode simulation : aucune modification ne sera faite.)" }
    if (-not $Enable) { $msg += "`n`nAttention : les objets deviendront supprimables sans autre garde-fou." }
    if ([System.Windows.MessageBox]::Show("$msg`n`nContinuer ?", 'Confirmation', 'YesNo', 'Warning') -ne 'Yes') { return }

    $win.Cursor = [System.Windows.Input.Cursors]::Wait
    $ok = 0; $ko = 0; $i = 0
    $action = if ($Enable) { 'Enable' } else { 'Disable' }
    foreach ($it in $targets) {
        $i++
        Set-Status "($i/$($targets.Count)) $($it.DN)"
        try {
            if ($whatIf) {
                Write-ChangeLog $it.DN "$action (WhatIf)" 'Simulé' ''
            } else {
                Set-ADObject @script:AdParams -Identity $it.DN -ProtectedFromAccidentalDeletion $Enable
                $actual = (Get-ADObject @script:AdParams -Identity $it.DN -Properties ProtectedFromAccidentalDeletion).ProtectedFromAccidentalDeletion
                $it.Protected = if ($actual) { 'Oui' } else { 'Non' }
                if ([bool]$actual -ne $Enable) { throw "L'état relu ne correspond pas à l'état demandé." }
                Write-ChangeLog $it.DN $action 'Succès' ''
            }
            $ok++
        } catch {
            $ko++
            Write-ChangeLog $it.DN $action 'Échec' $_.Exception.Message
            $it.Protected = "Erreur"
        }
    }
    $win.Cursor = $null
    Update-Count
    Set-Status "Terminé : $ok succès, $ko échec(s). Journal : $script:LogFile"
    [System.Windows.MessageBox]::Show("Terminé.`nSuccès : $ok`nÉchecs : $ko`n`nJournal : $script:LogFile", 'Résultat', 'OK',
        $(if ($ko) { 'Warning' } else { 'Information' })) | Out-Null
}

function Invoke-Refresh {
    $win.Cursor = [System.Windows.Input.Cursors]::Wait
    try {
        $i = 0
        foreach ($it in $script:Items) {
            $i++; Set-Status "Relecture $i/$($script:Items.Count)"
            try {
                $p = (Get-ADObject @script:AdParams -Identity $it.DN -Properties ProtectedFromAccidentalDeletion).ProtectedFromAccidentalDeletion
                $it.Protected = if ($p) { 'Oui' } else { 'Non' }
            } catch { $it.Protected = 'Erreur' }
        }
        Set-Status "États relus."
    } finally { $win.Cursor = $null }
}

# ---------- Événements ----------
$ui.btnSearch.Add_Click({ Invoke-Search })
$ui.btnEnable.Add_Click({ Invoke-Change $true })
$ui.btnDisable.Add_Click({ Invoke-Change $false })
$ui.btnRefresh.Add_Click({ Invoke-Refresh })
$ui.btnAll.Add_Click({ foreach ($i in $view) { $i.Checked = $true } })     # uniquement les lignes visibles (filtre)
$ui.btnNone.Add_Click({ foreach ($i in $script:Items) { $i.Checked = $false } })

$ui.txtFilter.Add_TextChanged({
    $f = $ui.txtFilter.Text.Trim()
    if ($f) {
        $view.Filter = [Predicate[object]]{ param($o) $o.Name -like "*$f*" -or $o.DN -like "*$f*" }
    } else { $view.Filter = $null }
})

$ui.btnExport.Add_Click({
    $dlg = New-Object System.Windows.Forms.SaveFileDialog
    $dlg.Filter = 'CSV (*.csv)|*.csv'; $dlg.FileName = "ADProtection_{0:yyyyMMdd_HHmm}.csv" -f (Get-Date)
    if ($dlg.ShowDialog() -eq 'OK') {
        $script:Items | Select-Object Protected, Name, Type, DN |
            Export-Csv $dlg.FileName -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        Set-Status "Exporté : $($dlg.FileName)"
    }
})

# Sélecteur de base de recherche : liste simple des UO / conteneurs du domaine
function Add-TreeChildren {
    param($ParentItem)
    $ParentItem.Items.Clear()
    $children = @(Get-ADObject @script:AdParams -SearchBase $ParentItem.Tag -SearchScope OneLevel `
        -LDAPFilter '(|(objectClass=organizationalUnit)(objectClass=container)(objectClass=builtinDomain))' | Sort-Object Name)
    foreach ($c in $children) {
        $n = New-Object System.Windows.Controls.TreeViewItem
        $n.Header = $c.Name; $n.Tag = $c.DistinguishedName
        $n.Items.Add('...') | Out-Null
        $ParentItem.Items.Add($n) | Out-Null
    }
}

$ui.btnBrowse.Add_Click({
    $dw = New-Object System.Windows.Window
    $dw.Title = 'Choisir la base de recherche'; $dw.Width = 600; $dw.Height = 500
    $dw.Owner = $win; $dw.WindowStartupLocation = 'CenterOwner'
    $g = New-Object System.Windows.Controls.Grid
    $r1 = New-Object System.Windows.Controls.RowDefinition; $r2 = New-Object System.Windows.Controls.RowDefinition
    $r2.Height = [System.Windows.GridLength]::Auto; $g.RowDefinitions.Add($r1); $g.RowDefinitions.Add($r2)
    $tv = New-Object System.Windows.Controls.TreeView
    $btn = New-Object System.Windows.Controls.Button
    $btn.Content = 'Sélectionner'; $btn.Margin = 6; $btn.Height = 28
    [System.Windows.Controls.Grid]::SetRow($btn, 1)
    $g.Children.Add($tv) | Out-Null; $g.Children.Add($btn) | Out-Null; $dw.Content = $g

    $root = New-Object System.Windows.Controls.TreeViewItem
    $root.Header = $script:Domain.DNSRoot; $root.Tag = $script:Domain.DistinguishedName
    $tv.Items.Add($root) | Out-Null
    Add-TreeChildren $root
    $root.IsExpanded = $true
    # Un seul gestionnaire sur le TreeView : l'evenement Expanded remonte depuis chaque noeud, a tout niveau
    $tv.AddHandler([System.Windows.Controls.TreeViewItem]::ExpandedEvent,
        [System.Windows.RoutedEventHandler]{
            param($s, $e)
            $item = $e.OriginalSource
            if ($item -is [System.Windows.Controls.TreeViewItem] -and $item.Items.Count -eq 1 -and $item.Items[0] -is [string]) {
                Add-TreeChildren $item
            }
        })
    $btn.Add_Click({
        if ($tv.SelectedItem -and $tv.SelectedItem.Tag) { $ui.txtBase.Text = $tv.SelectedItem.Tag; $dw.Close() }
    }.GetNewClosure())
    $dw.ShowDialog() | Out-Null
})

Set-Status "Connecté à $($script:Domain.DNSRoot) - Journal : $script:LogFile"
Update-Count
$win.ShowDialog() | Out-Null
