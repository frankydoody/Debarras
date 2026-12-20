# =====================================================================
#  Debarras : le grand ménage de Windows
#  https://github.com/frankydoody/debarras   (licence MIT)
#
#  1) Analyse TOUS les disques et le système (lecture seule).
#  2) Ouvre une page où tu choisis l'action pour chaque élément.
#  3) La page génère Debarras-Appliquer.ps1, qui applique tes choix
#     après confirmation, avec sauvegarde et script de restauration.
#
#  Lancement : double-clic sur Debarras.cmd
#      ou     : powershell -ExecutionPolicy Bypass -File .\Debarras.ps1
# =====================================================================
param(
    [long]$BigFileMB = 500,      # seuil « gros fichier »
    [long]$DupMinMB  = 50,       # taille minimale pour chercher les doublons
    [switch]$NoDuplicates,       # désactive la recherche de doublons
    [switch]$SystemDriveOnly     # n'analyse que le disque Windows
)

$DebarrasVersion = '1.0.0'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    $a = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -BigFileMB $BigFileMB -DupMinMB $DupMinMB"
    if ($NoDuplicates) { $a += ' -NoDuplicates' }
    if ($SystemDriveOnly) { $a += ' -SystemDriveOnly' }
    Start-Process powershell.exe -Verb RunAs -ArgumentList $a
    exit
}
$ErrorActionPreference = 'SilentlyContinue'
Remove-TypeData System.Array -ErrorAction SilentlyContinue
try { $Host.UI.RawUI.WindowTitle = "Debarras $DebarrasVersion : analyse" } catch {}

Write-Host ''
Write-Host "  Debarras $DebarrasVersion : le grand ménage de Windows" -ForegroundColor Cyan
Write-Host '  Analyse en lecture seule : rien n''est modifié pendant cette étape.' -ForegroundColor DarkGray
Write-Host ''

# --- Moteur de parcours rapide (C#) ------------------------------------------
Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;
using System.Collections.Generic;
using System.Security.Cryptography;

public static class DbxScan {
    public class FileHit {
        public string Path; public long Size; public DateTime Modified;
    }
    public static long BigMin = 500L * 1024 * 1024;
    public static long DupMin = 50L * 1024 * 1024;
    public static List<FileHit> Big = new List<FileHit>();
    public static List<FileHit> Mid = new List<FileHit>();
    public static long Files = 0;

    public static long Measure(string path, bool collect) {
        long total = 0;
        try {
            FileAttributes a = File.GetAttributes(path);
            if ((a & FileAttributes.Directory) == 0) {
                FileInfo fi = new FileInfo(path);
                if (collect && fi.Length >= DupMin) {
                    FileHit h0 = new FileHit(); h0.Path = fi.FullName; h0.Size = fi.Length; h0.Modified = fi.LastWriteTime;
                    Mid.Add(h0);
                    if (fi.Length >= BigMin) Big.Add(h0);
                }
                return fi.Length;
            }
        } catch { return 0; }
        Stack<string> stack = new Stack<string>();
        stack.Push(path);
        while (stack.Count > 0) {
            string d = stack.Pop();
            FileSystemInfo[] entries;
            try { entries = new DirectoryInfo(d).GetFileSystemInfos(); } catch { continue; }
            foreach (FileSystemInfo e in entries) {
                try {
                    FileAttributes at = e.Attributes;
                    if ((at & FileAttributes.ReparsePoint) != 0) continue;
                    if ((at & FileAttributes.Directory) != 0) { stack.Push(e.FullName); continue; }
                    long len = ((FileInfo)e).Length;
                    total += len; Files++;
                    if (collect && len >= DupMin) {
                        FileHit h = new FileHit(); h.Path = e.FullName; h.Size = len; h.Modified = e.LastWriteTime;
                        Mid.Add(h);
                        if (len >= BigMin) Big.Add(h);
                    }
                } catch { }
            }
        }
        return total;
    }

    // Signature rapide : taille + 64 Ko au début + 64 Ko à la fin
    public static string QuickSig(string path) {
        try {
            using (FileStream s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
                byte[] buf = new byte[131072];
                int n1 = s.Read(buf, 0, 65536);
                if (s.Length > 131072) s.Seek(-65536, SeekOrigin.End);
                int n2 = s.Read(buf, n1, 65536);
                using (SHA1 h = SHA1.Create()) {
                    return s.Length.ToString() + ":" + BitConverter.ToString(h.ComputeHash(buf, 0, n1 + n2)).Replace("-", "");
                }
            }
        } catch { return null; }
    }

    public static string FullHash(string path) {
        try {
            using (FileStream s = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20))
            using (SHA256 h = SHA256.Create()) {
                return BitConverter.ToString(h.ComputeHash(s)).Replace("-", "");
            }
        } catch { return null; }
    }
}
'@
[DbxScan]::BigMin = $BigFileMB * 1MB
[DbxScan]::DupMin = [math]::Min($DupMinMB, $BigFileMB) * 1MB

# --- Environnement du PC -----------------------------------------------------
$Sys     = $env:SystemDrive
$SysL    = $Sys.Substring(0, 1).ToUpper()
$WinDir  = $env:windir
$ProfDir = [Environment]::ExpandEnvironmentVariables((Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList').ProfilesDirectory)
if (-not $ProfDir) { $ProfDir = "$Sys\Users" }
$PF = @($env:ProgramW6432, ${env:ProgramFiles(x86)}, $env:ProgramFiles) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique

$userName = (Get-CimInstance Win32_ComputerSystem).UserName
if (-not $userName) { $userName = [Security.Principal.WindowsIdentity]::GetCurrent().Name }
try   { $Sid = ([Security.Principal.NTAccount]$userName).Translate([Security.Principal.SecurityIdentifier]).Value }
catch { $Sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value }
$Prof = (Get-ItemProperty "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$Sid").ProfileImagePath
if (-not $Prof) { $Prof = $env:USERPROFILE }
$ProfLeaf = Split-Path $Prof -Leaf
$HKU = "Registry::HKEY_USERS\$Sid"
$HiveOk = Test-Path "$HKU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"

$Work = Join-Path $PSScriptRoot 'Debarras-rapport'
try { New-Item -ItemType Directory -Force -Path $Work -ErrorAction Stop | Out-Null; [IO.File]::WriteAllText((Join-Path $Work '.w'), 'x'); Remove-Item (Join-Path $Work '.w') -Force }
catch { $Work = Join-Path $env:ProgramData 'Debarras\rapport'; New-Item -ItemType Directory -Force -Path $Work | Out-Null }

$allDisks = @(Get-CimInstance Win32_LogicalDisk | Where-Object { $_.DriveType -in 2, 3 -and $_.Size })
$scanDisks = @($allDisks | Where-Object { $_.DeviceID -ne $Sys })
if ($SystemDriveOnly) { $scanDisks = @() }

# --- Outils ------------------------------------------------------------------
$items = New-Object System.Collections.Generic.List[object]
$script:nid = 0
$script:step = 0
$TotalSteps = 13
function Step([string]$m) {
    $script:step++
    Write-Progress -Activity 'Debarras : analyse' -Status $m -PercentComplete ([math]::Min(100, $script:step * 100 / $TotalSteps))
    Write-Host ("  [{0,2}/{1}] {2}" -f $script:step, $TotalSteps, $m) -ForegroundColor Cyan
}
function Sub([string]$m) { Write-Progress -Activity 'Debarras : analyse' -Status $m -PercentComplete ([math]::Min(100, $script:step * 100 / $TotalSteps)) }

function RelOf([string]$p) { return 'Depuis_' + $p.Substring(0, 1).ToUpper() + $p.Substring(2) }
function Short([string]$s, [int]$n = 160) { if (-not $s) { return '' }; $s = ($s -replace '\s+', ' ').Trim(); if ($s.Length -gt $n) { return $s.Substring(0, $n) + '…' }; return $s }

function Add-Item {
    param([string]$Cat, [string]$Kind, [string]$Label, $Paths, [long]$Size = 0, [string[]]$Allowed, [string]$Def = 'skip',
          [bool]$Rec = $false, [string]$Note = '', [string]$Rel = '', [string]$Reg = '', [string]$Name = '', [string]$Hive = '',
          [string]$Info = '', [string]$Extra = '', [string]$Extra2 = '')
    $script:nid++
    $pp = @(); if ($Paths) { $pp = @($Paths | Where-Object { $_ }) }
    $items.Add([pscustomobject]@{
        id = $script:nid; cat = $Cat; kind = $Kind; label = $Label; paths = $pp; size = $Size; allowed = @($Allowed); def = $Def
        rec = $Rec; note = $Note; rel = $Rel; reg = $Reg; name = $Name; hive = $Hive; info = $Info; extra = $Extra; extra2 = $Extra2 })
}

function Glob([string[]]$Patterns) {
    foreach ($p in $Patterns) { Get-Item -Path $p -Force -ErrorAction SilentlyContinue | ForEach-Object { $_.FullName } }
}

function Add-Clean([string]$Cat, [string]$Label, [string[]]$Paths, [string]$Kind, [bool]$Rec, [string]$Note = '', [long]$MinSize = 1MB) {
    $ex = @($Paths | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
    if ($ex.Count -eq 0) { return }
    $s = [long]0
    foreach ($p in $ex) { $s += [DbxScan]::Measure($p, $false) }
    if ($s -lt $MinSize) { return }
    $def = 'skip'; if ($Rec) { $def = 'delete' }
    Add-Item -Cat $Cat -Kind $Kind -Label $Label -Paths $ex -Size $s -Allowed @('delete') -Def $def -Rec $Rec -Note $Note
}

$U = "$ProfDir\*\AppData"
$listed = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)

# =============================================================================
Step 'Fichiers temporaires et restes de Windows'
Add-Clean 'clean' 'Fichiers temporaires des utilisateurs' (Glob "$U\Local\Temp") 'clear' $true
Add-Clean 'clean' 'Fichiers temporaires de Windows' @("$WinDir\Temp") 'clear' $true
Add-Clean 'clean' 'Ancien cache Windows Update mis de côté' @("$WinDir\SoftwareDistribution.old") 'deldir' $true
Add-Clean 'clean' 'Mises à jour Windows téléchargées' @("$WinDir\SoftwareDistribution\Download") 'clear' $true
Add-Clean 'clean' 'Cache Optimisation de la distribution' @("$WinDir\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache") 'clear' $true
Add-Clean 'clean' 'Ancienne installation de Windows (Windows.old)' @("$Sys\Windows.old") 'deldir' $true 'Empêche de revenir à la version précédente de Windows.'
Add-Clean 'clean' 'Fichiers d''installation de mises à niveau Windows' @("$Sys\`$WINDOWS.~BT", "$Sys\`$Windows.~WS", "$Sys\`$GetCurrent", "$Sys\`$SysReset", "$Sys\ESD") 'deldir' $true
Add-Clean 'clean' 'Rapports d''erreurs Windows' (@("$env:ProgramData\Microsoft\Windows\WER\ReportArchive", "$env:ProgramData\Microsoft\Windows\WER\ReportQueue", "$env:ProgramData\Microsoft\Windows\WER\Temp") + (Glob "$U\Local\Microsoft\Windows\WER")) 'clear' $true
Add-Clean 'clean' 'Vidages mémoire et rapports de plantage' (@("$WinDir\Minidump", "$WinDir\LiveKernelReports") + (Glob "$U\Local\CrashDumps")) 'clear' $true
Add-Clean 'clean' 'Vidage mémoire complet (MEMORY.DMP)' @("$WinDir\MEMORY.DMP") 'delfile' $true
Add-Clean 'clean' 'Journaux de Windows (CBS, DISM, installation)' (@("$WinDir\Logs\CBS", "$WinDir\Logs\DISM", "$WinDir\Logs\MoSetup", "$WinDir\Panther", "$WinDir\inf\setupapi.dev.log") ) 'clear' $false 'Utiles seulement pour diagnostiquer une installation ratée.'
Add-Clean 'clean' 'Restes d''installation de pilotes (NVIDIA / AMD / Intel)' @("$env:ProgramData\NVIDIA Corporation\Downloader", "$env:ProgramData\NVIDIA Corporation\Installer2", "$Sys\AMD", "$Sys\NVIDIA", "$Sys\Intel\Logs") 'clear' $true
Add-Clean 'clean' 'Cache Internet Windows' (Glob "$U\Local\Microsoft\Windows\INetCache") 'clear' $true
Add-Clean 'clean' 'Fichiers de vérification de disque (FOUND.000)' (Glob "$Sys\FOUND.*") 'deldir' $true

# =============================================================================
Step 'Caches des navigateurs, outils et jeux'
$cacheSub = @('Cache', 'Code Cache', 'GPUCache', 'Service Worker\CacheStorage', 'Service Worker\ScriptCache')
$browsers = @(
    @{ n = 'Google Chrome';  p = "$U\Local\Google\Chrome\User Data\*" },
    @{ n = 'Microsoft Edge'; p = "$U\Local\Microsoft\Edge\User Data\*" },
    @{ n = 'Brave';          p = "$U\Local\BraveSoftware\Brave-Browser\User Data\*" },
    @{ n = 'Vivaldi';        p = "$U\Local\Vivaldi\User Data\*" },
    @{ n = 'Opera';          p = "$U\Roaming\Opera Software\*" },
    @{ n = 'Opera (cache)';  p = "$U\Local\Opera Software\*" }
)
foreach ($b in $browsers) { Add-Clean 'cache' "Cache $($b.n)" (Glob ($cacheSub | ForEach-Object { "$($b.p)\$_" })) 'clear' $true }
Add-Clean 'cache' 'Cache Firefox' (Glob "$U\Local\Mozilla\Firefox\Profiles\*\cache2") 'clear' $true
foreach ($app in @(@('discord', 'Discord'), @('Code', 'Visual Studio Code'), @('Slack', 'Slack'), @('Microsoft\Teams', 'Teams (classique)'),
                   @('Spotify', 'Spotify'), @('obsidian', 'Obsidian'), @('Notion', 'Notion'), @('WhatsApp', 'WhatsApp'))) {
    Add-Clean 'cache' "Cache $($app[1])" (Glob @("$U\Roaming\$($app[0])\Cache", "$U\Roaming\$($app[0])\Code Cache", "$U\Roaming\$($app[0])\GPUCache",
        "$U\Roaming\$($app[0])\CachedData", "$U\Roaming\$($app[0])\Service Worker\CacheStorage", "$U\Local\$($app[0])\Storage", "$U\Local\$($app[0])\Data")) 'clear' $true
}
Add-Clean 'cache' 'Cache npm'                 (Glob "$U\Local\npm-cache") 'clear' $true
Add-Clean 'cache' 'Cache Yarn'                (Glob @("$U\Local\Yarn\Cache", "$U\Local\Yarn\Berry\cache")) 'clear' $true
Add-Clean 'cache' 'Cache pnpm'                (Glob "$U\Local\pnpm-cache") 'clear' $true
Add-Clean 'cache' 'Cache pip (Python)'        (Glob "$U\Local\pip\Cache") 'clear' $true
Add-Clean 'cache' 'Cache NuGet (HTTP)'        (Glob @("$U\Local\NuGet\v3-cache", "$U\Local\NuGet\plugins-cache", "$U\Local\NuGet\Cache")) 'clear' $true
Add-Clean 'cache' 'Paquets NuGet globaux'     (Glob "$ProfDir\*\.nuget\packages") 'clear' $false 'Re-téléchargés au prochain build ; premier build plus lent.' 100MB
Add-Clean 'cache' 'Caches Gradle'             (Glob "$ProfDir\*\.gradle\caches") 'clear' $false 'Re-téléchargés au prochain build Android/Gradle.' 100MB
Add-Clean 'cache' 'Cache Cargo (Rust)'        (Glob @("$ProfDir\*\.cargo\registry\cache")) 'clear' $false 'Re-téléchargé au prochain build.' 100MB
Add-Clean 'cache' 'Cache Go'                  (Glob @("$U\Local\go-build")) 'clear' $true
Add-Clean 'cache' 'Cache Visual Studio'       (Glob @("$U\Local\Microsoft\VisualStudio\*\ComponentModelCache", "$U\Local\Microsoft\VSCommon\*\SQM", "$env:ProgramData\Microsoft\VisualStudio\Packages\_Instances\*\_Cache")) 'clear' $true
Add-Clean 'cache' 'Cache Unity'               (Glob @("$U\Local\Unity\cache", "$U\LocalLow\Unity\Caches")) 'clear' $true
Add-Clean 'cache' 'Fichiers temporaires Arduino / PlatformIO' (Glob @("$U\Local\Arduino15\staging", "$ProfDir\*\.platformio\.cache")) 'clear' $true
Add-Clean 'cache' 'Caches de shaders (DirectX / NVIDIA / AMD / Intel)' (Glob @("$U\Local\D3DSCache", "$U\Local\NVIDIA\DXCache", "$U\Local\NVIDIA\GLCache",
    "$U\Local\AMD\DxCache", "$U\Local\AMD\DxcCache", "$U\Local\AMD\GLCache", "$U\LocalLow\Intel\ShaderCache", "$env:ProgramData\NVIDIA Corporation\NV_Cache")) 'clear' $true 'Se reconstruit ; le premier lancement des jeux peut être un peu plus lent.'
Add-Clean 'cache' 'Cache des miniatures (fichiers inutilisés)' (Glob "$U\Local\Microsoft\Windows\Explorer\thumbcache_*.db") 'clear' $false 'Pour tout vider proprement, utilise plutôt l''option système « Reconstruire le cache des miniatures ».'
foreach ($pf in $PF) {
    Add-Clean 'cache' 'Cache web de Steam' (Glob "$pf\Steam\appcache\httpcache") 'clear' $true
    Add-Clean 'cache' 'Steam : caches de shaders et téléchargements inachevés' (Glob @("$pf\Steam\steamapps\downloading", "$pf\Steam\steamapps\shadercache")) 'clear' $false
    Add-Clean 'cache' 'Epic Games : cache du lanceur' (Glob "$pf\Epic Games\Launcher\Portal\Saved\webcache*") 'clear' $true
}
Add-Clean 'cache' 'Cache Battle.net / EA' (Glob @("$env:ProgramData\Battle.net\Agent\data\cache", "$env:ProgramData\Blizzard Entertainment\Battle.net\Cache", "$U\Local\Electronic Arts\EA Desktop\cache")) 'clear' $true

# =============================================================================
Step 'Corbeilles de tous les disques'
foreach ($d in $allDisks) {
    $rp = "$($d.DeviceID)\`$Recycle.Bin"
    $rs = [DbxScan]::Measure($rp, $false)
    if ($rs -gt 1MB) {
        Add-Item -Cat 'clean' -Kind 'recycle' -Label "Corbeille du disque $($d.DeviceID)" -Paths @($rp) -Size $rs -Allowed @('delete') -Def 'delete' -Rec $true -Extra $d.DeviceID.Substring(0, 1)
    }
}

# =============================================================================
Step "Dossiers personnels de $ProfLeaf"
$kfPaths = @()
if ($HiveOk) {
    $usf = Get-ItemProperty "$HKU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
    $kf = @(
        @{ n = 'Téléchargements'; reg = '{374DE290-123F-4565-9164-39C4925E467B}'; sub = 'Downloads' },
        @{ n = 'Bureau';          reg = 'Desktop';     sub = 'Desktop' },
        @{ n = 'Documents';       reg = 'Personal';    sub = 'Documents' },
        @{ n = 'Images';          reg = 'My Pictures'; sub = 'Pictures' },
        @{ n = 'Vidéos';          reg = 'My Video';    sub = 'Videos' },
        @{ n = 'Musique';         reg = 'My Music';    sub = 'Music' }
    )
    $downloadsPath = $null
    foreach ($k in $kf) {
        $raw = [string]$usf.($k.reg)
        if (-not $raw) { continue }
        $p = [Environment]::ExpandEnvironmentVariables(($raw -ireplace '%USERPROFILE%', $Prof.Replace('$', '$$')))
        if (-not (Test-Path -LiteralPath $p)) { continue }
        $kfPaths += $p
        if ($k.sub -eq 'Downloads') { $downloadsPath = $p }
        if ($p -match '\\OneDrive') { continue }
        Sub "Dossier $($k.n)"
        $rel = "$ProfLeaf\$($k.sub)"
        $note = ''
        if ($k.sub -eq 'Desktop')   { $note = 'Si le disque de destination est débranché, le Bureau sera vide.' }
        if ($k.sub -eq 'Documents') { $note = 'Des jeux et logiciels y gardent des réglages : ça continue de fonctionner après le déplacement.' }
        $s = [DbxScan]::Measure($p, $true)
        $allowed = @('move', 'delete')
        Add-Item -Cat 'known' -Kind 'known' -Label "$($k.n)  ($p)" -Paths @($p) -Size $s -Allowed $allowed -Rel $rel -Reg $k.reg -Note $note
        Get-ChildItem -LiteralPath $p -Force | ForEach-Object {
            if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
            if ($_.Name -eq 'desktop.ini') { return }
            if ($_.PSIsContainer) { $cs = [DbxScan]::Measure($_.FullName, $false); $kind = 'dir' } else { $cs = [long]$_.Length; $kind = 'file' }
            if ($cs -lt 100MB) { return }
            [void]$listed.Add($_.FullName)
            Add-Item -Cat 'content' -Kind $kind -Label $_.Name -Paths @($_.FullName) -Size $cs -Allowed @('move', 'delete') `
                -Rel "$rel\$($_.Name)" -Info ("Dans $($k.n) · modifié le " + $_.LastWriteTime.ToString('yyyy-MM-dd'))
        }
    }
    # Anciens installateurs et archives dans Téléchargements
    if ($downloadsPath) {
        $limit = (Get-Date).AddDays(-30)
        $inst = @(Get-ChildItem -LiteralPath $downloadsPath -File -Force | Where-Object { $_.Extension -match '^\.(exe|msi|msix|msixbundle|appx|iso|img|zip|rar|7z|cab)$' -and $_.LastWriteTime -lt $limit })
        if ($inst.Count -gt 0) {
            $is = ($inst | Measure-Object Length -Sum).Sum
            Add-Item -Cat 'installers' -Kind 'files' -Label "Anciens installateurs et archives dans Téléchargements ($($inst.Count) fichiers, plus de 30 jours)" `
                -Paths ($inst | ForEach-Object { $_.FullName }) -Size $is -Allowed @('delete', 'move') -Rel "$ProfLeaf\Downloads\Anciens installateurs" `
                -Info (($inst | Sort-Object Length -Descending | Select-Object -First 8 | ForEach-Object { $_.Name }) -join ', ')
        }
    }
} else {
    Write-Host "        (session de $userName non chargée : les dossiers personnels ne peuvent pas être relocalisés)" -ForegroundColor Yellow
}

# =============================================================================
Step 'Autres dossiers du profil'
Get-ChildItem -LiteralPath $Prof -Directory -Force | ForEach-Object {
    if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
    if ($_.Name -eq 'AppData' -or $_.Name -like 'OneDrive*') { return }
    if ($kfPaths -contains $_.FullName) { return }
    Sub "Profil : $($_.Name)"
    $s = [DbxScan]::Measure($_.FullName, $true)
    if ($s -ge 500MB) {
        Add-Item -Cat 'folder' -Kind 'dirlinkdel' -Label "Profil : $($_.Name)" -Paths @($_.FullName) -Size $s -Allowed @('move', 'delete') `
            -Rel (RelOf $_.FullName) -Note 'Ferme les programmes qui utilisent ce dossier avant de lancer.'
    }
}

Step 'Données d''applications volumineuses'
$skipApp = @('Temp', 'Microsoft', 'Packages', 'Google', 'Mozilla', 'BraveSoftware', 'Comms', 'ConnectedDevicesPlatform', 'D3DSCache',
             'NVIDIA', 'AMD', 'npm-cache', 'pip', 'NuGet', 'Yarn', 'CrashDumps', 'Vivaldi', 'Opera Software', 'go-build', 'pnpm-cache')
foreach ($r in 'Local', 'Roaming', 'LocalLow') {
    Get-ChildItem -LiteralPath (Join-Path $Prof "AppData\$r") -Directory -Force | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        if ($skipApp -contains $_.Name) { return }
        Sub "AppData\$r\$($_.Name)"
        $s = [DbxScan]::Measure($_.FullName, $false)
        if ($s -ge 1GB) {
            Add-Item -Cat 'app' -Kind 'dirlink' -Label "Données d'application : $($_.Name)" -Paths @($_.FullName) -Size $s -Allowed @('move', 'delete') `
                -Rel (RelOf $_.FullName) -Note 'Ferme cette application (et son icône près de l''horloge) avant. Supprimer efface ses réglages et données.'
        }
    }
}

# =============================================================================
Step "Racine du disque Windows ($Sys)"
$sysRootSkip = @('Windows', 'Program Files', 'Program Files (x86)', 'ProgramData', 'Users', 'Recovery', 'PerfLogs', 'System Volume Information',
                 'Config.Msi', 'Boot', 'Documents and Settings', 'OneDriveTemp', 'Intel', 'AMD', 'NVIDIA', 'Windows.old', 'ESD', 'inetpub',
                 'XboxGames', 'MSOCache', 'EFI', 'Debarras-rapport', (Split-Path $ProfDir -Leaf))
Get-ChildItem -LiteralPath "$Sys\" -Directory -Force | ForEach-Object {
    if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
    if ($sysRootSkip -contains $_.Name -or $_.Name.StartsWith('$') -or $_.Name -like 'FOUND.*') { return }
    if ($PF -contains $_.FullName) { return }
    Sub "$Sys\$($_.Name)"
    $s = [DbxScan]::Measure($_.FullName, $true)
    if ($s -ge 500MB) {
        Add-Item -Cat 'folder' -Kind 'dirlinkdel' -Label "$Sys\$($_.Name)" -Paths @($_.FullName) -Size $s -Allowed @('move', 'delete') `
            -Rel (RelOf $_.FullName) -Note 'Ferme les programmes qui utilisent ce dossier avant de lancer.'
    }
}
$sysFiles = @('pagefile.sys', 'hiberfil.sys', 'swapfile.sys', 'DumpStack.log', 'DumpStack.log.tmp')
Get-ChildItem -LiteralPath "$Sys\" -File -Force | Where-Object { $sysFiles -notcontains $_.Name } | ForEach-Object { [void][DbxScan]::Measure($_.FullName, $true) }

Step 'Gros programmes installés'
$skipPF = @('Common Files', 'WindowsApps', 'ModifiableWindowsApps', 'Internet Explorer', 'dotnet', 'Reference Assemblies', 'MSBuild',
            'Windows Defender', 'Windows Defender Advanced Threat Protection', 'Windows Mail', 'Windows Media Player', 'Windows NT',
            'Windows Photo Viewer', 'Windows Portable Devices', 'Windows Security', 'Windows Sidebar', 'WindowsPowerShell',
            'Microsoft Update Health Tools', 'Uninstall Information', 'Microsoft Office', 'Microsoft Office 15', 'Microsoft OneDrive')
foreach ($pf in $PF) {
    Get-ChildItem -LiteralPath $pf -Directory -Force | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        if ($skipPF -contains $_.Name) { return }
        Sub $_.FullName
        $s = [DbxScan]::Measure($_.FullName, $false)
        if ($s -ge 2GB) {
            $note = 'Programme installé : ferme-le avant. Raccourcis et désinstallation continuent de fonctionner grâce au lien.'
            if ($_.Name -match 'Steam|Epic|EA Games|Electronic Arts|Ubisoft|GOG|Battle\.net|Riot') { $note = 'Pour les jeux, l''outil du lanceur est préférable (ex. Steam > Paramètres > Stockage). Si tu déplaces ici, ferme le lanceur avant.' }
            Add-Item -Cat 'app' -Kind 'dirlink' -Label "Programme : $($_.Name)" -Paths @($_.FullName) -Size $s -Allowed @('move') -Rel (RelOf $_.FullName) -Note $note
        }
    }
}

# =============================================================================
Step "Autres disques ($(@($scanDisks | ForEach-Object { $_.DeviceID }) -join ', '))"
foreach ($d in $scanDisks) {
    $root = "$($d.DeviceID)\"
    Add-Clean 'clean' "Fichiers de vérification de disque sur $($d.DeviceID) (FOUND.000)" (Glob "$($d.DeviceID)\FOUND.*") 'deldir' $true
    Get-ChildItem -LiteralPath $root -Directory -Force | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        if ($_.Name.StartsWith('$') -or $_.Name -in 'System Volume Information', 'Recovery', 'Debarras-rapport' -or $_.Name -like 'FOUND.*') { return }
        Sub $_.FullName
        $s = [DbxScan]::Measure($_.FullName, $true)
        if ($s -ge 500MB) {
            Add-Item -Cat 'drives' -Kind 'dir' -Label $_.FullName -Paths @($_.FullName) -Size $s -Allowed @('move', 'delete') `
                -Rel (RelOf $_.FullName) -Info ("Disque $($d.DeviceID) $($d.VolumeName) · modifié le " + $_.LastWriteTime.ToString('yyyy-MM-dd'))
        }
    }
    Get-ChildItem -LiteralPath $root -File -Force | Where-Object { $sysFiles -notcontains $_.Name } | ForEach-Object { [void][DbxScan]::Measure($_.FullName, $true) }
}

# Gros fichiers
foreach ($f in ([DbxScan]::Big | Sort-Object Size -Descending | Where-Object { -not $listed.Contains($_.Path) } | Select-Object -First 80)) {
    Add-Item -Cat 'bigfile' -Kind 'file' -Label (Split-Path $f.Path -Leaf) -Paths @($f.Path) -Size $f.Size -Allowed @('move', 'delete') `
        -Rel (RelOf $f.Path) -Info ('Modifié le ' + $f.Modified.ToString('yyyy-MM-dd'))
}

# =============================================================================
Step 'Recherche de doublons'
if (-not $NoDuplicates) {
    $groups = [DbxScan]::Mid | Group-Object Size | Where-Object { $_.Count -gt 1 }
    $cand = @($groups | ForEach-Object { $_.Group })
    $i = 0
    $bySig = @{}
    foreach ($f in $cand) {
        $i++; if ($i % 20 -eq 0) { Sub "Doublons : signatures $i / $($cand.Count)" }
        $sig = [DbxScan]::QuickSig($f.Path)
        if ($sig) { if (-not $bySig.ContainsKey($sig)) { $bySig[$sig] = New-Object System.Collections.Generic.List[object] }; $bySig[$sig].Add($f) }
    }
    $dupCount = 0
    foreach ($g in ($bySig.Values | Where-Object { $_.Count -gt 1 })) {
        $byHash = @{}
        foreach ($f in $g) {
            Sub "Doublons : vérification de $(Split-Path $f.Path -Leaf)"
            $h = [DbxScan]::FullHash($f.Path)
            if ($h) { if (-not $byHash.ContainsKey($h)) { $byHash[$h] = New-Object System.Collections.Generic.List[object] }; $byHash[$h].Add($f) }
        }
        foreach ($set in ($byHash.Values | Where-Object { $_.Count -gt 1 })) {
            $sorted = @($set | Sort-Object Modified, { $_.Path.Length })
            $keep = $sorted[0]
            foreach ($f in ($sorted | Select-Object -Skip 1)) {
                $dupCount++
                Add-Item -Cat 'dups' -Kind 'file' -Label (Split-Path $f.Path -Leaf) -Paths @($f.Path) -Size $f.Size -Allowed @('delete', 'move') `
                    -Rel (RelOf $f.Path) -Info "Copie identique (vérifiée octet par octet) de : $($keep.Path)"
            }
        }
    }
    Write-Host "        $dupCount doublon(s) trouvé(s)." -ForegroundColor DarkGray
}

# =============================================================================
Step 'Services'
$critical = @('RpcSs', 'RpcEptMapper', 'DcomLaunch', 'LSM', 'SamSs', 'EventLog', 'Winmgmt', 'PlugPlay', 'Power', 'ProfSvc', 'Schedule', 'CryptSvc',
    'BFE', 'mpssvc', 'WinDefend', 'WdNisSvc', 'SecurityHealthService', 'wscsvc', 'Sense', 'Dhcp', 'Dnscache', 'nsi', 'NlaSvc', 'netprofm',
    'LanmanWorkstation', 'AudioSrv', 'AudioEndpointBuilder', 'Themes', 'UserManager', 'gpsvc', 'TrustedInstaller', 'msiserver', 'AppXSvc',
    'ClipSVC', 'StateRepository', 'CoreMessagingRegistrar', 'SystemEventsBroker', 'TimeBrokerSvc', 'BrokerInfrastructure', 'EventSystem',
    'SENS', 'ShellHWDetection', 'Wcmsvc', 'WlanSvc', 'Netman', 'KeyIso', 'VaultSvc', 'Appinfo', 'camsvc', 'DispBrokerDesktopSvc', 'DeviceInstall',
    'DsmSvc', 'StorSvc', 'TokenBroker', 'WpnService', 'FontCache', 'LanmanServer', 'iphlpsvc', 'Audiosrv', 'W32Time', 'WinHttpAutoProxySvc',
    'Netlogon', 'NgcSvc', 'NgcCtnrSvc', 'TextInputManagementService', 'SgrmBroker', 'WaaSMedicSvc', 'sppsvc', 'LicenseManager', 'InstallService',
    'TabletInputService', 'hidserv', 'seclogon', 'EFS', 'VSS', 'swprv', 'smphost', 'vds', 'defragsvc', 'Wecsvc', 'mpsdrv', 'webthreatdefsvc',
    'webthreatdefusersvc', 'wuauserv', 'UsoSvc', 'BITS', 'DoSvc', 'CDPSvc', 'DusmSvc', 'embeddedmode', 'GraphicsPerfSvc', 'Wcncsvc')
$cands = @(
    @('DiagTrack', 'Télémétrie Microsoft (Expériences des utilisateurs connectés)', $true, ''),
    @('dmwappushservice', 'Routage des messages push (télémétrie)', $true, ''),
    @('diagsvc', 'Service d''exécution des diagnostics', $true, ''),
    @('MapsBroker', 'Gestionnaire des cartes téléchargées', $true, ''),
    @('RetailDemo', 'Mode démonstration en magasin', $true, ''),
    @('Fax', 'Télécopie', $true, ''),
    @('WMPNetworkSvc', 'Partage réseau du Lecteur Windows Media', $true, ''),
    @('wisvc', 'Programme Windows Insider', $true, ''),
    @('WerSvc', 'Rapport d''erreurs Windows', $true, ''),
    @('PcaSvc', 'Assistant Compatibilité des programmes', $true, ''),
    @('RemoteRegistry', 'Registre à distance', $true, ''),
    @('SEMgrSvc', 'Paiements et NFC', $true, ''),
    @('WalletService', 'Portefeuille', $true, ''),
    @('AJRouter', 'Routeur AllJoyn (objets connectés)', $true, ''),
    @('PhoneSvc', 'Service téléphonique', $true, ''),
    @('TrkWks', 'Suivi de liens distribués', $true, ''),
    @('lfsvc', 'Géolocalisation', $false, 'Utile pour la météo, l''heure automatique et « Localiser mon appareil ».'),
    @('icssvc', 'Point d''accès sans fil mobile', $false, 'Désactive le partage de connexion du PC en Wi-Fi.'),
    @('WbioSrvc', 'Biométrie Windows', $false, 'Requis pour Windows Hello (empreinte, visage).'),
    @('SysMain', 'SysMain (préchargement en mémoire)', $false, 'Sur un SSD, l''effet est faible ; le désactiver réduit l''activité disque et mémoire.'),
    @('WSearch', 'Indexation Windows Search', $false, 'La recherche de fichiers sera plus lente.'),
    @('Spooler', 'Spouleur d''impression', $false, 'Désactive l''impression et « Imprimer en PDF ».'),
    @('XblAuthManager', 'Xbox Live : authentification', $false, 'Requis pour Xbox / Game Pass.'),
    @('XblGameSave', 'Xbox Live : sauvegardes de jeux', $false, 'Requis pour Xbox / Game Pass.'),
    @('XboxNetApiSvc', 'Xbox Live : réseau', $false, 'Requis pour Xbox / Game Pass.'),
    @('XboxGipSvc', 'Accessoires Xbox', $false, 'Requis pour les manettes Xbox filaires / adaptateur.'),
    @('WpcMonSvc', 'Contrôle parental', $false, 'Garde-le si tu utilises le contrôle parental Microsoft.'),
    @('bthserv', 'Bluetooth', $false, 'Désactive le Bluetooth (souris, écouteurs, manettes).'),
    @('TermService', 'Bureau à distance (connexions entrantes)', $false, ''),
    @('SharedAccess', 'Partage de connexion Internet (ICS)', $false, 'Peut servir à WSL, Hyper-V ou au partage de connexion.'),
    @('edgeupdate', 'Mises à jour de Microsoft Edge', $false, 'Edge ne se mettra plus à jour.'),
    @('edgeupdatem', 'Mises à jour de Microsoft Edge (2)', $false, 'Edge ne se mettra plus à jour.'),
    @('MicrosoftEdgeElevationService', 'Service d''élévation Edge', $false, ''),
    @('gupdate', 'Mises à jour Google', $false, 'Chrome ne se mettra plus à jour.'),
    @('gupdatem', 'Mises à jour Google (2)', $false, 'Chrome ne se mettra plus à jour.')
)
$candMap = @{}; foreach ($c in $cands) { $candMap[$c[0]] = $c }
$startFr = @{ 'Auto' = 'automatique'; 'Manual' = 'manuel'; 'Disabled' = 'désactivé'; 'Boot' = 'démarrage'; 'System' = 'système' }
foreach ($s in (Get-CimInstance Win32_Service | Sort-Object DisplayName)) {
    if ($s.Name -match '_[0-9a-f]{4,8}$') { continue }                     # instances par utilisateur
    if ($critical -contains $s.Name) { continue }                           # services vitaux : jamais proposés
    $isMs = (-not $s.PathName) -or ($s.PathName -match '(?i)\\Windows\\(System32|SysWOW64|servicing|Microsoft\.NET|ImmersiveControlPanel)\\') -or ($s.PathName -match '(?i)svchost\.exe')
    $state = 'arrêté'; if ($s.State -eq 'Running') { $state = 'en cours' }
    $info = "$($s.Name) · $state · démarrage $($startFr[$s.StartMode]) · $(Short $s.Description 140)"
    $allowed = @('manual', 'disable', 'delete')
    if ($candMap.ContainsKey($s.Name)) {
        if ($s.StartMode -eq 'Disabled') { continue }
        $c = $candMap[$s.Name]
        $def = 'skip'; if ($c[2]) { $def = 'disable' }
        Add-Item -Cat 'svc-rec' -Kind 'svc' -Label $c[1] -Name $s.Name -Allowed $allowed -Def $def -Rec $c[2] -Note $c[3] -Info $info
    } elseif (-not $isMs) {
        Add-Item -Cat 'svc-3p' -Kind 'svc' -Label $s.DisplayName -Name $s.Name -Allowed $allowed -Info ($info + ' · ' + (Short $s.PathName 120))
    } elseif ($s.StartMode -ne 'Disabled') {
        Add-Item -Cat 'svc-ms' -Kind 'svc' -Label $s.DisplayName -Name $s.Name -Allowed $allowed -Info $info `
            -Note 'Service Windows : à modifier seulement si tu sais à quoi il sert. Supprimer est permanent (une sauvegarde .reg est faite).'
    }
}

# =============================================================================
Step 'Programmes au démarrage et tâches planifiées'
$apBase = '\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\'
function Is-Disabled([string]$ApKey, [string]$Name) {
    $v = (Get-ItemProperty -Path $ApKey -Name $Name -ErrorAction SilentlyContinue).$Name
    return [bool]($v -and ($v[0] -band 1))
}
$psProps = @('PSPath', 'PSParentPath', 'PSChildName', 'PSDrive', 'PSProvider')
$runs = @(
    @{ hive = 'HKCU';   key = "$HKU\Software\Microsoft\Windows\CurrentVersion\Run";                ap = "$HKU$($apBase)Run" },
    @{ hive = 'HKLM';   key = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run';             ap = "HKLM:$($apBase)Run" },
    @{ hive = 'HKLM32'; key = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run'; ap = "HKLM:$($apBase)Run32" }
)
foreach ($r in $runs) {
    $props = Get-ItemProperty -Path $r.key
    if (-not $props) { continue }
    foreach ($p in $props.PSObject.Properties) {
        if ($psProps -contains $p.Name -or $p.Name -eq 'SecurityHealth') { continue }
        $dis = Is-Disabled $r.ap $p.Name
        $allowed = @('disable', 'delete'); if ($dis) { $allowed = @('delete') }
        $lbl = $p.Name; if ($dis) { $lbl += '  (déjà désactivé)' }
        Add-Item -Cat 'startup' -Kind 'startup' -Label $lbl -Name $p.Name -Hive $r.hive -Allowed $allowed -Info ([string]$p.Value) -Extra ([string]$p.Value)
    }
}
$userStartup = Join-Path $Prof 'AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
$folders = @(
    @{ hive = 'UserFolder';   path = $userStartup;                                    ap = "$HKU$($apBase)StartupFolder" },
    @{ hive = 'CommonFolder'; path = [Environment]::GetFolderPath('CommonStartup');   ap = "HKLM:$($apBase)StartupFolder" }
)
foreach ($f in $folders) {
    if (-not $f.path) { continue }
    Get-ChildItem -LiteralPath $f.path -File -Force | Where-Object { $_.Name -ne 'desktop.ini' } | ForEach-Object {
        $dis = Is-Disabled $f.ap $_.Name
        $allowed = @('disable', 'delete'); if ($dis) { $allowed = @('delete') }
        Add-Item -Cat 'startup' -Kind 'startup' -Label $_.BaseName -Name $_.Name -Hive $f.hive -Allowed $allowed -Paths @($_.FullName) -Info $_.FullName
    }
}

$telemetryTasks = @(
    '\Microsoft\Windows\Application Experience\Microsoft Compatibility Appraiser',
    '\Microsoft\Windows\Application Experience\ProgramDataUpdater',
    '\Microsoft\Windows\Application Experience\StartupAppTask',
    '\Microsoft\Windows\Application Experience\PcaPatchDbTask',
    '\Microsoft\Windows\Customer Experience Improvement Program\Consolidator',
    '\Microsoft\Windows\Customer Experience Improvement Program\UsbCeip',
    '\Microsoft\Windows\Autochk\Proxy',
    '\Microsoft\Windows\DiskDiagnostic\Microsoft-Windows-DiskDiagnosticDataCollector',
    '\Microsoft\Windows\Feedback\Siuf\DmClient',
    '\Microsoft\Windows\Feedback\Siuf\DmClientOnScenarioDownload',
    '\Microsoft\Windows\Windows Error Reporting\QueueReporting',
    '\Microsoft\Windows\Maps\MapsUpdateTask',
    '\Microsoft\Windows\Maps\MapsToastTask'
)
foreach ($t in (Get-ScheduledTask)) {
    $full = $t.TaskPath + $t.TaskName
    $isTel = $telemetryTasks -contains $full
    if (-not $isTel -and $t.TaskPath -like '\Microsoft\*') { continue }
    if ($t.State -eq 'Disabled' -and $isTel) { continue }
    $act = (($t.Actions | ForEach-Object { ($_.Execute + ' ' + $_.Arguments).Trim() }) -join ' ; ')
    $allowed = @('disable', 'delete'); if ($t.State -eq 'Disabled') { $allowed = @('delete') }
    $def = 'skip'; if ($isTel) { $def = 'disable' }
    $lbl = $t.TaskName; if ($t.State -eq 'Disabled') { $lbl += '  (déjà désactivée)' }
    $cat = 'task'; if ($isTel) { $cat = 'task-tel' }
    Add-Item -Cat $cat -Kind 'task' -Label $lbl -Name $t.TaskName -Hive $t.TaskPath -Allowed $allowed -Def $def -Rec $isTel `
        -Info ("$full · " + (Short $act 160))
}

# =============================================================================
Step 'Programmes installés et applications Windows'
$ukeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
           "$HKU\Software\Microsoft\Windows\CurrentVersion\Uninstall\*")
$seenProg = @{}
foreach ($k in $ukeys) {
    foreach ($p in (Get-ItemProperty -Path $k)) {
        if (-not $p.DisplayName -or -not $p.UninstallString) { continue }
        if ($p.SystemComponent -eq 1 -or $p.ParentKeyName -or $p.ReleaseType -match 'Update|Hotfix') { continue }
        $key = "$($p.DisplayName)|$($p.DisplayVersion)"
        if ($seenProg.ContainsKey($key)) { continue }; $seenProg[$key] = 1
        $size = [long]0; if ($p.EstimatedSize) { $size = [long]$p.EstimatedSize * 1KB }
        $date = ''; if ($p.InstallDate -match '^\d{8}$') { $date = $p.InstallDate.Substring(0, 4) + '-' + $p.InstallDate.Substring(4, 2) + '-' + $p.InstallDate.Substring(6, 2) }
        $info = (@($p.Publisher, $p.DisplayVersion, $(if ($date) { "installé le $date" })) | Where-Object { $_ }) -join ' · '
        Add-Item -Cat 'program' -Kind 'program' -Label $p.DisplayName -Size $size -Allowed @('uninstall') -Info $info `
            -Extra ([string]$p.UninstallString) -Extra2 ([string]$p.QuietUninstallString)
    }
}

$appxNames = @{
    'Microsoft.BingNews' = 'Actualités (Bing)'; 'Microsoft.BingWeather' = 'Météo (Bing)'; 'Microsoft.BingSearch' = 'Recherche Bing';
    'Microsoft.GetHelp' = 'Obtenir de l''aide'; 'Microsoft.Getstarted' = 'Astuces'; 'Microsoft.MicrosoftSolitaireCollection' = 'Solitaire Collection';
    'Microsoft.People' = 'Contacts'; 'Microsoft.WindowsFeedbackHub' = 'Hub de commentaires'; 'Microsoft.MicrosoftOfficeHub' = 'Microsoft 365 (Office)';
    'Clipchamp.Clipchamp' = 'Clipchamp'; 'Microsoft.PowerAutomateDesktop' = 'Power Automate'; 'Microsoft.MixedReality.Portal' = 'Portail de réalité mixte';
    'Microsoft.SkypeApp' = 'Skype'; 'Microsoft.Microsoft3DViewer' = 'Visionneuse 3D'; 'Microsoft.WindowsMaps' = 'Cartes';
    'Microsoft.549981C3F5F10' = 'Cortana'; 'Microsoft.ZuneVideo' = 'Films et TV'; 'MicrosoftCorporationII.MicrosoftFamily' = 'Microsoft Family';
    'Microsoft.Todos' = 'Microsoft To Do'; 'Microsoft.MicrosoftStickyNotes' = 'Pense-bêtes'; 'Microsoft.OutlookForWindows' = 'Outlook (nouveau)';
    'Microsoft.windowscommunicationsapps' = 'Courrier et Calendrier'; 'Microsoft.YourPhone' = 'Lien avec Windows (téléphone)';
    'Microsoft.WindowsAlarms' = 'Alarmes et horloge'; 'Microsoft.WindowsSoundRecorder' = 'Enregistreur vocal'; 'Microsoft.ZuneMusic' = 'Lecteur multimédia';
    'Microsoft.XboxApp' = 'Xbox (ancienne)'; 'Microsoft.GamingApp' = 'Xbox'; 'Microsoft.XboxGamingOverlay' = 'Xbox Game Bar';
    'Microsoft.Xbox.TCUI' = 'Xbox TCUI'; 'Microsoft.XboxIdentityProvider' = 'Xbox Identity'; 'Microsoft.XboxSpeechToTextOverlay' = 'Xbox Speech';
    'Microsoft.Copilot' = 'Copilot'; 'Microsoft.Windows.DevHome' = 'Dev Home'; 'MSTeams' = 'Microsoft Teams'; 'Microsoft.MicrosoftJournal' = 'Journal'
}
$appxRec = '^(Microsoft\.(BingNews|BingWeather|BingSearch|GetHelp|Getstarted|MicrosoftSolitaireCollection|People|WindowsFeedbackHub|MicrosoftOfficeHub|PowerAutomateDesktop|MixedReality\.Portal|SkypeApp|Microsoft3DViewer|WindowsMaps|549981C3F5F10|ZuneVideo|Windows\.DevHome)|Clipchamp\.Clipchamp|MicrosoftCorporationII\.MicrosoftFamily)$|king\.com|Disney|Spotify|TikTok|Facebook|Instagram|AmazonVideo|PrimeVideo|Netflix|CandyCrush|LinkedIn|Twitter|Duolingo|McAfee|Norton|ExpressVPN|Booking'
$appxProtect = '^(Microsoft\.(WindowsStore|DesktopAppInstaller|SecHealthUI|StorePurchaseApp|WindowsTerminal|Windows\.Photos|WindowsCalculator|WindowsNotepad|Paint|ScreenSketch|HEIFImageExtension|HEVCVideoExtension|VP9VideoExtensions|WebMediaExtensions|WebpImageExtension|RawImageExtension|AV1VideoExtension|MPEG2VideoExtension|ApplicationCompatibilityEnhancements|WidgetsPlatformRuntime|StartExperiencesApp|Winget\.Source|WindowsAppRuntime.*|VCLibs.*|UI\.Xaml.*|NET\..*|Services\.Store\.Engagement|LanguageExperiencePack.*)|MicrosoftWindows\..*|Windows\..*|NcsiUwpApp|.*\.Client\..*)$'
$seenAppx = @{}
foreach ($a in (Get-AppxPackage -AllUsers | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable -and $_.SignatureKind -ne 'System' })) {
    if ($seenAppx.ContainsKey($a.Name)) { continue }; $seenAppx[$a.Name] = 1
    if ($a.Name -match $appxProtect) { continue }
    $lbl = $a.Name; if ($appxNames.ContainsKey($a.Name)) { $lbl = "$($appxNames[$a.Name])  ($($a.Name))" }
    $rec = [bool]($a.Name -match $appxRec)
    $def = 'skip'; if ($rec) { $def = 'uninstall' }
    Add-Item -Cat 'appx' -Kind 'appx' -Label $lbl -Name $a.Name -Allowed @('uninstall') -Def $def -Rec $rec -Info "$($a.Publisher -replace '^CN=([^,]+).*','$1') · version $($a.Version)"
}

# =============================================================================
Step 'Options de nettoyage système'
$hib = Get-Item -LiteralPath "$Sys\hiberfil.sys" -Force
$sysOpts = @(
    @('cleanmgr',      'Nettoyage de disque Windows complet (toutes les catégories)', 0, $true,  'Lance l''outil de Windows en mode automatique sur toutes les catégories ; peut prendre plusieurs minutes.'),
    @('dism',          'Nettoyer le magasin de composants (WinSxS)', 0, $true, 'Échoue si une mise à jour attend un redémarrage : redémarre d''abord.'),
    @('dismreset',     'Nettoyage WinSxS profond (/ResetBase)', 0, $false, 'Libère plus, mais les mises à jour installées ne pourront plus être désinstallées.'),
    @('restorepoints', 'Supprimer les anciens points de restauration (garder le plus récent)', 0, $false, ''),
    @('eventlogs',     'Effacer les journaux d''événements Windows', 0, $false, 'Supprime l''historique utile pour diagnostiquer un problème.'),
    @('prefetch',      'Vider le dossier Prefetch', 0, $false, 'Windows le reconstruit ; les premiers démarrages de programmes sont un peu plus lents.'),
    @('thumbs',        'Reconstruire le cache des miniatures et des icônes', 0, $false, 'L''Explorateur redémarre pendant l''opération.'),
    @('dns',           'Vider le cache DNS', 0, $true, ''),
    @('compactos',     'Compresser les fichiers de Windows (CompactOS)', 0, $false, 'Libère 2 à 4 Go ; impact négligeable sur un PC récent.'),
    @('telemetry',     'Désactiver la télémétrie Windows (stratégie + services)', 0, $false, ''),
    @('noupdate',      'Désactiver Windows Update', 0, $false, 'Plus aucune mise à jour, y compris de sécurité. Réversible avec le script de restauration.')
)
if ($hib) { $sysOpts = @(, @('hibernate', 'Désactiver la mise en veille prolongée (supprime hiberfil.sys)', [long]$hib.Length, $false, 'Désactive aussi le démarrage rapide. Sur un portable, tu perds la veille prolongée.')) + $sysOpts }
foreach ($o in $sysOpts) {
    $def = 'skip'; if ($o[3]) { $def = 'apply' }
    Add-Item -Cat 'sys' -Kind 'sys' -Label $o[1] -Name $o[0] -Size $o[2] -Allowed @('apply') -Def $def -Rec $o[3] -Note $o[4]
}

# =============================================================================
Write-Progress -Activity 'Debarras : analyse' -Completed
$disks = @($allDisks | ForEach-Object { [pscustomobject]@{ name = $_.DeviceID; label = [string]$_.VolumeName; free = [long]$_.FreeSpace; total = [long]$_.Size; type = [int]$_.DriveType } })
$os = Get-CimInstance Win32_OperatingSystem
$data = [pscustomobject]@{
    meta = [pscustomobject]@{
        version = $DebarrasVersion; computer = $env:COMPUTERNAME; user = $userName; sid = $Sid; profile = $Prof; sysDrive = $Sys
        os = "$($os.Caption) $($os.Version)"; date = (Get-Date -Format 'yyyy-MM-dd HH:mm'); files = [DbxScan]::Files; disks = $disks }
    items = $items
}
$json = $data | ConvertTo-Json -Depth 6 -Compress
[IO.File]::WriteAllText((Join-Path $Work 'analyse.json'), $json, (New-Object Text.UTF8Encoding $false))
$tpl  = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('PCFET0NUWVBFIGh0bWw+CjxodG1sIGxhbmc9ImZyIj4KPGhlYWQ+CjxtZXRhIGNoYXJzZXQ9InV0Zi04Ij4KPHRpdGxlPkRlYmFycmFzIDogbGUgZ3JhbmQgbcOpbmFnZSBkZSBXaW5kb3dzPC90aXRsZT4KPG1ldGEgbmFtZT0idmlld3BvcnQiIGNvbnRlbnQ9IndpZHRoPWRldmljZS13aWR0aCwgaW5pdGlhbC1zY2FsZT0xIj4KPHN0eWxlPgogIDpyb290IHsgLS1iZzojZjVmNmY4OyAtLWNhcmQ6I2ZmZjsgLS1pbms6IzFiMjEyOTsgLS1tdXQ6IzZiNzQ4MDsgLS1saW5lOiNlMmU1ZWE7IC0tYWNjOiMwZjc2NmU7IC0tYWNjMjojMTE1ZTU5OwogICAgICAgICAgLS1kZWw6I2RjMjYyNjsgLS1kZWxiZzojZmVmMmYyOyAtLW1vdjojMjU2M2ViOyAtLW1vdmJnOiNlZmY2ZmY7IC0tc3lzOiNiNDUzMDk7IC0tc3lzYmc6I2ZmZmJlYjsgfQogICogeyBib3gtc2l6aW5nOmJvcmRlci1ib3g7IH0KICBodG1sIHsgc2Nyb2xsLWJlaGF2aW9yOnNtb290aDsgfQogIGJvZHkgeyBtYXJnaW46MDsgZm9udDoxNHB4LzEuNDUgIlNlZ29lIFVJIiwgc3lzdGVtLXVpLCBzYW5zLXNlcmlmOyBiYWNrZ3JvdW5kOnZhcigtLWJnKTsgY29sb3I6dmFyKC0taW5rKTsgcGFkZGluZy1ib3R0b206MTEwcHg7IH0KICAudG9wIHsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZTZmNGYxOyB9CiAgLnRvcCAuaW4geyBtYXgtd2lkdGg6MTI0MHB4OyBtYXJnaW46YXV0bzsgcGFkZGluZzoyMnB4IDI4cHggMThweDsgZGlzcGxheTpmbGV4OyBnYXA6MThweDsgYWxpZ24taXRlbXM6Y2VudGVyOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5sb2dvIHsgZm9udC1zaXplOjI2cHg7IGZvbnQtd2VpZ2h0OjcwMDsgbGV0dGVyLXNwYWNpbmc6LS41cHg7IH0KICAubG9nbyBzcGFuIHsgY29sb3I6IzVlZWFkNDsgfQogIC50YWcgeyBjb2xvcjojOWZjOWMyOyB9CiAgLnRvcCAubWV0YSB7IG1hcmdpbi1sZWZ0OmF1dG87IGNvbG9yOiM5ZmM5YzI7IGZvbnQtc2l6ZToxMnB4OyB0ZXh0LWFsaWduOnJpZ2h0OyB9CiAgLndyYXAgeyBtYXgtd2lkdGg6MTI0MHB4OyBtYXJnaW46YXV0bzsgcGFkZGluZzowIDI4cHg7IGRpc3BsYXk6Z3JpZDsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjIzMHB4IDFmcjsgZ2FwOjI0cHg7IH0KICBuYXYgeyBwb3NpdGlvbjpzdGlja3k7IHRvcDoxNHB4OyBhbGlnbi1zZWxmOnN0YXJ0OyBtYXJnaW4tdG9wOjE4cHg7IG1heC1oZWlnaHQ6Y2FsYygxMDB2aCAtIDE0MHB4KTsgb3ZlcmZsb3c6YXV0bzsgfQogIG5hdiBoNCB7IG1hcmdpbjoxNHB4IDAgNnB4OyBmb250LXNpemU6MTFweDsgdGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlOyBsZXR0ZXItc3BhY2luZzouMDZlbTsgY29sb3I6dmFyKC0tbXV0KTsgfQogIG5hdiBhIHsgZGlzcGxheTpmbGV4OyBqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjsgZ2FwOjhweDsgcGFkZGluZzo1cHggOHB4OyBib3JkZXItcmFkaXVzOjZweDsgY29sb3I6dmFyKC0taW5rKTsgdGV4dC1kZWNvcmF0aW9uOm5vbmU7IGZvbnQtc2l6ZToxM3B4OyB9CiAgbmF2IGE6aG92ZXIgeyBiYWNrZ3JvdW5kOiNlOWVjZWY7IH0KICBuYXYgYSBiIHsgZm9udC13ZWlnaHQ6NjAwOyBjb2xvcjp2YXIoLS1tdXQpOyBmb250LXNpemU6MTJweDsgZm9udC12YXJpYW50LW51bWVyaWM6dGFidWxhci1udW1zOyB9CiAgbmF2IGEgYi5vbiB7IGNvbG9yOnZhcigtLWFjYyk7IH0KICAuZGlza3MgeyBkaXNwbGF5OmZsZXg7IGdhcDoxMHB4OyBtYXJnaW46MThweCAwIDA7IGZsZXgtd3JhcDp3cmFwOyB9CiAgLmRpc2sgeyBiYWNrZ3JvdW5kOnZhcigtLWNhcmQpOyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjEwcHg7IHBhZGRpbmc6OHB4IDEycHg7IG1pbi13aWR0aDoxOTBweDsgZm9udC1zaXplOjEzcHg7IH0KICAuZGlzayBiIHsgZm9udC1zaXplOjE1cHg7IH0KICAuYmFyIHsgaGVpZ2h0OjVweDsgYmFja2dyb3VuZDp2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czozcHg7IG1hcmdpbi10b3A6NXB4OyBvdmVyZmxvdzpoaWRkZW47IH0KICAuYmFyIGkgeyBkaXNwbGF5OmJsb2NrOyBoZWlnaHQ6MTAwJTsgYmFja2dyb3VuZDp2YXIoLS1hY2MpOyB9CiAgLmNvbnRyb2xzIHsgYmFja2dyb3VuZDp2YXIoLS1jYXJkKTsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czoxMnB4OyBwYWRkaW5nOjE0cHggMTZweDsgbWFyZ2luLXRvcDoxNHB4OyBkaXNwbGF5OmdyaWQ7IGdhcDoxMHB4OyB9CiAgLmNvbnRyb2xzIC5yIHsgZGlzcGxheTpmbGV4OyBnYXA6MTBweDsgYWxpZ24taXRlbXM6Y2VudGVyOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5jb250cm9scyBsYWJlbCB7IGZvbnQtd2VpZ2h0OjYwMDsgfQogIC5jb250cm9scyBzZWxlY3QsIC5jb250cm9scyBpbnB1dFt0eXBlPXRleHRdLCAuY29udHJvbHMgaW5wdXRbdHlwZT1zZWFyY2hdIHsgZm9udDppbmhlcml0OyBwYWRkaW5nOjZweCA4cHg7IGJvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7IGJvcmRlci1yYWRpdXM6NnB4OyB9CiAgI2Rlc3RSb290IHsgbWluLXdpZHRoOjI4MHB4OyB9CiAgI2ZpbHRlciB7IGZsZXg6MTsgbWluLXdpZHRoOjI0MHB4OyB9CiAgLmNvbnRyb2xzIHNtYWxsIHsgY29sb3I6dmFyKC0tbXV0KTsgfQogIC5jaGsgeyBkaXNwbGF5OmZsZXg7IGdhcDo2cHg7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZm9udC13ZWlnaHQ6NDAwICFpbXBvcnRhbnQ7IH0KICBzZWN0aW9uIHsgYmFja2dyb3VuZDp2YXIoLS1jYXJkKTsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czoxMnB4OyBtYXJnaW46MTZweCAwOyBvdmVyZmxvdzpoaWRkZW47IHNjcm9sbC1tYXJnaW4tdG9wOjEycHg7IH0KICAuc2ggeyBkaXNwbGF5OmZsZXg7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZ2FwOjhweDsgcGFkZGluZzoxMnB4IDE2cHg7IGJvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5zaCBoMiB7IG1hcmdpbjowOyBmb250LXNpemU6MTZweDsgZmxleDoxOyBtaW4td2lkdGg6MjIwcHg7IH0KICAuc2ggLnRvdCB7IGNvbG9yOnZhcigtLW11dCk7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgbWFyZ2luLXJpZ2h0OjZweDsgZm9udC1zaXplOjEzcHg7IH0KICAuc2ggYnV0dG9uIHsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYmFja2dyb3VuZDojZmZmOyBib3JkZXItcmFkaXVzOjZweDsgcGFkZGluZzo0cHggOXB4OyBjdXJzb3I6cG9pbnRlcjsgZm9udDppbmhlcml0OyBmb250LXNpemU6MTJweDsgfQogIC5zaCBidXR0b246aG92ZXIgeyBiYWNrZ3JvdW5kOiNmMWYzZjU7IH0KICAuZGVzYyB7IHBhZGRpbmc6OHB4IDE2cHggMDsgY29sb3I6dmFyKC0tbXV0KTsgbWFyZ2luOjA7IGZvbnQtc2l6ZToxM3B4OyB9CiAgLndhcm5ib3ggeyBtYXJnaW46OHB4IDE2cHggMDsgcGFkZGluZzo4cHggMTBweDsgYm9yZGVyLXJhZGl1czo4cHg7IGJhY2tncm91bmQ6dmFyKC0tc3lzYmcpOyBjb2xvcjojNzgzNTBmOyBmb250LXNpemU6MTIuNXB4OyB9CiAgLmxpc3QgeyBwYWRkaW5nOjRweCAwOyB9CiAgLnJvdyB7IGRpc3BsYXk6Z3JpZDsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmciA4NnB4IDIyMHB4OyBnYXA6MTJweDsgYWxpZ24taXRlbXM6c3RhcnQ7IHBhZGRpbmc6OXB4IDE2cHg7IGJvcmRlci10b3A6MXB4IHNvbGlkICNmMGYyZjQ7IH0KICAucm93OmZpcnN0LWNoaWxkIHsgYm9yZGVyLXRvcDpub25lOyB9CiAgLnJvdy5oaWRlIHsgZGlzcGxheTpub25lOyB9CiAgLnJvdy5hLWRlbGV0ZSwgLnJvdy5hLXVuaW5zdGFsbCB7IGJhY2tncm91bmQ6dmFyKC0tZGVsYmcpOyB9CiAgLnJvdy5hLW1vdmUgeyBiYWNrZ3JvdW5kOnZhcigtLW1vdmJnKTsgfQogIC5yb3cuYS1kaXNhYmxlLCAucm93LmEtbWFudWFsLCAucm93LmEtYXBwbHkgeyBiYWNrZ3JvdW5kOnZhcigtLXN5c2JnKTsgfQogIC5yb3cgLnQgYiB7IGZvbnQtd2VpZ2h0OjYwMDsgd29yZC1icmVhazpicmVhay13b3JkOyB9CiAgLnJvdyBzbWFsbCB7IGRpc3BsYXk6YmxvY2s7IGNvbG9yOnZhcigtLW11dCk7IHdvcmQtYnJlYWs6YnJlYWstYWxsOyBmb250LXNpemU6MTJweDsgfQogIC5yb3cgZW0geyBkaXNwbGF5OmJsb2NrOyBmb250LXN0eWxlOm5vcm1hbDsgY29sb3I6dmFyKC0tc3lzKTsgZm9udC1zaXplOjEycHg7IH0KICAucm93IC5zeiB7IHRleHQtYWxpZ246cmlnaHQ7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgZm9udC13ZWlnaHQ6NjAwOyBwYWRkaW5nLXRvcDoycHg7IH0KICAucm93IHNlbGVjdCB7IHdpZHRoOjEwMCU7IGZvbnQ6aW5oZXJpdDsgcGFkZGluZzo0cHggNnB4OyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjZweDsgYmFja2dyb3VuZDojZmZmOyB9CiAgLnJvdyAuZHN0IHsgZ3JpZC1jb2x1bW46MSAvIC0xOyBkaXNwbGF5Om5vbmU7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZ2FwOjhweDsgZm9udC1zaXplOjEycHg7IGNvbG9yOnZhcigtLW11dCk7IH0KICAucm93LmEtbW92ZSAuZHN0IHsgZGlzcGxheTpmbGV4OyB9CiAgLnJvdyAuZHN0IGlucHV0IHsgZmxleDoxOyBmb250OmluaGVyaXQ7IGZvbnQtc2l6ZToxMnB4OyBwYWRkaW5nOjRweCA2cHg7IGJvcmRlcjoxcHggc29saWQgI2JmZGJmZTsgYm9yZGVyLXJhZGl1czo2cHg7IH0KICAucmVjIHsgZGlzcGxheTppbmxpbmUtYmxvY2s7IGZvbnQtc2l6ZToxMXB4OyBjb2xvcjojMTU4MDNkOyBib3JkZXI6MXB4IHNvbGlkICNiYmY3ZDA7IGJhY2tncm91bmQ6I2YwZmRmNDsgYm9yZGVyLXJhZGl1czo0cHg7IHBhZGRpbmc6MCA1cHg7IG1hcmdpbi1sZWZ0OjZweDsgdmVydGljYWwtYWxpZ246MXB4OyB9CiAgZm9vdGVyIHsgcG9zaXRpb246Zml4ZWQ7IGxlZnQ6MDsgcmlnaHQ6MDsgYm90dG9tOjA7IGJhY2tncm91bmQ6IzBiMWYxZDsgY29sb3I6I2ZmZjsgcGFkZGluZzoxMnB4IDI4cHg7IGRpc3BsYXk6ZmxleDsgYWxpZ24taXRlbXM6Y2VudGVyOyBnYXA6MjJweDsgZmxleC13cmFwOndyYXA7IHotaW5kZXg6NTsgfQogIGZvb3RlciAucyBiIHsgZm9udC1zaXplOjE3cHg7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgfQogIC5jZCB7IGNvbG9yOiNmY2E1YTU7IH0gLmNtIHsgY29sb3I6IzkzYzVmZDsgfSAuY3MgeyBjb2xvcjojZmNkMzRkOyB9CiAgZm9vdGVyIGJ1dHRvbiB7IG1hcmdpbi1sZWZ0OmF1dG87IGJhY2tncm91bmQ6IzE0YjhhNjsgY29sb3I6IzA0MjAxYzsgYm9yZGVyOjA7IGJvcmRlci1yYWRpdXM6OHB4OyBwYWRkaW5nOjExcHggMThweDsgZm9udDppbmhlcml0OyBmb250LXdlaWdodDo3MDA7IGN1cnNvcjpwb2ludGVyOyB9CiAgZm9vdGVyIGJ1dHRvbjpob3ZlciB7IGJhY2tncm91bmQ6IzJkZDRiZjsgfQogICNhZnRlciB7IGRpc3BsYXk6bm9uZTsgYmFja2dyb3VuZDojZWNmZGY1OyBib3JkZXI6MXB4IHNvbGlkICNhN2YzZDA7IGJvcmRlci1yYWRpdXM6MTJweDsgcGFkZGluZzoxNnB4IDE4cHg7IG1hcmdpbjoxNnB4IDA7IH0KICBjb2RlIHsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZDFmYWU1OyBwYWRkaW5nOjhweCAxMHB4OyBib3JkZXItcmFkaXVzOjZweDsgZGlzcGxheTpibG9jazsgbWFyZ2luOjhweCAwOyB1c2VyLXNlbGVjdDphbGw7IHdvcmQtYnJlYWs6YnJlYWstYWxsOyB9CiAgLmVtcHR5IHsgcGFkZGluZzoxNHB4IDE2cHg7IGNvbG9yOnZhcigtLW11dCk7IH0KICBhLmdoIHsgY29sb3I6IzVlZWFkNDsgfQogIEBtZWRpYSAobWF4LXdpZHRoOiA5MDBweCkgeyAud3JhcCB7IGdyaWQtdGVtcGxhdGUtY29sdW1uczoxZnI7IH0gbmF2IHsgZGlzcGxheTpub25lOyB9IC5yb3cgeyBncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyIDcwcHg7IH0gLnJvdyBzZWxlY3QgeyBncmlkLWNvbHVtbjoxIC8gLTE7IH0gfQo8L3N0eWxlPgo8L2hlYWQ+Cjxib2R5Pgo8ZGl2IGNsYXNzPSJ0b3AiPjxkaXYgY2xhc3M9ImluIj4KICA8ZGl2PjxkaXYgY2xhc3M9ImxvZ28iPkRlYjxzcGFuPmFycmFzPC9zcGFuPjwvZGl2PjxkaXYgY2xhc3M9InRhZyI+TGUgZ3JhbmQgbcOpbmFnZSBkZSBXaW5kb3dzIDogdHUgY2hvaXNpcywgaWwgcmFuZ2UuPC9kaXY+PC9kaXY+CiAgPGRpdiBjbGFzcz0ibWV0YSIgaWQ9Im1ldGEiPjwvZGl2Pgo8L2Rpdj48L2Rpdj4KCjxkaXYgY2xhc3M9IndyYXAiPgogIDxuYXYgaWQ9Im5hdiI+PC9uYXY+CiAgPG1haW4+CiAgICA8ZGl2IGNsYXNzPSJkaXNrcyIgaWQ9ImRpc2tzIj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9ImNvbnRyb2xzIj4KICAgICAgPGRpdiBjbGFzcz0iciI+CiAgICAgICAgPGxhYmVsIGZvcj0iZHJpdmUiPkRlc3RpbmF0aW9uIGRlcyBkw6lwbGFjZW1lbnRzIDo8L2xhYmVsPgogICAgICAgIDxzZWxlY3QgaWQ9ImRyaXZlIj48L3NlbGVjdD4KICAgICAgICA8aW5wdXQgdHlwZT0idGV4dCIgaWQ9ImRlc3RSb290IiBzcGVsbGNoZWNrPSJmYWxzZSI+CiAgICAgIDwvZGl2PgogICAgICA8c21hbGw+Q2hhcXVlIMOpbMOpbWVudCByw6lnbMOpIHN1ciDCqyBEw6lwbGFjZXIgwrsgdmEgZGFucyBjZSBkb3NzaWVyIGVuIGdhcmRhbnQgc29uIGFyYm9yZXNjZW5jZS4gVHUgcGV1eCBjaGFuZ2VyIGxlIGNoZW1pbiDDqWzDqW1lbnQgcGFyIMOpbMOpbWVudC48L3NtYWxsPgogICAgICA8ZGl2IGNsYXNzPSJyIj4KICAgICAgICA8aW5wdXQgdHlwZT0ic2VhcmNoIiBpZD0iZmlsdGVyIiBwbGFjZWhvbGRlcj0iRmlsdHJlciBsYSBsaXN0ZSAobm9tLCBjaGVtaW4sIMOpZGl0ZXVy4oCmKSI+CiAgICAgICAgPGxhYmVsIGNsYXNzPSJjaGsiPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgaWQ9Im9ubHlDaG9zZW4iPiBBZmZpY2hlciBzZXVsZW1lbnQgbGVzIMOpbMOpbWVudHMgY2hvaXNpczwvbGFiZWw+CiAgICAgICAgPGxhYmVsIGNsYXNzPSJjaGsiPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgaWQ9InJlc3RvcmVQb2ludCIgY2hlY2tlZD4gQ3LDqWVyIHVuIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBhdmFudDwvbGFiZWw+CiAgICAgIDwvZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGlkPSJhZnRlciI+CiAgICAgIDxiPlNjcmlwdCBnw6luw6lyw6kgOiBEZWJhcnJhcy1BcHBsaXF1ZXIucHMxPC9iPiAoZGFucyB0b24gZG9zc2llciBkZSB0w6lsw6ljaGFyZ2VtZW50cykuPGJyPgogICAgICBPdXZyZSBQb3dlclNoZWxsIGV0IGxhbmNlIDoKICAgICAgPGNvZGU+cG93ZXJzaGVsbCAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSAiJGVudjpVU0VSUFJPRklMRVxEb3dubG9hZHNcRGViYXJyYXMtQXBwbGlxdWVyLnBzMSI8L2NvZGU+CiAgICAgIElsIGRlbWFuZGVyYSBsZXMgZHJvaXRzIGFkbWluaXN0cmF0ZXVyLCBhZmZpY2hlcmEgdG91dCBjZSBxdWkgdmEgw6p0cmUgZmFpdCBldCBhdHRlbmRyYSBxdWUgdHUgdGFwZXMgPGI+T1VJPC9iPi4KICAgICAgSm91cm5hbCwgc2F1dmVnYXJkZXMgZXQgc2NyaXB0IGRlIHJlc3RhdXJhdGlvbiA6IDxiPkM6XFByb2dyYW1EYXRhXERlYmFycmFzPC9iPi4KICAgIDwvZGl2PgogICAgPGRpdiBpZD0ic2VjdGlvbnMiPjwvZGl2PgogIDwvbWFpbj4KPC9kaXY+Cgo8Zm9vdGVyPgogIDxkaXYgY2xhc3M9InMgY2QiPlN1cHByaW1lciA6IDxiIGlkPSJmRGVsIj4wPC9iPjwvZGl2PgogIDxkaXYgY2xhc3M9InMgY20iPkTDqXBsYWNlciA6IDxiIGlkPSJmTW92Ij4wPC9iPjwvZGl2PgogIDxkaXYgY2xhc3M9InMgY3MiPkNoYW5nZW1lbnRzIHN5c3TDqG1lIDogPGIgaWQ9ImZTeXMiPjA8L2I+PC9kaXY+CiAgPGRpdiBjbGFzcz0icyI+PGIgaWQ9ImZOIj4wPC9iPiDDqWzDqW1lbnRzPC9kaXY+CiAgPGJ1dHRvbiBpZD0iZ2VuIj5Hw6luw6lyZXIgbGUgc2NyaXB0PC9idXR0b24+CjwvZm9vdGVyPgoKPHNjcmlwdCB0eXBlPSJ0ZXh0L3BsYWluIiBpZD0iZW5naW5lIj4jID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQojICBEZWJhcnJhcy1BcHBsaXF1ZXIucHMxIDogZ8OpbsOpcsOpIHBhciBsYSBwYWdlIERlYmFycmFzCiMgIGh0dHBzOi8vZ2l0aHViLmNvbS9mcmFua3lkb29keS9kZWJhcnJhcyAgIChsaWNlbmNlIE1JVCkKIyAgQXBwbGlxdWUgdW5pcXVlbWVudCBsZXMgY2hvaXggZmFpdHMgZGFucyBsYSBwYWdlLCBhcHLDqHMgY29uZmlybWF0aW9uLgojID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQokaXNBZG1pbiA9IChbU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NQcmluY2lwYWxdW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzSWRlbnRpdHldOjpHZXRDdXJyZW50KCkpLklzSW5Sb2xlKFtTZWN1cml0eS5QcmluY2lwYWwuV2luZG93c0J1aWx0SW5Sb2xlXTo6QWRtaW5pc3RyYXRvcikKaWYgKC1ub3QgJGlzQWRtaW4pIHsKICAgIFN0YXJ0LVByb2Nlc3MgcG93ZXJzaGVsbC5leGUgLVZlcmIgUnVuQXMgLUFyZ3VtZW50TGlzdCAiLU5vUHJvZmlsZSAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSBgIiRQU0NvbW1hbmRQYXRoYCIiCiAgICBleGl0Cn0KJEVycm9yQWN0aW9uUHJlZmVyZW5jZSA9ICdDb250aW51ZScKJGpzb24gPSBbVGV4dC5FbmNvZGluZ106OlVURjguR2V0U3RyaW5nKFtDb252ZXJ0XTo6RnJvbUJhc2U2NFN0cmluZygnX19TRUxFQ1RJT05fQjY0X18nKSkKJHNlbCAgPSAkanNvbiB8IENvbnZlcnRGcm9tLUpzb24KJFN5cyAgPSAkc2VsLnN5c0RyaXZlCiRTaWQgID0gJHNlbC5zaWQKJFByb2YgPSAkc2VsLnByb2ZpbGUKJEhLVSAgPSAiUmVnaXN0cnk6OkhLRVlfVVNFUlNcJFNpZCIKdHJ5IHsgJEhvc3QuVUkuUmF3VUkuV2luZG93VGl0bGUgPSAnRGViYXJyYXMgOiBhcHBsaWNhdGlvbiBkZXMgY2hvaXgnIH0gY2F0Y2gge30KCiRTdGFtcCAgPSBHZXQtRGF0ZSAtRm9ybWF0ICd5eXl5TU1kZC1ISG1tc3MnCiRCYXNlICAgPSBKb2luLVBhdGggJGVudjpQcm9ncmFtRGF0YSAnRGViYXJyYXMnCiRCayAgICAgPSBKb2luLVBhdGggJEJhc2UgInNhdXZlZ2FyZGUtJFN0YW1wIgpOZXctSXRlbSAtSXRlbVR5cGUgRGlyZWN0b3J5IC1Gb3JjZSAtUGF0aCAkQmsgfCBPdXQtTnVsbAokTG9nICAgICA9IEpvaW4tUGF0aCAkQmsgJ2pvdXJuYWwudHh0JwokUmVzdG9yZSA9IEpvaW4tUGF0aCAkQmsgJ1Jlc3RhdXJlci5wczEnCiRzY3JpcHQ6cmVzdGFydEV4cGxvcmVyID0gJGZhbHNlCiRzY3JpcHQ6cmVzdG9yZUluaXQgPSAkZmFsc2UKCmZ1bmN0aW9uIEwoW3N0cmluZ10kbSwgW3N0cmluZ10kYyA9ICdHcmF5JykgewogICAgJGxpbmUgPSAnW3swfV0gezF9JyAtZiAoR2V0LURhdGUgLUZvcm1hdCAnSEg6bW06c3MnKSwgJG0KICAgICRjb2wgPSAkYwogICAgaWYgKCRtLlN0YXJ0c1dpdGgoJ09LJykpIHsgJGNvbCA9ICdHcmVlbicgfSBlbHNlaWYgKCRtLlN0YXJ0c1dpdGgoJ0VSUicpKSB7ICRjb2wgPSAnUmVkJyB9IGVsc2VpZiAoJG0uU3RhcnRzV2l0aCgnLi4nKSkgeyAkY29sID0gJ0RhcmtHcmF5JyB9CiAgICBXcml0ZS1Ib3N0ICRsaW5lIC1Gb3JlZ3JvdW5kQ29sb3IgJGNvbAogICAgQWRkLUNvbnRlbnQgLVBhdGggJExvZyAtVmFsdWUgJGxpbmUgLUVuY29kaW5nIFVURjgKfQoKZnVuY3Rpb24gUihbc3RyaW5nXSRsaW5lKSB7CiAgICBpZiAoLW5vdCAkc2NyaXB0OnJlc3RvcmVJbml0KSB7CiAgICAgICAgU2V0LUNvbnRlbnQgLVBhdGggJFJlc3RvcmUgLUVuY29kaW5nIFVURjggLVZhbHVlIEAnCiMgRGViYXJyYXMgOiByZXN0YXVyYXRpb24gZGVzIHNlcnZpY2VzLCBwcm9ncmFtbWVzIGF1IGTDqW1hcnJhZ2UsIHTDomNoZXMgZXQgcsOpZ2xhZ2VzIG1vZGlmacOpcy4KIyBMYW5jZSBjZSBmaWNoaWVyIGF2ZWMgOiBwb3dlcnNoZWxsIC1FeGVjdXRpb25Qb2xpY3kgQnlwYXNzIC1GaWxlIC5cUmVzdGF1cmVyLnBzMQokaXNBZG1pbiA9IChbU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NQcmluY2lwYWxdW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzSWRlbnRpdHldOjpHZXRDdXJyZW50KCkpLklzSW5Sb2xlKFtTZWN1cml0eS5QcmluY2lwYWwuV2luZG93c0J1aWx0SW5Sb2xlXTo6QWRtaW5pc3RyYXRvcikKaWYgKC1ub3QgJGlzQWRtaW4pIHsgU3RhcnQtUHJvY2VzcyBwb3dlcnNoZWxsLmV4ZSAtVmVyYiBSdW5BcyAtQXJndW1lbnRMaXN0ICItTm9Qcm9maWxlIC1FeGVjdXRpb25Qb2xpY3kgQnlwYXNzIC1GaWxlIGAiJFBTQ29tbWFuZFBhdGhgIiI7IGV4aXQgfQokRXJyb3JBY3Rpb25QcmVmZXJlbmNlID0gJ0NvbnRpbnVlJwokaGVyZSA9IFNwbGl0LVBhdGggLVBhcmVudCAkUFNDb21tYW5kUGF0aAonQAogICAgICAgICRzY3JpcHQ6cmVzdG9yZUluaXQgPSAkdHJ1ZQogICAgfQogICAgQWRkLUNvbnRlbnQgLVBhdGggJFJlc3RvcmUgLUVuY29kaW5nIFVURjggLVZhbHVlICRsaW5lCn0KZnVuY3Rpb24gUShbc3RyaW5nXSRzKSB7IHJldHVybiAiJyIgKyAkcy5SZXBsYWNlKCInIiwgIicnIikgKyAiJyIgfQoKIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gZmljaGllcnMKZnVuY3Rpb24gUmVtb3ZlLURpcihbc3RyaW5nXSRwKSB7CiAgICAkaXQgPSBHZXQtSXRlbSAtTGl0ZXJhbFBhdGggJHAgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlCiAgICBpZiAoLW5vdCAkaXQpIHsgcmV0dXJuIH0KICAgIGlmICgkaXQuQXR0cmlidXRlcyAtYmFuZCBbSU8uRmlsZUF0dHJpYnV0ZXNdOjpSZXBhcnNlUG9pbnQpIHsgdHJ5IHsgW0lPLkRpcmVjdG9yeV06OkRlbGV0ZSgkcCkgfSBjYXRjaCB7fSA7IHJldHVybiB9CiAgICAmIGNtZC5leGUgL2MgInJkIC9zIC9xIGAiJHBgIiIgMj4kbnVsbCB8IE91dC1OdWxsCn0KZnVuY3Rpb24gQ2xlYXItQ29udGVudHMoW3N0cmluZ10kcCkgewogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApKSB7IHJldHVybiB9CiAgICBpZiAoLW5vdCAoR2V0LUl0ZW0gLUxpdGVyYWxQYXRoICRwIC1Gb3JjZSkuUFNJc0NvbnRhaW5lcikgeyBSZW1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggJHAgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlOyBMICJPSyAgc3VwcHJpbcOpIDogJHAiOyByZXR1cm4gfQogICAgR2V0LUNoaWxkSXRlbSAtTGl0ZXJhbFBhdGggJHAgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgRm9yRWFjaC1PYmplY3QgewogICAgICAgIGlmICgkXy5OYW1lIC1lcSAnZGVza3RvcC5pbmknKSB7IHJldHVybiB9CiAgICAgICAgaWYgKCRfLlBTSXNDb250YWluZXIpIHsgUmVtb3ZlLURpciAkXy5GdWxsTmFtZSB9IGVsc2UgeyBSZW1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggJF8uRnVsbE5hbWUgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIH0KICAgIH0KICAgIEwgIk9LICB2aWTDqSA6ICRwIgp9CmZ1bmN0aW9uIFJlbW92ZS1Qcm90ZWN0ZWQoW3N0cmluZ10kcCkgewogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApKSB7IHJldHVybiB9CiAgICBSZW1vdmUtRGlyICRwCiAgICBpZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkgewogICAgICAgIGZvcmVhY2ggKCRhIGluICdZJywgJ08nLCAnUycsICdKJykgeyAmIHRha2Vvd24uZXhlIC9GICRwIC9SIC9BIC9EICRhIDI+JjEgfCBPdXQtTnVsbDsgaWYgKCRMQVNURVhJVENPREUgLWVxIDApIHsgYnJlYWsgfSB9CiAgICAgICAgJiBpY2FjbHMuZXhlICRwIC9ncmFudCAnKlMtMS01LTMyLTU0NDpGJyAvVCAvQyAvUSAyPiYxIHwgT3V0LU51bGwKICAgICAgICBSZW1vdmUtRGlyICRwCiAgICB9CiAgICBpZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkgeyBMICIuLiAgc3VwcHJpbcOpIGVuIHBhcnRpZSAoZmljaGllcnMgdmVycm91aWxsw6lzKSA6ICRwIiB9IGVsc2UgeyBMICJPSyAgc3VwcHJpbcOpIDogJHAiIH0KfQpmdW5jdGlvbiBSZW1vdmUtQW55KFtzdHJpbmddJHApIHsKICAgICRpdCA9IEdldC1JdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUKICAgIGlmICgtbm90ICRpdCkgeyBMICItLSAgaW50cm91dmFibGUgOiAkcCI7IHJldHVybiB9CiAgICBpZiAoJGl0LlBTSXNDb250YWluZXIpIHsgUmVtb3ZlLURpciAkcCB9IGVsc2UgeyBSZW1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggJHAgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIH0KICAgIGlmIChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRwKSB7IEwgIi4uICBzdXBwcmltw6kgZW4gcGFydGllIDogJHAiIH0gZWxzZSB7IEwgIk9LICBzdXBwcmltw6kgOiAkcCIgfQp9CmZ1bmN0aW9uIFRlc3QtRGVzdChbc3RyaW5nXSRkc3QpIHsKICAgICRyb290ID0gW0lPLlBhdGhdOjpHZXRQYXRoUm9vdCgkZHN0KQogICAgaWYgKC1ub3QgJHJvb3QgLW9yIC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHJvb3QpKSB7IEwgIkVSUiBkZXN0aW5hdGlvbiBpbmFjY2Vzc2libGUgOiAkZHN0IjsgcmV0dXJuICRmYWxzZSB9CiAgICByZXR1cm4gJHRydWUKfQpmdW5jdGlvbiBJbnZva2UtUm9ibyhbc3RyaW5nXSRzcmMsIFtzdHJpbmddJGRzdCwgW2Jvb2xdJG1vdmUpIHsKICAgICRyYSA9IEAoJHNyYywgJGRzdCwgJy9FJywgJy9DT1BZOkRBVCcsICcvRENPUFk6VCcsICcvUjoxJywgJy9XOjEnLCAnL1hKJywgJy9ORkwnLCAnL05ETCcsICcvTlAnLCAnL05KSCcsICcvTkpTJykKICAgIGlmICgkbW92ZSkgeyAkcmEgKz0gJy9NT1ZFJyB9CiAgICAmIHJvYm9jb3B5LmV4ZSBAcmEgfCBPdXQtTnVsbAogICAgcmV0dXJuICRMQVNURVhJVENPREUKfQpmdW5jdGlvbiBNb3ZlLUtub3duRm9sZGVyKCRpdCkgewogICAgJHNyYyA9ICRpdC5wYXRoc1swXTsgJGRzdCA9ICRpdC5kZXN0CiAgICBpZiAoLW5vdCAoVGVzdC1EZXN0ICRkc3QpKSB7IHJldHVybiB9CiAgICBOZXctSXRlbSAtSXRlbVR5cGUgRGlyZWN0b3J5IC1Gb3JjZSAtUGF0aCAkZHN0IHwgT3V0LU51bGwKICAgIEwgIi4uICBkw6lwbGFjZW1lbnQgZGUgJHNyYyB2ZXJzICRkc3QgKHBldXQgw6p0cmUgbG9uZykiCiAgICAkcmMgPSBJbnZva2UtUm9ibyAkc3JjICRkc3QgJHRydWUKICAgIGlmICgkcmMgLWdlIDgpIHsgTCAiRVJSIGTDqXBsYWNlbWVudCBkZSAkc3JjIChjb2RlIHJvYm9jb3B5ICRyYykgOiBlbXBsYWNlbWVudCBXaW5kb3dzIGluY2hhbmfDqSI7IHJldHVybiB9CiAgICAkYmFzZSA9ICIkSEtVXFNvZnR3YXJlXE1pY3Jvc29mdFxXaW5kb3dzXEN1cnJlbnRWZXJzaW9uXEV4cGxvcmVyIgogICAgJG9sZCA9IChHZXQtSXRlbVByb3BlcnR5IC1QYXRoICIkYmFzZVxVc2VyIFNoZWxsIEZvbGRlcnMiIC1OYW1lICRpdC5yZWcpLigkaXQucmVnKQogICAgU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiJGJhc2VcVXNlciBTaGVsbCBGb2xkZXJzIiAtTmFtZSAkaXQucmVnIC1WYWx1ZSAkZHN0IC1UeXBlIEV4cGFuZFN0cmluZwogICAgU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiJGJhc2VcU2hlbGwgRm9sZGVycyIgLU5hbWUgJGl0LnJlZyAtVmFsdWUgJGRzdAogICAgUiAoIiMgRG9zc2llciDCqyAkKCRpdC5sYWJlbCkgwrsgOiBzZXMgZmljaGllcnMgc29udCBtYWludGVuYW50IGRhbnMgJGRzdC4gUG91ciByZXZlbmlyIMOgIGwnYW5jaWVuIGVtcGxhY2VtZW50LCBkw6lwbGFjZS1sZXMgZXQgbGFuY2UgOiIpCiAgICBSICgiIyBTZXQtSXRlbVByb3BlcnR5IC1QYXRoICIgKyAoUSAiJGJhc2VcVXNlciBTaGVsbCBGb2xkZXJzIikgKyAiIC1OYW1lICIgKyAoUSAkaXQucmVnKSArICIgLVZhbHVlICIgKyAoUSAoW3N0cmluZ10kb2xkKSkgKyAiIC1UeXBlIEV4cGFuZFN0cmluZyIpCiAgICAkc2NyaXB0OnJlc3RhcnRFeHBsb3JlciA9ICR0cnVlCiAgICBMICJPSyAgJCgkaXQubGFiZWwpIC0+ICRkc3QgKGVtcGxhY2VtZW50IFdpbmRvd3MgbWlzIMOgIGpvdXIpIgp9CmZ1bmN0aW9uIE1vdmUtUGxhaW5EaXIoJGl0KSB7CiAgICAkc3JjID0gJGl0LnBhdGhzWzBdOyAkZHN0ID0gJGl0LmRlc3QKICAgIGlmICgtbm90IChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRzcmMpKSB7IEwgIi0tICBpbnRyb3V2YWJsZSA6ICRzcmMiOyByZXR1cm4gfQogICAgaWYgKC1ub3QgKFRlc3QtRGVzdCAkZHN0KSkgeyByZXR1cm4gfQogICAgTmV3LUl0ZW0gLUl0ZW1UeXBlIERpcmVjdG9yeSAtRm9yY2UgLVBhdGggJGRzdCB8IE91dC1OdWxsCiAgICBMICIuLiAgZMOpcGxhY2VtZW50IGRlICRzcmMgdmVycyAkZHN0IgogICAgJHJjID0gSW52b2tlLVJvYm8gJHNyYyAkZHN0ICR0cnVlCiAgICBpZiAoJHJjIC1nZSA4KSB7IEwgIkVSUiBkw6lwbGFjZW1lbnQgZGUgJHNyYyAoY29kZSByb2JvY29weSAkcmMpIDogdW5lIHBhcnRpZSBlc3QgcGV1dC3DqnRyZSByZXN0w6llIGVuIHBsYWNlIiB9IGVsc2UgeyBMICJPSyAgZG9zc2llciBkw6lwbGFjw6kgOiAkc3JjIC0+ICRkc3QiIH0KfQpmdW5jdGlvbiBNb3ZlLVdpdGhMaW5rKCRpdCkgewogICAgJHNyYyA9ICRpdC5wYXRoc1swXTsgJGRzdCA9ICRpdC5kZXN0CiAgICAkY3VyID0gR2V0LUl0ZW0gLUxpdGVyYWxQYXRoICRzcmMgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlCiAgICBpZiAoLW5vdCAkY3VyKSB7IEwgIi0tICBpbnRyb3V2YWJsZSA6ICRzcmMiOyByZXR1cm4gfQogICAgaWYgKCRjdXIuQXR0cmlidXRlcyAtYmFuZCBbSU8uRmlsZUF0dHJpYnV0ZXNdOjpSZXBhcnNlUG9pbnQpIHsgTCAiLS0gIGTDqWrDoCB1biBsaWVuIDogJHNyYyI7IHJldHVybiB9CiAgICBpZiAoLW5vdCAoVGVzdC1EZXN0ICRkc3QpKSB7IHJldHVybiB9CiAgICBOZXctSXRlbSAtSXRlbVR5cGUgRGlyZWN0b3J5IC1Gb3JjZSAtUGF0aCAkZHN0IHwgT3V0LU51bGwKICAgIEwgIi4uICBjb3BpZSBkZSAkc3JjIHZlcnMgJGRzdCAocGV1dCDDqnRyZSBsb25nKSIKICAgICRyYyA9IEludm9rZS1Sb2JvICRzcmMgJGRzdCAkZmFsc2UKICAgIGlmICgkcmMgLWdlIDgpIHsgTCAiRVJSIGNvcGllIGRlICRzcmMgKGNvZGUgJHJjKSA6IHJpZW4gbidhIMOpdMOpIGNoYW5nw6kiOyBSZW1vdmUtRGlyICRkc3Q7IHJldHVybiB9CiAgICAkb2xkTmFtZSA9IChTcGxpdC1QYXRoICRzcmMgLUxlYWYpICsgJy5fX2RlYmFycmFzX2FuY2llbicKICAgICRvbGQgPSBKb2luLVBhdGggKFNwbGl0LVBhdGggJHNyYyAtUGFyZW50KSAkb2xkTmFtZQogICAgdHJ5IHsgUmVuYW1lLUl0ZW0gLUxpdGVyYWxQYXRoICRzcmMgLU5ld05hbWUgJG9sZE5hbWUgLUVycm9yQWN0aW9uIFN0b3AgfQogICAgY2F0Y2ggeyBMICJFUlIgJHNyYyBlc3QgZW4gY291cnMgZCd1dGlsaXNhdGlvbiA6IGZlcm1lIGxlIHByb2dyYW1tZSBldCByZWxhbmNlLiBDb3BpZSBhbm51bMOpZS4iOyBSZW1vdmUtRGlyICRkc3Q7IHJldHVybiB9CiAgICAmIGNtZC5leGUgL2MgIm1rbGluayAvSiBgIiRzcmNgIiBgIiRkc3RgIiIgMj4mMSB8IE91dC1OdWxsCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkc3JjKSkgewogICAgICAgIEwgIkVSUiBsaWVuIGltcG9zc2libGUgcG91ciAkc3JjIDogcmV0b3VyIMOgIGwnw6l0YXQgaW5pdGlhbCIKICAgICAgICBSZW5hbWUtSXRlbSAtTGl0ZXJhbFBhdGggJG9sZCAtTmV3TmFtZSAoU3BsaXQtUGF0aCAkc3JjIC1MZWFmKTsgUmVtb3ZlLURpciAkZHN0OyByZXR1cm4KICAgIH0KICAgIFJlbW92ZS1EaXIgJG9sZAogICAgTCAiT0sgICRzcmMgLT4gJGRzdCAobGllbiBjcsOpw6ksIGxlcyBwcm9ncmFtbWVzIGNvbnRpbnVlbnQgZGUgZm9uY3Rpb25uZXIpIgp9CmZ1bmN0aW9uIE1vdmUtRmlsZXMoJGl0KSB7CiAgICBmb3JlYWNoICgkc3JjIGluICRpdC5wYXRocykgewogICAgICAgIGlmICgtbm90IChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRzcmMpKSB7IEwgIi0tICBpbnRyb3V2YWJsZSA6ICRzcmMiOyBjb250aW51ZSB9CiAgICAgICAgJGRzdCA9ICRpdC5kZXN0CiAgICAgICAgaWYgKCRpdC5raW5kIC1lcSAnZmlsZXMnKSB7ICRkc3QgPSBKb2luLVBhdGggJGl0LmRlc3QgKFNwbGl0LVBhdGggJHNyYyAtTGVhZikgfQogICAgICAgIGlmICgtbm90IChUZXN0LURlc3QgJGRzdCkpIHsgcmV0dXJuIH0KICAgICAgICBOZXctSXRlbSAtSXRlbVR5cGUgRGlyZWN0b3J5IC1Gb3JjZSAtUGF0aCAoU3BsaXQtUGF0aCAkZHN0IC1QYXJlbnQpIHwgT3V0LU51bGwKICAgICAgICB0cnkgeyBNb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRzcmMgLURlc3RpbmF0aW9uICRkc3QgLUZvcmNlIC1FcnJvckFjdGlvbiBTdG9wOyBMICJPSyAgZmljaGllciBkw6lwbGFjw6kgOiAkc3JjIC0+ICRkc3QiIH0KICAgICAgICBjYXRjaCB7IEwgIkVSUiBmaWNoaWVyICRzcmMgOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfQogICAgfQp9CgojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBzZXJ2aWNlcwpmdW5jdGlvbiBTZXQtU3ZjKCRpdCkgewogICAgJG4gPSAkaXQubmFtZTsgJGtleSA9ICJIS0xNOlxTWVNURU1cQ3VycmVudENvbnRyb2xTZXRcU2VydmljZXNcJG4iCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoICRrZXkpKSB7IEwgIi0tICBzZXJ2aWNlICRuIGFic2VudCI7IHJldHVybiB9CiAgICAkcCA9IEdldC1JdGVtUHJvcGVydHkgJGtleQogICAgJG9yaWcgPSAnZGVtYW5kJwogICAgaWYgKCRwLlN0YXJ0IC1lcSAyKSB7IGlmICgkcC5EZWxheWVkQXV0b3N0YXJ0IC1lcSAxKSB7ICRvcmlnID0gJ2RlbGF5ZWQtYXV0bycgfSBlbHNlIHsgJG9yaWcgPSAnYXV0bycgfSB9CiAgICBlbHNlaWYgKCRwLlN0YXJ0IC1lcSA0KSB7ICRvcmlnID0gJ2Rpc2FibGVkJyB9CiAgICBpZiAoJGl0LmNob2ljZSAtZXEgJ2RlbGV0ZScpIHsKICAgICAgICAkcmVnID0gSm9pbi1QYXRoICRCayAic2VydmljZS0kbi5yZWciCiAgICAgICAgJiByZWcuZXhlIGV4cG9ydCAiSEtMTVxTWVNURU1cQ3VycmVudENvbnRyb2xTZXRcU2VydmljZXNcJG4iICRyZWcgL3kgMj4mMSB8IE91dC1OdWxsCiAgICAgICAgU3RvcC1TZXJ2aWNlIC1OYW1lICRuIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQogICAgICAgICRyID0gJiBzYy5leGUgZGVsZXRlICRuIDI+JjEKICAgICAgICBpZiAoJExBU1RFWElUQ09ERSAtZXEgMCkgewogICAgICAgICAgICBSICgicmVnLmV4ZSBpbXBvcnQgKEpvaW4tUGF0aCBgJGhlcmUgIiArIChRICJzZXJ2aWNlLSRuLnJlZyIpICsgIikgfCBPdXQtTnVsbCAgICMgc2VydmljZSAkbiAocmVkw6ltYXJyYWdlIHJlcXVpcykiKQogICAgICAgICAgICBMICJPSyAgc2VydmljZSBzdXBwcmltw6kgOiAkbiAoJCgkaXQubGFiZWwpKSA7IHNhdXZlZ2FyZGUgOiAkcmVnIgogICAgICAgIH0gZWxzZSB7IEwgIkVSUiBzdXBwcmVzc2lvbiBkdSBzZXJ2aWNlICRuIDogJHIiIH0KICAgICAgICByZXR1cm4KICAgIH0KICAgICR0YXJnZXQgPSAnZGlzYWJsZWQnOyBpZiAoJGl0LmNob2ljZSAtZXEgJ21hbnVhbCcpIHsgJHRhcmdldCA9ICdkZW1hbmQnIH0KICAgIGlmICgkb3JpZyAtZXEgJHRhcmdldCkgeyBMICItLSAgc2VydmljZSAkbiBkw6lqw6AgcsOpZ2zDqSI7IHJldHVybiB9CiAgICBpZiAoJHRhcmdldCAtZXEgJ2Rpc2FibGVkJykgeyBTdG9wLVNlcnZpY2UgLU5hbWUgJG4gLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIH0KICAgICRyID0gJiBzYy5leGUgY29uZmlnICRuIHN0YXJ0PSAkdGFyZ2V0IDI+JjEKICAgIGlmICgkTEFTVEVYSVRDT0RFIC1uZSAwKSB7CiAgICAgICAgJHZhbCA9IDQ7IGlmICgkdGFyZ2V0IC1lcSAnZGVtYW5kJykgeyAkdmFsID0gMyB9CiAgICAgICAgdHJ5IHsgU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAka2V5IC1OYW1lIFN0YXJ0IC1WYWx1ZSAkdmFsIC1FcnJvckFjdGlvbiBTdG9wIH0gY2F0Y2ggeyBMICJFUlIgc2VydmljZSAkbiBwcm90w6lnw6kgOiAkciI7IHJldHVybiB9CiAgICB9CiAgICBSICgic2MuZXhlIGNvbmZpZyAiICsgKFEgJG4pICsgIiBzdGFydD0gJG9yaWcgfCBPdXQtTnVsbCIpCiAgICBMICJPSyAgc2VydmljZSAkbiAtPiAkdGFyZ2V0ICgkKCRpdC5sYWJlbCkpIgp9CgojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBkw6ltYXJyYWdlCmZ1bmN0aW9uIFNldC1TdGFydHVwKCRpdCkgewogICAgJGJhc2UgPSAnXFNvZnR3YXJlXE1pY3Jvc29mdFxXaW5kb3dzXEN1cnJlbnRWZXJzaW9uXEV4cGxvcmVyXFN0YXJ0dXBBcHByb3ZlZFwnCiAgICAkYXBNYXAgID0gQHsgJ0hLQ1UnID0gIiRIS1UkKCRiYXNlKVJ1biI7ICdIS0xNJyA9ICJIS0xNOiQoJGJhc2UpUnVuIjsgJ0hLTE0zMicgPSAiSEtMTTokKCRiYXNlKVJ1bjMyIjsgJ1VzZXJGb2xkZXInID0gIiRIS1UkKCRiYXNlKVN0YXJ0dXBGb2xkZXIiOyAnQ29tbW9uRm9sZGVyJyA9ICJIS0xNOiQoJGJhc2UpU3RhcnR1cEZvbGRlciIgfQogICAgJHJ1bk1hcCA9IEB7ICdIS0NVJyA9ICIkSEtVXFNvZnR3YXJlXE1pY3Jvc29mdFxXaW5kb3dzXEN1cnJlbnRWZXJzaW9uXFJ1biI7ICdIS0xNJyA9ICdIS0xNOlxTb2Z0d2FyZVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxSdW4nOyAnSEtMTTMyJyA9ICdIS0xNOlxTb2Z0d2FyZVxXT1c2NDMyTm9kZVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxSdW4nIH0KICAgIGlmICgkaXQuY2hvaWNlIC1lcSAnZGlzYWJsZScpIHsKICAgICAgICAkayA9ICRhcE1hcFskaXQuaGl2ZV0KICAgICAgICBpZiAoLW5vdCAoVGVzdC1QYXRoICRrKSkgeyBOZXctSXRlbSAtUGF0aCAkayAtRm9yY2UgfCBPdXQtTnVsbCB9CiAgICAgICAgTmV3LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAkayAtTmFtZSAkaXQubmFtZSAtUHJvcGVydHlUeXBlIEJpbmFyeSAtVmFsdWUgKFtieXRlW11dKDMsMCwwLDAsMCwwLDAsMCwwLDAsMCwwKSkgLUZvcmNlIHwgT3V0LU51bGwKICAgICAgICBSICgiTmV3LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgJGspICsgIiAtTmFtZSAiICsgKFEgJGl0Lm5hbWUpICsgIiAtUHJvcGVydHlUeXBlIEJpbmFyeSAtVmFsdWUgKFtieXRlW11dKDIsMCwwLDAsMCwwLDAsMCwwLDAsMCwwKSkgLUZvcmNlIHwgT3V0LU51bGwiKQogICAgICAgIEwgIk9LICBkw6ltYXJyYWdlIGF1dG9tYXRpcXVlIGTDqXNhY3RpdsOpIDogJCgkaXQubmFtZSkiCiAgICAgICAgcmV0dXJuCiAgICB9CiAgICBpZiAoJHJ1bk1hcC5Db250YWluc0tleSgkaXQuaGl2ZSkpIHsKICAgICAgICAkcmsgPSAkcnVuTWFwWyRpdC5oaXZlXQogICAgICAgIFJlbW92ZS1JdGVtUHJvcGVydHkgLVBhdGggJHJrIC1OYW1lICRpdC5uYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlCiAgICAgICAgUiAoIk5ldy1JdGVtUHJvcGVydHkgLVBhdGggIiArIChRICRyaykgKyAiIC1OYW1lICIgKyAoUSAkaXQubmFtZSkgKyAiIC1WYWx1ZSAiICsgKFEgKFtzdHJpbmddJGl0LmV4dHJhKSkgKyAiIC1Qcm9wZXJ0eVR5cGUgU3RyaW5nIC1Gb3JjZSB8IE91dC1OdWxsIikKICAgICAgICBMICJPSyAgZW50csOpZSBkZSBkw6ltYXJyYWdlIHN1cHByaW3DqWUgOiAkKCRpdC5uYW1lKSIKICAgIH0gZWxzZSB7CiAgICAgICAgJHNyYyA9ICRpdC5wYXRoc1swXQogICAgICAgICRkc3QgPSBKb2luLVBhdGggJEJrICgnZGVtYXJyYWdlLScgKyAoU3BsaXQtUGF0aCAkc3JjIC1MZWFmKSkKICAgICAgICB0cnkgeyBNb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRzcmMgLURlc3RpbmF0aW9uICRkc3QgLUZvcmNlIC1FcnJvckFjdGlvbiBTdG9wCiAgICAgICAgICAgICAgUiAoIk1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggKEpvaW4tUGF0aCBgJGhlcmUgIiArIChRIChTcGxpdC1QYXRoICRkc3QgLUxlYWYpKSArICIpIC1EZXN0aW5hdGlvbiAiICsgKFEgJHNyYykgKyAiIC1Gb3JjZSIpCiAgICAgICAgICAgICAgTCAiT0sgIHJhY2NvdXJjaSBkZSBkw6ltYXJyYWdlIHJldGlyw6kgOiAkc3JjIiB9CiAgICAgICAgY2F0Y2ggeyBMICJFUlIgcmFjY291cmNpICRzcmMgOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfQogICAgfQp9CgojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSB0w6JjaGVzCmZ1bmN0aW9uIFNldC1UYXNrKCRpdCkgewogICAgJHQgPSBHZXQtU2NoZWR1bGVkVGFzayAtVGFza1BhdGggJGl0LmhpdmUgLVRhc2tOYW1lICRpdC5uYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlCiAgICBpZiAoLW5vdCAkdCkgeyBMICItLSAgdMOiY2hlIGludHJvdXZhYmxlIDogJCgkaXQuaGl2ZSkkKCRpdC5uYW1lKSI7IHJldHVybiB9CiAgICBpZiAoJGl0LmNob2ljZSAtZXEgJ2Rpc2FibGUnKSB7CiAgICAgICAgdHJ5IHsgRGlzYWJsZS1TY2hlZHVsZWRUYXNrIC1JbnB1dE9iamVjdCAkdCAtRXJyb3JBY3Rpb24gU3RvcCB8IE91dC1OdWxsCiAgICAgICAgICAgICAgUiAoIkVuYWJsZS1TY2hlZHVsZWRUYXNrIC1UYXNrUGF0aCAiICsgKFEgJGl0LmhpdmUpICsgIiAtVGFza05hbWUgIiArIChRICRpdC5uYW1lKSArICIgfCBPdXQtTnVsbCIpCiAgICAgICAgICAgICAgTCAiT0sgIHTDomNoZSBkw6lzYWN0aXbDqWUgOiAkKCRpdC5oaXZlKSQoJGl0Lm5hbWUpIiB9CiAgICAgICAgY2F0Y2ggeyBMICJFUlIgdMOiY2hlICQoJGl0Lm5hbWUpIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0KICAgICAgICByZXR1cm4KICAgIH0KICAgICR4bWxGaWxlID0gSm9pbi1QYXRoICRCayAoJ3RhY2hlLScgKyAoJGl0Lm5hbWUgLXJlcGxhY2UgJ1tcXC86Kj8iPD58XScsICdfJykgKyAnLnhtbCcpCiAgICBFeHBvcnQtU2NoZWR1bGVkVGFzayAtVGFza1BhdGggJGl0LmhpdmUgLVRhc2tOYW1lICRpdC5uYW1lIHwgU2V0LUNvbnRlbnQgLVBhdGggJHhtbEZpbGUgLUVuY29kaW5nIFVuaWNvZGUKICAgIHRyeSB7IFVucmVnaXN0ZXItU2NoZWR1bGVkVGFzayAtVGFza1BhdGggJGl0LmhpdmUgLVRhc2tOYW1lICRpdC5uYW1lIC1Db25maXJtOiRmYWxzZSAtRXJyb3JBY3Rpb24gU3RvcAogICAgICAgICAgUiAoIlJlZ2lzdGVyLVNjaGVkdWxlZFRhc2sgLVhtbCAoR2V0LUNvbnRlbnQgLVJhdyAoSm9pbi1QYXRoIGAkaGVyZSAiICsgKFEgKFNwbGl0LVBhdGggJHhtbEZpbGUgLUxlYWYpKSArICIpKSAtVGFza1BhdGggIiArIChRICRpdC5oaXZlKSArICIgLVRhc2tOYW1lICIgKyAoUSAkaXQubmFtZSkgKyAiIHwgT3V0LU51bGwiKQogICAgICAgICAgTCAiT0sgIHTDomNoZSBzdXBwcmltw6llIDogJCgkaXQuaGl2ZSkkKCRpdC5uYW1lKSIgfQogICAgY2F0Y2ggeyBMICJFUlIgdMOiY2hlICQoJGl0Lm5hbWUpIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0KfQoKIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gcHJvZ3JhbW1lcwpmdW5jdGlvbiBVbmluc3RhbGwtUHJvZ3JhbSgkaXQpIHsKICAgICRjbWQgPSBbc3RyaW5nXSRpdC5leHRyYTIKICAgICRxdWlldCA9ICR0cnVlCiAgICBpZiAoLW5vdCAkY21kKSB7ICRjbWQgPSBbc3RyaW5nXSRpdC5leHRyYTsgJHF1aWV0ID0gJGZhbHNlIH0KICAgIGlmICgkY21kIC1tYXRjaCAnKD9pKW1zaWV4ZWMoXC5leGUpP1xzKy9bSVhdXHMqKFx7WzAtOUEtRlwtXStcfSknKSB7CiAgICAgICAgTCAiLi4gIGTDqXNpbnN0YWxsYXRpb24gZGUgJCgkaXQubGFiZWwpIChXaW5kb3dzIEluc3RhbGxlcikiCiAgICAgICAgJHAgPSBTdGFydC1Qcm9jZXNzIG1zaWV4ZWMuZXhlIC1Bcmd1bWVudExpc3QgIi94ICQoJE1hdGNoZXNbMl0pIC9wYXNzaXZlIC9ub3Jlc3RhcnQiIC1XYWl0IC1QYXNzVGhydQogICAgICAgIEwgIk9LICAkKCRpdC5sYWJlbCkgOiBkw6lzaW5zdGFsbGF0aW9uIHRlcm1pbsOpZSAoY29kZSAkKCRwLkV4aXRDb2RlKSkiCiAgICAgICAgcmV0dXJuCiAgICB9CiAgICBMICIuLiAgZMOpc2luc3RhbGxhdGlvbiBkZSAkKCRpdC5sYWJlbCkkKGlmICgtbm90ICRxdWlldCkgeyAnIChzdWlzIGxlcyDDqXRhcGVzIGRlIHNvbiBhc3Npc3RhbnQgc2kgdW5lIGZlbsOqdHJlIHMnJ291dnJlKScgfSkiCiAgICAkcCA9IFN0YXJ0LVByb2Nlc3MgY21kLmV4ZSAtQXJndW1lbnRMaXN0ICgnL2MgIicgKyAkY21kICsgJyInKSAtV2FpdCAtUGFzc1RocnUKICAgIEwgIk9LICAkKCRpdC5sYWJlbCkgOiBkw6lzaW5zdGFsbGV1ciB0ZXJtaW7DqSAoY29kZSAkKCRwLkV4aXRDb2RlKSkiCn0KZnVuY3Rpb24gUmVtb3ZlLUFwcHgoJGl0KSB7CiAgICAkbiA9ICRpdC5uYW1lCiAgICBHZXQtQXBweFBhY2thZ2UgLUFsbFVzZXJzIC1OYW1lICRuIHwgRm9yRWFjaC1PYmplY3QgewogICAgICAgIHRyeSB7IFJlbW92ZS1BcHB4UGFja2FnZSAtUGFja2FnZSAkXy5QYWNrYWdlRnVsbE5hbWUgLUFsbFVzZXJzIC1FcnJvckFjdGlvbiBTdG9wIH0gY2F0Y2ggeyB0cnkgeyBSZW1vdmUtQXBweFBhY2thZ2UgLVBhY2thZ2UgJF8uUGFja2FnZUZ1bGxOYW1lIC1FcnJvckFjdGlvbiBTdG9wIH0gY2F0Y2ggeyBMICJFUlIgYXBwbGkgJG4gOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfSB9CiAgICB9CiAgICBHZXQtQXBweFByb3Zpc2lvbmVkUGFja2FnZSAtT25saW5lIHwgV2hlcmUtT2JqZWN0IHsgJF8uRGlzcGxheU5hbWUgLWVxICRuIH0gfCBGb3JFYWNoLU9iamVjdCB7IFJlbW92ZS1BcHB4UHJvdmlzaW9uZWRQYWNrYWdlIC1PbmxpbmUgLVBhY2thZ2VOYW1lICRfLlBhY2thZ2VOYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgT3V0LU51bGwgfQogICAgaWYgKEdldC1BcHB4UGFja2FnZSAtQWxsVXNlcnMgLU5hbWUgJG4pIHsgTCAiLi4gIGFwcGxpICRuIDogcmV0aXLDqWUgZW4gcGFydGllIiB9IGVsc2UgeyBMICJPSyAgYXBwbGkgcmV0aXLDqWUgOiAkKCRpdC5sYWJlbCkiIH0KfQoKIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gc3lzdMOobWUKZnVuY3Rpb24gU2V0LVJlZ1ZhbHVlKFtzdHJpbmddJFBhdGgsIFtzdHJpbmddJE5hbWUsICRWYWx1ZSwgW3N0cmluZ10kVHlwZSA9ICdEV29yZCcpIHsKICAgIGlmICgtbm90IChUZXN0LVBhdGggJFBhdGgpKSB7IE5ldy1JdGVtIC1QYXRoICRQYXRoIC1Gb3JjZSB8IE91dC1OdWxsIH0KICAgICRvbGQgPSAoR2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAkUGF0aCAtTmFtZSAkTmFtZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSkuJE5hbWUKICAgIGlmICgkbnVsbCAtZXEgJG9sZCkgeyBSICgiUmVtb3ZlLUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgJFBhdGgpICsgIiAtTmFtZSAiICsgKFEgJE5hbWUpICsgIiAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSIpIH0KICAgIGVsc2UgeyBSICgiU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgJFBhdGgpICsgIiAtTmFtZSAiICsgKFEgJE5hbWUpICsgIiAtVmFsdWUgIiArIChRIChbc3RyaW5nXSRvbGQpKSkgfQogICAgTmV3LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAkUGF0aCAtTmFtZSAkTmFtZSAtVmFsdWUgJFZhbHVlIC1Qcm9wZXJ0eVR5cGUgJFR5cGUgLUZvcmNlIHwgT3V0LU51bGwKfQpmdW5jdGlvbiBEaXNhYmxlLVN2Y1F1aWV0KFtzdHJpbmddJG4pIHsgU2V0LVN2YyAoW3BzY3VzdG9tb2JqZWN0XUB7IG5hbWUgPSAkbjsgY2hvaWNlID0gJ2Rpc2FibGUnOyBsYWJlbCA9ICRuIH0pIH0KCmZ1bmN0aW9uIERvLVN5cygkaXQpIHsKICAgIHN3aXRjaCAoJGl0Lm5hbWUpIHsKICAgICAgICAnaGliZXJuYXRlJyB7ICYgcG93ZXJjZmcuZXhlIC9oIG9mZjsgUiAncG93ZXJjZmcuZXhlIC9oIG9uJzsgTCAnT0sgIG1pc2UgZW4gdmVpbGxlIHByb2xvbmfDqWUgZMOpc2FjdGl2w6llJyB9CiAgICAgICAgJ2RucycgICAgICAgeyAmIGlwY29uZmlnLmV4ZSAvZmx1c2hkbnMgfCBPdXQtTnVsbDsgTCAnT0sgIGNhY2hlIEROUyB2aWTDqScgfQogICAgICAgICdwcmVmZXRjaCcgIHsgQ2xlYXItQ29udGVudHMgIiRlbnY6d2luZGlyXFByZWZldGNoIiB9CiAgICAgICAgJ2V2ZW50bG9ncycgeyAmIHdldnR1dGlsLmV4ZSBlbCB8IEZvckVhY2gtT2JqZWN0IHsgJiB3ZXZ0dXRpbC5leGUgY2wgIiRfIiAyPiRudWxsIH07IEwgJ09LICBqb3VybmF1eCBkJyfDqXbDqW5lbWVudHMgZWZmYWPDqXMnIH0KICAgICAgICAncmVzdG9yZXBvaW50cycgewogICAgICAgICAgICAkc2MgPSBAKEdldC1DaW1JbnN0YW5jZSBXaW4zMl9TaGFkb3dDb3B5IHwgU29ydC1PYmplY3QgSW5zdGFsbERhdGUpCiAgICAgICAgICAgIGlmICgkc2MuQ291bnQgLWd0IDEpIHsgJHNjIHwgU2VsZWN0LU9iamVjdCAtRmlyc3QgKCRzYy5Db3VudCAtIDEpIHwgRm9yRWFjaC1PYmplY3QgeyBSZW1vdmUtQ2ltSW5zdGFuY2UgLUlucHV0T2JqZWN0ICRfIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIH0gfQogICAgICAgICAgICBMICJPSyAgYW5jaWVucyBwb2ludHMgZGUgcmVzdGF1cmF0aW9uIHN1cHByaW3DqXMgKCQoW21hdGhdOjpNYXgoMCwgJHNjLkNvdW50IC0gMSkpKSIKICAgICAgICB9CiAgICAgICAgJ3RodW1icycgewogICAgICAgICAgICBTdG9wLVByb2Nlc3MgLU5hbWUgZXhwbG9yZXIgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlOyBTdGFydC1TbGVlcCAyCiAgICAgICAgICAgIEdldC1DaGlsZEl0ZW0gLVBhdGggKEpvaW4tUGF0aCAkUHJvZiAnQXBwRGF0YVxMb2NhbFxNaWNyb3NvZnRcV2luZG93c1xFeHBsb3JlcicpIC1GaWx0ZXIgJypjYWNoZV8qLmRiJyAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfCBSZW1vdmUtSXRlbSAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUKICAgICAgICAgICAgUmVtb3ZlLUl0ZW0gKEpvaW4tUGF0aCAkUHJvZiAnQXBwRGF0YVxMb2NhbFxJY29uQ2FjaGUuZGInKSAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUKICAgICAgICAgICAgJHNjcmlwdDpyZXN0YXJ0RXhwbG9yZXIgPSAkdHJ1ZQogICAgICAgICAgICBMICdPSyAgY2FjaGUgZGVzIG1pbmlhdHVyZXMgZXQgaWPDtG5lcyB2aWTDqScKICAgICAgICB9CiAgICAgICAgJ3RlbGVtZXRyeScgewogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJ0hLTE06XFNPRlRXQVJFXFBvbGljaWVzXE1pY3Jvc29mdFxXaW5kb3dzXERhdGFDb2xsZWN0aW9uJyAnQWxsb3dUZWxlbWV0cnknIDAKICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICdIS0xNOlxTT0ZUV0FSRVxQb2xpY2llc1xNaWNyb3NvZnRcV2luZG93c1xEYXRhQ29sbGVjdGlvbicgJ0RvTm90U2hvd0ZlZWRiYWNrTm90aWZpY2F0aW9ucycgMQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJ0hLTE06XFNPRlRXQVJFXFBvbGljaWVzXE1pY3Jvc29mdFxXaW5kb3dzXEFkdmVydGlzaW5nSW5mbycgJ0Rpc2FibGVkQnlHcm91cFBvbGljeScgMQogICAgICAgICAgICBEaXNhYmxlLVN2Y1F1aWV0ICdEaWFnVHJhY2snOyBEaXNhYmxlLVN2Y1F1aWV0ICdkbXdhcHB1c2hzZXJ2aWNlJwogICAgICAgICAgICBMICdPSyAgdMOpbMOpbcOpdHJpZSBkw6lzYWN0aXbDqWUnCiAgICAgICAgfQogICAgICAgICdub3VwZGF0ZScgewogICAgICAgICAgICAkd3UgPSAnSEtMTTpcU09GVFdBUkVcUG9saWNpZXNcTWljcm9zb2Z0XFdpbmRvd3NcV2luZG93c1VwZGF0ZScKICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICIkd3VcQVUiICdOb0F1dG9VcGRhdGUnIDEKICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICIkd3VcQVUiICdOb0F1dG9SZWJvb3RXaXRoTG9nZ2VkT25Vc2VycycgMQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJHd1ICdEaXNhYmxlV2luZG93c1VwZGF0ZUFjY2VzcycgMQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJHd1ICdTZXREaXNhYmxlVVhXVUFjY2VzcycgMQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJHd1ICdEb05vdENvbm5lY3RUb1dpbmRvd3NVcGRhdGVJbnRlcm5ldExvY2F0aW9ucycgMQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJHd1ICdFeGNsdWRlV1VEcml2ZXJzSW5RdWFsaXR5VXBkYXRlJyAxCiAgICAgICAgICAgIGZvcmVhY2ggKCRzIGluICd3dWF1c2VydicsICdVc29TdmMnLCAnRG9TdmMnKSB7IERpc2FibGUtU3ZjUXVpZXQgJHMgfQogICAgICAgICAgICBmb3JlYWNoICgkdHAgaW4gJ1xNaWNyb3NvZnRcV2luZG93c1xXaW5kb3dzVXBkYXRlXCcsICdcTWljcm9zb2Z0XFdpbmRvd3NcVXBkYXRlT3JjaGVzdHJhdG9yXCcpIHsKICAgICAgICAgICAgICAgIEdldC1TY2hlZHVsZWRUYXNrIC1UYXNrUGF0aCAkdHAgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfCBXaGVyZS1PYmplY3QgU3RhdGUgLW5lICdEaXNhYmxlZCcgfCBGb3JFYWNoLU9iamVjdCB7CiAgICAgICAgICAgICAgICAgICAgdHJ5IHsgRGlzYWJsZS1TY2hlZHVsZWRUYXNrIC1JbnB1dE9iamVjdCAkXyAtRXJyb3JBY3Rpb24gU3RvcCB8IE91dC1OdWxsOyBSICgiRW5hYmxlLVNjaGVkdWxlZFRhc2sgLVRhc2tQYXRoICIgKyAoUSAkXy5UYXNrUGF0aCkgKyAiIC1UYXNrTmFtZSAiICsgKFEgJF8uVGFza05hbWUpICsgIiB8IE91dC1OdWxsIikgfSBjYXRjaCB7fQogICAgICAgICAgICAgICAgfQogICAgICAgICAgICB9CiAgICAgICAgICAgIEwgJ09LICBXaW5kb3dzIFVwZGF0ZSBkw6lzYWN0aXbDqScKICAgICAgICB9CiAgICAgICAgJ2NsZWFubWdyJyB7CiAgICAgICAgICAgICR2YyA9ICdIS0xNOlxTT0ZUV0FSRVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxFeHBsb3JlclxWb2x1bWVDYWNoZXMnCiAgICAgICAgICAgIEdldC1DaGlsZEl0ZW0gJHZjIHwgRm9yRWFjaC1PYmplY3QgeyBOZXctSXRlbVByb3BlcnR5IC1QYXRoICRfLlBTUGF0aCAtTmFtZSAnU3RhdGVGbGFnczY1NTMnIC1WYWx1ZSAyIC1Qcm9wZXJ0eVR5cGUgRFdvcmQgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgT3V0LU51bGwgfQogICAgICAgICAgICBMICcuLiAgTmV0dG95YWdlIGRlIGRpc3F1ZSBXaW5kb3dzIGVuIGNvdXJzIChwbHVzaWV1cnMgbWludXRlcyBwb3NzaWJsZXMpJwogICAgICAgICAgICBTdGFydC1Qcm9jZXNzIGNsZWFubWdyLmV4ZSAtQXJndW1lbnRMaXN0ICcvc2FnZXJ1bjo2NTUzJyAtV2FpdAogICAgICAgICAgICBMICdPSyAgTmV0dG95YWdlIGRlIGRpc3F1ZSBXaW5kb3dzIHRlcm1pbsOpJwogICAgICAgIH0KICAgICAgICAnZGlzbScgICAgICB7IEwgJy4uICBESVNNIDogbmV0dG95YWdlIGRlIFdpblN4UyAoMTAgw6AgMzAgbWluKSc7ICYgRGlzbS5leGUgL09ubGluZSAvQ2xlYW51cC1JbWFnZSAvU3RhcnRDb21wb25lbnRDbGVhbnVwIC9Ob1Jlc3RhcnQ7IEwgIk9LICBESVNNIHRlcm1pbsOpIChjb2RlICRMQVNURVhJVENPREUpIiB9CiAgICAgICAgJ2Rpc21yZXNldCcgeyBMICcuLiAgRElTTSA6IG5ldHRveWFnZSBwcm9mb25kIC9SZXNldEJhc2UgKDEwIMOgIDQwIG1pbiknOyAmIERpc20uZXhlIC9PbmxpbmUgL0NsZWFudXAtSW1hZ2UgL1N0YXJ0Q29tcG9uZW50Q2xlYW51cCAvUmVzZXRCYXNlIC9Ob1Jlc3RhcnQ7IEwgIk9LICBESVNNIC9SZXNldEJhc2UgdGVybWluw6kgKGNvZGUgJExBU1RFWElUQ09ERSkiIH0KICAgICAgICAnY29tcGFjdG9zJyB7IEwgJy4uICBDb21wYWN0T1MgOiBjb21wcmVzc2lvbiBkZXMgZmljaGllcnMgV2luZG93cyAoMTAgw6AgMjAgbWluKSc7ICYgY29tcGFjdC5leGUgL0NvbXBhY3RPUzphbHdheXMgfCBPdXQtTnVsbDsgUiAnY29tcGFjdC5leGUgL0NvbXBhY3RPUzpuZXZlcic7IEwgJ09LICBDb21wYWN0T1MgYWN0aXbDqScgfQogICAgfQp9CgojID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09CiRpdGVtcyA9IEAoJHNlbC5pdGVtcykKJGJ5Q2hvaWNlID0gJGl0ZW1zIHwgR3JvdXAtT2JqZWN0IGNob2ljZQokbGFiZWwgPSBAeyBkZWxldGUgPSAnU3VwcHJpbWVyJzsgbW92ZSA9ICdEw6lwbGFjZXInOyBkaXNhYmxlID0gJ0TDqXNhY3RpdmVyJzsgbWFudWFsID0gJ1Bhc3NlciBlbiBtYW51ZWwnOyB1bmluc3RhbGwgPSAnRMOpc2luc3RhbGxlcic7IGFwcGx5ID0gJ0FwcGxpcXVlcicgfQpXcml0ZS1Ib3N0ICcnCldyaXRlLUhvc3QgJyAgPT09PT09PT09PT09PT09PT09IERFQkFSUkFTID09PT09PT09PT09PT09PT09PScgLUZvcmVncm91bmRDb2xvciBDeWFuCmZvcmVhY2ggKCRnIGluICgkYnlDaG9pY2UgfCBTb3J0LU9iamVjdCBOYW1lKSkgewogICAgJHN6ID0gW21hdGhdOjpSb3VuZCgoKCRnLkdyb3VwIHwgTWVhc3VyZS1PYmplY3Qgc2l6ZSAtU3VtKS5TdW0pIC8gMUdCLCAxKQogICAgJGNvbCA9ICdDeWFuJzsgaWYgKCRnLk5hbWUgLWluICdkZWxldGUnLCAndW5pbnN0YWxsJykgeyAkY29sID0gJ1JlZCcgfSBlbHNlaWYgKCRnLk5hbWUgLWluICdkaXNhYmxlJywgJ21hbnVhbCcsICdhcHBseScpIHsgJGNvbCA9ICdZZWxsb3cnIH0KICAgIFdyaXRlLUhvc3QgKCIgIHswfSA6IHsxfSDDqWzDqW1lbnQocyl7Mn0iIC1mICRsYWJlbFskZy5OYW1lXSwgJGcuQ291bnQsICQoaWYgKCRzeiAtZ3QgMCkgeyAiLCB+JHN6IEdvIiB9IGVsc2UgeyAnJyB9KSkgLUZvcmVncm91bmRDb2xvciAkY29sCiAgICBmb3JlYWNoICgkaSBpbiAkZy5Hcm91cCkgewogICAgICAgICRleHRyYSA9ICcnOyBpZiAoJGkuY2hvaWNlIC1lcSAnbW92ZScpIHsgJGV4dHJhID0gIiAgLT4gICQoJGkuZGVzdCkiIH0KICAgICAgICBXcml0ZS1Ib3N0ICIgICAgICAtICQoJGkubGFiZWwpJGV4dHJhIgogICAgfQp9CmlmICgkc2VsLnJlc3RvcmVQb2ludCkgeyBXcml0ZS1Ib3N0ICcgICsgUG9pbnQgZGUgcmVzdGF1cmF0aW9uIGNyw6nDqSBhdmFudCBkZSBjb21tZW5jZXInIC1Gb3JlZ3JvdW5kQ29sb3IgR3JlZW4gfQpXcml0ZS1Ib3N0ICcnCldyaXRlLUhvc3QgJyAgTGVzIHN1cHByZXNzaW9ucyBzb250IGTDqWZpbml0aXZlcy4gTGVzIHNlcnZpY2VzLCB0w6JjaGVzLCBkw6ltYXJyYWdlIGV0IHLDqWdsYWdlcyBzb250IHNhdXZlZ2FyZMOpcy4nIC1Gb3JlZ3JvdW5kQ29sb3IgRGFya0dyYXkKJG9rID0gUmVhZC1Ib3N0ICcgIFRhcGUgT1VJIHBvdXIgbGFuY2VyJwppZiAoJG9rIC1uZSAnT1VJJykgeyBXcml0ZS1Ib3N0ICcgIEFubnVsw6kuIFJpZW4gbicnYSDDqXTDqSBtb2RpZmnDqS4nOyBSZW1vdmUtSXRlbSAkQmsgLVJlY3Vyc2UgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlOyBSZWFkLUhvc3QgJyAgRW50csOpZSBwb3VyIGZlcm1lcic7IGV4aXQgfQoKJGRlbENhY2hlID0gJGl0ZW1zIHwgV2hlcmUtT2JqZWN0IHsgJF8uY2F0IC1lcSAnY2FjaGUnIC1hbmQgJF8uY2hvaWNlIC1lcSAnZGVsZXRlJyB9CmlmICgkZGVsQ2FjaGUpIHsKICAgICRiciA9IEdldC1Qcm9jZXNzIGNocm9tZSwgbXNlZGdlLCBicmF2ZSwgZmlyZWZveCwgb3BlcmEsIHZpdmFsZGksIGRpc2NvcmQsIENvZGUsIHNsYWNrLCBzcG90aWZ5LCBUZWFtcyAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQogICAgaWYgKCRicikgewogICAgICAgIFdyaXRlLUhvc3QgKCcgIFByb2dyYW1tZXMgb3V2ZXJ0cyBkb250IGxlIGNhY2hlIHNlcmEgdmlkw6kgOiAnICsgKCgkYnIgfCBTZWxlY3QtT2JqZWN0IC1FeHBhbmRQcm9wZXJ0eSBQcm9jZXNzTmFtZSAtVW5pcXVlKSAtam9pbiAnLCAnKSkgLUZvcmVncm91bmRDb2xvciBZZWxsb3cKICAgICAgICBSZWFkLUhvc3QgJyAgRmVybWUtbGVzIChzaW5vbiB1bmUgcGFydGllIGR1IGNhY2hlIHNlcmEgaWdub3LDqWUpLCBwdWlzIGFwcHVpZSBzdXIgRW50csOpZScKICAgIH0KfQoKJGRydiA9ICRTeXMuU3Vic3RyaW5nKDAsIDEpCiRmcmVlQmVmb3JlID0gQHt9OyBHZXQtUFNEcml2ZSAtUFNQcm92aWRlciBGaWxlU3lzdGVtIHwgRm9yRWFjaC1PYmplY3QgeyAkZnJlZUJlZm9yZVskXy5OYW1lXSA9ICRfLkZyZWUgfQpMICI9PT09PSBEZWJhcnJhcyA6IGTDqWJ1dCAoJCgkaXRlbXMuQ291bnQpIMOpbMOpbWVudHMpID09PT09IgoKaWYgKCRzZWwucmVzdG9yZVBvaW50KSB7CiAgICBMICcuLiAgY3LDqWF0aW9uIGQnJ3VuIHBvaW50IGRlIHJlc3RhdXJhdGlvbicKICAgIHRyeSB7CiAgICAgICAgRW5hYmxlLUNvbXB1dGVyUmVzdG9yZSAtRHJpdmUgIiRTeXNcIiAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQogICAgICAgIE5ldy1JdGVtUHJvcGVydHkgLVBhdGggJ0hLTE06XFNPRlRXQVJFXE1pY3Jvc29mdFxXaW5kb3dzIE5UXEN1cnJlbnRWZXJzaW9uXFN5c3RlbVJlc3RvcmUnIC1OYW1lICdTeXN0ZW1SZXN0b3JlUG9pbnRDcmVhdGlvbkZyZXF1ZW5jeScgLVZhbHVlIDAgLVByb3BlcnR5VHlwZSBEV29yZCAtRm9yY2UgfCBPdXQtTnVsbAogICAgICAgIENoZWNrcG9pbnQtQ29tcHV0ZXIgLURlc2NyaXB0aW9uICJEZWJhcnJhcyAkU3RhbXAiIC1SZXN0b3JlUG9pbnRUeXBlICdNT0RJRllfU0VUVElOR1MnIC1FcnJvckFjdGlvbiBTdG9wCiAgICAgICAgTCAnT0sgIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBjcsOpw6knCiAgICB9IGNhdGNoIHsgTCAiRVJSIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBpbXBvc3NpYmxlIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0KfQoKZnVuY3Rpb24gUGljayhbc3RyaW5nW11dJGtpbmRzLCBbc3RyaW5nW11dJGNob2ljZXMpIHsgcmV0dXJuIEAoJGl0ZW1zIHwgV2hlcmUtT2JqZWN0IHsgJGtpbmRzIC1jb250YWlucyAkXy5raW5kIC1hbmQgJGNob2ljZXMgLWNvbnRhaW5zICRfLmNob2ljZSB9KSB9CgojIDEuIFByb2dyYW1tZXMgZXQgYXBwbGljYXRpb25zIChsJ3V0aWxpc2F0ZXVyIGVzdCBwcsOpc2VudCBwb3VyIGxlcyBhc3Npc3RhbnRzKQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ3Byb2dyYW0nICd1bmluc3RhbGwnKSkgeyBVbmluc3RhbGwtUHJvZ3JhbSAkaXQgfQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2FwcHgnICd1bmluc3RhbGwnKSkgICAgeyBSZW1vdmUtQXBweCAkaXQgfQojIDIuIFN1cHByZXNzaW9ucyBkZSBmaWNoaWVycwpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2NsZWFyJywgJ2tub3duJyAnZGVsZXRlJykpICAgICAgICAgICB7IGZvcmVhY2ggKCRwIGluICRpdC5wYXRocykgeyBDbGVhci1Db250ZW50cyAkcCB9IH0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdkZWxkaXInICdkZWxldGUnKSkgICAgICAgICAgICAgICAgICAgeyBmb3JlYWNoICgkcCBpbiAkaXQucGF0aHMpIHsgUmVtb3ZlLVByb3RlY3RlZCAkcCB9IH0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdkZWxmaWxlJywgJ2ZpbGVzJywgJ2ZpbGUnLCAnZGlyJywgJ2RpcmxpbmsnLCAnZGlybGlua2RlbCcgJ2RlbGV0ZScpKSB7IGZvcmVhY2ggKCRwIGluICRpdC5wYXRocykgeyBSZW1vdmUtQW55ICRwIH0gfQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ3JlY3ljbGUnICdkZWxldGUnKSkgICAgICAgICAgICAgICAgICB7IENsZWFyLVJlY3ljbGVCaW4gLURyaXZlTGV0dGVyICRpdC5leHRyYSAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWU7IEwgIk9LICBjb3JiZWlsbGUgZHUgZGlzcXVlICQoJGl0LmV4dHJhKTogdmlkw6llIiB9CiMgMy4gU2VydmljZXMsIGTDqW1hcnJhZ2UsIHTDomNoZXMKZm9yZWFjaCAoJGl0IGluIChQaWNrICdzdmMnICdtYW51YWwnLCAnZGlzYWJsZScsICdkZWxldGUnKSkgeyBTZXQtU3ZjICRpdCB9CmZvcmVhY2ggKCRpdCBpbiAoUGljayAnc3RhcnR1cCcgJ2Rpc2FibGUnLCAnZGVsZXRlJykpICAgICAgIHsgU2V0LVN0YXJ0dXAgJGl0IH0KZm9yZWFjaCAoJGl0IGluIChQaWNrICd0YXNrJyAnZGlzYWJsZScsICdkZWxldGUnKSkgICAgICAgICAgeyBTZXQtVGFzayAkaXQgfQojIDQuIFLDqWdsYWdlcyBzeXN0w6htZSByYXBpZGVzCiRoZWF2eSA9IEAoJ2NsZWFubWdyJywgJ2Rpc20nLCAnZGlzbXJlc2V0JywgJ2NvbXBhY3RvcycpCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnc3lzJyAnYXBwbHknIHwgV2hlcmUtT2JqZWN0IHsgJGhlYXZ5IC1ub3Rjb250YWlucyAkXy5uYW1lIH0pKSB7IERvLVN5cyAkaXQgfQojIDUuIETDqXBsYWNlbWVudHMKZm9yZWFjaCAoJGl0IGluIChQaWNrICdmaWxlJywgJ2ZpbGVzJyAnbW92ZScpKSAgICAgICAgeyBNb3ZlLUZpbGVzICRpdCB9CmZvcmVhY2ggKCRpdCBpbiAoUGljayAnZGlyJyAnbW92ZScpKSAgICAgICAgICAgICAgICAgIHsgTW92ZS1QbGFpbkRpciAkaXQgfQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2RpcmxpbmsnLCAnZGlybGlua2RlbCcgJ21vdmUnKSkgeyBNb3ZlLVdpdGhMaW5rICRpdCB9CmZvcmVhY2ggKCRpdCBpbiAoUGljayAna25vd24nICdtb3ZlJykpICAgICAgICAgICAgICAgIHsgTW92ZS1Lbm93bkZvbGRlciAkaXQgfQojIDYuIE9ww6lyYXRpb25zIGxvbmd1ZXMKZm9yZWFjaCAoJG4gaW4gJGhlYXZ5KSB7IGZvcmVhY2ggKCRpdCBpbiAoUGljayAnc3lzJyAnYXBwbHknIHwgV2hlcmUtT2JqZWN0IHsgJF8ubmFtZSAtZXEgJG4gfSkpIHsgRG8tU3lzICRpdCB9IH0KCmlmICgkc2NyaXB0OnJlc3RhcnRFeHBsb3JlcikgeyBTdG9wLVByb2Nlc3MgLU5hbWUgZXhwbG9yZXIgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlOyBTdGFydC1TbGVlcCAyOyBpZiAoLW5vdCAoR2V0LVByb2Nlc3MgZXhwbG9yZXIgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUpKSB7IFN0YXJ0LVByb2Nlc3MgZXhwbG9yZXIuZXhlIH07IEwgJ09LICBFeHBsb3JhdGV1ciByZWTDqW1hcnLDqScgfQoKTCAnPT09PT0gVGVybWluw6kgPT09PT0nCkdldC1QU0RyaXZlIC1QU1Byb3ZpZGVyIEZpbGVTeXN0ZW0gfCBXaGVyZS1PYmplY3QgeyAkZnJlZUJlZm9yZS5Db250YWluc0tleSgkXy5OYW1lKSB9IHwgRm9yRWFjaC1PYmplY3QgewogICAgJGQgPSBbbWF0aF06OlJvdW5kKCgkXy5GcmVlIC0gJGZyZWVCZWZvcmVbJF8uTmFtZV0pIC8gMUdCLCAyKQogICAgaWYgKFttYXRoXTo6QWJzKCRkKSAtZ2UgMC4wMSkgeyBMICgiICAgICBEaXNxdWUgezB9OiB7MX0gR28gezJ9IiAtZiAkXy5OYW1lLCBbbWF0aF06OkFicygkZCksICQoaWYgKCRkIC1nZSAwKSB7ICdsaWLDqXLDqXMnIH0gZWxzZSB7ICd1dGlsaXPDqXMgKGZpY2hpZXJzIGTDqXBsYWPDqXMgaWNpKScgfSkpIH0KfQpXcml0ZS1Ib3N0ICcnCldyaXRlLUhvc3QgIiAgSm91cm5hbCBldCBzYXV2ZWdhcmRlcyA6ICRCayIgLUZvcmVncm91bmRDb2xvciBHcmVlbgppZiAoJHNjcmlwdDpyZXN0b3JlSW5pdCkgeyBXcml0ZS1Ib3N0ICIgIFBvdXIgYW5udWxlciBsZXMgY2hhbmdlbWVudHMgc3lzdMOobWUgOiAkUmVzdG9yZSIgLUZvcmVncm91bmRDb2xvciBHcmVlbiB9CldyaXRlLUhvc3QgJyAgVW4gcmVkw6ltYXJyYWdlIGVzdCBjb25zZWlsbMOpLicKUmVhZC1Ib3N0ICcgIEFwcHVpZSBzdXIgRW50csOpZSBwb3VyIGZlcm1lcicKPC9zY3JpcHQ+Cgo8c2NyaXB0Pgpjb25zdCBEQVRBID0gLypfX0RBVEFfXyovbnVsbDsKY29uc3QgR1JPVVBTID0gWwogIHsgdGl0bGU6J0ZpY2hpZXJzJywgc2VjczpbCiAgICB7Y2F0OidjbGVhbicsICAgICAgdGl0bGU6J1RlbXBvcmFpcmVzIGV0IHJlc3RlcyBkZSBXaW5kb3dzJywgZGVzYzonU2FucyByaXNxdWUgw6Agc3VwcHJpbWVyLid9LAogICAge2NhdDonY2FjaGUnLCAgICAgIHRpdGxlOidDYWNoZXMnLCBkZXNjOidOYXZpZ2F0ZXVycywgb3V0aWxzIGRlIGTDqXZlbG9wcGVtZW50LCBqZXV4LiBUb3V0IHNlIHJlY29uc3RydWl0LiBMZSBzY3JpcHQgZGVtYW5kZXJhIGRlIGZlcm1lciBsZXMgbmF2aWdhdGV1cnMuJ30sCiAgICB7Y2F0Oidrbm93bicsICAgICAgdGl0bGU6J0Rvc3NpZXJzIHBlcnNvbm5lbHMnLCBkZXNjOidEw6lwbGFjZXIgOiB0b3V0IGxlIGRvc3NpZXIgdmEgc3VyIGxhIGRlc3RpbmF0aW9uIGV0IFdpbmRvd3MgbFwndXRpbGlzZXJhIGzDoC4gVmlkZXIgOiBzdXBwcmltZSB0b3V0IHNvbiBjb250ZW51Lid9LAogICAge2NhdDonY29udGVudCcsICAgIHRpdGxlOidDb250ZW51IGRlcyBkb3NzaWVycyBwZXJzb25uZWxzICg+IDEwMCBNbyknLCBkZXNjOidGaWNoaWVycyBldCBzb3VzLWRvc3NpZXJzIGRlIFTDqWzDqWNoYXJnZW1lbnRzLCBCdXJlYXUsIFZpZMOpb3PigKYgw6AgdHJpZXIgdW4gcGFyIHVuLid9LAogICAge2NhdDonaW5zdGFsbGVycycsIHRpdGxlOidBbmNpZW5zIGluc3RhbGxhdGV1cnMnLCBkZXNjOicnfSwKICAgIHtjYXQ6J2R1cHMnLCAgICAgICB0aXRsZTonRG91YmxvbnMnLCBkZXNjOidDb3BpZXMgaWRlbnRpcXVlcyAodsOpcmlmacOpZXMgcGFyIGVtcHJlaW50ZSBTSEEtMjU2KS4gTFwnb3JpZ2luYWwgbGUgcGx1cyBhbmNpZW4gZXN0IGNvbnNlcnbDqSBldCBuXCdhcHBhcmHDrnQgcGFzIGljaS4nfSwKICAgIHtjYXQ6J2JpZ2ZpbGUnLCAgICB0aXRsZTonR3JvcyBmaWNoaWVycycsIGRlc2M6J1N1ciB0b3VzIGxlcyBkaXNxdWVzIGFuYWx5c8Opcy4nfSwKICAgIHtjYXQ6J2ZvbGRlcicsICAgICB0aXRsZTonR3JvcyBkb3NzaWVycyBkdSBkaXNxdWUgV2luZG93cycsIGRlc2M6J0TDqXBsYWNlciBsYWlzc2UgdW4gbGllbiDDoCBsXCdhbmNpZW4gZW1wbGFjZW1lbnQgOiBwcm9ncmFtbWVzIGV0IHJhY2NvdXJjaXMgY29udGludWVudCBkZSBmb25jdGlvbm5lci4nfSwKICAgIHtjYXQ6J2RyaXZlcycsICAgICB0aXRsZTonR3JvcyBkb3NzaWVycyBkZXMgYXV0cmVzIGRpc3F1ZXMnLCBkZXNjOidEw6lwbGFjZW1lbnQgc2ltcGxlIChzYW5zIGxpZW4pIHZlcnMgbGEgZGVzdGluYXRpb24gY2hvaXNpZS4nfSwKICAgIHtjYXQ6J2FwcCcsICAgICAgICB0aXRsZTonUHJvZ3JhbW1lcyBldCBkb25uw6llcyBkXCdhcHBsaWNhdGlvbnMgdm9sdW1pbmV1eCcsIGRlc2M6J0TDqXBsYWNlbWVudCBhdmVjIGxpZW4uIEZlcm1lIGxlIHByb2dyYW1tZSBhdmFudC4gUG91ciByZXRpcmVyIHVuIHByb2dyYW1tZSwgdXRpbGlzZSBwbHV0w7R0IGxhIHNlY3Rpb24gwqsgUHJvZ3JhbW1lcyBpbnN0YWxsw6lzIMK7Lid9CiAgXX0sCiAgeyB0aXRsZTonU3lzdMOobWUnLCBzZWNzOlsKICAgIHtjYXQ6J3N5cycsICAgICAgdGl0bGU6J09wdGlvbnMgZGUgbmV0dG95YWdlIHN5c3TDqG1lJywgZGVzYzonJ30sCiAgICB7Y2F0Oidwcm9ncmFtJywgIHRpdGxlOidQcm9ncmFtbWVzIGluc3RhbGzDqXMnLCBkZXNjOidEw6lzaW5zdGFsbGVyIGxhbmNlIGxlIGTDqXNpbnN0YWxsZXVyIGR1IHByb2dyYW1tZSAoY2VydGFpbnMgZGVtYW5kZW50IHF1ZWxxdWVzIGNsaWNzKS4nfSwKICAgIHtjYXQ6J2FwcHgnLCAgICAgdGl0bGU6J0FwcGxpY2F0aW9ucyBXaW5kb3dzIHByw6lpbnN0YWxsw6llcycsIGRlc2M6J1JldGlyw6llcyBwb3VyIHRvdXMgbGVzIHV0aWxpc2F0ZXVycyBldCBwb3VyIGxlcyBmdXR1cnMgY29tcHRlcy4gUsOpaW5zdGFsbGFibGVzIGRlcHVpcyBsZSBNaWNyb3NvZnQgU3RvcmUuJ30sCiAgICB7Y2F0OidzdGFydHVwJywgIHRpdGxlOidQcm9ncmFtbWVzIGF1IGTDqW1hcnJhZ2UnLCBkZXNjOidEw6lzYWN0aXZlciA9IGNvbW1lIGRhbnMgbGUgR2VzdGlvbm5haXJlIGRlcyB0w6JjaGVzLiBTdXBwcmltZXIgPSBsXCdlbnRyw6llIGVzdCByZXRpcsOpZSAoc2F1dmVnYXJkw6llIHBvdXIgcmVzdGF1cmF0aW9uKS4nfSwKICAgIHtjYXQ6J3N2Yy1yZWMnLCAgdGl0bGU6J1NlcnZpY2VzIFdpbmRvd3Mgc291dmVudCBpbnV0aWxlcycsIGRlc2M6J0TDqXNhY3RpdmVyIGVzdCByw6l2ZXJzaWJsZSBhdmVjIGxlIHNjcmlwdCBkZSByZXN0YXVyYXRpb24uJ30sCiAgICB7Y2F0OidzdmMtM3AnLCAgIHRpdGxlOidTZXJ2aWNlcyBkZXMgcHJvZ3JhbW1lcyBpbnN0YWxsw6lzJywgZGVzYzonU3VwcHJpbWVyIHJldGlyZSBsZSBzZXJ2aWNlICh1bmUgY29waWUgLnJlZyBlc3Qgc2F1dmVnYXJkw6llKS4nfSwKICAgIHtjYXQ6J3N2Yy1tcycsICAgdGl0bGU6J0F1dHJlcyBzZXJ2aWNlcyBXaW5kb3dzIChhdmFuY8OpKScsIGRlc2M6J0xlcyBzZXJ2aWNlcyB2aXRhdXggc29udCBleGNsdXMgZGUgbGEgbGlzdGUuJywgd2FybjonTW9kaWZpZXIgb3Ugc3VwcHJpbWVyIHVuIHNlcnZpY2UgV2luZG93cyBwZXV0IGNhc3NlciB1bmUgZm9uY3Rpb24gKHNvbiwgcsOpc2VhdSwgaW1wcmVzc2lvbiwgbWlzZXMgw6Agam91cuKApikuIENoYW5nZSBzZXVsZW1lbnQgY2UgcXVlIHR1IGNvbm5haXMuIFVuZSBzYXV2ZWdhcmRlIGV0IHVuIHNjcmlwdCBkZSByZXN0YXVyYXRpb24gc29udCBjcsOpw6lzLid9LAogICAge2NhdDondGFzay10ZWwnLCB0aXRsZTonVMOiY2hlcyBwbGFuaWZpw6llcyBkZSB0w6lsw6ltw6l0cmllIE1pY3Jvc29mdCcsIGRlc2M6Jyd9LAogICAge2NhdDondGFzaycsICAgICB0aXRsZTonVMOiY2hlcyBwbGFuaWZpw6llcyBkZXMgcHJvZ3JhbW1lcyBpbnN0YWxsw6lzJywgZGVzYzonTWlzZXMgw6Agam91ciBhdXRvbWF0aXF1ZXMsIGNvbGxlY3RlIGRlIGRvbm7DqWVzLCBsYW5jZXVyc+KApiBTdXBwcmltZXIgc2F1dmVnYXJkZSBsYSB0w6JjaGUgZW4gWE1MLid9CiAgXX0KXTsKY29uc3QgTEJMID0geyBza2lwOidJZ25vcmVyJywgZGVsZXRlOidTdXBwcmltZXInLCBtb3ZlOidEw6lwbGFjZXInLCBtYW51YWw6J0TDqW1hcnJhZ2UgbWFudWVsJywgZGlzYWJsZTonRMOpc2FjdGl2ZXInLCB1bmluc3RhbGw6J0TDqXNpbnN0YWxsZXInLCBhcHBseTonQXBwbGlxdWVyJyB9Owpjb25zdCBTUEFDRV9GUkVFID0gbmV3IFNldChbJ2RlbGV0ZScsJ3VuaW5zdGFsbCddKTsKY29uc3QgYnlJZCA9IHt9OyBjb25zdCByb3dzID0gW107IGNvbnN0IHNlY3MgPSBbXTsKCmZ1bmN0aW9uIGZtdChiKXsgaWYoIWIpIHJldHVybiAnJzsgaWYoYj49MTA3Mzc0MTgyNCkgcmV0dXJuIChiLzEwNzM3NDE4MjQpLnRvRml4ZWQoMSkrJyBHbyc7IGlmKGI+PTEwNDg1NzYpIHJldHVybiBNYXRoLnJvdW5kKGIvMTA0ODU3NikrJyBNbyc7IHJldHVybiBNYXRoLm1heCgxLE1hdGgucm91bmQoYi8xMDI0KSkrJyBLbyc7IH0KZnVuY3Rpb24gZXNjKHMpeyByZXR1cm4gU3RyaW5nKHM9PW51bGw/Jyc6cykucmVwbGFjZSgvWyY8PiJdL2csYz0+KHsnJic6JyZhbXA7JywnPCc6JyZsdDsnLCc+JzonJmd0OycsJyInOicmcXVvdDsnfVtjXSkpOyB9CmZ1bmN0aW9uIHJvb3QoKXsgbGV0IHIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZGVzdFJvb3QnKS52YWx1ZS50cmltKCk7IGlmIChyICYmICFyLmVuZHNXaXRoKCdcXCcpKSByICs9ICdcXCc7IHJldHVybiByOyB9CmZ1bmN0aW9uIGRlZkRlc3QoaXQpeyByZXR1cm4gaXQucmVsID8gcm9vdCgpICsgaXQucmVsIDogJyc7IH0KZnVuY3Rpb24gb3B0TGFiZWwoaXQsIGEpewogIGlmIChhPT09J2RlbGV0ZScgJiYgaXQua2luZD09PSdrbm93bicpIHJldHVybiAnVmlkZXIgKHN1cHByaW1lciBsZSBjb250ZW51KSc7CiAgaWYgKGE9PT0nZGVsZXRlJyAmJiBpdC5raW5kPT09J3N2YycpIHJldHVybiAnU3VwcHJpbWVyIGxlIHNlcnZpY2UnOwogIGlmIChhPT09J21vdmUnICYmIChpdC5raW5kPT09J2RpcmxpbmsnfHxpdC5raW5kPT09J2RpcmxpbmtkZWwnKSkgcmV0dXJuICdEw6lwbGFjZXIgKGdhcmRlciB1biBsaWVuKSc7CiAgcmV0dXJuIExCTFthXTsKfQoKZnVuY3Rpb24gcmVuZGVyKCl7CiAgY29uc3QgbSA9IERBVEEubWV0YTsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnbWV0YScpLmlubmVySFRNTCA9IGAke2VzYyhtLmNvbXB1dGVyKX0gwrcgJHtlc2MobS51c2VyKX0gwrcgJHtlc2MobS5vcyl9PGJyPkFuYWx5c2UgZHUgJHtlc2MobS5kYXRlKX0gwrcgJHtOdW1iZXIobS5maWxlc3x8MCkudG9Mb2NhbGVTdHJpbmcoJ2ZyLUNBJyl9IGZpY2hpZXJzIHBhcmNvdXJ1cyDCtyB2JHtlc2MobS52ZXJzaW9uKX1gOwogIGNvbnN0IGRpc2tzID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2Rpc2tzJyksIGRyaXZlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2RyaXZlJyk7CiAgY29uc3Qgb3RoZXJzID0gbS5kaXNrcy5maWx0ZXIoZD0+ZC5uYW1lLnRvVXBwZXJDYXNlKCkhPT1tLnN5c0RyaXZlLnRvVXBwZXJDYXNlKCkpLnNvcnQoKGEsYik9PmIuZnJlZS1hLmZyZWUpOwogIGZvciAoY29uc3QgZCBvZiBtLmRpc2tzKSB7CiAgICBjb25zdCB1c2VkID0gZC50b3RhbCA/IChkLnRvdGFsLWQuZnJlZSkvZC50b3RhbCoxMDAgOiAwOwogICAgZGlza3MuaW5zZXJ0QWRqYWNlbnRIVE1MKCdiZWZvcmVlbmQnLCBgPGRpdiBjbGFzcz0iZGlzayI+JHtlc2MoZC5uYW1lKX0gJHtlc2MoZC5sYWJlbHx8JycpfSR7ZC5uYW1lLnRvVXBwZXJDYXNlKCk9PT1tLnN5c0RyaXZlLnRvVXBwZXJDYXNlKCk/JyAoV2luZG93cyknOicnfSDigJQgPGI+JHtmbXQoZC5mcmVlKXx8JzAnfTwvYj4gbGlicmVzIC8gJHtmbXQoZC50b3RhbCl9PGRpdiBjbGFzcz0iYmFyIj48aSBzdHlsZT0id2lkdGg6JHt1c2VkLnRvRml4ZWQoMCl9JSI+PC9pPjwvZGl2PjwvZGl2PmApOwogIH0KICBmb3IgKGNvbnN0IGQgb2Ygb3RoZXJzKSBkcml2ZS5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsIGA8b3B0aW9uIHZhbHVlPSIke2VzYyhkLm5hbWUpfVxcIj4ke2VzYyhkLm5hbWUpfSAke2VzYyhkLmxhYmVsfHwnJyl9ICgke2ZtdChkLmZyZWUpfHwnMCd9IGxpYnJlcyk8L29wdGlvbj5gKTsKICBkcml2ZS5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsICc8b3B0aW9uIHZhbHVlPSIiPkF1dHJlIGVtcGxhY2VtZW50IChjaGVtaW4gb3UgcsOpc2VhdSnigKY8L29wdGlvbj4nKTsKICBjb25zdCBkciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdkZXN0Um9vdCcpOwogIGRyLnZhbHVlID0gZHJpdmUudmFsdWUgfHwgJyc7IGRyLnBsYWNlaG9sZGVyID0gJ2V4LiBFOlxcICBvdSAgXFxcXE5BU1xccGFydGFnZVxcJzsKICBkcml2ZS5vbmNoYW5nZSA9ICgpID0+IHsgaWYgKGRyaXZlLnZhbHVlKSBkci52YWx1ZSA9IGRyaXZlLnZhbHVlOyBlbHNlIHsgZHIudmFsdWU9Jyc7IGRyLmZvY3VzKCk7IH0gcmVmcmVzaERlc3RzKCk7IH07CiAgZHIub25pbnB1dCA9IHJlZnJlc2hEZXN0czsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZmlsdGVyJykub25pbnB1dCA9IGFwcGx5RmlsdGVyOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdvbmx5Q2hvc2VuJykub25jaGFuZ2UgPSBhcHBseUZpbHRlcjsKCiAgY29uc3QgbmF2ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ25hdicpLCBob3N0ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3NlY3Rpb25zJyk7CiAgZm9yIChjb25zdCBnIG9mIEdST1VQUykgewogICAgbmF2Lmluc2VydEFkamFjZW50SFRNTCgnYmVmb3JlZW5kJywgYDxoND4ke2VzYyhnLnRpdGxlKX08L2g0PmApOwogICAgZm9yIChjb25zdCBzIG9mIGcuc2VjcykgewogICAgICBjb25zdCBpdHMgPSBEQVRBLml0ZW1zLmZpbHRlcihpPT5pLmNhdD09PXMuY2F0KTsKICAgICAgaWYgKCFpdHMubGVuZ3RoKSBjb250aW51ZTsKICAgICAgaWYgKCFbJ3Byb2dyYW0nLCdhcHB4Jywnc3RhcnR1cCcsJ3N2Yy1yZWMnLCdzdmMtM3AnLCdzdmMtbXMnLCd0YXNrJywndGFzay10ZWwnLCdzeXMnXS5pbmNsdWRlcyhzLmNhdCkpIGl0cy5zb3J0KChhLGIpPT5iLnNpemUtYS5zaXplKTsKICAgICAgY29uc3QgYWN0cyA9IFsuLi5uZXcgU2V0KGl0cy5mbGF0TWFwKGk9PmkuYWxsb3dlZCkpXTsKICAgICAgY29uc3Qgc2VjID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc2VjdGlvbicpOyBzZWMuaWQgPSAncy0nK3MuY2F0OwogICAgICBzZWMuaW5uZXJIVE1MID0gYDxkaXYgY2xhc3M9InNoIj48aDI+JHtlc2Mocy50aXRsZSl9PC9oMj48c3BhbiBjbGFzcz0idG90Ij48L3NwYW4+CiAgICAgICAgJHthY3RzLm1hcChhPT5gPGJ1dHRvbiBkYXRhLWE9IiR7YX0iPlRvdXQgOiAke2VzYyhMQkxbYV0pfTwvYnV0dG9uPmApLmpvaW4oJycpfTxidXR0b24gZGF0YS1hPSJza2lwIj5Ub3V0IGlnbm9yZXI8L2J1dHRvbj48YnV0dG9uIGRhdGEtYT0iZGVmIj5QYXIgZMOpZmF1dDwvYnV0dG9uPjwvZGl2PgogICAgICAgICR7cy5kZXNjP2A8cCBjbGFzcz0iZGVzYyI+JHtlc2Mocy5kZXNjKX08L3A+YDonJ30ke3Mud2Fybj9gPGRpdiBjbGFzcz0id2FybmJveCI+JHtlc2Mocy53YXJuKX08L2Rpdj5gOicnfTxkaXYgY2xhc3M9Imxpc3QiPjwvZGl2PmA7CiAgICAgIGNvbnN0IGxpc3QgPSBzZWMucXVlcnlTZWxlY3RvcignLmxpc3QnKTsKICAgICAgZm9yIChjb25zdCBpdCBvZiBpdHMpIHsKICAgICAgICBieUlkW2l0LmlkXSA9IGl0OwogICAgICAgIGNvbnN0IHN1YiA9IFtdOwogICAgICAgIGlmIChpdC5wYXRocyAmJiBpdC5wYXRocy5sZW5ndGggJiYgaXQua2luZCE9PSdzdGFydHVwJykgc3ViLnB1c2goaXQucGF0aHMuc2xpY2UoMCwzKS5tYXAoZXNjKS5qb2luKCc8YnI+JykgKyAoaXQucGF0aHMubGVuZ3RoPjM/YDxicj7igKYgZXQgJHtpdC5wYXRocy5sZW5ndGgtM30gYXV0cmVzYDonJykpOwogICAgICAgIGlmIChpdC5pbmZvKSBzdWIucHVzaChlc2MoaXQuaW5mbykpOwogICAgICAgIGNvbnN0IHJvdyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOyByb3cuY2xhc3NOYW1lPSdyb3cnOyByb3cuZGF0YXNldC5pZCA9IGl0LmlkOwogICAgICAgIHJvdy5fdGV4dCA9IChpdC5sYWJlbCsnICcrKGl0LnBhdGhzfHxbXSkuam9pbignICcpKycgJysoaXQuaW5mb3x8JycpKycgJysoaXQubmFtZXx8JycpKS50b0xvd2VyQ2FzZSgpOwogICAgICAgIHJvdy5pbm5lckhUTUwgPSBgPGRpdiBjbGFzcz0idCI+PGI+JHtlc2MoaXQubGFiZWwpfTwvYj4ke2l0LnJlYz8nPHNwYW4gY2xhc3M9InJlYyI+Y29uc2VpbGzDqTwvc3Bhbj4nOicnfTxzbWFsbD4ke3N1Yi5qb2luKCc8YnI+Jyl9PC9zbWFsbD4ke2l0Lm5vdGU/YDxlbT4ke2VzYyhpdC5ub3RlKX08L2VtPmA6Jyd9PC9kaXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJzeiI+JHtmbXQoaXQuc2l6ZSl9PC9kaXY+CiAgICAgICAgICA8c2VsZWN0PiR7Wydza2lwJywuLi5pdC5hbGxvd2VkXS5tYXAoYT0+YDxvcHRpb24gdmFsdWU9IiR7YX0iPiR7ZXNjKG9wdExhYmVsKGl0LGEpKX08L29wdGlvbj5gKS5qb2luKCcnKX08L3NlbGVjdD4KICAgICAgICAgIDxkaXYgY2xhc3M9ImRzdCI+dmVycyA8aW5wdXQgc3BlbGxjaGVjaz0iZmFsc2UiPjwvZGl2PmA7CiAgICAgICAgY29uc3Qgc2VsID0gcm93LnF1ZXJ5U2VsZWN0b3IoJ3NlbGVjdCcpLCBpbnAgPSByb3cucXVlcnlTZWxlY3RvcignLmRzdCBpbnB1dCcpOwogICAgICAgIHNlbC52YWx1ZSA9IGl0LmRlZiB8fCAnc2tpcCc7CiAgICAgICAgaW5wLnZhbHVlID0gZGVmRGVzdChpdCk7IGlucC5kYXRhc2V0LmF1dG8gPSAnMSc7CiAgICAgICAgaW5wLm9uaW5wdXQgPSAoKSA9PiB7IGlucC5kYXRhc2V0LmF1dG8gPSBpbnAudmFsdWUudHJpbSgpID8gJzAnIDogJzEnOyB9OwogICAgICAgIGlucC5vbmJsdXIgPSAoKSA9PiB7IGlmICghaW5wLnZhbHVlLnRyaW0oKSkgeyBpbnAudmFsdWUgPSBkZWZEZXN0KGl0KTsgaW5wLmRhdGFzZXQuYXV0bz0nMSc7IH0gfTsKICAgICAgICBzZWwub25jaGFuZ2UgPSAoKSA9PiB7IHBhaW50KHJvdyk7IHVwZGF0ZSgpOyB9OwogICAgICAgIHBhaW50KHJvdyk7IGxpc3QuYXBwZW5kQ2hpbGQocm93KTsgcm93cy5wdXNoKHJvdyk7CiAgICAgIH0KICAgICAgc2VjLnF1ZXJ5U2VsZWN0b3JBbGwoJy5zaCBidXR0b24nKS5mb3JFYWNoKGI9PmIub25jbGljaz0oKT0+ewogICAgICAgIGxpc3QucXVlcnlTZWxlY3RvckFsbCgnLnJvdzpub3QoLmhpZGUpJykuZm9yRWFjaChyPT57IGNvbnN0IGl0ID0gYnlJZFtyLmRhdGFzZXQuaWRdLCBzID0gci5xdWVyeVNlbGVjdG9yKCdzZWxlY3QnKTsKICAgICAgICAgIGNvbnN0IGEgPSBiLmRhdGFzZXQuYTsgcy52YWx1ZSA9IGE9PT0nZGVmJyA/IChpdC5kZWZ8fCdza2lwJykgOiAoYT09PSdza2lwJ3x8aXQuYWxsb3dlZC5pbmNsdWRlcyhhKSkgPyBhIDogcy52YWx1ZTsgcGFpbnQocik7IH0pOwogICAgICAgIHVwZGF0ZSgpOwogICAgICB9KTsKICAgICAgc2VjLl90b3QgPSBzZWMucXVlcnlTZWxlY3RvcignLnRvdCcpOyBzZWMuX2xpc3QgPSBsaXN0OwogICAgICBjb25zdCBsaW5rID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnYScpOyBsaW5rLmhyZWYgPSAnI3MtJytzLmNhdDsgbGluay5pbm5lckhUTUwgPSBgPHNwYW4+JHtlc2Mocy50aXRsZSl9PC9zcGFuPjxiPjwvYj5gOwogICAgICBzZWMuX25hdiA9IGxpbmsucXVlcnlTZWxlY3RvcignYicpOyBuYXYuYXBwZW5kQ2hpbGQobGluayk7CiAgICAgIGhvc3QuYXBwZW5kQ2hpbGQoc2VjKTsgc2Vjcy5wdXNoKHNlYyk7CiAgICB9CiAgfQogIG5hdi5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsICc8aDQ+UHJvamV0PC9oND48YSBocmVmPSJodHRwczovL2dpdGh1Yi5jb20vZnJhbmt5ZG9vZHkvZGViYXJyYXMiIHRhcmdldD0iX2JsYW5rIiByZWw9Im5vb3BlbmVyIj48c3Bhbj5EZWJhcnJhcyBzdXIgR2l0SHViPC9zcGFuPjwvYT4nKTsKICB1cGRhdGUoKTsKfQoKZnVuY3Rpb24gcGFpbnQocm93KXsgY29uc3QgdiA9IHJvdy5xdWVyeVNlbGVjdG9yKCdzZWxlY3QnKS52YWx1ZTsgcm93LmNsYXNzTmFtZSA9ICdyb3cnICsgKHY9PT0nc2tpcCc/Jyc6JyBhLScrdikgKyAocm93LmNsYXNzTGlzdC5jb250YWlucygnaGlkZScpPycgaGlkZSc6JycpOyB9CmZ1bmN0aW9uIHJlZnJlc2hEZXN0cygpeyBmb3IgKGNvbnN0IHIgb2Ygcm93cykgeyBjb25zdCBpbnAgPSByLnF1ZXJ5U2VsZWN0b3IoJy5kc3QgaW5wdXQnKTsgaWYgKGlucC5kYXRhc2V0LmF1dG89PT0nMScpIGlucC52YWx1ZSA9IGRlZkRlc3QoYnlJZFtyLmRhdGFzZXQuaWRdKTsgfSB9CmZ1bmN0aW9uIGFwcGx5RmlsdGVyKCl7CiAgY29uc3QgcSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmaWx0ZXInKS52YWx1ZS50cmltKCkudG9Mb3dlckNhc2UoKSwgb25seSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdvbmx5Q2hvc2VuJykuY2hlY2tlZDsKICBmb3IgKGNvbnN0IHIgb2Ygcm93cykgeyBjb25zdCBoaWRlID0gKHEgJiYgIXIuX3RleHQuaW5jbHVkZXMocSkpIHx8IChvbmx5ICYmIHIucXVlcnlTZWxlY3Rvcignc2VsZWN0JykudmFsdWU9PT0nc2tpcCcpOyByLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUnLCBoaWRlKTsgfQogIGZvciAoY29uc3QgcyBvZiBzZWNzKSBzLnN0eWxlLmRpc3BsYXkgPSBzLl9saXN0LnF1ZXJ5U2VsZWN0b3IoJy5yb3c6bm90KC5oaWRlKScpID8gJycgOiAnbm9uZSc7Cn0KZnVuY3Rpb24gY2hvaWNlcygpewogIHJldHVybiByb3dzLm1hcChyPT4oeyBpdDpieUlkW3IuZGF0YXNldC5pZF0sIGNob2ljZTpyLnF1ZXJ5U2VsZWN0b3IoJ3NlbGVjdCcpLnZhbHVlLCBkZXN0OnIucXVlcnlTZWxlY3RvcignLmRzdCBpbnB1dCcpLnZhbHVlLnRyaW0oKSB9KSkuZmlsdGVyKGM9PmMuY2hvaWNlIT09J3NraXAnKTsKfQpmdW5jdGlvbiB1cGRhdGUoKXsKICBsZXQgZD0wLCBtdj0wLCBzeT0wOyBjb25zdCBjaCA9IGNob2ljZXMoKTsKICBmb3IgKGNvbnN0IGMgb2YgY2gpIHsgaWYgKGMuY2hvaWNlPT09J21vdmUnKSBtdiArPSBjLml0LnNpemV8fDA7IGVsc2UgaWYgKFNQQUNFX0ZSRUUuaGFzKGMuY2hvaWNlKSkgZCArPSBjLml0LnNpemV8fDA7IGlmIChbJ3N2YycsJ3N0YXJ0dXAnLCd0YXNrJywnc3lzJywnYXBweCcsJ3Byb2dyYW0nXS5pbmNsdWRlcyhjLml0LmtpbmQpKSBzeSsrOyB9CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2ZEZWwnKS50ZXh0Q29udGVudCA9IGZtdChkKXx8JzAnOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmTW92JykudGV4dENvbnRlbnQgPSBmbXQobXYpfHwnMCc7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2ZTeXMnKS50ZXh0Q29udGVudCA9IHN5OwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmTicpLnRleHRDb250ZW50ID0gY2gubGVuZ3RoOwogIGZvciAoY29uc3Qgc2VjIG9mIHNlY3MpIHsKICAgIGxldCBuPTAsIHM9MDsgc2VjLl9saXN0LnF1ZXJ5U2VsZWN0b3JBbGwoJy5yb3cnKS5mb3JFYWNoKHI9PnsgY29uc3Qgdj1yLnF1ZXJ5U2VsZWN0b3IoJ3NlbGVjdCcpLnZhbHVlOyBpZiAodiE9PSdza2lwJyl7IG4rKzsgcyArPSBieUlkW3IuZGF0YXNldC5pZF0uc2l6ZXx8MDsgfSB9KTsKICAgIGNvbnN0IHRvdGFsID0gc2VjLl9saXN0LnF1ZXJ5U2VsZWN0b3JBbGwoJy5yb3cnKS5sZW5ndGg7CiAgICBzZWMuX3RvdC50ZXh0Q29udGVudCA9IGAke259LyR7dG90YWx9IGNob2lzaShzKWAgKyAocz8gYCDCtyAke2ZtdChzKX1gOicnKTsKICAgIHNlYy5fbmF2LnRleHRDb250ZW50ID0gbiA/IGAke259LyR7dG90YWx9YCA6IHRvdGFsOyBzZWMuX25hdi5jbGFzc05hbWUgPSBuID8gJ29uJyA6ICcnOwogIH0KICBpZiAoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ29ubHlDaG9zZW4nKS5jaGVja2VkKSBhcHBseUZpbHRlcigpOwp9Cgpkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZ2VuJykub25jbGljayA9ICgpID0+IHsKICBjb25zdCBjaCA9IGNob2ljZXMoKTsKICBpZiAoIWNoLmxlbmd0aCkgeyBhbGVydCgnQXVjdW4gw6lsw6ltZW50IG5cJ2EgZFwnYWN0aW9uIGNob2lzaWUuJyk7IHJldHVybjsgfQogIGNvbnN0IHN5cyA9IERBVEEubWV0YS5zeXNEcml2ZS50b1VwcGVyQ2FzZSgpOwogIGxldCB3YXJuZWRTYW1lID0gZmFsc2U7CiAgZm9yIChjb25zdCBjIG9mIGNoLmZpbHRlcihjPT5jLmNob2ljZT09PSdtb3ZlJykpIHsKICAgIGlmICghL15bQS1aYS16XTpcXC8udGVzdChjLmRlc3QpICYmICEvXlxcXFxbXlxcXStcXFteXFxdKy8udGVzdChjLmRlc3QpKSB7IGFsZXJ0KCdDaGVtaW4gZGUgZGVzdGluYXRpb24gaW52YWxpZGUgcG91ciDCqyAnICsgYy5pdC5sYWJlbCArICcgwrsgOlxuJyArIChjLmRlc3R8fCcodmlkZSknKSArICdcblxuQ2hvaXNpcyB1bmUgZGVzdGluYXRpb24gZW4gaGF1dCBkZSBsYSBwYWdlLicpOyByZXR1cm47IH0KICAgIGNvbnN0IHNyYyA9IChjLml0LnBhdGhzWzBdfHwnJykudG9VcHBlckNhc2UoKTsKICAgIGlmICghd2FybmVkU2FtZSAmJiBjLmRlc3Quc3Vic3RyaW5nKDAsMikudG9VcHBlckNhc2UoKSA9PT0gc3JjLnN1YnN0cmluZygwLDIpKSB7CiAgICAgIGlmICghY29uZmlybSgnwqsgJyArIGMuaXQubGFiZWwgKyAnIMK7IHNlcmFpdCBkw6lwbGFjw6kgc3VyIGxlIG3Dqm1lIGRpc3F1ZSwgY2UgcXVpIG5lIGxpYsOocmUgcGFzIGRlIHBsYWNlLiBDb250aW51ZXIgcXVhbmQgbcOqbWUgPycpKSByZXR1cm47CiAgICAgIHdhcm5lZFNhbWUgPSB0cnVlOwogICAgfQogIH0KICBjb25zdCByaXNreSA9IGNoLmZpbHRlcihjPT5jLml0LmNhdD09PSdzdmMtbXMnICYmIGMuY2hvaWNlPT09J2RlbGV0ZScpLmxlbmd0aDsKICBpZiAocmlza3kgJiYgIWNvbmZpcm0ocmlza3kgKyAnIHNlcnZpY2UocykgV2luZG93cyBzZXJvbnQgU1VQUFJJTcOJUy4gVW5lIHNhdXZlZ2FyZGUgLnJlZyBzZXJhIGZhaXRlLCBtYWlzIGNlcnRhaW5lcyBmb25jdGlvbnMgZGUgV2luZG93cyBwZXV2ZW50IGNlc3NlciBkZSBtYXJjaGVyLiBDb250aW51ZXIgPycpKSByZXR1cm47CiAgY29uc3QgcGF5bG9hZCA9IEpTT04uc3RyaW5naWZ5KHsgdmVyc2lvbjogREFUQS5tZXRhLnZlcnNpb24sIHN5c0RyaXZlOiBEQVRBLm1ldGEuc3lzRHJpdmUsIHNpZDogREFUQS5tZXRhLnNpZCwgcHJvZmlsZTogREFUQS5tZXRhLnByb2ZpbGUsCiAgICByZXN0b3JlUG9pbnQ6IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdyZXN0b3JlUG9pbnQnKS5jaGVja2VkLAogICAgaXRlbXM6IGNoLm1hcChjPT4oeyBpZDpjLml0LmlkLCBjYXQ6Yy5pdC5jYXQsIGtpbmQ6Yy5pdC5raW5kLCBsYWJlbDpjLml0LmxhYmVsLCBwYXRoczpjLml0LnBhdGhzLCBzaXplOmMuaXQuc2l6ZSwgcmVnOmMuaXQucmVnLCBuYW1lOmMuaXQubmFtZSwKICAgICAgICAgICAgICAgICAgICAgICAgaGl2ZTpjLml0LmhpdmUsIGV4dHJhOmMuaXQuZXh0cmEsIGV4dHJhMjpjLml0LmV4dHJhMiwgY2hvaWNlOmMuY2hvaWNlLCBkZXN0OiBjLmNob2ljZT09PSdtb3ZlJyA/IGMuZGVzdCA6ICcnIH0pKSB9KTsKICBjb25zdCBiNjQgPSBidG9hKHVuZXNjYXBlKGVuY29kZVVSSUNvbXBvbmVudChwYXlsb2FkKSkpOwogIGNvbnN0IGVuZ2luZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlbmdpbmUnKS50ZXh0Q29udGVudC5yZXBsYWNlKCdfX1NFTEVDVElPTl9CNjRfXycsICgpPT5iNjQpLnJlcGxhY2UoL1xyP1xuL2csICdcclxuJyk7CiAgY29uc3QgYmxvYiA9IG5ldyBCbG9iKFsnXHVmZWZmJyArIGVuZ2luZV0sIHt0eXBlOidhcHBsaWNhdGlvbi9vY3RldC1zdHJlYW0nfSk7CiAgY29uc3QgYSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2EnKTsgYS5ocmVmID0gVVJMLmNyZWF0ZU9iamVjdFVSTChibG9iKTsgYS5kb3dubG9hZCA9ICdEZWJhcnJhcy1BcHBsaXF1ZXIucHMxJzsKICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKGEpOyBhLmNsaWNrKCk7IGEucmVtb3ZlKCk7CiAgY29uc3QgYWZ0ZXIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnYWZ0ZXInKTsgYWZ0ZXIuc3R5bGUuZGlzcGxheT0nYmxvY2snOyBhZnRlci5zY3JvbGxJbnRvVmlldyh7YmVoYXZpb3I6J3Ntb290aCd9KTsKfTsKCnJlbmRlcigpOwo8L3NjcmlwdD4KPC9ib2R5Pgo8L2h0bWw+Cg=='))
$html = $tpl.Replace('/*__DATA__*/null', $json.Replace('</', '<\/'))
$htmlFile = Join-Path $Work 'Debarras-rapport.html'
[IO.File]::WriteAllText($htmlFile, $html, (New-Object Text.UTF8Encoding $true))

Write-Host ''
Write-Host ("  Analyse terminée : {0:N0} fichiers parcourus, {1} éléments proposés." -f [DbxScan]::Files, $items.Count) -ForegroundColor Green
Write-Host "  Rapport : $htmlFile"
Start-Process $htmlFile
Write-Host ''
Write-Host '  La page s''ouvre dans ton navigateur : choisis une action pour chaque élément, puis « Générer le script ».'
Read-Host '  Appuie sur Entrée pour fermer cette fenêtre'
