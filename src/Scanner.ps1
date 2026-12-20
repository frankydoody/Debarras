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

$DebarrasVersion = '__VERSION__'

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
$tpl  = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__REPORT_B64__'))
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
