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
    [int]$DupMinutes = 10,       # durée maximale de la recherche de doublons
    [switch]$NoDuplicates,       # désactive la recherche de doublons
    [switch]$IncludeVirtualDrives, # analyse aussi les disques virtuels ou infonuagiques (Google Drive...)
    [switch]$SystemDriveOnly     # n'analyse que le disque Windows
)

$DebarrasVersion = '1.1.0'

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    $a = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" -BigFileMB $BigFileMB -DupMinMB $DupMinMB -DupMinutes $DupMinutes"
    if ($NoDuplicates) { $a += ' -NoDuplicates' }
    if ($SystemDriveOnly) { $a += ' -SystemDriveOnly' }
    if ($IncludeVirtualDrives) { $a += ' -IncludeVirtualDrives' }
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
using System.Text;
using System.Threading;
using System.Collections.Generic;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;

public static class DbxScan {
    public class FileHit {
        public string Path; public long Size; public DateTime Modified;
        internal string Sig;
    }
    // Un travail en arrière-plan : PowerShell affiche la progression pendant qu'il tourne.
    public class Job {
        public long Result; public bool Done { get { return Wait(0); } } public volatile bool Cancel; public volatile bool Skip;
        internal readonly ManualResetEvent Ev = new ManualResetEvent(false);
        public bool Wait(int ms) { return Ev.WaitOne(ms); }
        public volatile string Current = "";
        public int DupTotal; public int DupDone; public int Phase; public bool Partial;
        public List<List<FileHit>> Sets = new List<List<FileHit>>();
    }
    class Known { public long Size; public bool Collected; }

    public static long BigMin = 500L * 1024 * 1024;
    public static long DupMin = 50L * 1024 * 1024;
    public static List<FileHit> Big = new List<FileHit>();
    public static List<FileHit> Mid = new List<FileHit>();
    public static long Files = 0;
    static readonly object Gate = new object();
    static readonly HashSet<string> Seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    static readonly Dictionary<string, Known> Memo = new Dictionary<string, Known>(StringComparer.OrdinalIgnoreCase);

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct FindData {
        public uint Attr; public uint CreateLo, CreateHi, AccessLo, AccessHi, WriteLo, WriteHi;
        public uint SizeHi, SizeLo, Reserved0, Reserved1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string Alt;
    }
    [StructLayout(LayoutKind.Sequential)]
    struct FileInfoData {
        public uint Attr; public uint CreateLo, CreateHi, AccessLo, AccessHi, WriteLo, WriteHi;
        public uint Volume, SizeHi, SizeLo, Links, IndexHi, IndexLo;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr FindFirstFileExW(string name, int level, out FindData data, int op, IntPtr filter, int flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool FindNextFileW(IntPtr h, out FindData data);
    [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr h);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint mode, uint flags, IntPtr tpl);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfoData info);

    const uint DIR = 0x10, REPARSE = 0x400;
    // Hors ligne, rappel à l'ouverture, rappel à la lecture : le contenu est dans le nuage, le lire le téléchargerait.
    const uint CLOUD = 0x1000 | 0x40000 | 0x400000;
    static readonly IntPtr Bad = new IntPtr(-1);

    // Préfixe \\?\ : chemins de plus de 260 caractères (node_modules, etc.)
    static string Long(string p) {
        if (p.StartsWith(@"\\?\")) return p;
        if (p.StartsWith(@"\\")) return @"\\?\UNC\" + p.Substring(2);
        return @"\\?\" + p;
    }
    static string Join(string d, string n) { return d.EndsWith("\\") ? d + n : d + "\\" + n; }

    static void Hit(Job j, string path, long size, long ticks) {
        FileHit h = new FileHit(); h.Path = path; h.Size = size;
        try { h.Modified = DateTime.FromFileTime(ticks); } catch { h.Modified = DateTime.MinValue; }
        lock (Gate) {
            if (j.Cancel || !Seen.Add(path)) return;   // jamais deux fois le même fichier
            Mid.Add(h);
            if (size >= BigMin) Big.Add(h);
        }
    }

    public static Job StartMeasure(string path, bool collect) {
        Job j = new Job();
        Run(delegate { j.Result = Walk(j, path, collect); }, j);
        return j;
    }
    static void Run(Action a, Job j) {
        Thread t = new Thread(delegate() { try { a(); } catch { } j.Ev.Set(); });
        t.IsBackground = true; t.Start();
    }

    static long Walk(Job j, string path, bool collect) {
        if (path.Length > 3) path = path.TrimEnd('\\');
        lock (Gate) { Known k; if (Memo.TryGetValue(path, out k) && (k.Collected || !collect)) return k.Size; }
        long total = 0;
        FileAttributes a;
        try { a = File.GetAttributes(path); } catch { return 0; }
        if ((a & FileAttributes.Directory) == 0) {
            if (((uint)a & CLOUD) != 0) return 0;
            FileInfo fi = new FileInfo(path);
            if (collect && fi.Length >= DupMin) Hit(j, fi.FullName, fi.Length, fi.LastWriteTime.ToFileTime());
            return fi.Length;
        }
        Stack<string> stack = new Stack<string>();
        stack.Push(path);
        while (stack.Count > 0 && !j.Cancel) {
            string d = stack.Pop();
            j.Current = d;
            FindData f;
            IntPtr h = FindFirstFileExW(Long(Join(d, "*")), 1, out f, 0, IntPtr.Zero, 2);
            if (h == Bad) continue;
            try {
                do {
                    if (j.Cancel) break;
                    bool dir = (f.Attr & DIR) != 0;
                    if (dir && (f.Name == "." || f.Name == "..")) continue;
                    if ((f.Attr & REPARSE) != 0) continue;
                    string full = Join(d, f.Name);
                    if (dir) {
                        Known k; bool hit;
                        lock (Gate) { hit = Memo.TryGetValue(full, out k) && (k.Collected || !collect); }
                        if (hit) total += k.Size; else stack.Push(full);
                        continue;
                    }
                    Interlocked.Increment(ref Files);
                    if ((f.Attr & CLOUD) != 0) continue;
                    long len = ((long)f.SizeHi << 32) | f.SizeLo;
                    total += len;
                    if (collect && len >= DupMin) Hit(j, full, len, ((long)f.WriteHi << 32) | f.WriteLo);
                } while (FindNextFileW(h, out f));
            } finally { FindClose(h); }
        }
        if (!j.Cancel) lock (Gate) { Known k = new Known(); k.Size = total; k.Collected = collect; Memo[path] = k; }
        return total;
    }

    // ------------------------------------------------------------- doublons
    // Seuls les fichiers de même taille sont ouverts, et seulement par échantillons. La comparaison
    // complète se fait dans le script généré, juste avant de supprimer, pour les seuls fichiers choisis.
    const int Chunk = 65536;

    static string Sample(string path, long size, bool deep) {
        try {
            using (SafeFileHandle h = CreateFileW(Long(path), 0x80000000, 7, IntPtr.Zero, 3, 0x10000000, IntPtr.Zero)) {
                if (h.IsInvalid) return null;
                string id = "";
                if (!deep) {
                    FileInfoData i;
                    if (!GetFileInformationByHandle(h, out i)) return null;
                    id = i.Volume + "-" + i.IndexHi + "-" + i.IndexLo;
                }
                using (FileStream s = new FileStream(h, FileAccess.Read, 1))
                using (SHA256 sha = SHA256.Create()) {
                    if (s.Length != size) return null;
                    byte[] buf = new byte[Chunk];
                    int n = deep ? 8 : 2;
                    for (int c = 0; c < n; c++) {
                        long pos = deep ? (size - Chunk) / 9 * (c + 1) : (c == 0 ? 0 : size - Chunk);
                        s.Seek(Math.Max(0, pos), SeekOrigin.Begin);
                        int got = 0, r;
                        while (got < Chunk && (r = s.Read(buf, got, Chunk - got)) > 0) got += r;
                        sha.TransformBlock(buf, 0, got, null, 0);
                    }
                    sha.TransformFinalBlock(buf, 0, 0);
                    return id + "|" + BitConverter.ToString(sha.Hash);
                }
            }
        } catch { return null; }
    }

    static List<List<FileHit>> GroupBy(IEnumerable<FileHit> files, Func<FileHit, string> key) {
        Dictionary<string, List<FileHit>> m = new Dictionary<string, List<FileHit>>();
        foreach (FileHit f in files) {
            string k = key(f); if (k == null) continue;
            List<FileHit> l; if (!m.TryGetValue(k, out l)) { l = new List<FileHit>(); m[k] = l; }
            l.Add(f);
        }
        List<List<FileHit>> res = new List<List<FileHit>>();
        foreach (List<FileHit> l in m.Values) if (l.Count > 1) res.Add(l);
        return res;
    }
    static List<FileHit> Flat(List<List<FileHit>> g) { List<FileHit> r = new List<FileHit>(); foreach (List<FileHit> l in g) r.AddRange(l); return r; }

    // Un fil par disque : les disques avancent en parallèle, sans faire sauter la tête de lecture de l'un d'eux.
    // Les plus gros d'abord : si le temps manque, ce qui compte le plus est déjà fait.
    static void SampleAll(Job j, List<FileHit> files, bool deep, HashSet<string> ids, DateTime limit) {
        foreach (FileHit f in files) f.Sig = null;
        j.DupDone = 0; j.DupTotal = files.Count; j.Phase = deep ? 2 : 1;
        Dictionary<string, List<FileHit>> byDrive = new Dictionary<string, List<FileHit>>();
        foreach (FileHit f in files) {
            string r = f.Path.Substring(0, 2).ToUpperInvariant();
            if (!byDrive.ContainsKey(r)) byDrive[r] = new List<FileHit>();
            byDrive[r].Add(f);
        }
        List<Thread> ts = new List<Thread>();
        foreach (List<FileHit> l0 in byDrive.Values) {
            List<FileHit> l = l0;
            l.Sort(delegate(FileHit x, FileHit y) { int c = y.Size.CompareTo(x.Size); return c != 0 ? c : string.Compare(x.Path, y.Path, StringComparison.OrdinalIgnoreCase); });
            Thread t = new Thread(delegate() {
                foreach (FileHit f in l) {
                    if (j.Skip || DateTime.UtcNow > limit) return;
                    j.Current = f.Path;
                    string s = Sample(f.Path, f.Size, deep);
                    if (s != null && !deep) {
                        int bar = s.IndexOf('|');
                        // Même fichier physique sous deux noms (lien dur) : le supprimer ne libérerait rien
                        lock (ids) { if (!ids.Add(s.Substring(0, bar))) s = null; }
                        if (s != null) s = s.Substring(bar + 1);
                    }
                    f.Sig = s;
                    Interlocked.Increment(ref j.DupDone);
                }
            });
            t.IsBackground = true; t.Start(); ts.Add(t);
        }
        // Un disque défectueux peut bloquer une lecture pendant des minutes : on n'attend pas au-delà de la limite.
        foreach (Thread t in ts) while (!t.Join(200)) if (j.Skip || DateTime.UtcNow > limit.AddSeconds(5)) break;
    }

    public static Job StartDuplicates(int maxSeconds) {
        Job j = new Job();
        DateTime t0 = DateTime.UtcNow;
        Run(delegate {
            List<FileHit> all; lock (Gate) { all = new List<FileHit>(Mid); }
            List<List<FileHit>> g = GroupBy(all, delegate(FileHit f) { return f.Size.ToString(); });
            SampleAll(j, Flat(g), false, new HashSet<string>(), t0.AddSeconds(maxSeconds * 0.6));
            bool part1 = j.Skip || j.DupDone < j.DupTotal;
            g = GroupBy(Flat(g), delegate(FileHit f) { return f.Sig == null ? null : f.Size + ":" + f.Sig; });
            Dictionary<FileHit, string> first = new Dictionary<FileHit, string>();
            foreach (FileHit f in Flat(g)) first[f] = f.Sig;
            SampleAll(j, Flat(g), true, null, t0.AddSeconds(maxSeconds));
            j.Partial = j.Skip || DateTime.UtcNow > t0.AddSeconds(maxSeconds) || part1;
            g = GroupBy(Flat(g), delegate(FileHit f) { return f.Sig == null ? null : f.Size + ":" + first[f] + f.Sig; });
            j.Sets = g;
        }, j);
        return j;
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
# Un disque sans partition physique est virtuel. Les disques infonuagiques (Google Drive, pCloud...) en font partie :
# lire leurs fichiers les téléchargerait, et les supprimer les effacerait du nuage.
$physical = @(Get-CimInstance Win32_LogicalDiskToPartition | ForEach-Object { $_.Dependent.DeviceID })
$virtualDisks = @()
if ($physical.Count -gt 0) { $virtualDisks = @($allDisks | Where-Object { $_.DeviceID -ne $Sys -and $physical -notcontains $_.DeviceID } | ForEach-Object { $_.DeviceID }) }
$skipDisks = $virtualDisks; if ($IncludeVirtualDrives) { $skipDisks = @() }
$scanDisks = @($allDisks | Where-Object { $_.DeviceID -ne $Sys -and $skipDisks -notcontains $_.DeviceID })
if ($SystemDriveOnly) { $scanDisks = @() }

# --- Outils ------------------------------------------------------------------
$items = New-Object System.Collections.Generic.List[object]
$script:nid = 0
$script:step = 0
$TotalSteps = 14
function Step([string]$m) {
    $script:step++
    $script:sub = $m
    Write-Progress -Activity 'Debarras : analyse' -Status $m -PercentComplete ([math]::Min(100, $script:step * 100 / $TotalSteps))
    Write-Host ("  [{0,2}/{1}] {2}" -f $script:step, $TotalSteps, $m) -ForegroundColor Cyan
}
function Sub([string]$m) { $script:sub = $m; Write-Progress -Activity 'Debarras : analyse' -Status $m -PercentComplete ([math]::Min(100, $script:step * 100 / $TotalSteps)) }

# Mesure un dossier en arrière-plan : la fenêtre reste vivante, et un disque défectueux ne bloque pas l'analyse.
$script:unread = New-Object System.Collections.Generic.List[string]
function Measure-Path([string]$p, [bool]$collect) {
    $j = [DbxScan]::StartMeasure($p, $collect)
    if ($j.Wait(400)) { return $j.Result }
    $still = [Diagnostics.Stopwatch]::StartNew(); $seen = ''
    while (-not $j.Wait(500)) {
        $now = "$([DbxScan]::Files)|$($j.Current)"
        if ($now -ne $seen) { $seen = $now; $still.Restart() }
        elseif ($still.Elapsed.TotalSeconds -gt 90) {
            $j.Cancel = $true; $script:unread.Add($j.Current)
            Write-Host "        Le disque ne répond plus, dossier ignoré : $($j.Current)" -ForegroundColor Yellow
            return [long]0
        }
        Write-Progress -Activity 'Debarras : analyse' -Status ("{0}  ({1:N0} fichiers vus)" -f $script:sub, [DbxScan]::Files) `
            -CurrentOperation $j.Current -PercentComplete ([math]::Min(100, $script:step * 100 / $TotalSteps))
    }
    return $j.Result
}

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
    foreach ($p in $ex) { $s += (Measure-Path $p $false) }
    if ($s -lt $MinSize) { return }
    $def = 'skip'; if ($Rec) { $def = 'delete' }
    Add-Item -Cat $Cat -Kind $Kind -Label $Label -Paths $ex -Size $s -Allowed @('delete') -Def $def -Rec $Rec -Note $Note
}

$U = "$ProfDir\*\AppData"
$listed = New-Object System.Collections.Generic.HashSet[string]([StringComparer]::OrdinalIgnoreCase)

# =============================================================================
Step 'Fichiers temporaires et restes de Windows'
Add-Clean 'clean' 'Fichiers temporaires des utilisateurs' (Glob "$U\Local\Temp") 'clear' $true 'Les fichiers de moins de 24 heures sont gardés : un programme ouvert peut s''en servir.'
Add-Clean 'clean' 'Fichiers temporaires de Windows' @("$WinDir\Temp") 'clear' $true 'Les fichiers de moins de 24 heures sont gardés.'
Add-Clean 'clean' 'Ancien cache Windows Update mis de côté' @("$WinDir\SoftwareDistribution.old") 'deldir' $true
Add-Clean 'clean' 'Mises à jour Windows téléchargées' @("$WinDir\SoftwareDistribution\Download") 'clear' $true
Add-Clean 'clean' 'Cache Optimisation de la distribution' @("$WinDir\ServiceProfiles\NetworkService\AppData\Local\Microsoft\Windows\DeliveryOptimization\Cache") 'clear' $true
Add-Clean 'clean' 'Ancienne installation de Windows (Windows.old)' @("$Sys\Windows.old") 'deldir' $false 'Empêche de revenir à la version précédente de Windows. À supprimer si tout fonctionne bien depuis la mise à niveau.'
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
foreach ($pfDir in $PF) {
    Add-Clean 'cache' 'Cache web de Steam' (Glob "$pfDir\Steam\appcache\httpcache") 'clear' $true
    Add-Clean 'cache' 'Steam : caches de shaders et téléchargements inachevés' (Glob @("$pfDir\Steam\steamapps\downloading", "$pfDir\Steam\steamapps\shadercache")) 'clear' $false
    Add-Clean 'cache' 'Epic Games : cache du lanceur' (Glob "$pfDir\Epic Games\Launcher\Portal\Saved\webcache*") 'clear' $true
}
Add-Clean 'cache' 'Cache Battle.net / EA' (Glob @("$env:ProgramData\Battle.net\Agent\data\cache", "$env:ProgramData\Blizzard Entertainment\Battle.net\Cache", "$U\Local\Electronic Arts\EA Desktop\cache")) 'clear' $true

# =============================================================================
Step 'Corbeilles de tous les disques'
foreach ($d in ($allDisks | Where-Object { $skipDisks -notcontains $_.DeviceID })) {
    $rp = "$($d.DeviceID)\`$Recycle.Bin"
    $rs = (Measure-Path $rp $false)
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
        Get-ChildItem -LiteralPath $p -Force | ForEach-Object {
            if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
            if ($_.Name -eq 'desktop.ini') { return }
            if ([int]$_.Attributes -band 0x441000) { return }   # contenu seulement dans le nuage
            if ($_.PSIsContainer) { $cs = (Measure-Path $_.FullName $true); $kind = 'dir' } else { $cs = [long]$_.Length; $kind = 'file' }
            if ($cs -lt 100MB) { return }
            [void]$listed.Add($_.FullName)
            Add-Item -Cat 'content' -Kind $kind -Label $_.Name -Paths @($_.FullName) -Size $cs -Allowed @('move', 'delete') `
                -Rel "$rel\$($_.Name)" -Info ("Dans $($k.n) · modifié le " + $_.LastWriteTime.ToString('yyyy-MM-dd'))
        }
        # Après le contenu : les sous-dossiers déjà mesurés ne sont pas relus
        $s = (Measure-Path $p $true)
        $allowed = @('move', 'delete')
        Add-Item -Cat 'known' -Kind 'known' -Label "$($k.n)  ($p)" -Paths @($p) -Size $s -Allowed $allowed -Rel $rel -Reg $k.reg -Note $note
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
    $s = (Measure-Path $_.FullName $true)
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
        $s = (Measure-Path $_.FullName $false)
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
    $s = (Measure-Path $_.FullName $true)
    if ($s -ge 500MB) {
        Add-Item -Cat 'folder' -Kind 'dirlinkdel' -Label "$Sys\$($_.Name)" -Paths @($_.FullName) -Size $s -Allowed @('move', 'delete') `
            -Rel (RelOf $_.FullName) -Note 'Ferme les programmes qui utilisent ce dossier avant de lancer.'
    }
}
$sysFiles = @('pagefile.sys', 'hiberfil.sys', 'swapfile.sys', 'DumpStack.log', 'DumpStack.log.tmp')
Get-ChildItem -LiteralPath "$Sys\" -File -Force | Where-Object { $sysFiles -notcontains $_.Name } | ForEach-Object { [void](Measure-Path $_.FullName $true) }

Step 'Gros programmes installés'
$skipPF = @('Common Files', 'WindowsApps', 'ModifiableWindowsApps', 'Internet Explorer', 'dotnet', 'Reference Assemblies', 'MSBuild',
            'Windows Defender', 'Windows Defender Advanced Threat Protection', 'Windows Mail', 'Windows Media Player', 'Windows NT',
            'Windows Photo Viewer', 'Windows Portable Devices', 'Windows Security', 'Windows Sidebar', 'WindowsPowerShell',
            'Microsoft Update Health Tools', 'Uninstall Information', 'Microsoft Office', 'Microsoft Office 15', 'Microsoft OneDrive')
foreach ($pfDir in $PF) {
    Get-ChildItem -LiteralPath $pfDir -Directory -Force | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        if ($skipPF -contains $_.Name) { return }
        Sub $_.FullName
        $s = (Measure-Path $_.FullName $false)
        if ($s -ge 2GB) {
            $note = 'Programme installé : ferme-le avant. Raccourcis et désinstallation continuent de fonctionner grâce au lien.'
            if ($_.Name -match 'Steam|Epic|EA Games|Electronic Arts|Ubisoft|GOG|Battle\.net|Riot') { $note = 'Pour les jeux, l''outil du lanceur est préférable (ex. Steam > Paramètres > Stockage). Si tu déplaces ici, ferme le lanceur avant.' }
            Add-Item -Cat 'app' -Kind 'dirlink' -Label "Programme : $($_.Name)" -Paths @($_.FullName) -Size $s -Allowed @('move') -Rel (RelOf $_.FullName) -Note $note
        }
    }
}

# =============================================================================
Step "Autres disques ($(@($scanDisks | ForEach-Object { $_.DeviceID }) -join ', '))"
if ($skipDisks.Count) { Write-Host "        Disque virtuel ou infonuagique ignoré : $($skipDisks -join ', ') (pour l'inclure : -IncludeVirtualDrives)" -ForegroundColor DarkGray }
foreach ($d in $scanDisks) {
    $root = "$($d.DeviceID)\"
    Add-Clean 'clean' "Fichiers de vérification de disque sur $($d.DeviceID) (FOUND.000)" (Glob "$($d.DeviceID)\FOUND.*") 'deldir' $true
    Get-ChildItem -LiteralPath $root -Directory -Force | ForEach-Object {
        if ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) { return }
        if ($_.Name.StartsWith('$') -or $_.Name -in 'System Volume Information', 'Recovery', 'Debarras-rapport' -or $_.Name -like 'FOUND.*') { return }
        Sub $_.FullName
        $s = (Measure-Path $_.FullName $true)
        if ($s -ge 500MB) {
            Add-Item -Cat 'drives' -Kind 'dir' -Label $_.FullName -Paths @($_.FullName) -Size $s -Allowed @('move', 'delete') `
                -Rel (RelOf $_.FullName) -Info ("Disque $($d.DeviceID) $($d.VolumeName) · modifié le " + $_.LastWriteTime.ToString('yyyy-MM-dd'))
        }
    }
    Get-ChildItem -LiteralPath $root -File -Force | Where-Object { $sysFiles -notcontains $_.Name } | ForEach-Object { [void](Measure-Path $_.FullName $true) }
}

# Gros fichiers
foreach ($f in ([DbxScan]::Big | Sort-Object Size -Descending | Where-Object { -not $listed.Contains($_.Path) } | Select-Object -First 80)) {
    Add-Item -Cat 'bigfile' -Kind 'file' -Label (Split-Path $f.Path -Leaf) -Paths @($f.Path) -Size $f.Size -Allowed @('move', 'delete') `
        -Rel (RelOf $f.Path) -Info ('Modifié le ' + $f.Modified.ToString('yyyy-MM-dd'))
}

# =============================================================================
Step 'Recherche de doublons'
if (-not $NoDuplicates) {
    $job = [DbxScan]::StartDuplicates($DupMinutes * 60)
    $clock = [Diagnostics.Stopwatch]::StartNew(); $told = $false
    while (-not $job.Wait(300)) {
        if (-not $told -and $clock.Elapsed.TotalSeconds -gt 5) { $told = $true; Write-Host "        $DupMinutes minutes au maximum. Appuie sur S pour passer cette étape." -ForegroundColor DarkGray }
        try { while ([Console]::KeyAvailable) { if ([Console]::ReadKey($true).Key -eq 'S') { $job.Skip = $true } } } catch {}
        $tot = [math]::Max(1, $job.DupTotal)
        Write-Progress -Activity 'Debarras : recherche de doublons (S = passer)' -Status ("Passe {0}/2 : {1} / {2} fichiers comparés" -f [math]::Max(1, $job.Phase), $job.DupDone, $job.DupTotal) `
            -CurrentOperation $job.Current -PercentComplete ([math]::Min(100, $job.DupDone * 100 / $tot))
    }
    Write-Progress -Activity 'Debarras : recherche de doublons (S = passer)' -Completed
    $dupCount = 0
    # Fichiers qui appartiennent à un jeu ou à un programme : en retirer un seul peut le casser
    $owned = '(?i)\\(Steam|steamapps|Epic Games|GOG Galaxy|GOG Games|XboxGames|Ubisoft|EA Games|Electronic Arts|Riot Games|Battle\.net|Program Files( \(x86\))?|ProgramData|Windows|node_modules|\.git)\\'
    foreach ($set in $job.Sets) {
        $sorted = @($set | Sort-Object { $_.Path -notmatch $owned }, Modified, { $_.Path.Length })
        $keep = $sorted[0]
        foreach ($f in ($sorted | Select-Object -Skip 1)) {
            $dupCount++
            $note = ''; $allowed = @('delete', 'move')
            if ($f.Path -match $owned) { $allowed = @(); $note = 'Fait partie d''un jeu ou d''un programme : le supprimer seul pourrait le casser. Désinstalle plutôt l''exemplaire en trop.' }
            elseif ($f.Path.Substring(0, 2) -ne $keep.Path.Substring(0, 2)) { $note = 'Les deux copies sont sur des disques différents : l''une est peut-être ta sauvegarde.' }
            # Extra = fichier gardé ; le moteur compare les deux au complet avant de supprimer
            Add-Item -Cat 'dups' -Kind 'file' -Label (Split-Path $f.Path -Leaf) -Paths @($f.Path) -Size $f.Size -Allowed $allowed `
                -Rel (RelOf $f.Path) -Info "Copie de : $($keep.Path)" -Note $note -Extra $keep.Path
        }
    }
    Write-Host "        $dupCount doublon(s) trouvé(s)." -ForegroundColor DarkGray
    if ($job.Partial) { Write-Host '        Recherche arrêtée avant la fin : les plus gros fichiers ont été comparés en premier.' -ForegroundColor Yellow }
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
    $cat = 'task'; if ($isTel) { $cat = 'task-tel'; $lbl = "Collecte de données de Microsoft ($($t.TaskName))" }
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
$appxRec = '^(Microsoft\.(BingNews|BingWeather|BingSearch|GetHelp|Getstarted|MicrosoftSolitaireCollection|People|WindowsFeedbackHub|MicrosoftOfficeHub|PowerAutomateDesktop|MixedReality\.Portal|SkypeApp|Microsoft3DViewer|WindowsMaps|549981C3F5F10|ZuneVideo|Windows\.DevHome)|Clipchamp\.Clipchamp|MicrosoftCorporationII\.MicrosoftFamily)$'
$appxThird = 'king\.com|Disney|Spotify|TikTok|Facebook|Instagram|AmazonVideo|PrimeVideo|Netflix|CandyCrush|LinkedIn|Twitter|Duolingo|McAfee|Norton|ExpressVPN|Booking'
$appxProtect = '^(Microsoft\.(WindowsStore|DesktopAppInstaller|SecHealthUI|StorePurchaseApp|WindowsTerminal|Windows\.Photos|WindowsCalculator|WindowsNotepad|Paint|ScreenSketch|HEIFImageExtension|HEVCVideoExtension|VP9VideoExtensions|WebMediaExtensions|WebpImageExtension|RawImageExtension|AV1VideoExtension|MPEG2VideoExtension|ApplicationCompatibilityEnhancements|WidgetsPlatformRuntime|StartExperiencesApp|Winget\.Source|WindowsAppRuntime.*|VCLibs.*|UI\.Xaml.*|NET\..*|Services\.Store\.Engagement|LanguageExperiencePack.*)|MicrosoftWindows\..*|Windows\..*|NcsiUwpApp|.*\.Client\..*)$'
$seenAppx = @{}
foreach ($a in (Get-AppxPackage -AllUsers | Where-Object { -not $_.IsFramework -and -not $_.NonRemovable -and $_.SignatureKind -ne 'System' })) {
    if ($seenAppx.ContainsKey($a.Name)) { continue }; $seenAppx[$a.Name] = 1
    if ($a.Name -match $appxProtect) { continue }
    $lbl = $a.Name; if ($appxNames.ContainsKey($a.Name)) { $lbl = "$($appxNames[$a.Name])  ($($a.Name))" }
    $rec = [bool]($a.Name -match $appxRec)
    $note = ''; if ($a.Name -match $appxThird) { $note = 'Souvent préinstallée par le fabricant : à retirer si tu ne t''en sers pas.' }
    # Jamais cochée d'avance : seul l'utilisateur sait s'il s'en sert
    Add-Item -Cat 'appx' -Kind 'appx' -Label $lbl -Name $a.Name -Allowed @('uninstall') -Rec $rec -Note $note -Info "$($a.Publisher -replace '^CN=([^,]+).*','$1') · version $($a.Version)"
}

# =============================================================================
Step 'Options de nettoyage système'
$hib = Get-Item -LiteralPath "$Sys\hiberfil.sys" -Force
$sysOpts = @(
    @('cleanmgr',      'Nettoyage de disque Windows complet', 0, $true,  'Lance l''outil de Windows en mode automatique, sans toucher aux Téléchargements, à la corbeille ni à Windows.old ; peut prendre plusieurs minutes.'),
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
$disks = @($allDisks | ForEach-Object { [pscustomobject]@{ name = $_.DeviceID; label = [string]$_.VolumeName; free = [long]$_.FreeSpace; total = [long]$_.Size; type = [int]$_.DriveType; virtual = [bool]($virtualDisks -contains $_.DeviceID) } })
$os = Get-CimInstance Win32_OperatingSystem
# Matériel présent, pour aider à décider quels services garder
$pnp = @(Get-CimInstance Win32_PnPEntity -Filter "PNPClass='Bluetooth' OR PNPClass='Biometric'" | Where-Object { $_.Present -ne $false } | ForEach-Object { $_.PNPClass })
$hints = [pscustomobject]@{
    printers  = @(Get-CimInstance Win32_Printer | Where-Object { $_.Name -notmatch 'PDF|XPS|OneNote|Fax' } | ForEach-Object { [string]$_.Name })
    bluetooth = [bool]($pnp -contains 'Bluetooth'); biometric = [bool]($pnp -contains 'Biometric')
    battery   = [bool](Get-CimInstance Win32_Battery) }
$token = [guid]::NewGuid().ToString('N')     # relie les choix enregistrés par la page à cette analyse
$data = [pscustomobject]@{
    meta = [pscustomobject]@{
        version = $DebarrasVersion; computer = $env:COMPUTERNAME; user = $userName; sid = $Sid; profile = $Prof; sysDrive = $Sys
        os = "$($os.Caption) $($os.Version)"; date = (Get-Date -Format 'yyyy-MM-dd HH:mm'); files = [DbxScan]::Files; disks = $disks; hints = $hints; token = $token }
    items = $items
}
$json = $data | ConvertTo-Json -Depth 6 -Compress
[IO.File]::WriteAllText((Join-Path $Work 'analyse.json'), $json, (New-Object Text.UTF8Encoding $false))
$tpl  = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('PCFET0NUWVBFIGh0bWw+CjxodG1sIGxhbmc9ImZyIj4KPGhlYWQ+CjxtZXRhIGNoYXJzZXQ9InV0Zi04Ij4KPHRpdGxlPkRlYmFycmFzIDogbGUgZ3JhbmQgbcOpbmFnZSBkZSBXaW5kb3dzPC90aXRsZT4KPG1ldGEgbmFtZT0idmlld3BvcnQiIGNvbnRlbnQ9IndpZHRoPWRldmljZS13aWR0aCwgaW5pdGlhbC1zY2FsZT0xIj4KPHN0eWxlPgogIDpyb290IHsgLS1iZzojZjVmNmY4OyAtLWNhcmQ6I2ZmZjsgLS1pbms6IzFiMjEyOTsgLS1tdXQ6IzZiNzQ4MDsgLS1saW5lOiNlMmU1ZWE7IC0tYWNjOiMwZjc2NmU7IC0tYWNjMjojMTE1ZTU5OwogICAgICAgICAgLS1kZWw6I2RjMjYyNjsgLS1kZWxiZzojZmVmMmYyOyAtLW1vdjojMjU2M2ViOyAtLW1vdmJnOiNlZmY2ZmY7IC0tc3lzOiNiNDUzMDk7IC0tc3lzYmc6I2ZmZmJlYjsgfQogICogeyBib3gtc2l6aW5nOmJvcmRlci1ib3g7IH0KICBodG1sIHsgc2Nyb2xsLWJlaGF2aW9yOnNtb290aDsgfQogIGJvZHkgeyBtYXJnaW46MDsgZm9udDoxNHB4LzEuNDUgIlNlZ29lIFVJIiwgc3lzdGVtLXVpLCBzYW5zLXNlcmlmOyBiYWNrZ3JvdW5kOnZhcigtLWJnKTsgY29sb3I6dmFyKC0taW5rKTsgcGFkZGluZy1ib3R0b206MTEwcHg7IH0KICAudG9wIHsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZTZmNGYxOyB9CiAgLnRvcCAuaW4geyBtYXgtd2lkdGg6MTI0MHB4OyBtYXJnaW46YXV0bzsgcGFkZGluZzoyMnB4IDI4cHggMThweDsgZGlzcGxheTpmbGV4OyBnYXA6MThweDsgYWxpZ24taXRlbXM6Y2VudGVyOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5sb2dvIHsgZm9udC1zaXplOjI2cHg7IGZvbnQtd2VpZ2h0OjcwMDsgbGV0dGVyLXNwYWNpbmc6LS41cHg7IH0KICAubG9nbyBzcGFuIHsgY29sb3I6IzVlZWFkNDsgfQogIC50YWcgeyBjb2xvcjojOWZjOWMyOyB9CiAgLnRvcCAubWV0YSB7IG1hcmdpbi1sZWZ0OmF1dG87IGNvbG9yOiM5ZmM5YzI7IGZvbnQtc2l6ZToxMnB4OyB0ZXh0LWFsaWduOnJpZ2h0OyB9CiAgLndyYXAgeyBtYXgtd2lkdGg6MTI0MHB4OyBtYXJnaW46YXV0bzsgcGFkZGluZzowIDI4cHg7IGRpc3BsYXk6Z3JpZDsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjIzMHB4IDFmcjsgZ2FwOjI0cHg7IH0KICBuYXYgeyBwb3NpdGlvbjpzdGlja3k7IHRvcDoxNHB4OyBhbGlnbi1zZWxmOnN0YXJ0OyBtYXJnaW4tdG9wOjE4cHg7IG1heC1oZWlnaHQ6Y2FsYygxMDB2aCAtIDE0MHB4KTsgb3ZlcmZsb3c6YXV0bzsgfQogIG5hdiBoNCB7IG1hcmdpbjoxNHB4IDAgNnB4OyBmb250LXNpemU6MTFweDsgdGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlOyBsZXR0ZXItc3BhY2luZzouMDZlbTsgY29sb3I6dmFyKC0tbXV0KTsgfQogIG5hdiBhIHsgZGlzcGxheTpmbGV4OyBqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjsgZ2FwOjhweDsgcGFkZGluZzo1cHggOHB4OyBib3JkZXItcmFkaXVzOjZweDsgY29sb3I6dmFyKC0taW5rKTsgdGV4dC1kZWNvcmF0aW9uOm5vbmU7IGZvbnQtc2l6ZToxM3B4OyB9CiAgbmF2IGE6aG92ZXIgeyBiYWNrZ3JvdW5kOiNlOWVjZWY7IH0KICBuYXYgYSBiIHsgZm9udC13ZWlnaHQ6NjAwOyBjb2xvcjp2YXIoLS1tdXQpOyBmb250LXNpemU6MTJweDsgZm9udC12YXJpYW50LW51bWVyaWM6dGFidWxhci1udW1zOyB9CiAgbmF2IGEgYi5vbiB7IGNvbG9yOnZhcigtLWFjYyk7IH0KICAuZGlza3MgeyBkaXNwbGF5OmZsZXg7IGdhcDoxMHB4OyBtYXJnaW46MThweCAwIDA7IGZsZXgtd3JhcDp3cmFwOyB9CiAgLmRpc2sgeyBiYWNrZ3JvdW5kOnZhcigtLWNhcmQpOyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjEwcHg7IHBhZGRpbmc6OHB4IDEycHg7IG1pbi13aWR0aDoxOTBweDsgZm9udC1zaXplOjEzcHg7IH0KICAuZGlzayBiIHsgZm9udC1zaXplOjE1cHg7IH0KICAuYmFyIHsgaGVpZ2h0OjVweDsgYmFja2dyb3VuZDp2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czozcHg7IG1hcmdpbi10b3A6NXB4OyBvdmVyZmxvdzpoaWRkZW47IH0KICAuYmFyIGkgeyBkaXNwbGF5OmJsb2NrOyBoZWlnaHQ6MTAwJTsgYmFja2dyb3VuZDp2YXIoLS1hY2MpOyB9CiAgLmNvbnRyb2xzIHsgYmFja2dyb3VuZDp2YXIoLS1jYXJkKTsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czoxMnB4OyBwYWRkaW5nOjE0cHggMTZweDsgbWFyZ2luLXRvcDoxNHB4OyBkaXNwbGF5OmdyaWQ7IGdhcDoxMHB4OyB9CiAgLmNvbnRyb2xzIC5yIHsgZGlzcGxheTpmbGV4OyBnYXA6MTBweDsgYWxpZ24taXRlbXM6Y2VudGVyOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5jb250cm9scyBsYWJlbCB7IGZvbnQtd2VpZ2h0OjYwMDsgfQogIC5jb250cm9scyBzZWxlY3QsIC5jb250cm9scyBpbnB1dFt0eXBlPXRleHRdLCAuY29udHJvbHMgaW5wdXRbdHlwZT1zZWFyY2hdIHsgZm9udDppbmhlcml0OyBwYWRkaW5nOjZweCA4cHg7IGJvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7IGJvcmRlci1yYWRpdXM6NnB4OyB9CiAgI2Rlc3RSb290IHsgbWluLXdpZHRoOjI4MHB4OyB9CiAgI2ZpbHRlciB7IGZsZXg6MTsgbWluLXdpZHRoOjI0MHB4OyB9CiAgLmNvbnRyb2xzIHNtYWxsIHsgY29sb3I6dmFyKC0tbXV0KTsgfQogIC5jaGsgeyBkaXNwbGF5OmZsZXg7IGdhcDo2cHg7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZm9udC13ZWlnaHQ6NDAwICFpbXBvcnRhbnQ7IH0KICBzZWN0aW9uIHsgYmFja2dyb3VuZDp2YXIoLS1jYXJkKTsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czoxMnB4OyBtYXJnaW46MTZweCAwOyBvdmVyZmxvdzpoaWRkZW47IHNjcm9sbC1tYXJnaW4tdG9wOjEycHg7IH0KICAuc2ggeyBkaXNwbGF5OmZsZXg7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZ2FwOjhweDsgcGFkZGluZzoxMnB4IDE2cHg7IGJvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5zaCBoMiB7IG1hcmdpbjowOyBmb250LXNpemU6MTZweDsgZmxleDoxOyBtaW4td2lkdGg6MjIwcHg7IH0KICAuc2ggLnRvdCB7IGNvbG9yOnZhcigtLW11dCk7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgbWFyZ2luLXJpZ2h0OjZweDsgZm9udC1zaXplOjEzcHg7IH0KICAuc2ggYnV0dG9uIHsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYmFja2dyb3VuZDojZmZmOyBib3JkZXItcmFkaXVzOjZweDsgcGFkZGluZzo0cHggOXB4OyBjdXJzb3I6cG9pbnRlcjsgZm9udDppbmhlcml0OyBmb250LXNpemU6MTJweDsgfQogIC5zaCBidXR0b246aG92ZXIgeyBiYWNrZ3JvdW5kOiNmMWYzZjU7IH0KICAuZGVzYyB7IHBhZGRpbmc6OHB4IDE2cHggMDsgY29sb3I6dmFyKC0tbXV0KTsgbWFyZ2luOjA7IGZvbnQtc2l6ZToxM3B4OyB9CiAgLndhcm5ib3ggeyBtYXJnaW46OHB4IDE2cHggMDsgcGFkZGluZzo4cHggMTBweDsgYm9yZGVyLXJhZGl1czo4cHg7IGJhY2tncm91bmQ6dmFyKC0tc3lzYmcpOyBjb2xvcjojNzgzNTBmOyBmb250LXNpemU6MTIuNXB4OyB9CiAgLmxpc3QgeyBwYWRkaW5nOjRweCAwOyB9CiAgLnJvdyB7IGRpc3BsYXk6Z3JpZDsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmciA4NnB4IDIyMHB4OyBnYXA6MTJweDsgYWxpZ24taXRlbXM6c3RhcnQ7IHBhZGRpbmc6OXB4IDE2cHg7IGJvcmRlci10b3A6MXB4IHNvbGlkICNmMGYyZjQ7IH0KICAucm93OmZpcnN0LWNoaWxkIHsgYm9yZGVyLXRvcDpub25lOyB9CiAgLnJvdy5oaWRlIHsgZGlzcGxheTpub25lOyB9CiAgLnJvdy5hLWRlbGV0ZSwgLnJvdy5hLXVuaW5zdGFsbCB7IGJhY2tncm91bmQ6dmFyKC0tZGVsYmcpOyB9CiAgLnJvdy5hLW1vdmUgeyBiYWNrZ3JvdW5kOnZhcigtLW1vdmJnKTsgfQogIC5yb3cuYS1kaXNhYmxlLCAucm93LmEtbWFudWFsLCAucm93LmEtYXBwbHkgeyBiYWNrZ3JvdW5kOnZhcigtLXN5c2JnKTsgfQogIC5yb3cgLnQgYiB7IGZvbnQtd2VpZ2h0OjYwMDsgd29yZC1icmVhazpicmVhay13b3JkOyB9CiAgLnJvdyBzbWFsbCB7IGRpc3BsYXk6YmxvY2s7IGNvbG9yOnZhcigtLW11dCk7IHdvcmQtYnJlYWs6YnJlYWstYWxsOyBmb250LXNpemU6MTJweDsgfQogIC5yb3cgZW0geyBkaXNwbGF5OmJsb2NrOyBmb250LXN0eWxlOm5vcm1hbDsgY29sb3I6dmFyKC0tc3lzKTsgZm9udC1zaXplOjEycHg7IH0KICAucm93IC5zeiB7IHRleHQtYWxpZ246cmlnaHQ7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgZm9udC13ZWlnaHQ6NjAwOyBwYWRkaW5nLXRvcDoycHg7IH0KICAucm93IHNlbGVjdCB7IHdpZHRoOjEwMCU7IGZvbnQ6aW5oZXJpdDsgcGFkZGluZzo0cHggNnB4OyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjZweDsgYmFja2dyb3VuZDojZmZmOyB9CiAgLnJvdyAuZHN0IHsgZ3JpZC1jb2x1bW46MSAvIC0xOyBkaXNwbGF5Om5vbmU7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZ2FwOjhweDsgZm9udC1zaXplOjEycHg7IGNvbG9yOnZhcigtLW11dCk7IH0KICAucm93LmEtbW92ZSAuZHN0IHsgZGlzcGxheTpmbGV4OyB9CiAgLnJvdyAuZHN0IGlucHV0IHsgZmxleDoxOyBmb250OmluaGVyaXQ7IGZvbnQtc2l6ZToxMnB4OyBwYWRkaW5nOjRweCA2cHg7IGJvcmRlcjoxcHggc29saWQgI2JmZGJmZTsgYm9yZGVyLXJhZGl1czo2cHg7IH0KICAucmVjIHsgZGlzcGxheTppbmxpbmUtYmxvY2s7IGZvbnQtc2l6ZToxMXB4OyBjb2xvcjojMTU4MDNkOyBib3JkZXI6MXB4IHNvbGlkICNiYmY3ZDA7IGJhY2tncm91bmQ6I2YwZmRmNDsgYm9yZGVyLXJhZGl1czo0cHg7IHBhZGRpbmc6MCA1cHg7IG1hcmdpbi1sZWZ0OjZweDsgdmVydGljYWwtYWxpZ246MXB4OyB9CiAgZm9vdGVyIHsgcG9zaXRpb246Zml4ZWQ7IGxlZnQ6MDsgcmlnaHQ6MDsgYm90dG9tOjA7IGJhY2tncm91bmQ6IzBiMWYxZDsgY29sb3I6I2ZmZjsgcGFkZGluZzoxMnB4IDI4cHg7IGRpc3BsYXk6ZmxleDsgYWxpZ24taXRlbXM6Y2VudGVyOyBnYXA6MjJweDsgZmxleC13cmFwOndyYXA7IHotaW5kZXg6NTsgfQogIGZvb3RlciAucyBiIHsgZm9udC1zaXplOjE3cHg7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgfQogIC5jZCB7IGNvbG9yOiNmY2E1YTU7IH0gLmNtIHsgY29sb3I6IzkzYzVmZDsgfSAuY3MgeyBjb2xvcjojZmNkMzRkOyB9CiAgZm9vdGVyIGJ1dHRvbiB7IG1hcmdpbi1sZWZ0OmF1dG87IGJhY2tncm91bmQ6IzE0YjhhNjsgY29sb3I6IzA0MjAxYzsgYm9yZGVyOjA7IGJvcmRlci1yYWRpdXM6OHB4OyBwYWRkaW5nOjExcHggMThweDsgZm9udDppbmhlcml0OyBmb250LXdlaWdodDo3MDA7IGN1cnNvcjpwb2ludGVyOyB9CiAgZm9vdGVyIGJ1dHRvbjpob3ZlciB7IGJhY2tncm91bmQ6IzJkZDRiZjsgfQogIGNvZGUgeyBiYWNrZ3JvdW5kOiMwYjFmMWQ7IGNvbG9yOiNkMWZhZTU7IHBhZGRpbmc6OHB4IDEwcHg7IGJvcmRlci1yYWRpdXM6NnB4OyBkaXNwbGF5OmJsb2NrOyBtYXJnaW46OHB4IDA7IHVzZXItc2VsZWN0OmFsbDsgd29yZC1icmVhazpicmVhay1hbGw7IH0KICAuZW1wdHkgeyBwYWRkaW5nOjE0cHggMTZweDsgY29sb3I6dmFyKC0tbXV0KTsgfQogIGEuZ2ggeyBjb2xvcjojNWVlYWQ0OyB9CiAgQG1lZGlhIChtYXgtd2lkdGg6IDkwMHB4KSB7IC53cmFwIHsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmcjsgfSBuYXYgeyBkaXNwbGF5Om5vbmU7IH0gLnJvdyB7IGdyaWQtdGVtcGxhdGUtY29sdW1uczoxZnIgNzBweDsgfSAucm93IHNlbGVjdCB7IGdyaWQtY29sdW1uOjEgLyAtMTsgfSB9CiAgLyogLS0tIFZ1ZSBzaW1wbGUgLS0tICovCiAgLmhpZGUtdiB7IGRpc3BsYXk6bm9uZSAhaW1wb3J0YW50OyB9CiAgLnZpZXdzIHsgZGlzcGxheTpmbGV4OyBiYWNrZ3JvdW5kOiMxMjMzMmY7IGJvcmRlci1yYWRpdXM6OXB4OyBwYWRkaW5nOjNweDsgfQogIC52aWV3cyBidXR0b24geyBib3JkZXI6MDsgYmFja2dyb3VuZDpub25lOyBjb2xvcjojY2ZlOGUzOyBmb250OmluaGVyaXQ7IGZvbnQtd2VpZ2h0OjYwMDsgcGFkZGluZzo3cHggMTRweDsgYm9yZGVyLXJhZGl1czo3cHg7IGN1cnNvcjpwb2ludGVyOyB9CiAgLnZpZXdzIGJ1dHRvblthcmlhLXByZXNzZWQ9dHJ1ZV0geyBiYWNrZ3JvdW5kOiM1ZWVhZDQ7IGNvbG9yOiMwNDIwMWM7IH0KICBidXR0b246Zm9jdXMtdmlzaWJsZSwgc2VsZWN0OmZvY3VzLXZpc2libGUsIGlucHV0OmZvY3VzLXZpc2libGUsIGE6Zm9jdXMtdmlzaWJsZSB7IG91dGxpbmU6M3B4IHNvbGlkICMyNTYzZWI7IG91dGxpbmUtb2Zmc2V0OjJweDsgfQogICNob21lIHsgbWF4LXdpZHRoOjEwODBweDsgbWFyZ2luOmF1dG87IHBhZGRpbmc6MjJweCAyOHB4OyBmb250LXNpemU6MTUuNXB4OyB9CiAgI2hvbWUgaDIsIC5kbGcgaDIgeyBmb250LXNpemU6MTlweDsgbWFyZ2luOjAgMCA0cHg7IH0KICAjaG9tZSBwLnN1YiB7IG1hcmdpbjowIDAgMTRweDsgY29sb3I6IzU1NjA2YzsgfQogIC5oZXJvIHsgbWFyZ2luOjRweCAwIDIwcHg7IH0KICAuaGVybyAubiB7IGZvbnQtc2l6ZTo1MHB4OyBmb250LXdlaWdodDo3MDA7IGxldHRlci1zcGFjaW5nOi0xcHg7IGxpbmUtaGVpZ2h0OjEuMTsgfQogIC5oZXJvIC5sIHsgZm9udC1zaXplOjE3cHg7IH0KICAucGFuZWwgeyBiYWNrZ3JvdW5kOnZhcigtLWNhcmQpOyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjE0cHg7IHBhZGRpbmc6MThweCAyMHB4OyBtYXJnaW46MCAwIDIwcHg7IH0KICAuZGsgeyBtYXJnaW46MTJweCAwIDE2cHg7IH0KICAuZGsgLmggeyBkaXNwbGF5OmZsZXg7IGp1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuOyBnYXA6MTJweDsgZmxleC13cmFwOndyYXA7IG1hcmdpbi1ib3R0b206NXB4OyB9CiAgLnNlZyB7IGRpc3BsYXk6ZmxleDsgZ2FwOjJweDsgaGVpZ2h0OjIwcHg7IH0KICAuc2VnIGkgeyBkaXNwbGF5OmJsb2NrOyBtaW4td2lkdGg6MDsgYm9yZGVyLXJhZGl1czo0cHg7IH0KICAuc2VnIC51IHsgYmFja2dyb3VuZDojN2M4Nzk0OyB9IC5zZWcgLmcgeyBiYWNrZ3JvdW5kOnZhcigtLWFjYyk7IH0gLnNlZyAuZiB7IGJhY2tncm91bmQ6I2RmZTNlODsgfQogIC5sZWdlbmQgeyBkaXNwbGF5OmZsZXg7IGdhcDoxOHB4OyBmbGV4LXdyYXA6d3JhcDsgZm9udC1zaXplOjEzLjVweDsgY29sb3I6IzU1NjA2YzsgfQogIC5sZWdlbmQgaSB7IGRpc3BsYXk6aW5saW5lLWJsb2NrOyB3aWR0aDoxMnB4OyBoZWlnaHQ6MTJweDsgYm9yZGVyLXJhZGl1czozcHg7IG1hcmdpbi1yaWdodDo2cHg7IHZlcnRpY2FsLWFsaWduOi0xcHg7IH0KICAuY2hpcHMgeyBkaXNwbGF5OmZsZXg7IGdhcDo2cHg7IGZsZXgtd3JhcDp3cmFwOyBtYXJnaW46MCAwIDEwcHg7IH0KICAuY2hpcHMgYnV0dG9uIHsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYmFja2dyb3VuZDojZmZmOyBib3JkZXItcmFkaXVzOjk5cHg7IHBhZGRpbmc6NXB4IDEzcHg7IGZvbnQ6aW5oZXJpdDsgZm9udC1zaXplOjE0cHg7IGN1cnNvcjpwb2ludGVyOyB9CiAgLmNoaXBzIGJ1dHRvblthcmlhLXByZXNzZWQ9dHJ1ZV0geyBiYWNrZ3JvdW5kOiMwYjFmMWQ7IGNvbG9yOiNmZmY7IGJvcmRlci1jb2xvcjojMGIxZjFkOyB9CiAgLmhiIHsgZGlzcGxheTpncmlkOyBncmlkLXRlbXBsYXRlLWNvbHVtbnM6MjUwcHggMWZyIDEwOHB4OyBnYXA6MTJweDsgYWxpZ24taXRlbXM6Y2VudGVyOyB3aWR0aDoxMDAlOyBib3JkZXI6MDsgYmFja2dyb3VuZDpub25lOyBmb250OmluaGVyaXQ7IGNvbG9yOmluaGVyaXQ7IHRleHQtYWxpZ246bGVmdDsgcGFkZGluZzo3cHggOHB4OyBib3JkZXItcmFkaXVzOjhweDsgY3Vyc29yOnBvaW50ZXI7IH0KICAuaGI6aG92ZXIgeyBiYWNrZ3JvdW5kOiNmMWY1ZjU7IH0KICAuaGIgLnRyIHsgZGlzcGxheTpmbGV4OyBhbGlnbi1pdGVtczpjZW50ZXI7IGdhcDo4cHg7IH0KICAuaGIgLnRyIGkgeyBkaXNwbGF5OmJsb2NrOyBoZWlnaHQ6MThweDsgbWluLXdpZHRoOjJweDsgYmFja2dyb3VuZDp2YXIoLS1hY2MpOyBib3JkZXItcmFkaXVzOjAgNHB4IDRweCAwOyB9CiAgLmhiIC50ciBiIHsgZm9udC13ZWlnaHQ6NjAwOyB3aGl0ZS1zcGFjZTpub3dyYXA7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgfQogIC5waWxsIHsgZm9udC1zaXplOjEyLjVweDsgd2hpdGUtc3BhY2U6bm93cmFwOyBib3JkZXItcmFkaXVzOjk5cHg7IHBhZGRpbmc6MnB4IDlweDsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYmFja2dyb3VuZDojZmZmOyB0ZXh0LWFsaWduOmNlbnRlcjsgfQogIC5waWxsLm9rIHsgYm9yZGVyLWNvbG9yOiM4NmVmYWM7IGJhY2tncm91bmQ6I2YwZmRmNDsgY29sb3I6IzE2NjUzNDsgfSAucGlsbC5zZWUgeyBib3JkZXItY29sb3I6I2ZjZDM0ZDsgYmFja2dyb3VuZDojZmZmYmViOyBjb2xvcjojNzgzNTBmOyB9IC5waWxsLmFkdiB7IGJvcmRlci1jb2xvcjojZmNhNWE1OyBiYWNrZ3JvdW5kOiNmZWYyZjI7IGNvbG9yOiM5OTFiMWI7IH0KICAuY2FyZHMgeyBkaXNwbGF5OmdyaWQ7IGdyaWQtdGVtcGxhdGUtY29sdW1uczpyZXBlYXQoYXV0by1maXQsbWlubWF4KDMyMHB4LDFmcikpOyBnYXA6MTRweDsgbWFyZ2luLWJvdHRvbToyMHB4OyB9CiAgLmNhcmQgeyBiYWNrZ3JvdW5kOnZhcigtLWNhcmQpOyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjE0cHg7IHBhZGRpbmc6MTZweCAxOHB4OyBkaXNwbGF5OmZsZXg7IGZsZXgtZGlyZWN0aW9uOmNvbHVtbjsgZ2FwOjhweDsgfQogIC5jYXJkLm9uIHsgYm9yZGVyLWNvbG9yOnZhcigtLWFjYyk7IGJveC1zaGFkb3c6aW5zZXQgMCAwIDAgMXB4IHZhcigtLWFjYyk7IH0KICAuY2FyZCAuaCB7IGRpc3BsYXk6ZmxleDsgYWxpZ24taXRlbXM6ZmxleC1zdGFydDsgZ2FwOjEwcHg7IGp1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuOyB9CiAgLmNhcmQgaDMgeyBtYXJnaW46MDsgZm9udC1zaXplOjE3cHg7IH0gLmNhcmQgcCB7IG1hcmdpbjowOyBjb2xvcjojNTU2MDZjOyBmb250LXNpemU6MTQuNXB4OyB9CiAgLmNhcmQgLnN0IHsgZm9udC13ZWlnaHQ6NjAwOyBtYXJnaW4tdG9wOmF1dG87IHBhZGRpbmctdG9wOjRweDsgfQogIC5jYXJkIC5tb3JlLCAuYmFjayB7IGJvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7IGJhY2tncm91bmQ6I2ZmZjsgYm9yZGVyLXJhZGl1czo4cHg7IHBhZGRpbmc6OHB4IDEzcHg7IGZvbnQ6aW5oZXJpdDsgZm9udC13ZWlnaHQ6NjAwOyBjdXJzb3I6cG9pbnRlcjsgYWxpZ24tc2VsZjpmbGV4LXN0YXJ0OyB9CiAgLmNhcmQgLm1vcmU6aG92ZXIsIC5iYWNrOmhvdmVyIHsgYmFja2dyb3VuZDojZjFmNWY1OyB9CiAgLnN3IHsgZGlzcGxheTpmbGV4OyBhbGlnbi1pdGVtczpjZW50ZXI7IGdhcDo4cHg7IGN1cnNvcjpwb2ludGVyOyBmb250LXNpemU6MTRweDsgd2hpdGUtc3BhY2U6bm93cmFwOyB9CiAgLnN3IGlucHV0IHsgYXBwZWFyYW5jZTpub25lOyB3aWR0aDo0NHB4OyBoZWlnaHQ6MjVweDsgYm9yZGVyLXJhZGl1czo5OXB4OyBiYWNrZ3JvdW5kOiNhYWIyYmI7IHBvc2l0aW9uOnJlbGF0aXZlOyBtYXJnaW46MDsgY3Vyc29yOnBvaW50ZXI7IH0KICAuc3cgaW5wdXQ6OmFmdGVyIHsgY29udGVudDonJzsgcG9zaXRpb246YWJzb2x1dGU7IHdpZHRoOjE5cHg7IGhlaWdodDoxOXB4OyBib3JkZXItcmFkaXVzOjUwJTsgYmFja2dyb3VuZDojZmZmOyB0b3A6M3B4OyBsZWZ0OjNweDsgdHJhbnNpdGlvbjpsZWZ0IC4xMnM7IH0KICAuc3cgaW5wdXQ6Y2hlY2tlZCB7IGJhY2tncm91bmQ6dmFyKC0tYWNjKTsgfSAuc3cgaW5wdXQ6Y2hlY2tlZDo6YWZ0ZXIgeyBsZWZ0OjIycHg7IH0KICAjZGV0YWlsSGVhZCB7IG1hcmdpbi10b3A6MThweDsgfSAjZGV0YWlsSGVhZCBoMiB7IG1hcmdpbjoxMnB4IDAgMnB4OyBmb250LXNpemU6MjFweDsgfSAjZGV0YWlsSGVhZCBwIHsgbWFyZ2luOjA7IGNvbG9yOiM1NTYwNmM7IGZvbnQtc2l6ZToxNXB4OyB9CiAgYm9keVtkYXRhLXZpZXc9ZGV0YWlsXSAud3JhcCB7IGdyaWQtdGVtcGxhdGUtY29sdW1uczoxZnI7IG1heC13aWR0aDoxMDgwcHg7IH0KICAucSB7IGRpc3BsYXk6ZmxleDsgZ2FwOjE2cHg7IGFsaWduLWl0ZW1zOmNlbnRlcjsganVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47IHBhZGRpbmc6MTNweCAwOyBib3JkZXItdG9wOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgZmxleC13cmFwOndyYXA7IGZvbnQtc2l6ZToxNXB4OyB9CiAgLnE6Zmlyc3Qtb2YtdHlwZSB7IGJvcmRlci10b3A6MDsgfSAucSBkaXY6Zmlyc3QtY2hpbGQgeyBmbGV4OjE7IG1pbi13aWR0aDoyNjBweDsgfSAucSBzbWFsbCB7IGRpc3BsYXk6YmxvY2s7IGNvbG9yOiM1NTYwNmM7IGZvbnQtc2l6ZToxMy41cHg7IH0KICAueW4geyBkaXNwbGF5OmZsZXg7IGdhcDo2cHg7IH0gLnluIGJ1dHRvbiB7IGJvcmRlcjoxcHggc29saWQgI2M0Y2FkMTsgYmFja2dyb3VuZDojZmZmOyBib3JkZXItcmFkaXVzOjhweDsgcGFkZGluZzo3cHggMTVweDsgZm9udDppbmhlcml0OyBjdXJzb3I6cG9pbnRlcjsgfQogIC55biBidXR0b25bYXJpYS1wcmVzc2VkPXRydWVdIHsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZmZmOyBib3JkZXItY29sb3I6IzBiMWYxZDsgfQogICN0aXAgeyBwb3NpdGlvbjpmaXhlZDsgei1pbmRleDoyMDsgcG9pbnRlci1ldmVudHM6bm9uZTsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZmZmOyBmb250LXNpemU6MTNweDsgcGFkZGluZzo3cHggMTBweDsgYm9yZGVyLXJhZGl1czo3cHg7IG1heC13aWR0aDozMDBweDsgZGlzcGxheTpub25lOyB9CiAgLmRsZyB7IGJvcmRlcjowOyBib3JkZXItcmFkaXVzOjE2cHg7IHBhZGRpbmc6MjJweCAyNnB4OyB3aWR0aDptaW4oNjYwcHgsOTR2dyk7IG1heC1oZWlnaHQ6ODh2aDsgb3ZlcmZsb3c6YXV0bzsgZm9udC1zaXplOjE1cHg7IGNvbG9yOnZhcigtLWluayk7IH0KICAuZGxnOjpiYWNrZHJvcCB7IGJhY2tncm91bmQ6cmdiYSgxMSwzMSwyOSwuNik7IH0KICAuZGxnIHVsIHsgbWFyZ2luOjZweCAwIDEycHg7IHBhZGRpbmctbGVmdDoyMHB4OyB9IC5kbGcgbGkgeyBtYXJnaW46M3B4IDA7IHdvcmQtYnJlYWs6YnJlYWstd29yZDsgfQogIC5kbGcgLmRhbmdlciB7IGJhY2tncm91bmQ6dmFyKC0tZGVsYmcpOyBib3JkZXI6MXB4IHNvbGlkICNmZWNhY2E7IGJvcmRlci1yYWRpdXM6MTBweDsgcGFkZGluZzoxMXB4IDE0cHg7IG1hcmdpbjoxMnB4IDA7IH0KICAuZGxnIC5hY3QgeyBkaXNwbGF5OmZsZXg7IGdhcDoxMHB4OyBqdXN0aWZ5LWNvbnRlbnQ6ZmxleC1lbmQ7IGZsZXgtd3JhcDp3cmFwOyBtYXJnaW4tdG9wOjE2cHg7IH0KICAuZGxnIC5hY3QgYnV0dG9uIHsgZm9udDppbmhlcml0OyBmb250LXdlaWdodDo2MDA7IGJvcmRlci1yYWRpdXM6OXB4OyBwYWRkaW5nOjEwcHggMTdweDsgY3Vyc29yOnBvaW50ZXI7IGJvcmRlcjoxcHggc29saWQgI2M0Y2FkMTsgYmFja2dyb3VuZDojZmZmOyB9CiAgLmRsZyAuYWN0IC5nbyB7IGJhY2tncm91bmQ6dmFyKC0tYWNjKTsgY29sb3I6I2ZmZjsgYm9yZGVyLWNvbG9yOnZhcigtLWFjYyk7IH0gLmRsZyAuYWN0IC5nbzpkaXNhYmxlZCB7IG9wYWNpdHk6LjQ1OyBjdXJzb3I6bm90LWFsbG93ZWQ7IH0KICAudGlwIHsgZGlzcGxheTpibG9jazsgY29sb3I6IzE2NjUzNDsgZm9udC1zaXplOjEyLjVweDsgfQogIEBtZWRpYSAobWF4LXdpZHRoOiA3MDBweCkgeyAuaGIgeyBncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyIGF1dG87IH0gLmhiIC50ciB7IGdyaWQtY29sdW1uOjEgLyAtMTsgZ3JpZC1yb3c6MjsgfSB9CiAgQG1lZGlhIChwcmVmZXJzLXJlZHVjZWQtbW90aW9uOiByZWR1Y2UpIHsgaHRtbCB7IHNjcm9sbC1iZWhhdmlvcjphdXRvOyB9IC5zdyBpbnB1dDo6YWZ0ZXIgeyB0cmFuc2l0aW9uOm5vbmU7IH0gfQo8L3N0eWxlPgo8L2hlYWQ+Cjxib2R5IGRhdGEtdmlldz0iaG9tZSI+CjxkaXYgY2xhc3M9InRvcCI+PGRpdiBjbGFzcz0iaW4iPgogIDxkaXY+PGRpdiBjbGFzcz0ibG9nbyI+RGViPHNwYW4+YXJyYXM8L3NwYW4+PC9kaXY+PGRpdiBjbGFzcz0idGFnIj5MZSBncmFuZCBtw6luYWdlIGRlIFdpbmRvd3MgOiB0dSBjaG9pc2lzLCBpbCByYW5nZS48L2Rpdj48L2Rpdj4KICA8ZGl2IGNsYXNzPSJtZXRhIiBpZD0ibWV0YSI+PC9kaXY+CiAgPGRpdiBjbGFzcz0idmlld3MiIHJvbGU9Imdyb3VwIiBhcmlhLWxhYmVsPSJBZmZpY2hhZ2UiPjxidXR0b24gaWQ9InZTaW1wbGUiIGFyaWEtcHJlc3NlZD0idHJ1ZSI+U2ltcGxlPC9idXR0b24+PGJ1dHRvbiBpZD0idkV4cGVydCIgYXJpYS1wcmVzc2VkPSJmYWxzZSI+QXZhbmPDqTwvYnV0dG9uPjwvZGl2Pgo8L2Rpdj48L2Rpdj4KCjxkaXYgaWQ9ImhvbWUiPgogIDxkaXYgY2xhc3M9Imhlcm8iPjxkaXYgY2xhc3M9Im4iIGlkPSJoZXJvTiI+PC9kaXY+PGRpdiBjbGFzcz0ibCIgaWQ9Imhlcm9MIj48L2Rpdj48L2Rpdj4KICA8ZGl2IGNsYXNzPSJwYW5lbCI+PGgyPlRlcyBkaXNxdWVzIGFwcsOocyBsZSBuZXR0b3lhZ2U8L2gyPjxwIGNsYXNzPSJzdWIiPkxlIGdyYXBoaXF1ZSBjaGFuZ2Ugc2Vsb24gdGVzIGNob2l4LjwvcD4KICAgIDxkaXYgY2xhc3M9ImxlZ2VuZCI+PHNwYW4+PGkgc3R5bGU9ImJhY2tncm91bmQ6IzdjODc5NCI+PC9pPk9jY3Vww6k8L3NwYW4+PHNwYW4+PGkgc3R5bGU9ImJhY2tncm91bmQ6dmFyKC0tYWNjKSI+PC9pPkxpYsOpcsOpIHBhciB0ZXMgY2hvaXg8L3NwYW4+PHNwYW4+PGkgc3R5bGU9ImJhY2tncm91bmQ6I2RmZTNlOCI+PC9pPkxpYnJlPC9zcGFuPjwvZGl2PgogICAgPGRpdiBpZD0iZGtDaGFydCI+PC9kaXY+PC9kaXY+CiAgPGgyPlF1ZSB2ZXV4LXR1IGZhaXJlID88L2gyPjxwIGNsYXNzPSJzdWIiPkxlcyBjaG9peCBzYW5zIHJpc3F1ZSBzb250IGTDqWrDoCBhY3RpdsOpcy4gVHUgcGV1eCB0b3V0IGxhaXNzZXIgY29tbWUgw6dhIGV0IGxhbmNlciBsZSBuZXR0b3lhZ2UuPC9wPgogIDxkaXYgY2xhc3M9ImNhcmRzIiBpZD0iY2FyZHMiPjwvZGl2PgogIDxkaXYgY2xhc3M9InBhbmVsIj48aDI+Q2UgcXVpIHByZW5kIGRlIGxhIHBsYWNlPC9oMj48cCBjbGFzcz0ic3ViIj5DbGlxdWUgc3VyIHVuZSBsaWduZSBwb3VyIHZvaXIgbGVzIGZpY2hpZXJzIGV0IGNob2lzaXIuIFVuIG3Dqm1lIGZpY2hpZXIgcGV1dCBjb21wdGVyIGRhbnMgcGx1c2lldXJzIGxpZ25lcy48L3A+CiAgICA8ZGl2IGNsYXNzPSJjaGlwcyIgaWQ9ImNoaXBzIiByb2xlPSJncm91cCIgYXJpYS1sYWJlbD0iRGlzcXVlIj48L2Rpdj48ZGl2IGlkPSJjYXRDaGFydCI+PC9kaXY+PC9kaXY+CjwvZGl2Pgo8ZGl2IGlkPSJ0aXAiIHJvbGU9InN0YXR1cyI+PC9kaXY+Cgo8ZGl2IGNsYXNzPSJ3cmFwIiBpZD0id29yayI+CiAgPG5hdiBpZD0ibmF2Ij48L25hdj4KICA8bWFpbj4KICAgIDxkaXYgaWQ9ImRldGFpbEhlYWQiPjxidXR0b24gY2xhc3M9ImJhY2siIGlkPSJiYWNrIj7ihpAgUmV0b3VyPC9idXR0b24+PGgyIGlkPSJkVGl0bGUiPjwvaDI+PHAgaWQ9ImREZXNjIj48L3A+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJwYW5lbCIgaWQ9InF1ZXN0aW9ucyIgc3R5bGU9Im1hcmdpbi10b3A6MTRweCI+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJkaXNrcyIgaWQ9ImRpc2tzIj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9ImNvbnRyb2xzIiBpZD0iY29udHJvbHMiPgogICAgICA8ZGl2IGNsYXNzPSJyIiBpZD0iZGVzdExpbmUiPgogICAgICAgIDxsYWJlbCBmb3I9ImRyaXZlIj5EZXN0aW5hdGlvbiBkZXMgZMOpcGxhY2VtZW50cyA6PC9sYWJlbD4KICAgICAgICA8c2VsZWN0IGlkPSJkcml2ZSI+PC9zZWxlY3Q+CiAgICAgICAgPGlucHV0IHR5cGU9InRleHQiIGlkPSJkZXN0Um9vdCIgc3BlbGxjaGVjaz0iZmFsc2UiPgogICAgICA8L2Rpdj4KICAgICAgPHNtYWxsIGlkPSJkZXN0SGVscCI+Q2hhcXVlIMOpbMOpbWVudCByw6lnbMOpIHN1ciDCqyBEw6lwbGFjZXIgwrsgdmEgZGFucyBjZSBkb3NzaWVyIGVuIGdhcmRhbnQgc29uIGFyYm9yZXNjZW5jZS4gVHUgcGV1eCBjaGFuZ2VyIGxlIGNoZW1pbiDDqWzDqW1lbnQgcGFyIMOpbMOpbWVudC48L3NtYWxsPgogICAgICA8ZGl2IGNsYXNzPSJyIj4KICAgICAgICA8aW5wdXQgdHlwZT0ic2VhcmNoIiBpZD0iZmlsdGVyIiBwbGFjZWhvbGRlcj0iRmlsdHJlciBsYSBsaXN0ZSAobm9tLCBjaGVtaW4sIMOpZGl0ZXVy4oCmKSI+CiAgICAgICAgPGxhYmVsIGNsYXNzPSJjaGsiPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgaWQ9Im9ubHlDaG9zZW4iPiBBZmZpY2hlciBzZXVsZW1lbnQgbGVzIMOpbMOpbWVudHMgY2hvaXNpczwvbGFiZWw+CiAgICAgICAgPGxhYmVsIGNsYXNzPSJjaGsiPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgaWQ9InJlc3RvcmVQb2ludCIgY2hlY2tlZD4gQ3LDqWVyIHVuIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBhdmFudDwvbGFiZWw+CiAgICAgIDwvZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGlkPSJzZWN0aW9ucyI+PC9kaXY+CiAgPC9tYWluPgo8L2Rpdj4KCjxmb290ZXI+CiAgPGRpdiBjbGFzcz0icyBjZCI+U3VwcHJpbWVyIDogPGIgaWQ9ImZEZWwiPjA8L2I+PC9kaXY+CiAgPGRpdiBjbGFzcz0icyBjbSI+RMOpcGxhY2VyIDogPGIgaWQ9ImZNb3YiPjA8L2I+PC9kaXY+CiAgPGRpdiBjbGFzcz0icyBjcyI+Q2hhbmdlbWVudHMgc3lzdMOobWUgOiA8YiBpZD0iZlN5cyI+MDwvYj48L2Rpdj4KICA8ZGl2IGNsYXNzPSJzIj48YiBpZD0iZk4iPjA8L2I+IMOpbMOpbWVudHM8L2Rpdj4KICA8YnV0dG9uIGlkPSJnZW4iPkxhbmNlciBsZSBuZXR0b3lhZ2U8L2J1dHRvbj4KPC9mb290ZXI+Cgo8ZGlhbG9nIGNsYXNzPSJkbGciIGlkPSJyZXZpZXciIGFyaWEtbGFiZWxsZWRieT0icnZUIj4KICA8aDIgaWQ9InJ2VCIgdGFiaW5kZXg9Ii0xIiBzdHlsZT0ib3V0bGluZTpub25lIj5Wb2ljaSBjZSBxdWkgdmEgw6p0cmUgZmFpdDwvaDI+CiAgPGRpdiBpZD0icnZCb2R5Ij48L2Rpdj4KICA8ZGl2IGNsYXNzPSJhY3QiPjxidXR0b24gaWQ9InJ2U2NyaXB0IiB0aXRsZT0iUG91ciBsYW5jZXIgbGUgbmV0dG95YWdlIHBsdXMgdGFyZCBvdSBsZSByZWxpcmUiPkVucmVnaXN0cmVyIHVuIHNjcmlwdDwvYnV0dG9uPjxidXR0b24gaWQ9InJ2Tm8iPk1vZGlmaWVyIG1lcyBjaG9peDwvYnV0dG9uPjxidXR0b24gY2xhc3M9ImdvIiBpZD0icnZHbyI+Qydlc3QgYm9uLCBjb250aW51ZXI8L2J1dHRvbj48L2Rpdj4KPC9kaWFsb2c+CjxkaWFsb2cgY2xhc3M9ImRsZyIgaWQ9ImFmdGVyIiBhcmlhLWxhYmVsbGVkYnk9ImFmVCI+CiAgPGRpdiBpZD0iYWZHbyI+PGgyIGlkPSJhZlQiPlJlZ2FyZGUgbGEgZmVuw6p0cmUgRGViYXJyYXM8L2gyPgogICAgPHA+VGVzIGNob2l4IHNvbnQgZW5yZWdpc3Ryw6lzLiBVbmUgZmVuw6p0cmUgcydvdXZyZSBkYW5zIHF1ZWxxdWVzIHNlY29uZGVzIChyZWdhcmRlIGF1c3NpIGRhbnMgbGEgYmFycmUgZGVzIHTDomNoZXMpLiBFbGxlIGFmZmljaGUgbGUgcsOpc3Vtw6kgOiB0YXBlIDxiPk9VSTwvYj4gcHVpcyBFbnRyw6llIHBvdXIgY29tbWVuY2VyLjwvcD4KICAgIDxwPjxiPlJpZW4gbmUgcydvdXZyZSA/PC9iPiBTaSB0b24gbmF2aWdhdGV1ciBkZW1hbmRlIG/DuSBlbnJlZ2lzdHJlciA8Yj5EZWJhcnJhcy1jaG9peC5qc29uPC9iPiwgY2hvaXNpcyB0b24gZG9zc2llciBUw6lsw6ljaGFyZ2VtZW50cy4gU2kgdHUgYXMgZmVybcOpIGxhIGZlbsOqdHJlIGRlIGwnYW5hbHlzZSwgcmVsYW5jZSBEZWJhcnJhcywgb3UgdXRpbGlzZSDCqyBFbnJlZ2lzdHJlciB1biBzY3JpcHQgwrsuPC9wPjwvZGl2PgogIDxkaXYgaWQ9ImFmU2NyaXB0Ij48aDI+U2NyaXB0IGVucmVnaXN0csOpIDogRGViYXJyYXMtQXBwbGlxdWVyLnBzMTwvaDI+CiAgICA8cD5JbCBlc3QgZGFucyB0b24gZG9zc2llciBkZSB0w6lsw6ljaGFyZ2VtZW50cy4gRmFpcyB1biBjbGljIGRyb2l0IGRlc3N1cywgcHVpcyDCqyBFeMOpY3V0ZXIgYXZlYyBQb3dlclNoZWxsIMK7LiBTaSDDp2EgbmUgbWFyY2hlIHBhcywgb3V2cmUgUG93ZXJTaGVsbCBldCBjb2xsZSA6PC9wPgogICAgPGNvZGU+cG93ZXJzaGVsbCAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSAiJGVudjpVU0VSUFJPRklMRVxEb3dubG9hZHNcRGViYXJyYXMtQXBwbGlxdWVyLnBzMSI8L2NvZGU+CiAgICA8cD5BY2NlcHRlIGxhIGRlbWFuZGUgZGUgV2luZG93cywgcHVpcyB0YXBlIDxiPk9VSTwvYj4uPC9wPjwvZGl2PgogIDxwPkpvdXJuYWwsIHNhdXZlZ2FyZGVzIGV0IHNjcmlwdCBkZSByZXN0YXVyYXRpb24gOiA8Yj5Qcm9ncmFtRGF0YVxEZWJhcnJhczwvYj4sIHN1ciBsZSBkaXNxdWUgV2luZG93cy48L3A+CiAgPGRpdiBjbGFzcz0iYWN0Ij48YnV0dG9uIGNsYXNzPSJnbyIgaWQ9ImFmT2siPkNvbXByaXM8L2J1dHRvbj48L2Rpdj4KPC9kaWFsb2c+Cgo8c2NyaXB0IHR5cGU9InRleHQvcGxhaW4iIGlkPSJlbmdpbmUiPiMgPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09DQojICBEZWJhcnJhcy1BcHBsaXF1ZXIucHMxIDogZ8OpbsOpcsOpIHBhciBsYSBwYWdlIERlYmFycmFzDQojICBodHRwczovL2dpdGh1Yi5jb20vZnJhbmt5ZG9vZHkvZGViYXJyYXMgICAobGljZW5jZSBNSVQpDQojICBBcHBsaXF1ZSB1bmlxdWVtZW50IGxlcyBjaG9peCBmYWl0cyBkYW5zIGxhIHBhZ2UsIGFwcsOocyBjb25maXJtYXRpb24uDQojID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQ0KJGlzQWRtaW4gPSAoW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzUHJpbmNpcGFsXVtTZWN1cml0eS5QcmluY2lwYWwuV2luZG93c0lkZW50aXR5XTo6R2V0Q3VycmVudCgpKS5Jc0luUm9sZShbU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NCdWlsdEluUm9sZV06OkFkbWluaXN0cmF0b3IpDQppZiAoLW5vdCAkaXNBZG1pbikgew0KICAgIFN0YXJ0LVByb2Nlc3MgcG93ZXJzaGVsbC5leGUgLVZlcmIgUnVuQXMgLUFyZ3VtZW50TGlzdCAiLU5vUHJvZmlsZSAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSBgIiRQU0NvbW1hbmRQYXRoYCIiDQogICAgZXhpdA0KfQ0KJEVycm9yQWN0aW9uUHJlZmVyZW5jZSA9ICdDb250aW51ZScNCiRqc29uID0gW1RleHQuRW5jb2RpbmddOjpVVEY4LkdldFN0cmluZyhbQ29udmVydF06OkZyb21CYXNlNjRTdHJpbmcoJ19fU0VMRUNUSU9OX0I2NF9fJykpDQokc2VsICA9ICRqc29uIHwgQ29udmVydEZyb20tSnNvbg0KJFN5cyAgPSAkc2VsLnN5c0RyaXZlDQokU2lkICA9ICRzZWwuc2lkDQokUHJvZiA9ICRzZWwucHJvZmlsZQ0KJEhLVSAgPSAiUmVnaXN0cnk6OkhLRVlfVVNFUlNcJFNpZCINCnRyeSB7ICRIb3N0LlVJLlJhd1VJLldpbmRvd1RpdGxlID0gJ0RlYmFycmFzIDogYXBwbGljYXRpb24gZGVzIGNob2l4JyB9IGNhdGNoIHt9DQoNCiRTdGFtcCAgPSBHZXQtRGF0ZSAtRm9ybWF0ICd5eXl5TU1kZC1ISG1tc3MnDQokQmFzZSAgID0gSm9pbi1QYXRoICRlbnY6UHJvZ3JhbURhdGEgJ0RlYmFycmFzJw0KIyBEb3NzaWVyIHF1ZSBzZXVscyBsZXMgYWRtaW5pc3RyYXRldXJzIHBldXZlbnQgbW9kaWZpZXIuIFJlZnVzw6kgcydpbCBhIMOpdMOpIHByw6lwYXLDqSBwYXIgdW4gYXV0cmUgY29tcHRlIG91IHNpIGMnZXN0IHVuIGxpZW4uDQpmdW5jdGlvbiBOZXctU2FmZURpcihbc3RyaW5nXSRQYXRoLCBbc3RyaW5nXSRPd25lciA9ICdTLTEtNS0zMi01NDQnKSB7DQogICAgJG8gPSBOZXctT2JqZWN0IFNlY3VyaXR5LlByaW5jaXBhbC5TZWN1cml0eUlkZW50aWZpZXIgJE93bmVyDQogICAgJGFjbCA9IE5ldy1PYmplY3QgU2VjdXJpdHkuQWNjZXNzQ29udHJvbC5EaXJlY3RvcnlTZWN1cml0eQ0KICAgICRhY2wuU2V0T3duZXIoJG8pDQogICAgJGFjbC5TZXRBY2Nlc3NSdWxlUHJvdGVjdGlvbigkdHJ1ZSwgJGZhbHNlKQ0KICAgIGZvcmVhY2ggKCRyIGluIEAoQCgkT3duZXIsICdGdWxsQ29udHJvbCcpLCBAKCdTLTEtNS0xOCcsICdGdWxsQ29udHJvbCcpLCBAKCdTLTEtNS0zMi01NDUnLCAnUmVhZEFuZEV4ZWN1dGUnKSkpIHsNCiAgICAgICAgJGFjbC5BZGRBY2Nlc3NSdWxlKChOZXctT2JqZWN0IFNlY3VyaXR5LkFjY2Vzc0NvbnRyb2wuRmlsZVN5c3RlbUFjY2Vzc1J1bGUoKE5ldy1PYmplY3QgU2VjdXJpdHkuUHJpbmNpcGFsLlNlY3VyaXR5SWRlbnRpZmllciAkclswXSksICRyWzFdLCAnQ29udGFpbmVySW5oZXJpdCwgT2JqZWN0SW5oZXJpdCcsICdOb25lJywgJ0FsbG93JykpKQ0KICAgIH0NCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkUGF0aCkpIHsgW3ZvaWRdW0lPLkRpcmVjdG9yeV06OkNyZWF0ZURpcmVjdG9yeSgkUGF0aCwgJGFjbCkgfQ0KICAgICRkID0gTmV3LU9iamVjdCBJTy5EaXJlY3RvcnlJbmZvICRQYXRoDQogICAgJHdobyA9ICRkLkdldEFjY2Vzc0NvbnRyb2woJ093bmVyJykuR2V0T3duZXIoW1NlY3VyaXR5LlByaW5jaXBhbC5TZWN1cml0eUlkZW50aWZpZXJdKS5WYWx1ZQ0KICAgIGlmICgoJGQuQXR0cmlidXRlcyAtYmFuZCBbSU8uRmlsZUF0dHJpYnV0ZXNdOjpSZXBhcnNlUG9pbnQpIC1vciAkd2hvIC1ub3RpbiAkT3duZXIsICdTLTEtNS0xOCcpIHsgdGhyb3cgIkRvc3NpZXIgbm9uIGZpYWJsZSA6ICRQYXRoIiB9DQogICAgJGQuU2V0QWNjZXNzQ29udHJvbCgkYWNsKQ0KfQ0KIyBMZXMgc2F1dmVnYXJkZXMgc2VydmVudCDDoCB1biBzY3JpcHQgZGUgcmVzdGF1cmF0aW9uIGxhbmPDqSBlbiBhZG1pbmlzdHJhdGV1ciA6IHBlcnNvbm5lIGQnYXV0cmUgbmUgZG9pdCBwb3V2b2lyIGxlcyBtb2RpZmllcg0KdHJ5IHsgTmV3LVNhZmVEaXIgJEJhc2UgfSBjYXRjaCB7ICRCYXNlID0gSm9pbi1QYXRoICRlbnY6UHJvZ3JhbURhdGEgKCdEZWJhcnJhcy0nICsgW2d1aWRdOjpOZXdHdWlkKCkuVG9TdHJpbmcoJ04nKSk7IE5ldy1TYWZlRGlyICRCYXNlIH0NCiRCayAgICAgPSBKb2luLVBhdGggJEJhc2UgInNhdXZlZ2FyZGUtJFN0YW1wIg0KdHJ5IHsgTmV3LVNhZmVEaXIgJEJrIH0gY2F0Y2ggeyAkQmsgKz0gJy0nICsgW2d1aWRdOjpOZXdHdWlkKCkuVG9TdHJpbmcoJ04nKTsgTmV3LVNhZmVEaXIgJEJrIH0NCiRMb2cgICAgID0gSm9pbi1QYXRoICRCayAnam91cm5hbC50eHQnDQokUmVzdG9yZSA9IEpvaW4tUGF0aCAkQmsgJ1Jlc3RhdXJlci5wczEnDQokc2NyaXB0OnJlc3RhcnRFeHBsb3JlciA9ICRmYWxzZQ0KJHNjcmlwdDpyZXN0b3JlSW5pdCA9ICRmYWxzZQ0KDQpmdW5jdGlvbiBMKFtzdHJpbmddJG0sIFtzdHJpbmddJGMgPSAnR3JheScpIHsNCiAgICAkbGluZSA9ICdbezB9XSB7MX0nIC1mIChHZXQtRGF0ZSAtRm9ybWF0ICdISDptbTpzcycpLCAkbQ0KICAgICRjb2wgPSAkYw0KICAgIGlmICgkbS5TdGFydHNXaXRoKCdPSycpKSB7ICRjb2wgPSAnR3JlZW4nIH0gZWxzZWlmICgkbS5TdGFydHNXaXRoKCdFUlInKSkgeyAkY29sID0gJ1JlZCcgfSBlbHNlaWYgKCRtLlN0YXJ0c1dpdGgoJy4uJykpIHsgJGNvbCA9ICdEYXJrR3JheScgfQ0KICAgIFdyaXRlLUhvc3QgJGxpbmUgLUZvcmVncm91bmRDb2xvciAkY29sDQogICAgQWRkLUNvbnRlbnQgLVBhdGggJExvZyAtVmFsdWUgJGxpbmUgLUVuY29kaW5nIFVURjgNCn0NCg0KZnVuY3Rpb24gUihbc3RyaW5nXSRsaW5lKSB7DQogICAgaWYgKC1ub3QgJHNjcmlwdDpyZXN0b3JlSW5pdCkgew0KICAgICAgICBTZXQtQ29udGVudCAtUGF0aCAkUmVzdG9yZSAtRW5jb2RpbmcgVVRGOCAtVmFsdWUgQCcNCiMgRGViYXJyYXMgOiByZXN0YXVyYXRpb24gZGVzIHNlcnZpY2VzLCBwcm9ncmFtbWVzIGF1IGTDqW1hcnJhZ2UsIHTDomNoZXMgZXQgcsOpZ2xhZ2VzIG1vZGlmacOpcy4NCiMgTGFuY2UgY2UgZmljaGllciBhdmVjIDogcG93ZXJzaGVsbCAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSAuXFJlc3RhdXJlci5wczENCiRpc0FkbWluID0gKFtTZWN1cml0eS5QcmluY2lwYWwuV2luZG93c1ByaW5jaXBhbF1bU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NJZGVudGl0eV06OkdldEN1cnJlbnQoKSkuSXNJblJvbGUoW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzQnVpbHRJblJvbGVdOjpBZG1pbmlzdHJhdG9yKQ0KaWYgKC1ub3QgJGlzQWRtaW4pIHsgU3RhcnQtUHJvY2VzcyBwb3dlcnNoZWxsLmV4ZSAtVmVyYiBSdW5BcyAtQXJndW1lbnRMaXN0ICItTm9Qcm9maWxlIC1FeGVjdXRpb25Qb2xpY3kgQnlwYXNzIC1GaWxlIGAiJFBTQ29tbWFuZFBhdGhgIiI7IGV4aXQgfQ0KJEVycm9yQWN0aW9uUHJlZmVyZW5jZSA9ICdDb250aW51ZScNCiRoZXJlID0gU3BsaXQtUGF0aCAtUGFyZW50ICRQU0NvbW1hbmRQYXRoDQonQA0KICAgICAgICAkc2NyaXB0OnJlc3RvcmVJbml0ID0gJHRydWUNCiAgICB9DQogICAgQWRkLUNvbnRlbnQgLVBhdGggJFJlc3RvcmUgLUVuY29kaW5nIFVURjggLVZhbHVlICRsaW5lDQp9DQpmdW5jdGlvbiBRKFtzdHJpbmddJHMpIHsgcmV0dXJuICInIiArICRzLlJlcGxhY2UoIiciLCAiJyciKSArICInIiB9DQoNCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIGZpY2hpZXJzDQpmdW5jdGlvbiBSZW1vdmUtRGlyKFtzdHJpbmddJHApIHsNCiAgICAkaXQgPSBHZXQtSXRlbSAtTGl0ZXJhbFBhdGggJHAgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgaWYgKC1ub3QgJGl0KSB7IHJldHVybiB9DQogICAgaWYgKCRpdC5BdHRyaWJ1dGVzIC1iYW5kIFtJTy5GaWxlQXR0cmlidXRlc106OlJlcGFyc2VQb2ludCkgeyB0cnkgeyBbSU8uRGlyZWN0b3J5XTo6RGVsZXRlKCRwKSB9IGNhdGNoIHt9IDsgcmV0dXJuIH0NCiAgICAmIGNtZC5leGUgL2MgInJkIC9zIC9xIGAiJHBgIiIgMj4kbnVsbCB8IE91dC1OdWxsDQp9DQpmdW5jdGlvbiBDbGVhci1Db250ZW50cyhbc3RyaW5nXSRwKSB7DQogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApKSB7IHJldHVybiB9DQogICAgaWYgKC1ub3QgKEdldC1JdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UpLlBTSXNDb250YWluZXIpIHsgUmVtb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRwIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZTsgTCAiT0sgIHN1cHByaW3DqSA6ICRwIjsgcmV0dXJuIH0NCiAgICBHZXQtQ2hpbGRJdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfCBGb3JFYWNoLU9iamVjdCB7DQogICAgICAgIGlmICgkXy5OYW1lIC1lcSAnZGVza3RvcC5pbmknKSB7IHJldHVybiB9DQogICAgICAgIGlmICgkXy5QU0lzQ29udGFpbmVyKSB7IFJlbW92ZS1EaXIgJF8uRnVsbE5hbWUgfSBlbHNlIHsgUmVtb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRfLkZ1bGxOYW1lIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB9DQogICAgfQ0KICAgIEwgIk9LICB2aWTDqSA6ICRwIg0KfQ0KIyBWaWRlIHVuIGRvc3NpZXIgdGVtcG9yYWlyZSBvdSB1biBjYWNoZS4gQ2VzIGRvc3NpZXJzIGFwcGFydGllbm5lbnQgw6AgdW4gdXRpbGlzYXRldXIgYWxvcnMgcXVlIGxlIHNjcmlwdCBlc3QgYWRtaW5pc3RyYXRldXIgOg0KIyBjaGFxdWUgZmljaGllciBlc3Qgb3V2ZXJ0LCBzb24gZW1wbGFjZW1lbnQgcsOpZWwgZXN0IHbDqXJpZmnDqSwgcHVpcyBjJ2VzdCBjZSBmaWNoaWVyIG91dmVydCBxdWkgZXN0IHN1cHByaW3DqS4NCiMgVW4gbGllbiBvdSB1bmUgam9uY3Rpb24sIG3Dqm1lIHBsYWPDqSBwZW5kYW50IGxlIG5ldHRveWFnZSwgbmUgcGV1dCBkb25jIHBhcyBmYWlyZSBzdXBwcmltZXIgZGVzIGZpY2hpZXJzIGFpbGxldXJzLg0KZnVuY3Rpb24gSW5pdGlhbGl6ZS1DbGVhbiB7DQogICAgaWYgKCdEYnhDbGVhbicgLWFzIFt0eXBlXSkgeyByZXR1cm4gfQ0KICAgIEFkZC1UeXBlIC1MYW5ndWFnZSBDU2hhcnAgLVR5cGVEZWZpbml0aW9uIEAnDQp1c2luZyBTeXN0ZW07DQp1c2luZyBTeXN0ZW0uVGV4dDsNCnVzaW5nIFN5c3RlbS5Db2xsZWN0aW9ucy5HZW5lcmljOw0KdXNpbmcgU3lzdGVtLlJ1bnRpbWUuSW50ZXJvcFNlcnZpY2VzOw0KdXNpbmcgTWljcm9zb2Z0LldpbjMyLlNhZmVIYW5kbGVzOw0KcHVibGljIHN0YXRpYyBjbGFzcyBEYnhDbGVhbiB7DQogICAgW1N0cnVjdExheW91dChMYXlvdXRLaW5kLlNlcXVlbnRpYWwpXQ0KICAgIHN0cnVjdCBJbmZvIHsgcHVibGljIHVpbnQgQXR0ciwgQ0xvLCBDSGksIEFMbywgQUhpLCBXTG8sIFdIaSwgVm9sdW1lLCBTaXplSGksIFNpemVMbywgTGlua3MsIEluZGV4SGksIEluZGV4TG87IH0NCiAgICBbU3RydWN0TGF5b3V0KExheW91dEtpbmQuU2VxdWVudGlhbCldDQogICAgc3RydWN0IEJhc2ljIHsgcHVibGljIGxvbmcgQ3JlYXRpb24sIEFjY2VzcywgV3JpdGUsIENoYW5nZTsgcHVibGljIHVpbnQgQXR0cjsgfQ0KICAgIFtTdHJ1Y3RMYXlvdXQoTGF5b3V0S2luZC5TZXF1ZW50aWFsLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlKV0NCiAgICBzdHJ1Y3QgRmluZCB7DQogICAgICAgIHB1YmxpYyB1aW50IEF0dHIsIENMbywgQ0hpLCBBTG8sIEFIaSwgV0xvLCBXSGksIFNpemVIaSwgU2l6ZUxvLCBSMCwgUjE7DQogICAgICAgIFtNYXJzaGFsQXMoVW5tYW5hZ2VkVHlwZS5CeVZhbFRTdHIsIFNpemVDb25zdCA9IDI2MCldIHB1YmxpYyBzdHJpbmcgTmFtZTsNCiAgICAgICAgW01hcnNoYWxBcyhVbm1hbmFnZWRUeXBlLkJ5VmFsVFN0ciwgU2l6ZUNvbnN0ID0gMTQpXSBwdWJsaWMgc3RyaW5nIFNob3J0Ow0KICAgIH0NCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0NCiAgICBzdGF0aWMgZXh0ZXJuIFNhZmVGaWxlSGFuZGxlIENyZWF0ZUZpbGVXKHN0cmluZyBuYW1lLCB1aW50IGFjY2VzcywgdWludCBzaGFyZSwgSW50UHRyIHNlYywgdWludCBtb2RlLCB1aW50IGZsYWdzLCBJbnRQdHIgdHBsKTsNCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0gc3RhdGljIGV4dGVybiBib29sIEdldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlKFNhZmVGaWxlSGFuZGxlIGgsIG91dCBJbmZvIGkpOw0KICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIsIENoYXJTZXQgPSBDaGFyU2V0LlVuaWNvZGUsIFNldExhc3RFcnJvciA9IHRydWUpXQ0KICAgIHN0YXRpYyBleHRlcm4gdWludCBHZXRGaW5hbFBhdGhOYW1lQnlIYW5kbGVXKFNhZmVGaWxlSGFuZGxlIGgsIFN0cmluZ0J1aWxkZXIgYiwgdWludCBuLCB1aW50IGZsYWdzKTsNCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBFbnRyeVBvaW50ID0gIlNldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlIiwgU2V0TGFzdEVycm9yID0gdHJ1ZSldDQogICAgc3RhdGljIGV4dGVybiBib29sIFNldEJhc2ljKFNhZmVGaWxlSGFuZGxlIGgsIGludCBjbHMsIHJlZiBCYXNpYyBiLCB1aW50IG4pOw0KICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIsIEVudHJ5UG9pbnQgPSAiU2V0RmlsZUluZm9ybWF0aW9uQnlIYW5kbGUiLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0NCiAgICBzdGF0aWMgZXh0ZXJuIGJvb2wgU2V0RGVsZXRlKFNhZmVGaWxlSGFuZGxlIGgsIGludCBjbHMsIHJlZiBpbnQgZGVsLCB1aW50IG4pOw0KICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIsIENoYXJTZXQgPSBDaGFyU2V0LlVuaWNvZGUsIFNldExhc3RFcnJvciA9IHRydWUpXSBzdGF0aWMgZXh0ZXJuIEludFB0ciBGaW5kRmlyc3RGaWxlVyhzdHJpbmcgcCwgb3V0IEZpbmQgZik7DQogICAgW0RsbEltcG9ydCgia2VybmVsMzIuZGxsIiwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSwgU2V0TGFzdEVycm9yID0gdHJ1ZSldIHN0YXRpYyBleHRlcm4gYm9vbCBGaW5kTmV4dEZpbGVXKEludFB0ciBoLCBvdXQgRmluZCBmKTsNCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiKV0gc3RhdGljIGV4dGVybiBib29sIEZpbmRDbG9zZShJbnRQdHIgaCk7DQoNCiAgICBjb25zdCB1aW50IFJFQUQgPSAweDgwLCBSRUFEV1JJVEVERUxFVEUgPSAweDEwMTgwLCBMSU5LID0gMHg0MDAsIERJUiA9IDB4MTA7DQogICAgc3RhdGljIFNhZmVGaWxlSGFuZGxlIE9wZW4oc3RyaW5nIHAsIHVpbnQgYWNjZXNzLCBib29sIGZvbGxvdykgew0KICAgICAgICByZXR1cm4gQ3JlYXRlRmlsZVcocCwgYWNjZXNzLCA3LCBJbnRQdHIuWmVybywgMywgZm9sbG93ID8gMHgwMjAwMDAwMHUgOiAweDAyMjAwMDAwdSwgSW50UHRyLlplcm8pOw0KICAgIH0NCiAgICBzdGF0aWMgc3RyaW5nIEZpbmFsKFNhZmVGaWxlSGFuZGxlIGgpIHsNCiAgICAgICAgU3RyaW5nQnVpbGRlciBiID0gbmV3IFN0cmluZ0J1aWxkZXIoMzI3NjgpOw0KICAgICAgICB1aW50IG4gPSBHZXRGaW5hbFBhdGhOYW1lQnlIYW5kbGVXKGgsIGIsIDMyNzY4LCAwKTsNCiAgICAgICAgcmV0dXJuIG4gPT0gMCB8fCBuID49IDMyNzY4ID8gbnVsbCA6IGIuVG9TdHJpbmcoKTsNCiAgICB9DQogICAgc3RhdGljIHN0cmluZyBMb25nKHN0cmluZyBwKSB7IHAgPSBwLlRyaW1FbmQoJ1xcJyk7IHJldHVybiBwLlN0YXJ0c1dpdGgoQCJcXCIpID8gQCJcXD9cVU5DXCIgKyBwLlN1YnN0cmluZygyKSA6IEAiXFw/XCIgKyBwOyB9DQogICAgLy8gRW1wbGFjZW1lbnQgcsOpZWwgZCd1biBkb3NzaWVyLCB1bmUgZm9pcyBsZXMgbGllbnMgc3VpdmlzDQogICAgcHVibGljIHN0YXRpYyBzdHJpbmcgUmVhbChzdHJpbmcgcCkgew0KICAgICAgICB1c2luZyAoU2FmZUZpbGVIYW5kbGUgaCA9IE9wZW4oTG9uZyhwKSwgUkVBRCwgdHJ1ZSkpIHsNCiAgICAgICAgICAgIHN0cmluZyBmID0gaC5Jc0ludmFsaWQgPyBudWxsIDogRmluYWwoaCk7DQogICAgICAgICAgICBpZiAoZiA9PSBudWxsKSByZXR1cm4gbnVsbDsNCiAgICAgICAgICAgIHJldHVybiBmLlN0YXJ0c1dpdGgoQCJcXD9cVU5DXCIpID8gQCJcXCIgKyBmLlN1YnN0cmluZyg4KSA6IGYuU3Vic3RyaW5nKDQpOw0KICAgICAgICB9DQogICAgfQ0KICAgIHN0YXRpYyBsb25nIFRpbWUodWludCBsbywgdWludCBoaSkgeyByZXR1cm4gKChsb25nKWhpIDw8IDMyKSB8IGxvOyB9DQogICAgc3RhdGljIGJvb2wgRGVsZXRlKFNhZmVGaWxlSGFuZGxlIGgsIHVpbnQgYXR0cikgew0KICAgICAgICBpZiAoKGF0dHIgJiAxKSAhPSAwKSB7IEJhc2ljIGIgPSBuZXcgQmFzaWMoKTsgYi5BdHRyID0gMHg4MDsgU2V0QmFzaWMoaCwgMCwgcmVmIGIsICh1aW50KU1hcnNoYWwuU2l6ZU9mKHR5cGVvZihCYXNpYykpKTsgfQ0KICAgICAgICBpbnQgeWVzID0gMTsNCiAgICAgICAgcmV0dXJuIFNldERlbGV0ZShoLCA0LCByZWYgeWVzLCAxKTsNCiAgICB9DQogICAgc3RhdGljIGludCBXYWxrKHN0cmluZyBkaXIsIGxvbmcgbGltaXQpIHsNCiAgICAgICAgTGlzdDxzdHJpbmc+IG5hbWVzID0gbmV3IExpc3Q8c3RyaW5nPigpOw0KICAgICAgICBGaW5kIGY7DQogICAgICAgIEludFB0ciBzID0gRmluZEZpcnN0RmlsZVcoZGlyICsgQCJcKiIsIG91dCBmKTsNCiAgICAgICAgaWYgKHMgPT0gbmV3IEludFB0cigtMSkpIHJldHVybiAwOw0KICAgICAgICB0cnkgeyBkbyB7IGlmIChmLk5hbWUgIT0gIi4iICYmIGYuTmFtZSAhPSAiLi4iKSBuYW1lcy5BZGQoZi5OYW1lKTsgfSB3aGlsZSAoRmluZE5leHRGaWxlVyhzLCBvdXQgZikpOyB9IGZpbmFsbHkgeyBGaW5kQ2xvc2Uocyk7IH0NCiAgICAgICAgaW50IG4gPSAwOw0KICAgICAgICBmb3JlYWNoIChzdHJpbmcgbmFtZSBpbiBuYW1lcykgew0KICAgICAgICAgICAgc3RyaW5nIHAgPSBkaXIgKyBAIlwiICsgbmFtZTsNCiAgICAgICAgICAgIGJvb2wgY2FuRGVsZXRlID0gdHJ1ZTsNCiAgICAgICAgICAgIFNhZmVGaWxlSGFuZGxlIGggPSBPcGVuKHAsIFJFQURXUklURURFTEVURSwgZmFsc2UpOw0KICAgICAgICAgICAgaWYgKGguSXNJbnZhbGlkKSB7IGguRGlzcG9zZSgpOyBjYW5EZWxldGUgPSBmYWxzZTsgaCA9IE9wZW4ocCwgUkVBRCwgZmFsc2UpOyB9DQogICAgICAgICAgICB1c2luZyAoaCkgew0KICAgICAgICAgICAgICAgIEluZm8gaTsNCiAgICAgICAgICAgICAgICBpZiAoaC5Jc0ludmFsaWQgfHwgIUdldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlKGgsIG91dCBpKSB8fCAoaS5BdHRyICYgTElOSykgIT0gMCkgY29udGludWU7DQogICAgICAgICAgICAgICAgaWYgKCFTdHJpbmcuRXF1YWxzKEZpbmFsKGgpLCBwLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkgY29udGludWU7DQogICAgICAgICAgICAgICAgYm9vbCBvbGQgPSBUaW1lKGkuV0xvLCBpLldIaSkgPCBsaW1pdDsNCiAgICAgICAgICAgICAgICBpZiAoKGkuQXR0ciAmIERJUikgIT0gMCkgeyBuICs9IFdhbGsocCwgbGltaXQpOyBpZiAob2xkICYmIGNhbkRlbGV0ZSkgRGVsZXRlKGgsIGkuQXR0cik7IH0NCiAgICAgICAgICAgICAgICBlbHNlIGlmIChvbGQgJiYgVGltZShpLkNMbywgaS5DSGkpIDwgbGltaXQgJiYgY2FuRGVsZXRlICYmIERlbGV0ZShoLCBpLkF0dHIpKSBuKys7DQogICAgICAgICAgICB9DQogICAgICAgIH0NCiAgICAgICAgcmV0dXJuIG47DQogICAgfQ0KICAgIC8vIFJlbnZvaWUgbGUgbm9tYnJlIGRlIGZpY2hpZXJzIHN1cHByaW3DqXMsIG91IC0xIHNpIGxlIGRvc3NpZXIgbidlc3QgcGFzIChvdSBwbHVzKSDDoCBjZXQgZW1wbGFjZW1lbnQNCiAgICBwdWJsaWMgc3RhdGljIGludCBDbGVhcihzdHJpbmcgcm9vdCwgRGF0ZVRpbWUgbGltaXQpIHsNCiAgICAgICAgc3RyaW5nIHAgPSBMb25nKHJvb3QpOw0KICAgICAgICB1c2luZyAoU2FmZUZpbGVIYW5kbGUgaCA9IE9wZW4ocCwgUkVBRCwgZmFsc2UpKSB7DQogICAgICAgICAgICBJbmZvIGk7DQogICAgICAgICAgICBpZiAoaC5Jc0ludmFsaWQgfHwgIUdldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlKGgsIG91dCBpKSB8fCAoaS5BdHRyICYgTElOSykgIT0gMCkgcmV0dXJuIC0xOw0KICAgICAgICAgICAgaWYgKCFTdHJpbmcuRXF1YWxzKEZpbmFsKGgpLCBwLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkgcmV0dXJuIC0xOw0KICAgICAgICAgICAgcmV0dXJuIFdhbGsocCwgbGltaXQuVG9GaWxlVGltZVV0YygpKTsNCiAgICAgICAgfQ0KICAgIH0NCn0NCidADQp9DQpmdW5jdGlvbiBDbGVhci1TYWZlKFtzdHJpbmddJHAsIFtkYXRldGltZV0kbGltaXQpIHsNCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkpIHsgcmV0dXJuIH0NCiAgICBJbml0aWFsaXplLUNsZWFuDQogICAgJHJlYWwgPSBbRGJ4Q2xlYW5dOjpSZWFsKCRwKQ0KICAgIGlmICgtbm90ICRyZWFsKSB7IEwgIi4uICBpbmFjY2Vzc2libGUsIGlnbm9yw6kgOiAkcCI7IHJldHVybiB9DQogICAgIyBVbiBjYWNoZSBkw6lwbGFjw6kgc3VyIHVuIGF1dHJlIGRpc3F1ZSBlc3Qgdmlkw6kgbMOgLWJhcyA7IHVuZSByZWRpcmVjdGlvbiB2ZXJzIGxlIGRpc3F1ZSBXaW5kb3dzIGVzdCBzdXNwZWN0ZQ0KICAgIGlmICgkcmVhbC5UcmltRW5kKCdcJykgLW5lICRwLlRyaW1FbmQoJ1wnKSAtYW5kICRyZWFsLlN0YXJ0c1dpdGgoJFN5cywgW1N0cmluZ0NvbXBhcmlzb25dOjpPcmRpbmFsSWdub3JlQ2FzZSkpIHsgTCAiLS0gIGlnbm9yw6kgcGFyIHPDqWN1cml0w6kgOiAkcCBlc3QgcmVkaXJpZ8OpIHZlcnMgJHJlYWwiOyByZXR1cm4gfQ0KICAgICRuID0gW0RieENsZWFuXTo6Q2xlYXIoJHJlYWwsICRsaW1pdCkNCiAgICBpZiAoJG4gLWx0IDApIHsgTCAiLS0gIGlnbm9yw6kgcGFyIHPDqWN1cml0w6kgOiAkcCBhIGNoYW5nw6kgZCdlbXBsYWNlbWVudCIgfSBlbHNlIHsgTCAiT0sgIHZpZMOpIDogJHAgKCRuIGZpY2hpZXJzIHN1cHByaW3DqXMpIiB9DQp9DQpmdW5jdGlvbiBSZW1vdmUtUHJvdGVjdGVkKFtzdHJpbmddJHApIHsNCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkpIHsgcmV0dXJuIH0NCiAgICBSZW1vdmUtRGlyICRwDQogICAgaWYgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApIHsNCiAgICAgICAgZm9yZWFjaCAoJGEgaW4gJ1knLCAnTycsICdTJywgJ0onKSB7ICYgdGFrZW93bi5leGUgL0YgJHAgL1IgL0EgL0QgJGEgMj4mMSB8IE91dC1OdWxsOyBpZiAoJExBU1RFWElUQ09ERSAtZXEgMCkgeyBicmVhayB9IH0NCiAgICAgICAgJiBpY2FjbHMuZXhlICRwIC9ncmFudCAnKlMtMS01LTMyLTU0NDpGJyAvVCAvQyAvUSAyPiYxIHwgT3V0LU51bGwNCiAgICAgICAgUmVtb3ZlLURpciAkcA0KICAgIH0NCiAgICBpZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkgeyBMICIuLiAgc3VwcHJpbcOpIGVuIHBhcnRpZSAoZmljaGllcnMgdmVycm91aWxsw6lzKSA6ICRwIiB9IGVsc2UgeyBMICJPSyAgc3VwcHJpbcOpIDogJHAiIH0NCn0NCmZ1bmN0aW9uIFJlbW92ZS1BbnkoW3N0cmluZ10kcCkgew0KICAgICRpdCA9IEdldC1JdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUNCiAgICBpZiAoLW5vdCAkaXQpIHsgTCAiLS0gIGludHJvdXZhYmxlIDogJHAiOyByZXR1cm4gfQ0KICAgIGlmICgkaXQuUFNJc0NvbnRhaW5lcikgeyBSZW1vdmUtRGlyICRwIH0gZWxzZSB7IFJlbW92ZS1JdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfQ0KICAgIGlmIChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRwKSB7IEwgIi4uICBzdXBwcmltw6kgZW4gcGFydGllIDogJHAiIH0gZWxzZSB7IEwgIk9LICBzdXBwcmltw6kgOiAkcCIgfQ0KfQ0KIyBVbiBkb3VibG9uIG4nZXN0IHN1cHByaW3DqSBxdWUgc2kgbCdvcmlnaW5hbCBleGlzdGUgZW5jb3JlLCBlc3QgdW4gYXV0cmUgZmljaGllciBwaHlzaXF1ZSBldCBhIGV4YWN0ZW1lbnQgbGUgbcOqbWUgY29udGVudS4NCmZ1bmN0aW9uIFRlc3QtU2FtZUNvbnRlbnQoW3N0cmluZ10kYSwgW3N0cmluZ10kYikgew0KICAgIGlmICgtbm90ICgnRGJ4Q21wJyAtYXMgW3R5cGVdKSkgew0KICAgICAgICBBZGQtVHlwZSAtTGFuZ3VhZ2UgQ1NoYXJwIC1UeXBlRGVmaW5pdGlvbiBAJw0KdXNpbmcgU3lzdGVtOw0KdXNpbmcgU3lzdGVtLklPOw0KdXNpbmcgU3lzdGVtLlJ1bnRpbWUuSW50ZXJvcFNlcnZpY2VzOw0KdXNpbmcgTWljcm9zb2Z0LldpbjMyLlNhZmVIYW5kbGVzOw0KcHVibGljIHN0YXRpYyBjbGFzcyBEYnhDbXAgew0KICAgIFtTdHJ1Y3RMYXlvdXQoTGF5b3V0S2luZC5TZXF1ZW50aWFsKV0NCiAgICBzdHJ1Y3QgSW5mbyB7IHB1YmxpYyB1aW50IEF0dHIsIEMxLCBDMiwgQTEsIEEyLCBXMSwgVzIsIFZvbHVtZSwgU2l6ZUhpLCBTaXplTG8sIExpbmtzLCBJbmRleEhpLCBJbmRleExvOyB9DQogICAgW0RsbEltcG9ydCgia2VybmVsMzIuZGxsIiwgU2V0TGFzdEVycm9yID0gdHJ1ZSldIHN0YXRpYyBleHRlcm4gYm9vbCBHZXRGaWxlSW5mb3JtYXRpb25CeUhhbmRsZShTYWZlRmlsZUhhbmRsZSBoLCBvdXQgSW5mbyBpKTsNCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0NCiAgICBzdGF0aWMgZXh0ZXJuIFNhZmVGaWxlSGFuZGxlIENyZWF0ZUZpbGVXKHN0cmluZyBuYW1lLCB1aW50IGFjY2VzcywgdWludCBzaGFyZSwgSW50UHRyIHNlYywgdWludCBtb2RlLCB1aW50IGZsYWdzLCBJbnRQdHIgdHBsKTsNCiAgICBbRGxsSW1wb3J0KCJtc3ZjcnQuZGxsIiwgQ2FsbGluZ0NvbnZlbnRpb24gPSBDYWxsaW5nQ29udmVudGlvbi5DZGVjbCldIHN0YXRpYyBleHRlcm4gaW50IG1lbWNtcChieXRlW10gYSwgYnl0ZVtdIGIsIFVJbnRQdHIgbik7DQogICAgc3RhdGljIFNhZmVGaWxlSGFuZGxlIE9wZW4oc3RyaW5nIHApIHsNCiAgICAgICAgc3RyaW5nIGwgPSBwLlN0YXJ0c1dpdGgoQCJcXCIpID8gQCJcXD9cVU5DXCIgKyBwLlN1YnN0cmluZygyKSA6IEAiXFw/XCIgKyBwOw0KICAgICAgICBTYWZlRmlsZUhhbmRsZSBoID0gQ3JlYXRlRmlsZVcobCwgMHg4MDAwMDAwMCwgMSwgSW50UHRyLlplcm8sIDMsIDB4MDgwMDAwMDAsIEludFB0ci5aZXJvKTsNCiAgICAgICAgaWYgKGguSXNJbnZhbGlkKSB0aHJvdyBuZXcgSU9FeGNlcHRpb24oIm91dmVydHVyZSBpbXBvc3NpYmxlIDogIiArIHApOw0KICAgICAgICByZXR1cm4gaDsNCiAgICB9DQogICAgc3RhdGljIGludCBGaWxsKEZpbGVTdHJlYW0gcywgYnl0ZVtdIGIpIHsgaW50IG4gPSAwLCByOyB3aGlsZSAobiA8IGIuTGVuZ3RoICYmIChyID0gcy5SZWFkKGIsIG4sIGIuTGVuZ3RoIC0gbikpID4gMCkgbiArPSByOyByZXR1cm4gbjsgfQ0KICAgIHB1YmxpYyBzdGF0aWMgYm9vbCBTYW1lKHN0cmluZyBwYSwgc3RyaW5nIHBiKSB7DQogICAgICAgIHVzaW5nIChTYWZlRmlsZUhhbmRsZSBoYSA9IE9wZW4ocGEpKSB1c2luZyAoU2FmZUZpbGVIYW5kbGUgaGIgPSBPcGVuKHBiKSkgew0KICAgICAgICAgICAgSW5mbyBpYSwgaWI7DQogICAgICAgICAgICBpZiAoIUdldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlKGhhLCBvdXQgaWEpIHx8ICFHZXRGaWxlSW5mb3JtYXRpb25CeUhhbmRsZShoYiwgb3V0IGliKSkgcmV0dXJuIGZhbHNlOw0KICAgICAgICAgICAgaWYgKGlhLlZvbHVtZSA9PSBpYi5Wb2x1bWUgJiYgaWEuSW5kZXhIaSA9PSBpYi5JbmRleEhpICYmIGlhLkluZGV4TG8gPT0gaWIuSW5kZXhMbykgcmV0dXJuIGZhbHNlOw0KICAgICAgICAgICAgaWYgKGlhLlNpemVIaSAhPSBpYi5TaXplSGkgfHwgaWEuU2l6ZUxvICE9IGliLlNpemVMbykgcmV0dXJuIGZhbHNlOw0KICAgICAgICAgICAgdXNpbmcgKEZpbGVTdHJlYW0gYSA9IG5ldyBGaWxlU3RyZWFtKGhhLCBGaWxlQWNjZXNzLlJlYWQsIDEpKSB1c2luZyAoRmlsZVN0cmVhbSBiID0gbmV3IEZpbGVTdHJlYW0oaGIsIEZpbGVBY2Nlc3MuUmVhZCwgMSkpIHsNCiAgICAgICAgICAgICAgICBieXRlW10geCA9IG5ldyBieXRlWzggPDwgMjBdLCB5ID0gbmV3IGJ5dGVbOCA8PCAyMF07DQogICAgICAgICAgICAgICAgd2hpbGUgKHRydWUpIHsNCiAgICAgICAgICAgICAgICAgICAgaW50IG4gPSBGaWxsKGEsIHgpLCBtID0gRmlsbChiLCB5KTsNCiAgICAgICAgICAgICAgICAgICAgaWYgKG4gIT0gbSkgcmV0dXJuIGZhbHNlOw0KICAgICAgICAgICAgICAgICAgICBpZiAobiA9PSAwKSByZXR1cm4gdHJ1ZTsNCiAgICAgICAgICAgICAgICAgICAgaWYgKG1lbWNtcCh4LCB5LCAoVUludFB0cikodWludCluKSAhPSAwKSByZXR1cm4gZmFsc2U7DQogICAgICAgICAgICAgICAgfQ0KICAgICAgICAgICAgfQ0KICAgICAgICB9DQogICAgfQ0KfQ0KJ0ANCiAgICB9DQogICAgcmV0dXJuIFtEYnhDbXBdOjpTYW1lKCRhLCAkYikNCn0NCmZ1bmN0aW9uIFJlbW92ZS1EdXBsaWNhdGUoJGl0KSB7DQogICAgJHAgPSAkaXQucGF0aHNbMF07ICRrZWVwID0gW3N0cmluZ10kaXQuZXh0cmENCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkpIHsgTCAiLS0gIGludHJvdXZhYmxlIDogJHAiOyByZXR1cm4gfQ0KICAgIGlmICgtbm90ICRrZWVwIC1vciAtbm90IChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRrZWVwKSkgeyBMICItLSAgZ2FyZMOpLCBjYXIgbCdvcmlnaW5hbCBhIGRpc3BhcnUgOiAkcCI7IHJldHVybiB9DQogICAgTCAiLi4gIGNvbXBhcmFpc29uIGNvbXBsw6h0ZSBhdmVjIGwnb3JpZ2luYWwgOiAkcCINCiAgICAkc2FtZSA9ICRmYWxzZQ0KICAgIHRyeSB7ICRzYW1lID0gVGVzdC1TYW1lQ29udGVudCAkcCAka2VlcCB9IGNhdGNoIHsgTCAiRVJSIGNvbXBhcmFpc29uIGltcG9zc2libGUsIGZpY2hpZXIgZ2FyZMOpIDogJHAgKCQoJF8uRXhjZXB0aW9uLk1lc3NhZ2UpKSI7IHJldHVybiB9DQogICAgaWYgKCRzYW1lKSB7IFJlbW92ZS1BbnkgJHAgfSBlbHNlIHsgTCAiLS0gIGdhcmTDqSwgY2FyIGRpZmbDqXJlbnQgZGUgbCdvcmlnaW5hbCAob3UgbcOqbWUgZmljaGllciBzb3VzIHVuIGF1dHJlIG5vbSkgOiAkcCIgfQ0KfQ0KZnVuY3Rpb24gVGVzdC1EZXN0KFtzdHJpbmddJGRzdCkgew0KICAgICRyb290ID0gW0lPLlBhdGhdOjpHZXRQYXRoUm9vdCgkZHN0KQ0KICAgIGlmICgtbm90ICRyb290IC1vciAtbm90IChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRyb290KSkgeyBMICJFUlIgZGVzdGluYXRpb24gaW5hY2Nlc3NpYmxlIDogJGRzdCI7IHJldHVybiAkZmFsc2UgfQ0KICAgIHJldHVybiAkdHJ1ZQ0KfQ0KZnVuY3Rpb24gSW52b2tlLVJvYm8oW3N0cmluZ10kc3JjLCBbc3RyaW5nXSRkc3QsIFtib29sXSRtb3ZlKSB7DQogICAgJHJhID0gQCgkc3JjLCAkZHN0LCAnL0UnLCAnL0NPUFk6REFUJywgJy9EQ09QWTpUJywgJy9SOjEnLCAnL1c6MScsICcvWEonLCAnL05GTCcsICcvTkRMJywgJy9OUCcsICcvTkpIJywgJy9OSlMnKQ0KICAgIGlmICgkbW92ZSkgeyAkcmEgKz0gJy9NT1ZFJyB9DQogICAgJiByb2JvY29weS5leGUgQHJhIHwgT3V0LU51bGwNCiAgICByZXR1cm4gJExBU1RFWElUQ09ERQ0KfQ0KZnVuY3Rpb24gTW92ZS1Lbm93bkZvbGRlcigkaXQpIHsNCiAgICAkc3JjID0gJGl0LnBhdGhzWzBdOyAkZHN0ID0gJGl0LmRlc3QNCiAgICBpZiAoLW5vdCAoVGVzdC1EZXN0ICRkc3QpKSB7IHJldHVybiB9DQogICAgTmV3LUl0ZW0gLUl0ZW1UeXBlIERpcmVjdG9yeSAtRm9yY2UgLVBhdGggJGRzdCB8IE91dC1OdWxsDQogICAgTCAiLi4gIGTDqXBsYWNlbWVudCBkZSAkc3JjIHZlcnMgJGRzdCAocGV1dCDDqnRyZSBsb25nKSINCiAgICAkcmMgPSBJbnZva2UtUm9ibyAkc3JjICRkc3QgJHRydWUNCiAgICBpZiAoJHJjIC1nZSA4KSB7IEwgIkVSUiBkw6lwbGFjZW1lbnQgZGUgJHNyYyAoY29kZSByb2JvY29weSAkcmMpIDogZW1wbGFjZW1lbnQgV2luZG93cyBpbmNoYW5nw6kiOyByZXR1cm4gfQ0KICAgICRiYXNlID0gIiRIS1VcU29mdHdhcmVcTWljcm9zb2Z0XFdpbmRvd3NcQ3VycmVudFZlcnNpb25cRXhwbG9yZXIiDQogICAgJG9sZCA9IChHZXQtSXRlbVByb3BlcnR5IC1QYXRoICIkYmFzZVxVc2VyIFNoZWxsIEZvbGRlcnMiIC1OYW1lICRpdC5yZWcpLigkaXQucmVnKQ0KICAgIFNldC1JdGVtUHJvcGVydHkgLVBhdGggIiRiYXNlXFVzZXIgU2hlbGwgRm9sZGVycyIgLU5hbWUgJGl0LnJlZyAtVmFsdWUgJGRzdCAtVHlwZSBFeHBhbmRTdHJpbmcNCiAgICBTZXQtSXRlbVByb3BlcnR5IC1QYXRoICIkYmFzZVxTaGVsbCBGb2xkZXJzIiAtTmFtZSAkaXQucmVnIC1WYWx1ZSAkZHN0DQogICAgUiAoIiMgRG9zc2llciDCqyAkKCRpdC5sYWJlbCkgwrsgOiBzZXMgZmljaGllcnMgc29udCBtYWludGVuYW50IGRhbnMgJGRzdC4gUG91ciByZXZlbmlyIMOgIGwnYW5jaWVuIGVtcGxhY2VtZW50LCBkw6lwbGFjZS1sZXMgZXQgbGFuY2UgOiIpDQogICAgUiAoIiMgU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgIiRiYXNlXFVzZXIgU2hlbGwgRm9sZGVycyIpICsgIiAtTmFtZSAiICsgKFEgJGl0LnJlZykgKyAiIC1WYWx1ZSAiICsgKFEgKFtzdHJpbmddJG9sZCkpICsgIiAtVHlwZSBFeHBhbmRTdHJpbmciKQ0KICAgICRzY3JpcHQ6cmVzdGFydEV4cGxvcmVyID0gJHRydWUNCiAgICBMICJPSyAgJCgkaXQubGFiZWwpIC0+ICRkc3QgKGVtcGxhY2VtZW50IFdpbmRvd3MgbWlzIMOgIGpvdXIpIg0KfQ0KZnVuY3Rpb24gTW92ZS1QbGFpbkRpcigkaXQpIHsNCiAgICAkc3JjID0gJGl0LnBhdGhzWzBdOyAkZHN0ID0gJGl0LmRlc3QNCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkc3JjKSkgeyBMICItLSAgaW50cm91dmFibGUgOiAkc3JjIjsgcmV0dXJuIH0NCiAgICBpZiAoLW5vdCAoVGVzdC1EZXN0ICRkc3QpKSB7IHJldHVybiB9DQogICAgTmV3LUl0ZW0gLUl0ZW1UeXBlIERpcmVjdG9yeSAtRm9yY2UgLVBhdGggJGRzdCB8IE91dC1OdWxsDQogICAgTCAiLi4gIGTDqXBsYWNlbWVudCBkZSAkc3JjIHZlcnMgJGRzdCINCiAgICAkcmMgPSBJbnZva2UtUm9ibyAkc3JjICRkc3QgJHRydWUNCiAgICBpZiAoJHJjIC1nZSA4KSB7IEwgIkVSUiBkw6lwbGFjZW1lbnQgZGUgJHNyYyAoY29kZSByb2JvY29weSAkcmMpIDogdW5lIHBhcnRpZSBlc3QgcGV1dC3DqnRyZSByZXN0w6llIGVuIHBsYWNlIiB9IGVsc2UgeyBMICJPSyAgZG9zc2llciBkw6lwbGFjw6kgOiAkc3JjIC0+ICRkc3QiIH0NCn0NCmZ1bmN0aW9uIE1vdmUtV2l0aExpbmsoJGl0KSB7DQogICAgJHNyYyA9ICRpdC5wYXRoc1swXTsgJGRzdCA9ICRpdC5kZXN0DQogICAgJGN1ciA9IEdldC1JdGVtIC1MaXRlcmFsUGF0aCAkc3JjIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQ0KICAgIGlmICgtbm90ICRjdXIpIHsgTCAiLS0gIGludHJvdXZhYmxlIDogJHNyYyI7IHJldHVybiB9DQogICAgaWYgKCRjdXIuQXR0cmlidXRlcyAtYmFuZCBbSU8uRmlsZUF0dHJpYnV0ZXNdOjpSZXBhcnNlUG9pbnQpIHsgTCAiLS0gIGTDqWrDoCB1biBsaWVuIDogJHNyYyI7IHJldHVybiB9DQogICAgaWYgKC1ub3QgKFRlc3QtRGVzdCAkZHN0KSkgeyByZXR1cm4gfQ0KICAgIE5ldy1JdGVtIC1JdGVtVHlwZSBEaXJlY3RvcnkgLUZvcmNlIC1QYXRoICRkc3QgfCBPdXQtTnVsbA0KICAgIEwgIi4uICBjb3BpZSBkZSAkc3JjIHZlcnMgJGRzdCAocGV1dCDDqnRyZSBsb25nKSINCiAgICAkcmMgPSBJbnZva2UtUm9ibyAkc3JjICRkc3QgJGZhbHNlDQogICAgaWYgKCRyYyAtZ2UgOCkgeyBMICJFUlIgY29waWUgZGUgJHNyYyAoY29kZSAkcmMpIDogcmllbiBuJ2Egw6l0w6kgY2hhbmfDqSI7IFJlbW92ZS1EaXIgJGRzdDsgcmV0dXJuIH0NCiAgICAkb2xkTmFtZSA9IChTcGxpdC1QYXRoICRzcmMgLUxlYWYpICsgJy5fX2RlYmFycmFzX2FuY2llbicNCiAgICAkb2xkID0gSm9pbi1QYXRoIChTcGxpdC1QYXRoICRzcmMgLVBhcmVudCkgJG9sZE5hbWUNCiAgICB0cnkgeyBSZW5hbWUtSXRlbSAtTGl0ZXJhbFBhdGggJHNyYyAtTmV3TmFtZSAkb2xkTmFtZSAtRXJyb3JBY3Rpb24gU3RvcCB9DQogICAgY2F0Y2ggeyBMICJFUlIgJHNyYyBlc3QgZW4gY291cnMgZCd1dGlsaXNhdGlvbiA6IGZlcm1lIGxlIHByb2dyYW1tZSBldCByZWxhbmNlLiBDb3BpZSBhbm51bMOpZS4iOyBSZW1vdmUtRGlyICRkc3Q7IHJldHVybiB9DQogICAgJiBjbWQuZXhlIC9jICJta2xpbmsgL0ogYCIkc3JjYCIgYCIkZHN0YCIiIDI+JjEgfCBPdXQtTnVsbA0KICAgIGlmICgtbm90IChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRzcmMpKSB7DQogICAgICAgIEwgIkVSUiBsaWVuIGltcG9zc2libGUgcG91ciAkc3JjIDogcmV0b3VyIMOgIGwnw6l0YXQgaW5pdGlhbCINCiAgICAgICAgUmVuYW1lLUl0ZW0gLUxpdGVyYWxQYXRoICRvbGQgLU5ld05hbWUgKFNwbGl0LVBhdGggJHNyYyAtTGVhZik7IFJlbW92ZS1EaXIgJGRzdDsgcmV0dXJuDQogICAgfQ0KICAgIFJlbW92ZS1EaXIgJG9sZA0KICAgIEwgIk9LICAkc3JjIC0+ICRkc3QgKGxpZW4gY3LDqcOpLCBsZXMgcHJvZ3JhbW1lcyBjb250aW51ZW50IGRlIGZvbmN0aW9ubmVyKSINCn0NCmZ1bmN0aW9uIE1vdmUtRmlsZXMoJGl0KSB7DQogICAgZm9yZWFjaCAoJHNyYyBpbiAkaXQucGF0aHMpIHsNCiAgICAgICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHNyYykpIHsgTCAiLS0gIGludHJvdXZhYmxlIDogJHNyYyI7IGNvbnRpbnVlIH0NCiAgICAgICAgJGRzdCA9ICRpdC5kZXN0DQogICAgICAgIGlmICgkaXQua2luZCAtZXEgJ2ZpbGVzJykgeyAkZHN0ID0gSm9pbi1QYXRoICRpdC5kZXN0IChTcGxpdC1QYXRoICRzcmMgLUxlYWYpIH0NCiAgICAgICAgaWYgKC1ub3QgKFRlc3QtRGVzdCAkZHN0KSkgeyByZXR1cm4gfQ0KICAgICAgICBOZXctSXRlbSAtSXRlbVR5cGUgRGlyZWN0b3J5IC1Gb3JjZSAtUGF0aCAoU3BsaXQtUGF0aCAkZHN0IC1QYXJlbnQpIHwgT3V0LU51bGwNCiAgICAgICAgaWYgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJGRzdCkgeyBMICJFUlIgJGRzdCBleGlzdGUgZMOpasOgIDogJHNyYyBuJ2VzdCBwYXMgZMOpcGxhY8OpIjsgY29udGludWUgfQ0KICAgICAgICB0cnkgeyBNb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRzcmMgLURlc3RpbmF0aW9uICRkc3QgLUZvcmNlIC1FcnJvckFjdGlvbiBTdG9wOyBMICJPSyAgZmljaGllciBkw6lwbGFjw6kgOiAkc3JjIC0+ICRkc3QiIH0NCiAgICAgICAgY2F0Y2ggeyBMICJFUlIgZmljaGllciAkc3JjIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0NCiAgICB9DQp9DQoNCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIHNlcnZpY2VzDQpmdW5jdGlvbiBTZXQtU3ZjKCRpdCkgew0KICAgICRuID0gJGl0Lm5hbWU7ICRrZXkgPSAiSEtMTTpcU1lTVEVNXEN1cnJlbnRDb250cm9sU2V0XFNlcnZpY2VzXCRuIg0KICAgIGlmICgtbm90IChUZXN0LVBhdGggJGtleSkpIHsgTCAiLS0gIHNlcnZpY2UgJG4gYWJzZW50IjsgcmV0dXJuIH0NCiAgICAkcCA9IEdldC1JdGVtUHJvcGVydHkgJGtleQ0KICAgICRvcmlnID0gJ2RlbWFuZCcNCiAgICBpZiAoJHAuU3RhcnQgLWVxIDIpIHsgaWYgKCRwLkRlbGF5ZWRBdXRvc3RhcnQgLWVxIDEpIHsgJG9yaWcgPSAnZGVsYXllZC1hdXRvJyB9IGVsc2UgeyAkb3JpZyA9ICdhdXRvJyB9IH0NCiAgICBlbHNlaWYgKCRwLlN0YXJ0IC1lcSA0KSB7ICRvcmlnID0gJ2Rpc2FibGVkJyB9DQogICAgaWYgKCRpdC5jaG9pY2UgLWVxICdkZWxldGUnKSB7DQogICAgICAgICRyZWcgPSBKb2luLVBhdGggJEJrICJzZXJ2aWNlLSRuLnJlZyINCiAgICAgICAgJiByZWcuZXhlIGV4cG9ydCAiSEtMTVxTWVNURU1cQ3VycmVudENvbnRyb2xTZXRcU2VydmljZXNcJG4iICRyZWcgL3kgMj4mMSB8IE91dC1OdWxsDQogICAgICAgIFN0b3AtU2VydmljZSAtTmFtZSAkbiAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUNCiAgICAgICAgJHIgPSAmIHNjLmV4ZSBkZWxldGUgJG4gMj4mMQ0KICAgICAgICBpZiAoJExBU1RFWElUQ09ERSAtZXEgMCkgew0KICAgICAgICAgICAgUiAoInJlZy5leGUgaW1wb3J0IChKb2luLVBhdGggYCRoZXJlICIgKyAoUSAic2VydmljZS0kbi5yZWciKSArICIpIHwgT3V0LU51bGwgICAjIHNlcnZpY2UgJG4gKHJlZMOpbWFycmFnZSByZXF1aXMpIikNCiAgICAgICAgICAgIEwgIk9LICBzZXJ2aWNlIHN1cHByaW3DqSA6ICRuICgkKCRpdC5sYWJlbCkpIDsgc2F1dmVnYXJkZSA6ICRyZWciDQogICAgICAgIH0gZWxzZSB7IEwgIkVSUiBzdXBwcmVzc2lvbiBkdSBzZXJ2aWNlICRuIDogJHIiIH0NCiAgICAgICAgcmV0dXJuDQogICAgfQ0KICAgICR0YXJnZXQgPSAnZGlzYWJsZWQnOyBpZiAoJGl0LmNob2ljZSAtZXEgJ21hbnVhbCcpIHsgJHRhcmdldCA9ICdkZW1hbmQnIH0NCiAgICBpZiAoJG9yaWcgLWVxICR0YXJnZXQpIHsgTCAiLS0gIHNlcnZpY2UgJG4gZMOpasOgIHLDqWdsw6kiOyByZXR1cm4gfQ0KICAgIGlmICgkdGFyZ2V0IC1lcSAnZGlzYWJsZWQnKSB7IFN0b3AtU2VydmljZSAtTmFtZSAkbiAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfQ0KICAgICRyID0gJiBzYy5leGUgY29uZmlnICRuIHN0YXJ0PSAkdGFyZ2V0IDI+JjENCiAgICBpZiAoJExBU1RFWElUQ09ERSAtbmUgMCkgew0KICAgICAgICAkdmFsID0gNDsgaWYgKCR0YXJnZXQgLWVxICdkZW1hbmQnKSB7ICR2YWwgPSAzIH0NCiAgICAgICAgdHJ5IHsgU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAka2V5IC1OYW1lIFN0YXJ0IC1WYWx1ZSAkdmFsIC1FcnJvckFjdGlvbiBTdG9wIH0gY2F0Y2ggeyBMICJFUlIgc2VydmljZSAkbiBwcm90w6lnw6kgOiAkciI7IHJldHVybiB9DQogICAgfQ0KICAgIFIgKCJzYy5leGUgY29uZmlnICIgKyAoUSAkbikgKyAiIHN0YXJ0PSAkb3JpZyB8IE91dC1OdWxsIikNCiAgICBMICJPSyAgc2VydmljZSAkbiAtPiAkdGFyZ2V0ICgkKCRpdC5sYWJlbCkpIg0KfQ0KDQojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBkw6ltYXJyYWdlDQpmdW5jdGlvbiBTZXQtU3RhcnR1cCgkaXQpIHsNCiAgICAkYmFzZSA9ICdcU29mdHdhcmVcTWljcm9zb2Z0XFdpbmRvd3NcQ3VycmVudFZlcnNpb25cRXhwbG9yZXJcU3RhcnR1cEFwcHJvdmVkXCcNCiAgICAkYXBNYXAgID0gQHsgJ0hLQ1UnID0gIiRIS1UkKCRiYXNlKVJ1biI7ICdIS0xNJyA9ICJIS0xNOiQoJGJhc2UpUnVuIjsgJ0hLTE0zMicgPSAiSEtMTTokKCRiYXNlKVJ1bjMyIjsgJ1VzZXJGb2xkZXInID0gIiRIS1UkKCRiYXNlKVN0YXJ0dXBGb2xkZXIiOyAnQ29tbW9uRm9sZGVyJyA9ICJIS0xNOiQoJGJhc2UpU3RhcnR1cEZvbGRlciIgfQ0KICAgICRydW5NYXAgPSBAeyAnSEtDVScgPSAiJEhLVVxTb2Z0d2FyZVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxSdW4iOyAnSEtMTScgPSAnSEtMTTpcU29mdHdhcmVcTWljcm9zb2Z0XFdpbmRvd3NcQ3VycmVudFZlcnNpb25cUnVuJzsgJ0hLTE0zMicgPSAnSEtMTTpcU29mdHdhcmVcV09XNjQzMk5vZGVcTWljcm9zb2Z0XFdpbmRvd3NcQ3VycmVudFZlcnNpb25cUnVuJyB9DQogICAgaWYgKCRpdC5jaG9pY2UgLWVxICdkaXNhYmxlJykgew0KICAgICAgICAkayA9ICRhcE1hcFskaXQuaGl2ZV0NCiAgICAgICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAkaykpIHsgTmV3LUl0ZW0gLVBhdGggJGsgLUZvcmNlIHwgT3V0LU51bGwgfQ0KICAgICAgICBOZXctSXRlbVByb3BlcnR5IC1QYXRoICRrIC1OYW1lICRpdC5uYW1lIC1Qcm9wZXJ0eVR5cGUgQmluYXJ5IC1WYWx1ZSAoW2J5dGVbXV0oMywwLDAsMCwwLDAsMCwwLDAsMCwwLDApKSAtRm9yY2UgfCBPdXQtTnVsbA0KICAgICAgICBSICgiTmV3LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgJGspICsgIiAtTmFtZSAiICsgKFEgJGl0Lm5hbWUpICsgIiAtUHJvcGVydHlUeXBlIEJpbmFyeSAtVmFsdWUgKFtieXRlW11dKDIsMCwwLDAsMCwwLDAsMCwwLDAsMCwwKSkgLUZvcmNlIHwgT3V0LU51bGwiKQ0KICAgICAgICBMICJPSyAgZMOpbWFycmFnZSBhdXRvbWF0aXF1ZSBkw6lzYWN0aXbDqSA6ICQoJGl0Lm5hbWUpIg0KICAgICAgICByZXR1cm4NCiAgICB9DQogICAgaWYgKCRydW5NYXAuQ29udGFpbnNLZXkoJGl0LmhpdmUpKSB7DQogICAgICAgICRyayA9ICRydW5NYXBbJGl0LmhpdmVdDQogICAgICAgIFJlbW92ZS1JdGVtUHJvcGVydHkgLVBhdGggJHJrIC1OYW1lICRpdC5uYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgICAgIFIgKCJOZXctSXRlbVByb3BlcnR5IC1QYXRoICIgKyAoUSAkcmspICsgIiAtTmFtZSAiICsgKFEgJGl0Lm5hbWUpICsgIiAtVmFsdWUgIiArIChRIChbc3RyaW5nXSRpdC5leHRyYSkpICsgIiAtUHJvcGVydHlUeXBlIFN0cmluZyAtRm9yY2UgfCBPdXQtTnVsbCIpDQogICAgICAgIEwgIk9LICBlbnRyw6llIGRlIGTDqW1hcnJhZ2Ugc3VwcHJpbcOpZSA6ICQoJGl0Lm5hbWUpIg0KICAgIH0gZWxzZSB7DQogICAgICAgICRzcmMgPSAkaXQucGF0aHNbMF0NCiAgICAgICAgJGRzdCA9IEpvaW4tUGF0aCAkQmsgKCdkZW1hcnJhZ2UtJyArIChTcGxpdC1QYXRoICRzcmMgLUxlYWYpKQ0KICAgICAgICB0cnkgeyBNb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRzcmMgLURlc3RpbmF0aW9uICRkc3QgLUZvcmNlIC1FcnJvckFjdGlvbiBTdG9wDQogICAgICAgICAgICAgIFIgKCJNb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoIChKb2luLVBhdGggYCRoZXJlICIgKyAoUSAoU3BsaXQtUGF0aCAkZHN0IC1MZWFmKSkgKyAiKSAtRGVzdGluYXRpb24gIiArIChRICRzcmMpICsgIiAtRm9yY2UiKQ0KICAgICAgICAgICAgICBMICJPSyAgcmFjY291cmNpIGRlIGTDqW1hcnJhZ2UgcmV0aXLDqSA6ICRzcmMiIH0NCiAgICAgICAgY2F0Y2ggeyBMICJFUlIgcmFjY291cmNpICRzcmMgOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfQ0KICAgIH0NCn0NCg0KIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gdMOiY2hlcw0KZnVuY3Rpb24gU2V0LVRhc2soJGl0KSB7DQogICAgJHQgPSBHZXQtU2NoZWR1bGVkVGFzayAtVGFza1BhdGggJGl0LmhpdmUgLVRhc2tOYW1lICRpdC5uYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgaWYgKC1ub3QgJHQpIHsgTCAiLS0gIHTDomNoZSBpbnRyb3V2YWJsZSA6ICQoJGl0LmhpdmUpJCgkaXQubmFtZSkiOyByZXR1cm4gfQ0KICAgIGlmICgkaXQuY2hvaWNlIC1lcSAnZGlzYWJsZScpIHsNCiAgICAgICAgdHJ5IHsgRGlzYWJsZS1TY2hlZHVsZWRUYXNrIC1JbnB1dE9iamVjdCAkdCAtRXJyb3JBY3Rpb24gU3RvcCB8IE91dC1OdWxsDQogICAgICAgICAgICAgIFIgKCJFbmFibGUtU2NoZWR1bGVkVGFzayAtVGFza1BhdGggIiArIChRICRpdC5oaXZlKSArICIgLVRhc2tOYW1lICIgKyAoUSAkaXQubmFtZSkgKyAiIHwgT3V0LU51bGwiKQ0KICAgICAgICAgICAgICBMICJPSyAgdMOiY2hlIGTDqXNhY3RpdsOpZSA6ICQoJGl0LmhpdmUpJCgkaXQubmFtZSkiIH0NCiAgICAgICAgY2F0Y2ggeyBMICJFUlIgdMOiY2hlICQoJGl0Lm5hbWUpIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0NCiAgICAgICAgcmV0dXJuDQogICAgfQ0KICAgICR4bWxGaWxlID0gSm9pbi1QYXRoICRCayAoJ3RhY2hlLScgKyAoJGl0Lm5hbWUgLXJlcGxhY2UgJ1tcXC86Kj8iPD58XScsICdfJykgKyAnLnhtbCcpDQogICAgRXhwb3J0LVNjaGVkdWxlZFRhc2sgLVRhc2tQYXRoICRpdC5oaXZlIC1UYXNrTmFtZSAkaXQubmFtZSB8IFNldC1Db250ZW50IC1QYXRoICR4bWxGaWxlIC1FbmNvZGluZyBVbmljb2RlDQogICAgdHJ5IHsgVW5yZWdpc3Rlci1TY2hlZHVsZWRUYXNrIC1UYXNrUGF0aCAkaXQuaGl2ZSAtVGFza05hbWUgJGl0Lm5hbWUgLUNvbmZpcm06JGZhbHNlIC1FcnJvckFjdGlvbiBTdG9wDQogICAgICAgICAgUiAoIlJlZ2lzdGVyLVNjaGVkdWxlZFRhc2sgLVhtbCAoR2V0LUNvbnRlbnQgLVJhdyAoSm9pbi1QYXRoIGAkaGVyZSAiICsgKFEgKFNwbGl0LVBhdGggJHhtbEZpbGUgLUxlYWYpKSArICIpKSAtVGFza1BhdGggIiArIChRICRpdC5oaXZlKSArICIgLVRhc2tOYW1lICIgKyAoUSAkaXQubmFtZSkgKyAiIHwgT3V0LU51bGwiKQ0KICAgICAgICAgIEwgIk9LICB0w6JjaGUgc3VwcHJpbcOpZSA6ICQoJGl0LmhpdmUpJCgkaXQubmFtZSkiIH0NCiAgICBjYXRjaCB7IEwgIkVSUiB0w6JjaGUgJCgkaXQubmFtZSkgOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfQ0KfQ0KDQojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBwcm9ncmFtbWVzDQpmdW5jdGlvbiBVbmluc3RhbGwtUHJvZ3JhbSgkaXQpIHsNCiAgICAkY21kID0gW3N0cmluZ10kaXQuZXh0cmEyDQogICAgJHF1aWV0ID0gJHRydWUNCiAgICBpZiAoLW5vdCAkY21kKSB7ICRjbWQgPSBbc3RyaW5nXSRpdC5leHRyYTsgJHF1aWV0ID0gJGZhbHNlIH0NCiAgICBpZiAoJGNtZCAtbWF0Y2ggJyg/aSltc2lleGVjKFwuZXhlKT9ccysvW0lYXVxzKihce1swLTlBLUZcLV0rXH0pJykgew0KICAgICAgICBMICIuLiAgZMOpc2luc3RhbGxhdGlvbiBkZSAkKCRpdC5sYWJlbCkgKFdpbmRvd3MgSW5zdGFsbGVyKSINCiAgICAgICAgJHAgPSBTdGFydC1Qcm9jZXNzIG1zaWV4ZWMuZXhlIC1Bcmd1bWVudExpc3QgIi94ICQoJE1hdGNoZXNbMl0pIC9wYXNzaXZlIC9ub3Jlc3RhcnQiIC1XYWl0IC1QYXNzVGhydQ0KICAgICAgICBMICJPSyAgJCgkaXQubGFiZWwpIDogZMOpc2luc3RhbGxhdGlvbiB0ZXJtaW7DqWUgKGNvZGUgJCgkcC5FeGl0Q29kZSkpIg0KICAgICAgICByZXR1cm4NCiAgICB9DQogICAgTCAiLi4gIGTDqXNpbnN0YWxsYXRpb24gZGUgJCgkaXQubGFiZWwpJChpZiAoLW5vdCAkcXVpZXQpIHsgJyAoc3VpcyBsZXMgw6l0YXBlcyBkZSBzb24gYXNzaXN0YW50IHNpIHVuZSBmZW7DqnRyZSBzJydvdXZyZSknIH0pIg0KICAgICRwID0gU3RhcnQtUHJvY2VzcyBjbWQuZXhlIC1Bcmd1bWVudExpc3QgKCcvYyAiJyArICRjbWQgKyAnIicpIC1XYWl0IC1QYXNzVGhydQ0KICAgIEwgIk9LICAkKCRpdC5sYWJlbCkgOiBkw6lzaW5zdGFsbGV1ciB0ZXJtaW7DqSAoY29kZSAkKCRwLkV4aXRDb2RlKSkiDQp9DQpmdW5jdGlvbiBSZW1vdmUtQXBweCgkaXQpIHsNCiAgICAkbiA9ICRpdC5uYW1lDQogICAgR2V0LUFwcHhQYWNrYWdlIC1BbGxVc2VycyAtTmFtZSAkbiB8IEZvckVhY2gtT2JqZWN0IHsNCiAgICAgICAgdHJ5IHsgUmVtb3ZlLUFwcHhQYWNrYWdlIC1QYWNrYWdlICRfLlBhY2thZ2VGdWxsTmFtZSAtQWxsVXNlcnMgLUVycm9yQWN0aW9uIFN0b3AgfSBjYXRjaCB7IHRyeSB7IFJlbW92ZS1BcHB4UGFja2FnZSAtUGFja2FnZSAkXy5QYWNrYWdlRnVsbE5hbWUgLUVycm9yQWN0aW9uIFN0b3AgfSBjYXRjaCB7IEwgIkVSUiBhcHBsaSAkbiA6ICQoJF8uRXhjZXB0aW9uLk1lc3NhZ2UpIiB9IH0NCiAgICB9DQogICAgR2V0LUFwcHhQcm92aXNpb25lZFBhY2thZ2UgLU9ubGluZSB8IFdoZXJlLU9iamVjdCB7ICRfLkRpc3BsYXlOYW1lIC1lcSAkbiB9IHwgRm9yRWFjaC1PYmplY3QgeyBSZW1vdmUtQXBweFByb3Zpc2lvbmVkUGFja2FnZSAtT25saW5lIC1QYWNrYWdlTmFtZSAkXy5QYWNrYWdlTmFtZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB8IE91dC1OdWxsIH0NCiAgICBpZiAoR2V0LUFwcHhQYWNrYWdlIC1BbGxVc2VycyAtTmFtZSAkbikgeyBMICIuLiAgYXBwbGkgJG4gOiByZXRpcsOpZSBlbiBwYXJ0aWUiIH0gZWxzZSB7IEwgIk9LICBhcHBsaSByZXRpcsOpZSA6ICQoJGl0LmxhYmVsKSIgfQ0KfQ0KDQojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBzeXN0w6htZQ0KZnVuY3Rpb24gU2V0LVJlZ1ZhbHVlKFtzdHJpbmddJFBhdGgsIFtzdHJpbmddJE5hbWUsICRWYWx1ZSwgW3N0cmluZ10kVHlwZSA9ICdEV29yZCcpIHsNCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoICRQYXRoKSkgeyBOZXctSXRlbSAtUGF0aCAkUGF0aCAtRm9yY2UgfCBPdXQtTnVsbCB9DQogICAgJG9sZCA9IChHZXQtSXRlbVByb3BlcnR5IC1QYXRoICRQYXRoIC1OYW1lICROYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlKS4kTmFtZQ0KICAgIGlmICgkbnVsbCAtZXEgJG9sZCkgeyBSICgiUmVtb3ZlLUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgJFBhdGgpICsgIiAtTmFtZSAiICsgKFEgJE5hbWUpICsgIiAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSIpIH0NCiAgICBlbHNlIHsgUiAoIlNldC1JdGVtUHJvcGVydHkgLVBhdGggIiArIChRICRQYXRoKSArICIgLU5hbWUgIiArIChRICROYW1lKSArICIgLVZhbHVlICIgKyAoUSAoW3N0cmluZ10kb2xkKSkpIH0NCiAgICBOZXctSXRlbVByb3BlcnR5IC1QYXRoICRQYXRoIC1OYW1lICROYW1lIC1WYWx1ZSAkVmFsdWUgLVByb3BlcnR5VHlwZSAkVHlwZSAtRm9yY2UgfCBPdXQtTnVsbA0KfQ0KZnVuY3Rpb24gRGlzYWJsZS1TdmNRdWlldChbc3RyaW5nXSRuKSB7IFNldC1TdmMgKFtwc2N1c3RvbW9iamVjdF1AeyBuYW1lID0gJG47IGNob2ljZSA9ICdkaXNhYmxlJzsgbGFiZWwgPSAkbiB9KSB9DQoNCmZ1bmN0aW9uIERvLVN5cygkaXQpIHsNCiAgICBzd2l0Y2ggKCRpdC5uYW1lKSB7DQogICAgICAgICdoaWJlcm5hdGUnIHsgJiBwb3dlcmNmZy5leGUgL2ggb2ZmOyBSICdwb3dlcmNmZy5leGUgL2ggb24nOyBMICdPSyAgbWlzZSBlbiB2ZWlsbGUgcHJvbG9uZ8OpZSBkw6lzYWN0aXbDqWUnIH0NCiAgICAgICAgJ2RucycgICAgICAgeyAmIGlwY29uZmlnLmV4ZSAvZmx1c2hkbnMgfCBPdXQtTnVsbDsgTCAnT0sgIGNhY2hlIEROUyB2aWTDqScgfQ0KICAgICAgICAncHJlZmV0Y2gnICB7IENsZWFyLUNvbnRlbnRzICIkZW52OndpbmRpclxQcmVmZXRjaCIgfQ0KICAgICAgICAnZXZlbnRsb2dzJyB7ICYgd2V2dHV0aWwuZXhlIGVsIHwgRm9yRWFjaC1PYmplY3QgeyAmIHdldnR1dGlsLmV4ZSBjbCAiJF8iIDI+JG51bGwgfTsgTCAnT0sgIGpvdXJuYXV4IGQnJ8OpdsOpbmVtZW50cyBlZmZhY8OpcycgfQ0KICAgICAgICAncmVzdG9yZXBvaW50cycgew0KICAgICAgICAgICAgJHNjID0gQChHZXQtQ2ltSW5zdGFuY2UgV2luMzJfU2hhZG93Q29weSB8IFNvcnQtT2JqZWN0IEluc3RhbGxEYXRlKQ0KICAgICAgICAgICAgaWYgKCRzYy5Db3VudCAtZ3QgMSkgeyAkc2MgfCBTZWxlY3QtT2JqZWN0IC1GaXJzdCAoJHNjLkNvdW50IC0gMSkgfCBGb3JFYWNoLU9iamVjdCB7IFJlbW92ZS1DaW1JbnN0YW5jZSAtSW5wdXRPYmplY3QgJF8gLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfSB9DQogICAgICAgICAgICBMICJPSyAgYW5jaWVucyBwb2ludHMgZGUgcmVzdGF1cmF0aW9uIHN1cHByaW3DqXMgKCQoW21hdGhdOjpNYXgoMCwgJHNjLkNvdW50IC0gMSkpKSINCiAgICAgICAgfQ0KICAgICAgICAndGh1bWJzJyB7DQogICAgICAgICAgICBTdG9wLVByb2Nlc3MgLU5hbWUgZXhwbG9yZXIgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlOyBTdGFydC1TbGVlcCAyDQogICAgICAgICAgICBHZXQtQ2hpbGRJdGVtIC1QYXRoIChKb2luLVBhdGggJFByb2YgJ0FwcERhdGFcTG9jYWxcTWljcm9zb2Z0XFdpbmRvd3NcRXhwbG9yZXInKSAtRmlsdGVyICcqY2FjaGVfKi5kYicgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgUmVtb3ZlLUl0ZW0gLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgICAgICAgICBSZW1vdmUtSXRlbSAoSm9pbi1QYXRoICRQcm9mICdBcHBEYXRhXExvY2FsXEljb25DYWNoZS5kYicpIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQ0KICAgICAgICAgICAgJHNjcmlwdDpyZXN0YXJ0RXhwbG9yZXIgPSAkdHJ1ZQ0KICAgICAgICAgICAgTCAnT0sgIGNhY2hlIGRlcyBtaW5pYXR1cmVzIGV0IGljw7RuZXMgdmlkw6knDQogICAgICAgIH0NCiAgICAgICAgJ3RlbGVtZXRyeScgew0KICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICdIS0xNOlxTT0ZUV0FSRVxQb2xpY2llc1xNaWNyb3NvZnRcV2luZG93c1xEYXRhQ29sbGVjdGlvbicgJ0FsbG93VGVsZW1ldHJ5JyAwDQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJ0hLTE06XFNPRlRXQVJFXFBvbGljaWVzXE1pY3Jvc29mdFxXaW5kb3dzXERhdGFDb2xsZWN0aW9uJyAnRG9Ob3RTaG93RmVlZGJhY2tOb3RpZmljYXRpb25zJyAxDQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJ0hLTE06XFNPRlRXQVJFXFBvbGljaWVzXE1pY3Jvc29mdFxXaW5kb3dzXEFkdmVydGlzaW5nSW5mbycgJ0Rpc2FibGVkQnlHcm91cFBvbGljeScgMQ0KICAgICAgICAgICAgRGlzYWJsZS1TdmNRdWlldCAnRGlhZ1RyYWNrJzsgRGlzYWJsZS1TdmNRdWlldCAnZG13YXBwdXNoc2VydmljZScNCiAgICAgICAgICAgIEwgJ09LICB0w6lsw6ltw6l0cmllIGTDqXNhY3RpdsOpZScNCiAgICAgICAgfQ0KICAgICAgICAnbm91cGRhdGUnIHsNCiAgICAgICAgICAgICR3dSA9ICdIS0xNOlxTT0ZUV0FSRVxQb2xpY2llc1xNaWNyb3NvZnRcV2luZG93c1xXaW5kb3dzVXBkYXRlJw0KICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICIkd3VcQVUiICdOb0F1dG9VcGRhdGUnIDENCiAgICAgICAgICAgIFNldC1SZWdWYWx1ZSAiJHd1XEFVIiAnTm9BdXRvUmVib290V2l0aExvZ2dlZE9uVXNlcnMnIDENCiAgICAgICAgICAgIFNldC1SZWdWYWx1ZSAkd3UgJ0Rpc2FibGVXaW5kb3dzVXBkYXRlQWNjZXNzJyAxDQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJHd1ICdTZXREaXNhYmxlVVhXVUFjY2VzcycgMQ0KICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICR3dSAnRG9Ob3RDb25uZWN0VG9XaW5kb3dzVXBkYXRlSW50ZXJuZXRMb2NhdGlvbnMnIDENCiAgICAgICAgICAgIFNldC1SZWdWYWx1ZSAkd3UgJ0V4Y2x1ZGVXVURyaXZlcnNJblF1YWxpdHlVcGRhdGUnIDENCiAgICAgICAgICAgIGZvcmVhY2ggKCRzIGluICd3dWF1c2VydicsICdVc29TdmMnLCAnRG9TdmMnKSB7IERpc2FibGUtU3ZjUXVpZXQgJHMgfQ0KICAgICAgICAgICAgZm9yZWFjaCAoJHRwIGluICdcTWljcm9zb2Z0XFdpbmRvd3NcV2luZG93c1VwZGF0ZVwnLCAnXE1pY3Jvc29mdFxXaW5kb3dzXFVwZGF0ZU9yY2hlc3RyYXRvclwnKSB7DQogICAgICAgICAgICAgICAgR2V0LVNjaGVkdWxlZFRhc2sgLVRhc2tQYXRoICR0cCAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB8IFdoZXJlLU9iamVjdCBTdGF0ZSAtbmUgJ0Rpc2FibGVkJyB8IEZvckVhY2gtT2JqZWN0IHsNCiAgICAgICAgICAgICAgICAgICAgdHJ5IHsgRGlzYWJsZS1TY2hlZHVsZWRUYXNrIC1JbnB1dE9iamVjdCAkXyAtRXJyb3JBY3Rpb24gU3RvcCB8IE91dC1OdWxsOyBSICgiRW5hYmxlLVNjaGVkdWxlZFRhc2sgLVRhc2tQYXRoICIgKyAoUSAkXy5UYXNrUGF0aCkgKyAiIC1UYXNrTmFtZSAiICsgKFEgJF8uVGFza05hbWUpICsgIiB8IE91dC1OdWxsIikgfSBjYXRjaCB7fQ0KICAgICAgICAgICAgICAgIH0NCiAgICAgICAgICAgIH0NCiAgICAgICAgICAgIEwgJ09LICBXaW5kb3dzIFVwZGF0ZSBkw6lzYWN0aXbDqScNCiAgICAgICAgfQ0KICAgICAgICAnY2xlYW5tZ3InIHsNCiAgICAgICAgICAgICR2YyA9ICdIS0xNOlxTT0ZUV0FSRVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxFeHBsb3JlclxWb2x1bWVDYWNoZXMnDQogICAgICAgICAgICAjIEphbWFpcyBsZSBkb3NzaWVyIFTDqWzDqWNoYXJnZW1lbnRzIDsgbGEgY29yYmVpbGxlIGV0IFdpbmRvd3Mub2xkIG9udCBsZXVyIHByb3ByZSBjaG9peCBkYW5zIGxhIHBhZ2UNCiAgICAgICAgICAgICRuZXZlciA9ICdEb3dubG9hZHNGb2xkZXInLCAnUmVjeWNsZSBCaW4nLCAnUHJldmlvdXMgSW5zdGFsbGF0aW9ucycNCiAgICAgICAgICAgIGZvcmVhY2ggKCRuIGluICRuZXZlcikgeyBSZW1vdmUtSXRlbVByb3BlcnR5IC1QYXRoICIkdmNcJG4iIC1OYW1lICdTdGF0ZUZsYWdzNjU1MycgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfQ0KICAgICAgICAgICAgR2V0LUNoaWxkSXRlbSAkdmMgfCBXaGVyZS1PYmplY3QgeyAkbmV2ZXIgLW5vdGNvbnRhaW5zICRfLlBTQ2hpbGROYW1lIH0gfCBGb3JFYWNoLU9iamVjdCB7IE5ldy1JdGVtUHJvcGVydHkgLVBhdGggJF8uUFNQYXRoIC1OYW1lICdTdGF0ZUZsYWdzNjU1MycgLVZhbHVlIDIgLVByb3BlcnR5VHlwZSBEV29yZCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfCBPdXQtTnVsbCB9DQogICAgICAgICAgICBMICcuLiAgTmV0dG95YWdlIGRlIGRpc3F1ZSBXaW5kb3dzIGVuIGNvdXJzIChwbHVzaWV1cnMgbWludXRlcyBwb3NzaWJsZXMpJw0KICAgICAgICAgICAgU3RhcnQtUHJvY2VzcyBjbGVhbm1nci5leGUgLUFyZ3VtZW50TGlzdCAnL3NhZ2VydW46NjU1MycgLVdhaXQNCiAgICAgICAgICAgIEwgJ09LICBOZXR0b3lhZ2UgZGUgZGlzcXVlIFdpbmRvd3MgdGVybWluw6knDQogICAgICAgIH0NCiAgICAgICAgJ2Rpc20nICAgICAgeyBMICcuLiAgRElTTSA6IG5ldHRveWFnZSBkZSBXaW5TeFMgKDEwIMOgIDMwIG1pbiknOyAmIERpc20uZXhlIC9PbmxpbmUgL0NsZWFudXAtSW1hZ2UgL1N0YXJ0Q29tcG9uZW50Q2xlYW51cCAvTm9SZXN0YXJ0OyBMICJPSyAgRElTTSB0ZXJtaW7DqSAoY29kZSAkTEFTVEVYSVRDT0RFKSIgfQ0KICAgICAgICAnZGlzbXJlc2V0JyB7IEwgJy4uICBESVNNIDogbmV0dG95YWdlIHByb2ZvbmQgL1Jlc2V0QmFzZSAoMTAgw6AgNDAgbWluKSc7ICYgRGlzbS5leGUgL09ubGluZSAvQ2xlYW51cC1JbWFnZSAvU3RhcnRDb21wb25lbnRDbGVhbnVwIC9SZXNldEJhc2UgL05vUmVzdGFydDsgTCAiT0sgIERJU00gL1Jlc2V0QmFzZSB0ZXJtaW7DqSAoY29kZSAkTEFTVEVYSVRDT0RFKSIgfQ0KICAgICAgICAnY29tcGFjdG9zJyB7IEwgJy4uICBDb21wYWN0T1MgOiBjb21wcmVzc2lvbiBkZXMgZmljaGllcnMgV2luZG93cyAoMTAgw6AgMjAgbWluKSc7ICYgY29tcGFjdC5leGUgL0NvbXBhY3RPUzphbHdheXMgfCBPdXQtTnVsbDsgUiAnY29tcGFjdC5leGUgL0NvbXBhY3RPUzpuZXZlcic7IEwgJ09LICBDb21wYWN0T1MgYWN0aXbDqScgfQ0KICAgIH0NCn0NCg0KIyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQ0KJGl0ZW1zID0gQCgkc2VsLml0ZW1zKQ0KJGJ5Q2hvaWNlID0gJGl0ZW1zIHwgR3JvdXAtT2JqZWN0IGNob2ljZQ0KJGxhYmVsID0gQHsgZGVsZXRlID0gJ1N1cHByaW1lcic7IG1vdmUgPSAnRMOpcGxhY2VyJzsgZGlzYWJsZSA9ICdEw6lzYWN0aXZlcic7IG1hbnVhbCA9ICdQYXNzZXIgZW4gbWFudWVsJzsgdW5pbnN0YWxsID0gJ0TDqXNpbnN0YWxsZXInOyBhcHBseSA9ICdBcHBsaXF1ZXInIH0NCldyaXRlLUhvc3QgJycNCldyaXRlLUhvc3QgJyAgPT09PT09PT09PT09PT09PT09IERFQkFSUkFTID09PT09PT09PT09PT09PT09PScgLUZvcmVncm91bmRDb2xvciBDeWFuDQpmb3JlYWNoICgkZyBpbiAoJGJ5Q2hvaWNlIHwgU29ydC1PYmplY3QgTmFtZSkpIHsNCiAgICAkc3ogPSBbbWF0aF06OlJvdW5kKCgoJGcuR3JvdXAgfCBNZWFzdXJlLU9iamVjdCBzaXplIC1TdW0pLlN1bSkgLyAxR0IsIDEpDQogICAgJGNvbCA9ICdDeWFuJzsgaWYgKCRnLk5hbWUgLWluICdkZWxldGUnLCAndW5pbnN0YWxsJykgeyAkY29sID0gJ1JlZCcgfSBlbHNlaWYgKCRnLk5hbWUgLWluICdkaXNhYmxlJywgJ21hbnVhbCcsICdhcHBseScpIHsgJGNvbCA9ICdZZWxsb3cnIH0NCiAgICBXcml0ZS1Ib3N0ICgiICB7MH0gOiB7MX0gw6lsw6ltZW50KHMpezJ9IiAtZiAkbGFiZWxbJGcuTmFtZV0sICRnLkNvdW50LCAkKGlmICgkc3ogLWd0IDApIHsgIiwgfiRzeiBHbyIgfSBlbHNlIHsgJycgfSkpIC1Gb3JlZ3JvdW5kQ29sb3IgJGNvbA0KICAgIGZvcmVhY2ggKCRpIGluICRnLkdyb3VwKSB7DQogICAgICAgICRleHRyYSA9ICcnOyBpZiAoJGkuY2hvaWNlIC1lcSAnbW92ZScpIHsgJGV4dHJhID0gIiAgLT4gICQoJGkuZGVzdCkiIH0NCiAgICAgICAgV3JpdGUtSG9zdCAiICAgICAgLSAkKCRpLmxhYmVsKSRleHRyYSINCiAgICB9DQp9DQppZiAoJHNlbC5yZXN0b3JlUG9pbnQpIHsgV3JpdGUtSG9zdCAnICArIFBvaW50IGRlIHJlc3RhdXJhdGlvbiBjcsOpw6kgYXZhbnQgZGUgY29tbWVuY2VyJyAtRm9yZWdyb3VuZENvbG9yIEdyZWVuIH0NCldyaXRlLUhvc3QgJycNCldyaXRlLUhvc3QgJyAgTGVzIHN1cHByZXNzaW9ucyBzb250IGTDqWZpbml0aXZlcy4gTGVzIHNlcnZpY2VzLCB0w6JjaGVzLCBkw6ltYXJyYWdlIGV0IHLDqWdsYWdlcyBzb250IHNhdXZlZ2FyZMOpcy4nIC1Gb3JlZ3JvdW5kQ29sb3IgRGFya0dyYXkNCiRvayA9IFJlYWQtSG9zdCAnICBUYXBlIE9VSSBwb3VyIGxhbmNlcicNCmlmICgkb2sgLW5lICdPVUknKSB7IFdyaXRlLUhvc3QgJyAgQW5udWzDqS4gUmllbiBuJydhIMOpdMOpIG1vZGlmacOpLic7IFJlbW92ZS1EaXIgJEJrOyBSZWFkLUhvc3QgJyAgRW50csOpZSBwb3VyIGZlcm1lcic7IGV4aXQgMyB9DQoNCiRkZWxDYWNoZSA9ICRpdGVtcyB8IFdoZXJlLU9iamVjdCB7ICRfLmNhdCAtZXEgJ2NhY2hlJyAtYW5kICRfLmNob2ljZSAtZXEgJ2RlbGV0ZScgfQ0KaWYgKCRkZWxDYWNoZSkgew0KICAgICRiciA9IEdldC1Qcm9jZXNzIGNocm9tZSwgbXNlZGdlLCBicmF2ZSwgZmlyZWZveCwgb3BlcmEsIHZpdmFsZGksIGRpc2NvcmQsIENvZGUsIHNsYWNrLCBzcG90aWZ5LCBUZWFtcyAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQ0KICAgIGlmICgkYnIpIHsNCiAgICAgICAgV3JpdGUtSG9zdCAoJyAgUHJvZ3JhbW1lcyBvdXZlcnRzIGRvbnQgbGUgY2FjaGUgc2VyYSB2aWTDqSA6ICcgKyAoKCRiciB8IFNlbGVjdC1PYmplY3QgLUV4cGFuZFByb3BlcnR5IFByb2Nlc3NOYW1lIC1VbmlxdWUpIC1qb2luICcsICcpKSAtRm9yZWdyb3VuZENvbG9yIFllbGxvdw0KICAgICAgICBSZWFkLUhvc3QgJyAgRmVybWUtbGVzIChzaW5vbiB1bmUgcGFydGllIGR1IGNhY2hlIHNlcmEgaWdub3LDqWUpLCBwdWlzIGFwcHVpZSBzdXIgRW50csOpZScNCiAgICB9DQp9DQoNCiRkcnYgPSAkU3lzLlN1YnN0cmluZygwLCAxKQ0KJGZyZWVCZWZvcmUgPSBAe307IEdldC1QU0RyaXZlIC1QU1Byb3ZpZGVyIEZpbGVTeXN0ZW0gfCBGb3JFYWNoLU9iamVjdCB7ICRmcmVlQmVmb3JlWyRfLk5hbWVdID0gJF8uRnJlZSB9DQpMICI9PT09PSBEZWJhcnJhcyA6IGTDqWJ1dCAoJCgkaXRlbXMuQ291bnQpIMOpbMOpbWVudHMpID09PT09Ig0KDQppZiAoJHNlbC5yZXN0b3JlUG9pbnQpIHsNCiAgICBMICcuLiAgY3LDqWF0aW9uIGQnJ3VuIHBvaW50IGRlIHJlc3RhdXJhdGlvbicNCiAgICB0cnkgew0KICAgICAgICBFbmFibGUtQ29tcHV0ZXJSZXN0b3JlIC1Ecml2ZSAiJFN5c1wiIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgICAgIE5ldy1JdGVtUHJvcGVydHkgLVBhdGggJ0hLTE06XFNPRlRXQVJFXE1pY3Jvc29mdFxXaW5kb3dzIE5UXEN1cnJlbnRWZXJzaW9uXFN5c3RlbVJlc3RvcmUnIC1OYW1lICdTeXN0ZW1SZXN0b3JlUG9pbnRDcmVhdGlvbkZyZXF1ZW5jeScgLVZhbHVlIDAgLVByb3BlcnR5VHlwZSBEV29yZCAtRm9yY2UgfCBPdXQtTnVsbA0KICAgICAgICBDaGVja3BvaW50LUNvbXB1dGVyIC1EZXNjcmlwdGlvbiAiRGViYXJyYXMgJFN0YW1wIiAtUmVzdG9yZVBvaW50VHlwZSAnTU9ESUZZX1NFVFRJTkdTJyAtRXJyb3JBY3Rpb24gU3RvcA0KICAgICAgICBMICdPSyAgcG9pbnQgZGUgcmVzdGF1cmF0aW9uIGNyw6nDqScNCiAgICB9IGNhdGNoIHsgTCAiRVJSIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBpbXBvc3NpYmxlIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0NCn0NCg0KZnVuY3Rpb24gUGljayhbc3RyaW5nW11dJGtpbmRzLCBbc3RyaW5nW11dJGNob2ljZXMpIHsgcmV0dXJuIEAoJGl0ZW1zIHwgV2hlcmUtT2JqZWN0IHsgJGtpbmRzIC1jb250YWlucyAkXy5raW5kIC1hbmQgJGNob2ljZXMgLWNvbnRhaW5zICRfLmNob2ljZSB9KSB9DQoNCiMgMS4gUHJvZ3JhbW1lcyBldCBhcHBsaWNhdGlvbnMgKGwndXRpbGlzYXRldXIgZXN0IHByw6lzZW50IHBvdXIgbGVzIGFzc2lzdGFudHMpDQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ3Byb2dyYW0nICd1bmluc3RhbGwnKSkgeyBVbmluc3RhbGwtUHJvZ3JhbSAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdhcHB4JyAndW5pbnN0YWxsJykpICAgIHsgUmVtb3ZlLUFwcHggJGl0IH0NCiMgMi4gU3VwcHJlc3Npb25zIGRlIGZpY2hpZXJzDQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2NsZWFyJywgJ2tub3duJyAnZGVsZXRlJykpICAgICAgICAgICB7DQogICAgZm9yZWFjaCAoJHAgaW4gJGl0LnBhdGhzKSB7DQogICAgICAgIGlmICgkaXQua2luZCAtZXEgJ2NsZWFyJyAtYW5kIChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRwIC1QYXRoVHlwZSBDb250YWluZXIpKSB7DQogICAgICAgICAgICAjIERvc3NpZXJzIFRlbXAgOiBnYXJkZSBsZXMgZmljaGllcnMgZGUgbW9pbnMgZGUgMjQgaGV1cmVzIChpbnN0YWxsYXRpb24gb3UgcHJvZ3JhbW1lIGVuIGNvdXJzKQ0KICAgICAgICAgICAgJGxpbWl0ID0gKEdldC1EYXRlKS5BZGREYXlzKDEpOyBpZiAoKFNwbGl0LVBhdGggJHAgLUxlYWYpIC1lcSAnVGVtcCcpIHsgJGxpbWl0ID0gKEdldC1EYXRlKS5BZGRIb3VycygtMjQpIH0NCiAgICAgICAgICAgIENsZWFyLVNhZmUgJHAgJGxpbWl0DQogICAgICAgIH0NCiAgICAgICAgZWxzZSB7IENsZWFyLUNvbnRlbnRzICRwIH0NCiAgICB9DQp9DQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2RlbGRpcicgJ2RlbGV0ZScpKSAgICAgICAgICAgICAgICAgICB7IGZvcmVhY2ggKCRwIGluICRpdC5wYXRocykgeyBSZW1vdmUtUHJvdGVjdGVkICRwIH0gfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdkZWxmaWxlJywgJ2ZpbGVzJywgJ2ZpbGUnLCAnZGlyJywgJ2RpcmxpbmsnLCAnZGlybGlua2RlbCcgJ2RlbGV0ZScgfCBXaGVyZS1PYmplY3QgeyAkXy5jYXQgLW5lICdkdXBzJyB9KSkgeyBmb3JlYWNoICgkcCBpbiAkaXQucGF0aHMpIHsgUmVtb3ZlLUFueSAkcCB9IH0NCiMgRG91YmxvbnMgZW4gZGVybmllciA6IHNpIGwnb3JpZ2luYWwgdmllbnQgZCfDqnRyZSBzdXBwcmltw6kgcGFyIHVuIGF1dHJlIGNob2l4LCBsYSBjb3BpZSBlc3QgZ2FyZMOpZQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdmaWxlJyAnZGVsZXRlJyB8IFdoZXJlLU9iamVjdCB7ICRfLmNhdCAtZXEgJ2R1cHMnIH0pKSB7IFJlbW92ZS1EdXBsaWNhdGUgJGl0IH0NCmZvcmVhY2ggKCRpdCBpbiAoUGljayAncmVjeWNsZScgJ2RlbGV0ZScpKSAgICAgICAgICAgICAgICAgIHsgQ2xlYXItUmVjeWNsZUJpbiAtRHJpdmVMZXR0ZXIgJGl0LmV4dHJhIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZTsgTCAiT0sgIGNvcmJlaWxsZSBkdSBkaXNxdWUgJCgkaXQuZXh0cmEpOiB2aWTDqWUiIH0NCiMgMy4gU2VydmljZXMsIGTDqW1hcnJhZ2UsIHTDomNoZXMNCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnc3ZjJyAnbWFudWFsJywgJ2Rpc2FibGUnLCAnZGVsZXRlJykpIHsgU2V0LVN2YyAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdzdGFydHVwJyAnZGlzYWJsZScsICdkZWxldGUnKSkgICAgICAgeyBTZXQtU3RhcnR1cCAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICd0YXNrJyAnZGlzYWJsZScsICdkZWxldGUnKSkgICAgICAgICAgeyBTZXQtVGFzayAkaXQgfQ0KIyA0LiBSw6lnbGFnZXMgc3lzdMOobWUgcmFwaWRlcw0KJGhlYXZ5ID0gQCgnY2xlYW5tZ3InLCAnZGlzbScsICdkaXNtcmVzZXQnLCAnY29tcGFjdG9zJykNCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnc3lzJyAnYXBwbHknIHwgV2hlcmUtT2JqZWN0IHsgJGhlYXZ5IC1ub3Rjb250YWlucyAkXy5uYW1lIH0pKSB7IERvLVN5cyAkaXQgfQ0KIyA1LiBEw6lwbGFjZW1lbnRzDQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2ZpbGUnLCAnZmlsZXMnICdtb3ZlJykpICAgICAgICB7IE1vdmUtRmlsZXMgJGl0IH0NCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnZGlyJyAnbW92ZScpKSAgICAgICAgICAgICAgICAgIHsgTW92ZS1QbGFpbkRpciAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdkaXJsaW5rJywgJ2RpcmxpbmtkZWwnICdtb3ZlJykpIHsgTW92ZS1XaXRoTGluayAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdrbm93bicgJ21vdmUnKSkgICAgICAgICAgICAgICAgeyBNb3ZlLUtub3duRm9sZGVyICRpdCB9DQojIDYuIE9ww6lyYXRpb25zIGxvbmd1ZXMNCmZvcmVhY2ggKCRuIGluICRoZWF2eSkgeyBmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ3N5cycgJ2FwcGx5JyB8IFdoZXJlLU9iamVjdCB7ICRfLm5hbWUgLWVxICRuIH0pKSB7IERvLVN5cyAkaXQgfSB9DQoNCmlmICgkc2NyaXB0OnJlc3RhcnRFeHBsb3JlcikgeyBTdG9wLVByb2Nlc3MgLU5hbWUgZXhwbG9yZXIgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlOyBTdGFydC1TbGVlcCAyOyBpZiAoLW5vdCAoR2V0LVByb2Nlc3MgZXhwbG9yZXIgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUpKSB7IFN0YXJ0LVByb2Nlc3MgZXhwbG9yZXIuZXhlIH07IEwgJ09LICBFeHBsb3JhdGV1ciByZWTDqW1hcnLDqScgfQ0KDQpMICc9PT09PSBUZXJtaW7DqSA9PT09PScNCkdldC1QU0RyaXZlIC1QU1Byb3ZpZGVyIEZpbGVTeXN0ZW0gfCBXaGVyZS1PYmplY3QgeyAkZnJlZUJlZm9yZS5Db250YWluc0tleSgkXy5OYW1lKSB9IHwgRm9yRWFjaC1PYmplY3Qgew0KICAgICRkID0gW21hdGhdOjpSb3VuZCgoJF8uRnJlZSAtICRmcmVlQmVmb3JlWyRfLk5hbWVdKSAvIDFHQiwgMikNCiAgICBpZiAoW21hdGhdOjpBYnMoJGQpIC1nZSAwLjAxKSB7IEwgKCIgICAgIERpc3F1ZSB7MH06IHsxfSBHbyB7Mn0iIC1mICRfLk5hbWUsIFttYXRoXTo6QWJzKCRkKSwgJChpZiAoJGQgLWdlIDApIHsgJ2xpYsOpcsOpcycgfSBlbHNlIHsgJ3V0aWxpc8OpcyAoZmljaGllcnMgZMOpcGxhY8OpcyBpY2kpJyB9KSkgfQ0KfQ0KV3JpdGUtSG9zdCAnJw0KV3JpdGUtSG9zdCAiICBKb3VybmFsIGV0IHNhdXZlZ2FyZGVzIDogJEJrIiAtRm9yZWdyb3VuZENvbG9yIEdyZWVuDQppZiAoJHNjcmlwdDpyZXN0b3JlSW5pdCkgeyBXcml0ZS1Ib3N0ICIgIFBvdXIgYW5udWxlciBsZXMgY2hhbmdlbWVudHMgc3lzdMOobWUgOiAkUmVzdG9yZSIgLUZvcmVncm91bmRDb2xvciBHcmVlbiB9DQpXcml0ZS1Ib3N0ICcgIFVuIHJlZMOpbWFycmFnZSBlc3QgY29uc2VpbGzDqS4nDQpSZWFkLUhvc3QgJyAgQXBwdWllIHN1ciBFbnRyw6llIHBvdXIgZmVybWVyJw0KPC9zY3JpcHQ+Cgo8c2NyaXB0Pgpjb25zdCBEQVRBID0gLypfX0RBVEFfXyovbnVsbDsKY29uc3QgR1JPVVBTID0gWwogIHsgdGl0bGU6J0ZpY2hpZXJzJywgc2VjczpbCiAgICB7Y2F0OidjbGVhbicsICAgICAgdGl0bGU6J1RlbXBvcmFpcmVzIGV0IHJlc3RlcyBkZSBXaW5kb3dzJywgZGVzYzonTGVzIMOpbMOpbWVudHMgY29uc2VpbGzDqXMgc29udCBzYW5zIHJpc3F1ZS4nfSwKICAgIHtjYXQ6J2NhY2hlJywgICAgICB0aXRsZTonQ2FjaGVzJywgZGVzYzonTmF2aWdhdGV1cnMsIG91dGlscyBkZSBkw6l2ZWxvcHBlbWVudCwgamV1eC4gVG91dCBzZSByZWNvbnN0cnVpdC4gTGUgc2NyaXB0IGRlbWFuZGVyYSBkZSBmZXJtZXIgbGVzIG5hdmlnYXRldXJzLid9LAogICAge2NhdDona25vd24nLCAgICAgIHRpdGxlOidEb3NzaWVycyBwZXJzb25uZWxzJywgZGVzYzonRMOpcGxhY2VyIDogdG91dCBsZSBkb3NzaWVyIHZhIHN1ciBsYSBkZXN0aW5hdGlvbiBldCBXaW5kb3dzIGxcJ3V0aWxpc2VyYSBsw6AuIFZpZGVyIDogc3VwcHJpbWUgdG91dCBzb24gY29udGVudS4nfSwKICAgIHtjYXQ6J2NvbnRlbnQnLCAgICB0aXRsZTonQ29udGVudSBkZXMgZG9zc2llcnMgcGVyc29ubmVscyAoPiAxMDAgTW8pJywgZGVzYzonRmljaGllcnMgZXQgc291cy1kb3NzaWVycyBkZSBUw6lsw6ljaGFyZ2VtZW50cywgQnVyZWF1LCBWaWTDqW9z4oCmIMOgIHRyaWVyIHVuIHBhciB1bi4nfSwKICAgIHtjYXQ6J2luc3RhbGxlcnMnLCB0aXRsZTonQW5jaWVucyBpbnN0YWxsYXRldXJzJywgZGVzYzonJ30sCiAgICB7Y2F0OidkdXBzJywgICAgICAgdGl0bGU6J0RvdWJsb25zJywgZGVzYzonRmljaGllcnMgZGUgbcOqbWUgdGFpbGxlIGV0IGF1IGNvbnRlbnUgaWRlbnRpcXVlIGRcJ2FwcsOocyBwbHVzaWV1cnMgw6ljaGFudGlsbG9ucy4gQXZhbnQgZGUgc3VwcHJpbWVyIHVuZSBjb3BpZSwgbGUgc2NyaXB0IGxhIGNvbXBhcmUgYXUgY29tcGxldCBhdmVjIGxcJ29yaWdpbmFsLCBldCBsYSBnYXJkZSDDoCBsYSBtb2luZHJlIGRpZmbDqXJlbmNlLid9LAogICAge2NhdDonYmlnZmlsZScsICAgIHRpdGxlOidHcm9zIGZpY2hpZXJzJywgZGVzYzonU3VyIHRvdXMgbGVzIGRpc3F1ZXMgYW5hbHlzw6lzLid9LAogICAge2NhdDonZm9sZGVyJywgICAgIHRpdGxlOidHcm9zIGRvc3NpZXJzIGR1IGRpc3F1ZSBXaW5kb3dzJywgZGVzYzonRMOpcGxhY2VyIGxhaXNzZSB1biBsaWVuIMOgIGxcJ2FuY2llbiBlbXBsYWNlbWVudCA6IHByb2dyYW1tZXMgZXQgcmFjY291cmNpcyBjb250aW51ZW50IGRlIGZvbmN0aW9ubmVyLid9LAogICAge2NhdDonZHJpdmVzJywgICAgIHRpdGxlOidHcm9zIGRvc3NpZXJzIGRlcyBhdXRyZXMgZGlzcXVlcycsIGRlc2M6J0TDqXBsYWNlbWVudCBzaW1wbGUgKHNhbnMgbGllbikgdmVycyBsYSBkZXN0aW5hdGlvbiBjaG9pc2llLid9LAogICAge2NhdDonYXBwJywgICAgICAgIHRpdGxlOidQcm9ncmFtbWVzIGV0IGRvbm7DqWVzIGRcJ2FwcGxpY2F0aW9ucyB2b2x1bWluZXV4JywgZGVzYzonRMOpcGxhY2VtZW50IGF2ZWMgbGllbi4gRmVybWUgbGUgcHJvZ3JhbW1lIGF2YW50LiBQb3VyIHJldGlyZXIgdW4gcHJvZ3JhbW1lLCB1dGlsaXNlIHBsdXTDtHQgbGEgc2VjdGlvbiDCqyBQcm9ncmFtbWVzIGluc3RhbGzDqXMgwrsuJ30KICBdfSwKICB7IHRpdGxlOidTeXN0w6htZScsIHNlY3M6WwogICAge2NhdDonc3lzJywgICAgICB0aXRsZTonT3B0aW9ucyBkZSBuZXR0b3lhZ2Ugc3lzdMOobWUnLCBkZXNjOicnfSwKICAgIHtjYXQ6J3Byb2dyYW0nLCAgdGl0bGU6J1Byb2dyYW1tZXMgaW5zdGFsbMOpcycsIGRlc2M6J0TDqXNpbnN0YWxsZXIgbGFuY2UgbGUgZMOpc2luc3RhbGxldXIgZHUgcHJvZ3JhbW1lIChjZXJ0YWlucyBkZW1hbmRlbnQgcXVlbHF1ZXMgY2xpY3MpLid9LAogICAge2NhdDonYXBweCcsICAgICB0aXRsZTonQXBwbGljYXRpb25zIFdpbmRvd3MgcHLDqWluc3RhbGzDqWVzJywgZGVzYzonUmV0aXLDqWVzIHBvdXIgdG91cyBsZXMgdXRpbGlzYXRldXJzIGV0IHBvdXIgbGVzIGZ1dHVycyBjb21wdGVzLiBSw6lpbnN0YWxsYWJsZXMgZGVwdWlzIGxlIE1pY3Jvc29mdCBTdG9yZS4nfSwKICAgIHtjYXQ6J3N0YXJ0dXAnLCAgdGl0bGU6J1Byb2dyYW1tZXMgYXUgZMOpbWFycmFnZScsIGRlc2M6J0TDqXNhY3RpdmVyID0gY29tbWUgZGFucyBsZSBHZXN0aW9ubmFpcmUgZGVzIHTDomNoZXMuIFN1cHByaW1lciA9IGxcJ2VudHLDqWUgZXN0IHJldGlyw6llIChzYXV2ZWdhcmTDqWUgcG91ciByZXN0YXVyYXRpb24pLid9LAogICAge2NhdDonc3ZjLXJlYycsICB0aXRsZTonU2VydmljZXMgV2luZG93cyBzb3V2ZW50IGludXRpbGVzJywgZGVzYzonRMOpc2FjdGl2ZXIgZXN0IHLDqXZlcnNpYmxlIGF2ZWMgbGUgc2NyaXB0IGRlIHJlc3RhdXJhdGlvbi4nfSwKICAgIHtjYXQ6J3N2Yy0zcCcsICAgdGl0bGU6J1NlcnZpY2VzIGRlcyBwcm9ncmFtbWVzIGluc3RhbGzDqXMnLCBkZXNjOidTdXBwcmltZXIgcmV0aXJlIGxlIHNlcnZpY2UgKHVuZSBjb3BpZSAucmVnIGVzdCBzYXV2ZWdhcmTDqWUpLid9LAogICAge2NhdDonc3ZjLW1zJywgICB0aXRsZTonQXV0cmVzIHNlcnZpY2VzIFdpbmRvd3MgKGF2YW5jw6kpJywgZGVzYzonTGVzIHNlcnZpY2VzIHZpdGF1eCBzb250IGV4Y2x1cyBkZSBsYSBsaXN0ZS4nLCB3YXJuOidNb2RpZmllciBvdSBzdXBwcmltZXIgdW4gc2VydmljZSBXaW5kb3dzIHBldXQgY2Fzc2VyIHVuZSBmb25jdGlvbiAoc29uLCByw6lzZWF1LCBpbXByZXNzaW9uLCBtaXNlcyDDoCBqb3Vy4oCmKS4gQ2hhbmdlIHNldWxlbWVudCBjZSBxdWUgdHUgY29ubmFpcy4gVW5lIHNhdXZlZ2FyZGUgZXQgdW4gc2NyaXB0IGRlIHJlc3RhdXJhdGlvbiBzb250IGNyw6nDqXMuJ30sCiAgICB7Y2F0Oid0YXNrLXRlbCcsIHRpdGxlOidUw6JjaGVzIHBsYW5pZmnDqWVzIGRlIHTDqWzDqW3DqXRyaWUgTWljcm9zb2Z0JywgZGVzYzonJ30sCiAgICB7Y2F0Oid0YXNrJywgICAgIHRpdGxlOidUw6JjaGVzIHBsYW5pZmnDqWVzIGRlcyBwcm9ncmFtbWVzIGluc3RhbGzDqXMnLCBkZXNjOidNaXNlcyDDoCBqb3VyIGF1dG9tYXRpcXVlcywgY29sbGVjdGUgZGUgZG9ubsOpZXMsIGxhbmNldXJz4oCmIFN1cHByaW1lciBzYXV2ZWdhcmRlIGxhIHTDomNoZSBlbiBYTUwuJ30KICBdfQpdOwpjb25zdCBMQkwgPSB7IHNraXA6J05lIHJpZW4gY2hhbmdlcicsIGRlbGV0ZTonU3VwcHJpbWVyJywgbW92ZTonRMOpcGxhY2VyJywgbWFudWFsOidEw6ltYXJyYWdlIG1hbnVlbCcsIGRpc2FibGU6J0TDqXNhY3RpdmVyJywgdW5pbnN0YWxsOidEw6lzaW5zdGFsbGVyJywgYXBwbHk6J0FwcGxpcXVlcicgfTsKY29uc3QgU1BBQ0VfRlJFRSA9IG5ldyBTZXQoWydkZWxldGUnLCd1bmluc3RhbGwnXSk7CmNvbnN0IGJ5SWQgPSB7fTsgY29uc3Qgcm93cyA9IFtdOyBjb25zdCBzZWNzID0gW107CgpmdW5jdGlvbiBmbXQoYil7IGlmKCFiKSByZXR1cm4gJyc7IGlmKGI+PTEwOTk1MTE2Mjc3NzYpIHJldHVybiAoYi8xMDk5NTExNjI3Nzc2KS50b0ZpeGVkKDIpLnJlcGxhY2UoJy4nLCcsJykrJyBUbyc7IGlmKGI+PTEwNzM3NDE4MjQpIHJldHVybiAoYi8xMDczNzQxODI0KS50b0ZpeGVkKDEpLnJlcGxhY2UoJy4nLCcsJykrJyBHbyc7IGlmKGI+PTEwNDg1NzYpIHJldHVybiBNYXRoLnJvdW5kKGIvMTA0ODU3NikrJyBNbyc7IHJldHVybiBNYXRoLm1heCgxLE1hdGgucm91bmQoYi8xMDI0KSkrJyBLbyc7IH0KZnVuY3Rpb24gZXNjKHMpeyByZXR1cm4gU3RyaW5nKHM9PW51bGw/Jyc6cykucmVwbGFjZSgvWyY8PiJdL2csYz0+KHsnJic6JyZhbXA7JywnPCc6JyZsdDsnLCc+JzonJmd0OycsJyInOicmcXVvdDsnfVtjXSkpOyB9CmZ1bmN0aW9uIHJvb3QoKXsgbGV0IHIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZGVzdFJvb3QnKS52YWx1ZS50cmltKCk7IGlmIChyICYmICFyLmVuZHNXaXRoKCdcXCcpKSByICs9ICdcXCc7IHJldHVybiByOyB9CmZ1bmN0aW9uIGRlZkRlc3QoaXQpeyByZXR1cm4gaXQucmVsID8gcm9vdCgpICsgaXQucmVsIDogJyc7IH0KZnVuY3Rpb24gb3B0TGFiZWwoaXQsIGEpewogIGlmIChhPT09J2RlbGV0ZScgJiYgaXQua2luZD09PSdrbm93bicpIHJldHVybiAnVmlkZXIgKHN1cHByaW1lciBsZSBjb250ZW51KSc7CiAgaWYgKGE9PT0nZGVsZXRlJyAmJiBpdC5raW5kPT09J3N2YycpIHJldHVybiAnU3VwcHJpbWVyIGxlIHNlcnZpY2UnOwogIGlmIChhPT09J21vdmUnICYmIChpdC5raW5kPT09J2RpcmxpbmsnfHxpdC5raW5kPT09J2RpcmxpbmtkZWwnKSkgcmV0dXJuICdEw6lwbGFjZXIgKGdhcmRlciB1biBsaWVuKSc7CiAgcmV0dXJuIExCTFthXTsKfQoKZnVuY3Rpb24gcmVuZGVyKCl7CiAgY29uc3QgbSA9IERBVEEubWV0YTsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnbWV0YScpLmlubmVySFRNTCA9IGAke2VzYyhtLmNvbXB1dGVyKX0gwrcgJHtlc2MobS51c2VyKX0gwrcgJHtlc2MobS5vcyl9PGJyPkFuYWx5c2UgZHUgJHtlc2MobS5kYXRlKX0gwrcgJHtOdW1iZXIobS5maWxlc3x8MCkudG9Mb2NhbGVTdHJpbmcoJ2ZyLUNBJyl9IGZpY2hpZXJzIHBhcmNvdXJ1cyDCtyB2JHtlc2MobS52ZXJzaW9uKX1gOwogIGNvbnN0IGRpc2tzID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2Rpc2tzJyksIGRyaXZlID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2RyaXZlJyk7CiAgY29uc3Qgb3RoZXJzID0gbS5kaXNrcy5maWx0ZXIoZD0+ZC5uYW1lLnRvVXBwZXJDYXNlKCkhPT1tLnN5c0RyaXZlLnRvVXBwZXJDYXNlKCkpLnNvcnQoKGEsYik9PihhLnZpcnR1YWw/MTowKS0oYi52aXJ0dWFsPzE6MCkgfHwgYi5mcmVlLWEuZnJlZSk7CiAgZm9yIChjb25zdCBkIG9mIG0uZGlza3MpIHsKICAgIGNvbnN0IHVzZWQgPSBkLnRvdGFsID8gKGQudG90YWwtZC5mcmVlKS9kLnRvdGFsKjEwMCA6IDA7CiAgICBkaXNrcy5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsIGA8ZGl2IGNsYXNzPSJkaXNrIj4ke2VzYyhkLm5hbWUpfSAke2VzYyhkLmxhYmVsfHwnJyl9JHtkLm5hbWUudG9VcHBlckNhc2UoKT09PW0uc3lzRHJpdmUudG9VcHBlckNhc2UoKT8nIChXaW5kb3dzKSc6Jyd9IOKAlCA8Yj4ke2ZtdChkLmZyZWUpfHwnMCd9PC9iPiBsaWJyZXMgLyAke2ZtdChkLnRvdGFsKX08ZGl2IGNsYXNzPSJiYXIiPjxpIHN0eWxlPSJ3aWR0aDoke3VzZWQudG9GaXhlZCgwKX0lIj48L2k+PC9kaXY+PC9kaXY+YCk7CiAgfQogIGZvciAoY29uc3QgZCBvZiBvdGhlcnMpIGRyaXZlLmluc2VydEFkamFjZW50SFRNTCgnYmVmb3JlZW5kJywgYDxvcHRpb24gdmFsdWU9IiR7ZXNjKGQubmFtZSl9XFwiPiR7ZXNjKGQubmFtZSl9ICR7ZXNjKGQubGFiZWx8fCcnKX0ke2QudmlydHVhbD8nIMK3IHZpcnR1ZWwgb3UgaW5mb251YWdpcXVlJzonJ30gKCR7Zm10KGQuZnJlZSl8fCcwJ30gbGlicmVzKTwvb3B0aW9uPmApOwogIGRyaXZlLmluc2VydEFkamFjZW50SFRNTCgnYmVmb3JlZW5kJywgJzxvcHRpb24gdmFsdWU9IiI+QXV0cmUgZW1wbGFjZW1lbnQgKGNoZW1pbiBvdSByw6lzZWF1KeKApjwvb3B0aW9uPicpOwogIGNvbnN0IGRyID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2Rlc3RSb290Jyk7CiAgZHIudmFsdWUgPSBkcml2ZS52YWx1ZSB8fCAnJzsgZHIucGxhY2Vob2xkZXIgPSAnZXguIEU6XFwgIG91ICBcXFxcTkFTXFxwYXJ0YWdlXFwnOwogIGRyaXZlLm9uY2hhbmdlID0gKCkgPT4geyBpZiAoZHJpdmUudmFsdWUpIGRyLnZhbHVlID0gZHJpdmUudmFsdWU7IGVsc2UgeyBkci52YWx1ZT0nJzsgZHIuZm9jdXMoKTsgfSByZWZyZXNoRGVzdHMoKTsgfTsKICBkci5vbmlucHV0ID0gcmVmcmVzaERlc3RzOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmaWx0ZXInKS5vbmlucHV0ID0gYXBwbHlGaWx0ZXI7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ29ubHlDaG9zZW4nKS5vbmNoYW5nZSA9IGFwcGx5RmlsdGVyOwoKICBjb25zdCBuYXYgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnbmF2JyksIGhvc3QgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnc2VjdGlvbnMnKTsKICBmb3IgKGNvbnN0IGcgb2YgR1JPVVBTKSB7CiAgICBuYXYuaW5zZXJ0QWRqYWNlbnRIVE1MKCdiZWZvcmVlbmQnLCBgPGg0PiR7ZXNjKGcudGl0bGUpfTwvaDQ+YCk7CiAgICBmb3IgKGNvbnN0IHMgb2YgZy5zZWNzKSB7CiAgICAgIGNvbnN0IGl0cyA9IERBVEEuaXRlbXMuZmlsdGVyKGk9PmkuY2F0PT09cy5jYXQpOwogICAgICBpZiAoIWl0cy5sZW5ndGgpIGNvbnRpbnVlOwogICAgICBpZiAoIVsncHJvZ3JhbScsJ2FwcHgnLCdzdGFydHVwJywnc3ZjLXJlYycsJ3N2Yy0zcCcsJ3N2Yy1tcycsJ3Rhc2snLCd0YXNrLXRlbCcsJ3N5cyddLmluY2x1ZGVzKHMuY2F0KSkgaXRzLnNvcnQoKGEsYik9PmIuc2l6ZS1hLnNpemUpOwogICAgICBjb25zdCBhY3RzID0gWy4uLm5ldyBTZXQoaXRzLmZsYXRNYXAoaT0+aS5hbGxvd2VkKSldOwogICAgICBjb25zdCBzZWMgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdzZWN0aW9uJyk7IHNlYy5pZCA9ICdzLScrcy5jYXQ7CiAgICAgIHNlYy5pbm5lckhUTUwgPSBgPGRpdiBjbGFzcz0ic2giPjxoMj4ke2VzYyhzLnRpdGxlKX08L2gyPjxzcGFuIGNsYXNzPSJ0b3QiPjwvc3Bhbj4KICAgICAgICAke2FjdHMubWFwKGE9PmA8YnV0dG9uIGRhdGEtYT0iJHthfSI+VG91dCA6ICR7ZXNjKExCTFthXSl9PC9idXR0b24+YCkuam9pbignJyl9JHtpdHMuc29tZShpPT5pLnJlYyk/JzxidXR0b24gZGF0YS1hPSJyZWMiPkNob2lzaXIgbGVzIGNvbnNlaWxsw6lzPC9idXR0b24+JzonJ308YnV0dG9uIGRhdGEtYT0ic2tpcCI+TmUgcmllbiBjaGFuZ2VyPC9idXR0b24+PGJ1dHRvbiBkYXRhLWE9ImRlZiI+UGFyIGTDqWZhdXQ8L2J1dHRvbj48L2Rpdj4KICAgICAgICAke3MuZGVzYz9gPHAgY2xhc3M9ImRlc2MiPiR7ZXNjKHMuZGVzYyl9PC9wPmA6Jyd9JHtzLndhcm4/YDxkaXYgY2xhc3M9Indhcm5ib3giPiR7ZXNjKHMud2Fybil9PC9kaXY+YDonJ308ZGl2IGNsYXNzPSJsaXN0Ij48L2Rpdj5gOwogICAgICBjb25zdCBsaXN0ID0gc2VjLnF1ZXJ5U2VsZWN0b3IoJy5saXN0Jyk7CiAgICAgIGZvciAoY29uc3QgaXQgb2YgaXRzKSB7CiAgICAgICAgYnlJZFtpdC5pZF0gPSBpdDsKICAgICAgICBjb25zdCBzdWIgPSBbXTsKICAgICAgICBpZiAoaXQucGF0aHMgJiYgaXQucGF0aHMubGVuZ3RoICYmIGl0LmtpbmQhPT0nc3RhcnR1cCcpIHN1Yi5wdXNoKGl0LnBhdGhzLnNsaWNlKDAsMykubWFwKGVzYykuam9pbignPGJyPicpICsgKGl0LnBhdGhzLmxlbmd0aD4zP2A8YnI+4oCmIGV0ICR7aXQucGF0aHMubGVuZ3RoLTN9IGF1dHJlc2A6JycpKTsKICAgICAgICBpZiAoaXQuaW5mbykgc3ViLnB1c2goZXNjKGl0LmluZm8pKTsKICAgICAgICBjb25zdCByb3cgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsgcm93LmNsYXNzTmFtZT0ncm93Jzsgcm93LmRhdGFzZXQuaWQgPSBpdC5pZDsKICAgICAgICByb3cuX3RleHQgPSAoaXQubGFiZWwrJyAnKyhpdC5wYXRoc3x8W10pLmpvaW4oJyAnKSsnICcrKGl0LmluZm98fCcnKSsnICcrKGl0Lm5hbWV8fCcnKSkudG9Mb3dlckNhc2UoKTsKICAgICAgICByb3cuaW5uZXJIVE1MID0gYDxkaXYgY2xhc3M9InQiPjxiPiR7ZXNjKGl0LmxhYmVsKX08L2I+JHtpdC5yZWM/JzxzcGFuIGNsYXNzPSJyZWMiPmNvbnNlaWxsw6k8L3NwYW4+JzonJ308c21hbGw+JHtzdWIuam9pbignPGJyPicpfTwvc21hbGw+JHtpdC5ub3RlP2A8ZW0+JHtlc2MoaXQubm90ZSl9PC9lbT5gOicnfSR7c3RhcnRIaW50KGl0KX08L2Rpdj4KICAgICAgICAgIDxkaXYgY2xhc3M9InN6Ij4ke2ZtdChpdC5zaXplKX08L2Rpdj4KICAgICAgICAgIDxzZWxlY3QgYXJpYS1sYWJlbD0iQWN0aW9uIHBvdXIgJHtlc2MoaXQubGFiZWwpfSI+JHtbJ3NraXAnLC4uLml0LmFsbG93ZWRdLm1hcChhPT5gPG9wdGlvbiB2YWx1ZT0iJHthfSI+JHtlc2Mob3B0TGFiZWwoaXQsYSkpfTwvb3B0aW9uPmApLmpvaW4oJycpfTwvc2VsZWN0PgogICAgICAgICAgPGRpdiBjbGFzcz0iZHN0Ij52ZXJzIDxpbnB1dCBzcGVsbGNoZWNrPSJmYWxzZSI+PC9kaXY+YDsKICAgICAgICBjb25zdCBzZWwgPSByb3cucXVlcnlTZWxlY3Rvcignc2VsZWN0JyksIGlucCA9IHJvdy5xdWVyeVNlbGVjdG9yKCcuZHN0IGlucHV0Jyk7CiAgICAgICAgc2VsLnZhbHVlID0gaXQuZGVmIHx8ICdza2lwJzsKICAgICAgICBpbnAudmFsdWUgPSBkZWZEZXN0KGl0KTsgaW5wLmRhdGFzZXQuYXV0byA9ICcxJzsKICAgICAgICBpbnAub25pbnB1dCA9ICgpID0+IHsgaW5wLmRhdGFzZXQuYXV0byA9IGlucC52YWx1ZS50cmltKCkgPyAnMCcgOiAnMSc7IH07CiAgICAgICAgaW5wLm9uYmx1ciA9ICgpID0+IHsgaWYgKCFpbnAudmFsdWUudHJpbSgpKSB7IGlucC52YWx1ZSA9IGRlZkRlc3QoaXQpOyBpbnAuZGF0YXNldC5hdXRvPScxJzsgfSB9OwogICAgICAgIHNlbC5vbmNoYW5nZSA9ICgpID0+IHsgcGFpbnQocm93KTsgdXBkYXRlKCk7IH07CiAgICAgICAgcGFpbnQocm93KTsgbGlzdC5hcHBlbmRDaGlsZChyb3cpOyByb3dzLnB1c2gocm93KTsgcm93T2ZbaXQuaWRdID0gcm93OwogICAgICB9CiAgICAgIHNlYy5xdWVyeVNlbGVjdG9yQWxsKCcuc2ggYnV0dG9uJykuZm9yRWFjaChiPT5iLm9uY2xpY2s9KCk9PnsKICAgICAgICBsaXN0LnF1ZXJ5U2VsZWN0b3JBbGwoJy5yb3c6bm90KC5oaWRlKScpLmZvckVhY2gocj0+eyBjb25zdCBpdCA9IGJ5SWRbci5kYXRhc2V0LmlkXSwgcyA9IHIucXVlcnlTZWxlY3Rvcignc2VsZWN0Jyk7CiAgICAgICAgICBjb25zdCBhID0gYi5kYXRhc2V0LmE7IHMudmFsdWUgPSBhPT09J2RlZicgPyAoaXQuZGVmfHwnc2tpcCcpIDogYT09PSdyZWMnID8gKGl0LnJlYyA/IHJlY0FjdChpdCkgOiBzLnZhbHVlKSA6IChhPT09J3NraXAnfHxpdC5hbGxvd2VkLmluY2x1ZGVzKGEpKSA/IGEgOiBzLnZhbHVlOyBwYWludChyKTsgfSk7CiAgICAgICAgdXBkYXRlKCk7CiAgICAgIH0pOwogICAgICBzZWMuX3RvdCA9IHNlYy5xdWVyeVNlbGVjdG9yKCcudG90Jyk7IHNlYy5fbGlzdCA9IGxpc3Q7CiAgICAgIGNvbnN0IGxpbmsgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdhJyk7IGxpbmsuaHJlZiA9ICcjcy0nK3MuY2F0OyBsaW5rLmlubmVySFRNTCA9IGA8c3Bhbj4ke2VzYyhzLnRpdGxlKX08L3NwYW4+PGI+PC9iPmA7CiAgICAgIHNlYy5fY2F0ID0gcy5jYXQ7IHNlYy5fbmF2ID0gbGluay5xdWVyeVNlbGVjdG9yKCdiJyk7IG5hdi5hcHBlbmRDaGlsZChsaW5rKTsKICAgICAgaG9zdC5hcHBlbmRDaGlsZChzZWMpOyBzZWNzLnB1c2goc2VjKTsKICAgIH0KICB9CiAgbmF2Lmluc2VydEFkamFjZW50SFRNTCgnYmVmb3JlZW5kJywgJzxoND5Qcm9qZXQ8L2g0PjxhIGhyZWY9Imh0dHBzOi8vZ2l0aHViLmNvbS9mcmFua3lkb29keS9kZWJhcnJhcyIgdGFyZ2V0PSJfYmxhbmsiIHJlbD0ibm9vcGVuZXIiPjxzcGFuPkRlYmFycmFzIHN1ciBHaXRIdWI8L3NwYW4+PC9hPicpOwogIGJ1aWxkSG9tZSgpOyB1cGRhdGUoKTsgc2V0VmlldygnaG9tZScpOwp9CgpmdW5jdGlvbiBwYWludChyb3cpeyBjb25zdCBoaWQgPSByb3cuY2xhc3NMaXN0LmNvbnRhaW5zKCdoaWRlJyksIHYgPSByb3cucXVlcnlTZWxlY3Rvcignc2VsZWN0JykudmFsdWU7IHJvdy5jbGFzc05hbWUgPSAncm93JyArICh2PT09J3NraXAnPycnOicgYS0nK3YpICsgKGhpZD8nIGhpZGUnOicnKTsgfQpmdW5jdGlvbiByZWZyZXNoRGVzdHMoKXsgZm9yIChjb25zdCByIG9mIHJvd3MpIHsgY29uc3QgaW5wID0gci5xdWVyeVNlbGVjdG9yKCcuZHN0IGlucHV0Jyk7IGlmIChpbnAuZGF0YXNldC5hdXRvPT09JzEnKSBpbnAudmFsdWUgPSBkZWZEZXN0KGJ5SWRbci5kYXRhc2V0LmlkXSk7IH0gfQpmdW5jdGlvbiBhcHBseUZpbHRlcigpewogIGNvbnN0IHEgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZmlsdGVyJykudmFsdWUudHJpbSgpLnRvTG93ZXJDYXNlKCksIG9ubHkgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnb25seUNob3NlbicpLmNoZWNrZWQ7CiAgZm9yIChjb25zdCByIG9mIHJvd3MpIHsgY29uc3QgaGlkZSA9IChxICYmICFyLl90ZXh0LmluY2x1ZGVzKHEpKSB8fCAob25seSAmJiByLnF1ZXJ5U2VsZWN0b3IoJ3NlbGVjdCcpLnZhbHVlPT09J3NraXAnKSB8fCAoc2hvd24gJiYgIXNpbXBsZU9rKGJ5SWRbci5kYXRhc2V0LmlkXSkpOyByLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUnLCBoaWRlKTsgfQogIGZvciAoY29uc3QgcyBvZiBzZWNzKSBzLnN0eWxlLmRpc3BsYXkgPSAoIXNob3duIHx8IHNob3duLmluY2x1ZGVzKHMuX2NhdCkpICYmIHMuX2xpc3QucXVlcnlTZWxlY3RvcignLnJvdzpub3QoLmhpZGUpJykgPyAnJyA6ICdub25lJzsKfQpmdW5jdGlvbiBjaG9pY2VzKCl7CiAgcmV0dXJuIHJvd3MubWFwKHI9Pih7IGl0OmJ5SWRbci5kYXRhc2V0LmlkXSwgY2hvaWNlOnIucXVlcnlTZWxlY3Rvcignc2VsZWN0JykudmFsdWUsIGRlc3Q6ci5xdWVyeVNlbGVjdG9yKCcuZHN0IGlucHV0JykudmFsdWUudHJpbSgpIH0pKS5maWx0ZXIoYz0+Yy5jaG9pY2UhPT0nc2tpcCcpOwp9CmZ1bmN0aW9uIHVwZGF0ZSgpewogIGxldCBzeT0wOyBjb25zdCBjaCA9IGNob2ljZXMoKTsKICBjb25zdCBkID0gZHNpemUoY2guZmlsdGVyKGM9PlNQQUNFX0ZSRUUuaGFzKGMuY2hvaWNlKSkubWFwKGM9PmMuaXQpKSwgbXYgPSBkc2l6ZShjaC5maWx0ZXIoYz0+Yy5jaG9pY2U9PT0nbW92ZScpLm1hcChjPT5jLml0KSk7CiAgZm9yIChjb25zdCBjIG9mIGNoKSBpZiAoWydzdmMnLCdzdGFydHVwJywndGFzaycsJ3N5cycsJ2FwcHgnLCdwcm9ncmFtJ10uaW5jbHVkZXMoYy5pdC5raW5kKSkgc3krKzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZkRlbCcpLnRleHRDb250ZW50ID0gZm10KGQpfHwnMCc7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2ZNb3YnKS50ZXh0Q29udGVudCA9IGZtdChtdil8fCcwJzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZlN5cycpLnRleHRDb250ZW50ID0gc3k7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2ZOJykudGV4dENvbnRlbnQgPSBjaC5sZW5ndGg7CiAgZm9yIChjb25zdCBzZWMgb2Ygc2VjcykgewogICAgbGV0IG49MCwgcz0wOyBzZWMuX2xpc3QucXVlcnlTZWxlY3RvckFsbCgnLnJvdycpLmZvckVhY2gocj0+eyBjb25zdCB2PXIucXVlcnlTZWxlY3Rvcignc2VsZWN0JykudmFsdWU7IGlmICh2IT09J3NraXAnKXsgbisrOyBzICs9IGJ5SWRbci5kYXRhc2V0LmlkXS5zaXplfHwwOyB9IH0pOwogICAgY29uc3QgdG90YWwgPSBzZWMuX2xpc3QucXVlcnlTZWxlY3RvckFsbCgnLnJvdycpLmxlbmd0aDsKICAgIHNlYy5fdG90LnRleHRDb250ZW50ID0gYCR7bn0vJHt0b3RhbH0gY2hvaXNpKHMpYCArIChzPyBgIMK3ICR7Zm10KHMpfWA6JycpOwogICAgc2VjLl9uYXYudGV4dENvbnRlbnQgPSBuID8gYCR7bn0vJHt0b3RhbH1gIDogdG90YWw7IHNlYy5fbmF2LmNsYXNzTmFtZSA9IG4gPyAnb24nIDogJyc7CiAgfQogIGlmIChkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnb25seUNob3NlbicpLmNoZWNrZWQpIGFwcGx5RmlsdGVyKCk7CiAgcGFpbnRIb21lKGNoLCBkKTsKfQoKLy8gLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIHZ1ZSBzaW1wbGUKY29uc3QgJCA9IGlkID0+IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKGlkKTsKY29uc3Qgcm93T2YgPSB7fTsKLy8gRW4gYWZmaWNoYWdlIHNpbXBsZSA6IHBhcyBkJ8OpbMOpbWVudCBzYW5zIGFjdGlvbiBwb3NzaWJsZSBuaSBkZSByw6lnbGFnZSBkw6lsaWNhdApjb25zdCBERUxJQ0FURSA9IG5ldyBTZXQoWydub3VwZGF0ZScsJ2Rpc21yZXNldCcsJ2V2ZW50bG9ncycsJ3ByZWZldGNoJywncmVzdG9yZXBvaW50cycsJ2NvbXBhY3RvcyddKTsKY29uc3Qgc2ltcGxlT2sgPSBpdCA9PiBpdC5hbGxvd2VkLmxlbmd0aD4wICYmICEoaXQua2luZD09PSdzeXMnICYmIERFTElDQVRFLmhhcyhpdC5uYW1lKSkgJiYgIShpdC5raW5kPT09J3N0YXJ0dXAnICYmICFpdC5hbGxvd2VkLmluY2x1ZGVzKCdkaXNhYmxlJykpOwpsZXQgc2hvd24gPSBudWxsLCBjaGFydERyaXZlID0gJyc7CmNvbnN0IGNob2ljZU9mID0gaXQgPT4gcm93T2ZbaXQuaWRdLnF1ZXJ5U2VsZWN0b3IoJ3NlbGVjdCcpLnZhbHVlOwpmdW5jdGlvbiBzZXRDaG9pY2UoaXQsIGEpeyBjb25zdCByID0gcm93T2ZbaXQuaWRdOyByLnF1ZXJ5U2VsZWN0b3IoJ3NlbGVjdCcpLnZhbHVlID0gYT09PSdza2lwJ3x8aXQuYWxsb3dlZC5pbmNsdWRlcyhhKSA/IGEgOiAnc2tpcCc7IHBhaW50KHIpOyB9CmZ1bmN0aW9uIHJlY0FjdChpdCl7IGlmIChpdC5kZWYgJiYgaXQuZGVmIT09J3NraXAnKSByZXR1cm4gaXQuZGVmOyByZXR1cm4gWydkZWxldGUnLCdkaXNhYmxlJywndW5pbnN0YWxsJywnYXBwbHknXS5maW5kKGE9Pml0LmFsbG93ZWQuaW5jbHVkZXMoYSkgJiYgKGEhPT0nZGVsZXRlJyB8fCAhaXQuYWxsb3dlZC5pbmNsdWRlcygnZGlzYWJsZScpKSkgfHwgJ3NraXAnOyB9Ci8vIFNvbW1lIHNhbnMgY29tcHRlciBkZXV4IGZvaXMgdW4gZmljaGllciBkb250IGxlIGRvc3NpZXIgZXN0IGF1c3NpIGRhbnMgbGEgbGlzdGUKZnVuY3Rpb24gZHNpemUoaXRzKXsKICBjb25zdCBzZWVuID0gbmV3IFNldCgpOyBsZXQgbiA9IDA7CiAgZm9yIChjb25zdCBpdCBvZiBbLi4uaXRzXS5zb3J0KChhLGIpPT4oKGEucGF0aHN8fFtdKVswXXx8JycpLmxlbmd0aC0oKGIucGF0aHN8fFtdKVswXXx8JycpLmxlbmd0aCkpIHsKICAgIGxldCBwID0gKChpdC5wYXRoc3x8W10pWzBdfHwnJykudG9VcHBlckNhc2UoKTsKICAgIGlmICghcCB8fCBpdC5raW5kPT09J3N0YXJ0dXAnKSB7IG4gKz0gaXQuc2l6ZXx8MDsgY29udGludWU7IH0KICAgIGxldCBxID0gcCwgZHVwID0gc2Vlbi5oYXMocCk7IHdoaWxlICghZHVwICYmIHEubGFzdEluZGV4T2YoJ1xcJyk+MikgeyBxID0gcS5zbGljZSgwLCBxLmxhc3RJbmRleE9mKCdcXCcpKTsgZHVwID0gc2Vlbi5oYXMocSk7IH0KICAgIGlmICghZHVwKSB7IHNlZW4uYWRkKHApOyBuICs9IGl0LnNpemV8fDA7IH0KICB9CiAgcmV0dXJuIG47Cn0KZnVuY3Rpb24gZHJpdmVPZihpdCl7IGNvbnN0IHAgPSAoaXQucGF0aHN8fFtdKVswXXx8Jyc7IHJldHVybiBpdC5raW5kPT09J3Byb2dyYW0nID8gREFUQS5tZXRhLnN5c0RyaXZlLnRvVXBwZXJDYXNlKCkgOiBwLnNsaWNlKDAsMikudG9VcHBlckNhc2UoKTsgfQpmdW5jdGlvbiBzdGFydEhpbnQoaXQpewogIGlmIChpdC5raW5kIT09J3N0YXJ0dXAnKSByZXR1cm4gJyc7CiAgY29uc3QgdCA9IChpdC5sYWJlbCsnICcrKGl0LmluZm98fCcnKSkudG9Mb3dlckNhc2UoKTsKICBjb25zdCBoID0gL2RlZmVuZGVyfGF2YXN0fGF2Z3xub3J0b258bWNhZmVlfGJpdGRlZmVuZGVyfGthc3BlcnNreXxtYWx3YXJlYnl0ZXN8ZXNldHxhbnRpdmlydXMvLnRlc3QodCkgPyAnw4AgZ2FyZGVyIDogcHJvdMOoZ2UgdG9uIFBDLicKICAgIDogL3JlYWx0ZWt8cnRoZHxydGthdWR8bmFoaW1pY3xzeW5hcHRpY3N8ZWxhbnx0b3VjaHBhZHx3YXZlc3xhdWRpby8udGVzdCh0KSA/ICfDgCBnYXJkZXIgOiBwcm9iYWJsZW1lbnQgdW4gcGlsb3RlIChzb24sIHBhdsOpIHRhY3RpbGUpLicKICAgIDogL29uZWRyaXZlfGRyb3Bib3h8Z29vZ2xlZHJpdmV8Z29vZ2xlIGRyaXZlfGRyaXZlZnN8aWNsb3VkfG5leHRjbG91ZHxtZWdhc3luYy8udGVzdCh0KSA/ICdTeW5jaHJvbmlzZSB0ZXMgZmljaGllcnMgOiDDoCBnYXJkZXIgc2kgdHUgdFwnZW4gc2Vycy4nCiAgICA6IC9zdGVhbXxlcGljfGRpc2NvcmR8c3BvdGlmeXx0ZWFtc3xza3lwZXx6b29tfHNsYWNrfGFkb2JlfG9wZXJhfGJyYXZlfG1zZWRnZXxjaHJvbWV8aXR1bmVzfGJhdHRsZVwubmV0fGVhIGRlc2t0b3B8ZWFkZXNrdG9wfHViaXNvZnR8Z29nfHVwZGF0ZS8udGVzdCh0KSA/ICdSYXJlbWVudCB1dGlsZSBhdSBkw6ltYXJyYWdlIDogdHUgcGV1eCBsXCdvdXZyaXIgdG9pLW3Dqm1lIHF1YW5kIHR1IGVuIGFzIGJlc29pbi4nIDogJyc7CiAgcmV0dXJuIGggPyBgPHNwYW4gY2xhc3M9InRpcCI+JHtlc2MoaCl9PC9zcGFuPmAgOiAnJzsKfQpjb25zdCBpbkNhdCA9ICguLi5jKSA9PiBEQVRBLml0ZW1zLmZpbHRlcihpPT5jLmluY2x1ZGVzKGkuY2F0KSk7CmNvbnN0IHN5c09wdCA9ICguLi5uKSA9PiBEQVRBLml0ZW1zLmZpbHRlcihpPT5pLmNhdD09PSdzeXMnICYmIG4uaW5jbHVkZXMoaS5uYW1lKSk7CmNvbnN0IENBUkRTID0gWwogIHsgaWQ6J3NhZmUnLCB0aXRsZTonTmV0dG95YWdlIHNhbnMgcmlzcXVlJywgZGVzYzonRmljaGllcnMgdGVtcG9yYWlyZXMsIGNhY2hlcyBkZXMgbmF2aWdhdGV1cnMgZXQgZGVzIGxvZ2ljaWVscywgY29yYmVpbGxlcy4gVGVzIG1vdHMgZGUgcGFzc2UsIGZhdm9yaXMgZXQgZG9jdW1lbnRzIG5lIHNvbnQgcGFzIHRvdWNow6lzLicsIGNhdHM6WydjbGVhbicsJ2NhY2hlJ10sIGF1dG86KCk9PlsuLi5pbkNhdCgnY2xlYW4nLCdjYWNoZScpLmZpbHRlcihpPT5pLnJlYyksIC4uLnN5c09wdCgnZG5zJyldIH0sCiAgeyBpZDonZGVlcCcsIHRpdGxlOidOZXR0b3lhZ2UgZW4gcHJvZm9uZGV1cicsIGRlc2M6J0xhbmNlIGxlcyBvdXRpbHMgZGUgV2luZG93cyBwb3VyIHJldGlyZXIgbGVzIHJlc3RlcyBkZSBtaXNlcyDDoCBqb3VyLiBQZXV0IHByZW5kcmUgMzAgbWludXRlcyBvdSBwbHVzIDsgbGFpc3NlIGxlIFBDIGFsbHVtw6kuJywgY2F0czpbJ3N5cyddLCBleHBlcnQ6dHJ1ZSwgYXV0bzooKT0+c3lzT3B0KCdjbGVhbm1ncicsJ2Rpc20nKSB9LAogIHsgaWQ6J3N2YycsIHRpdGxlOidTZXJ2aWNlcyBub24gbsOpY2Vzc2FpcmVzJywgZGVzYzonQXJyw6p0ZSBjZSBxdWUgcHJlc3F1ZSBwZXJzb25uZSBuXCd1dGlsaXNlIGV0IGxhIGNvbGxlY3RlIGRlIGRvbm7DqWVzIGRlIE1pY3Jvc29mdC4gUsOpcG9uZHMgw6AgcXVlbHF1ZXMgcXVlc3Rpb25zIHBvdXIgYWxsZXIgcGx1cyBsb2luLiBSw6l2ZXJzaWJsZS4nLCBjYXRzOltdLCBhc2s6dHJ1ZSwgYXV0bzooKT0+Wy4uLmluQ2F0KCdzdmMtcmVjJywndGFzay10ZWwnKS5maWx0ZXIoaT0+aS5yZWMpXSB9LAogIHsgaWQ6J3N0YXJ0JywgdGl0bGU6J0TDqW1hcnJhZ2UgcGx1cyByYXBpZGUnLCBkZXNjOidDZXMgcHJvZ3JhbW1lcyBzXCdvdXZyZW50IMOgIGNoYXF1ZSBhbGx1bWFnZSBkdSBQQy4gRMOpc2FjdGl2ZSBjZXV4IGRvbnQgdHUgblwnYXMgcGFzIGJlc29pbiB0b3V0IGRlIHN1aXRlIDsgaWxzIHJlc3RlbnQgaW5zdGFsbMOpcy4nLCBjYXRzOlsnc3RhcnR1cCddLCBjb3VudDoncHJvZ3JhbW1lKHMpIGF1IGTDqW1hcnJhZ2UnIH0sCiAgeyBpZDonZmlsZXMnLCB0aXRsZTonR3JvcyBmaWNoaWVycyBldCBkb3VibG9ucycsIGRlc2M6J1TDqWzDqWNoYXJnZW1lbnRzIG91Ymxpw6lzLCB2aWV1eCBpbnN0YWxsYXRldXJzLCBjb3BpZXMgZW4gZG91YmxlLiDDgCB0b2kgZGUgY2hvaXNpciA6IHVuIGZpY2hpZXIgc3VwcHJpbcOpIG5lIHJldmllbnQgcGFzLicsIGNhdHM6WydpbnN0YWxsZXJzJywnZHVwcycsJ2NvbnRlbnQnLCdiaWdmaWxlJ10sIGNvdW50OidmaWNoaWVyKHMpIMOgIHJlZ2FyZGVyJyB9LAogIHsgaWQ6J2FwcHMnLCB0aXRsZTonUHJvZ3JhbW1lcyBldCBhcHBsaWNhdGlvbnMnLCBkZXNjOidEw6lzaW5zdGFsbGUgY2UgcXVlIHR1IG5cJ3V0aWxpc2VzIHBsdXMuJywgY2F0czpbJ2FwcHgnLCdwcm9ncmFtJ10sIGNvdW50Oidwcm9ncmFtbWUocykgaW5zdGFsbMOpKHMpJyB9Cl07CmNvbnN0IFFVRVNUSU9OUyA9IFsKICB7IHE6J0FzLXR1IHVuZSBpbXByaW1hbnRlLCBvdSBjcsOpZXMtdHUgZGVzIFBERiBhdmVjIMKrIEltcHJpbWVyIMK7ID8nLCBzdmM6WydTcG9vbGVyJ10sIGhpbnQ6aD0+aC5wcmludGVycyYmaC5wcmludGVycy5sZW5ndGggPyAnSW1wcmltYW50ZSB0cm91dsOpZSA6ICcraC5wcmludGVycy5zbGljZSgwLDMpLmpvaW4oJywgJykgOiAnQXVjdW5lIGltcHJpbWFudGUgdHJvdXbDqWUuJyB9LAogIHsgcTonVXRpbGlzZXMtdHUgZGVzIGFwcGFyZWlscyBCbHVldG9vdGggPycsIHN2YzpbJ2J0aHNlcnYnXSwgaGludDpoPT4oaC5ibHVldG9vdGggPyAnQ2UgUEMgYSBsZSBCbHVldG9vdGguICcgOiAnQXVjdW4gQmx1ZXRvb3RoIHRyb3V2w6kuICcpKydTaSB0YSBzb3VyaXMgb3UgdG9uIGNsYXZpZXIgZXN0IGVuIEJsdWV0b290aCwgcsOpcG9uZHMgT3VpIDogc2lub24gaWxzIG5lIG1hcmNoZXJvbnQgcGx1cy4nIH0sCiAgeyBxOidPdXZyZXMtdHUgV2luZG93cyBhdmVjIHRvbiBlbXByZWludGUgb3UgdG9uIHZpc2FnZSA/Jywgc3ZjOlsnV2Jpb1NydmMnXSwgaGludDpoPT5oLmJpb21ldHJpYyA/ICdVbiBsZWN0ZXVyIGEgw6l0w6kgdHJvdXbDqSBzdXIgY2UgUEMuJyA6ICdBdWN1biBsZWN0ZXVyIHRyb3V2w6kuJyB9LAogIHsgcTonSm91ZXMtdHUgYXZlYyBsZSBjb21wdGUgWGJveCwgbGUgR2FtZSBQYXNzIG91IHVuZSBtYW5ldHRlIFhib3ggPycsIHN2YzpbJ1hibEF1dGhNYW5hZ2VyJywnWGJsR2FtZVNhdmUnLCdYYm94TmV0QXBpU3ZjJywnWGJveEdpcFN2YyddIH0sCiAgeyBxOidUZSBjb25uZWN0ZXMtdHUgw6AgY2UgUEMgw6AgZGlzdGFuY2UgPycsIHN2YzpbJ1Rlcm1TZXJ2aWNlJ10sIGhpbnQ6KCk9PidCdXJlYXUgw6AgZGlzdGFuY2UgZGUgV2luZG93cy4gVGVhbVZpZXdlciBldCBBbnlEZXNrIG5lIHNvbnQgcGFzIHRvdWNow6lzLicgfSwKICB7IHE6J1V0aWxpc2VzLXR1IGxhIHBvc2l0aW9uIGR1IFBDIChtw6l0w6lvLCDCqyBMb2NhbGlzZXIgbW9uIGFwcGFyZWlsIMK7KSA/Jywgc3ZjOlsnbGZzdmMnXSB9LAogIHsgcTonUGFydGFnZXMtdHUgbGEgY29ubmV4aW9uIEludGVybmV0IGRlIGNlIFBDIGVuIFdpLUZpID8nLCBzdmM6WydpY3NzdmMnXSB9LAogIHsgcTonVXRpbGlzZXMtdHUgbGUgY29udHLDtGxlIHBhcmVudGFsIGRlIE1pY3Jvc29mdCA/Jywgc3ZjOlsnV3BjTW9uU3ZjJ10gfQpdOwpjb25zdCBDSEFSVCA9IFtbJ2NsZWFuJywnb2snXSxbJ2NhY2hlJywnb2snXSxbJ2luc3RhbGxlcnMnLCdzZWUnXSxbJ2R1cHMnLCdzZWUnXSxbJ2NvbnRlbnQnLCdzZWUnXSxbJ2JpZ2ZpbGUnLCdzZWUnXSxbJ2ZvbGRlcicsJ2FkdiddLFsnYXBwJywnYWR2J10sWydkcml2ZXMnLCdhZHYnXV07CmNvbnN0IFBJTEwgPSB7IG9rOifinJMgU2FucyByaXNxdWUnLCBzZWU6Jz8gw4AgdsOpcmlmaWVyJywgYWR2OichIEF2YW5jw6knIH07CmNvbnN0IHNlY1RpdGxlID0gYyA9PiBHUk9VUFMuZmxhdE1hcChnPT5nLnNlY3MpLmZpbmQocz0+cy5jYXQ9PT1jKS50aXRsZTsKCmZ1bmN0aW9uIHNldFZpZXcodiwgY2FyZCl7CiAgZG9jdW1lbnQuYm9keS5kYXRhc2V0LnZpZXcgPSB2OwogICQoJ2hvbWUnKS5jbGFzc0xpc3QudG9nZ2xlKCdoaWRlLXYnLCB2IT09J2hvbWUnKTsgJCgnd29yaycpLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUtdicsIHY9PT0naG9tZScpOwogIGZvciAoY29uc3QgaWQgb2YgWyduYXYnLCdkaXNrcyddKSAkKGlkKS5jbGFzc0xpc3QudG9nZ2xlKCdoaWRlLXYnLCB2IT09J2V4cGVydCcpOwogICQoJ2RldGFpbEhlYWQnKS5jbGFzc0xpc3QudG9nZ2xlKCdoaWRlLXYnLCB2IT09J2RldGFpbCcpOwogICQoJ3F1ZXN0aW9ucycpLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUtdicsICEoY2FyZCAmJiBjYXJkLmFzaykpOwogIHNob3duID0gdj09PSdkZXRhaWwnID8gY2FyZC5jYXRzIDogbnVsbDsKICBjb25zdCBjYW5Nb3ZlID0gIXNob3duIHx8IGluQ2F0KC4uLnNob3duKS5zb21lKGk9PmkuYWxsb3dlZC5pbmNsdWRlcygnbW92ZScpKTsKICAkKCdkZXN0TGluZScpLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUtdicsICFjYW5Nb3ZlKTsgJCgnZGVzdEhlbHAnKS5jbGFzc0xpc3QudG9nZ2xlKCdoaWRlLXYnLCAhY2FuTW92ZSk7CiAgJCgnY29udHJvbHMnKS5jbGFzc0xpc3QudG9nZ2xlKCdoaWRlLXYnLCAhIShzaG93biAmJiAhc2hvd24ubGVuZ3RoKSk7CiAgaWYgKGNhcmQpIHsgJCgnZFRpdGxlJykudGV4dENvbnRlbnQgPSBjYXJkLnRpdGxlOyAkKCdkRGVzYycpLnRleHRDb250ZW50ID0gY2FyZC5kZXNjOyB9CiAgJCgndlNpbXBsZScpLnNldEF0dHJpYnV0ZSgnYXJpYS1wcmVzc2VkJywgdiE9PSdleHBlcnQnKTsgJCgndkV4cGVydCcpLnNldEF0dHJpYnV0ZSgnYXJpYS1wcmVzc2VkJywgdj09PSdleHBlcnQnKTsKICAkKCdmaWx0ZXInKS52YWx1ZSA9ICcnOyAkKCdvbmx5Q2hvc2VuJykuY2hlY2tlZCA9IGZhbHNlOyBhcHBseUZpbHRlcigpOyBzY3JvbGxUbyh7IHRvcDowLCBiZWhhdmlvcjonaW5zdGFudCcgfSk7Cn0KZnVuY3Rpb24gYnVpbGRIb21lKCl7CiAgJCgndlNpbXBsZScpLm9uY2xpY2sgPSAkKCdiYWNrJykub25jbGljayA9ICgpID0+IHNldFZpZXcoJ2hvbWUnKTsgJCgndkV4cGVydCcpLm9uY2xpY2sgPSAoKSA9PiBzZXRWaWV3KCdleHBlcnQnKTsKICBmb3IgKGNvbnN0IGMgb2YgQ0FSRFMpIHsKICAgIGNvbnN0IGl0cyA9IGMuY2F0cy5sZW5ndGggPyBpbkNhdCguLi5jLmNhdHMpLmZpbHRlcihpPT5zaW1wbGVPayhpKSAmJiAhKGMuZXhwZXJ0ICYmIGkubmFtZT09PSdkbnMnKSkgOiBbXSwgYXV0byA9IGMuYXV0byA/IGMuYXV0bygpIDogW107CiAgICBpZiAoIWl0cy5sZW5ndGggJiYgIWF1dG8ubGVuZ3RoICYmICFjLmFzaykgY29udGludWU7CiAgICBjb25zdCBlbCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOyBlbC5jbGFzc05hbWUgPSAnY2FyZCc7IGMuX2VsID0gZWw7IGMuX2F1dG8gPSBhdXRvOyBjLl9pdHMgPSBbLi4ubmV3IFNldChbLi4uaXRzLCAuLi5hdXRvXSldOwogICAgZWwuaW5uZXJIVE1MID0gYDxkaXYgY2xhc3M9ImgiPjxoMz4ke2VzYyhjLnRpdGxlKX08L2gzPiR7YXV0by5sZW5ndGg/YDxsYWJlbCBjbGFzcz0ic3ciPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgcm9sZT0ic3dpdGNoIiBhcmlhLWxhYmVsPSIke2VzYyhjLnRpdGxlKX0iPjwvbGFiZWw+YDonJ308L2Rpdj48cD4ke2VzYyhjLmRlc2MpfTwvcD48ZGl2IGNsYXNzPSJzdCI+PC9kaXY+PGJ1dHRvbiBjbGFzcz0ibW9yZSI+JHtjLmFzaz8nUsOpcG9uZHJlIGF1eCBxdWVzdGlvbnMnOmF1dG8ubGVuZ3RoPydWb2lyIGxlIGTDqXRhaWwnOidWb2lyIGV0IGNob2lzaXInfTwvYnV0dG9uPmA7CiAgICBpZiAoYXV0by5sZW5ndGgpIGVsLnF1ZXJ5U2VsZWN0b3IoJ2lucHV0Jykub25jaGFuZ2UgPSBlID0+IHsgYXV0by5mb3JFYWNoKGk9PnNldENob2ljZShpLCBlLnRhcmdldC5jaGVja2VkID8gcmVjQWN0KGkpIDogJ3NraXAnKSk7IHVwZGF0ZSgpOyB9OwogICAgZWwucXVlcnlTZWxlY3RvcignLm1vcmUnKS5vbmNsaWNrID0gKCkgPT4gc2V0VmlldygnZGV0YWlsJywgYyk7CiAgICAkKCdjYXJkcycpLmFwcGVuZENoaWxkKGVsKTsKICB9CiAgY29uc3Qgc3ZjID0gQ0FSRFMuZmluZChjPT5jLmFzayksIGggPSBEQVRBLm1ldGEuaGludHMgfHwge30sIGJveCA9ICQoJ3F1ZXN0aW9ucycpOwogIGNvbnN0IG5hbWVzID0gKHN2Yy5fYXV0b3x8W10pLm1hcChpPT5pLmxhYmVsKTsKICBib3guaW5uZXJIVE1MID0gJzxoMj5RdVwndXRpbGlzZXMtdHUgc3VyIGNlIFBDID88L2gyPjxwPkRhbnMgbGUgZG91dGUsIHLDqXBvbmRzIMKrIE91aSDCuyA6IHJpZW4gbmUgY2hhbmdlLiDCqyBOb24gwrsgZMOpc2FjdGl2ZSBsZSBzZXJ2aWNlIDsgbGUgc2NyaXB0IGRlIHJlc3RhdXJhdGlvbiBwZXJtZXQgZGUgcmV2ZW5pciBlbiBhcnJpw6hyZS48L3A+JzsKICBzdmMuX2l0cyA9IFsuLi5zdmMuX2l0c107CiAgZm9yIChjb25zdCBxIG9mIFFVRVNUSU9OUykgewogICAgY29uc3QgaXRzID0gREFUQS5pdGVtcy5maWx0ZXIoaT0+aS5raW5kPT09J3N2YycgJiYgcS5zdmMuaW5jbHVkZXMoaS5uYW1lKSk7IGlmICghaXRzLmxlbmd0aCkgY29udGludWU7CiAgICBzdmMuX2l0cy5wdXNoKC4uLml0cyk7CiAgICBjb25zdCBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7IGQuY2xhc3NOYW1lID0gJ3EnOyBjb25zdCB0ID0gcS5oaW50ID8gcS5oaW50KGgpIDogJyc7CiAgICBkLmlubmVySFRNTCA9IGA8ZGl2PiR7ZXNjKHEucSl9JHt0JiZEQVRBLm1ldGEuaGludHM/YDxzbWFsbD4ke2VzYyh0KX08L3NtYWxsPmA6Jyd9PC9kaXY+PGRpdiBjbGFzcz0ieW4iPjxidXR0b24+T3VpPC9idXR0b24+PGJ1dHRvbj5Ob248L2J1dHRvbj48L2Rpdj5gOwogICAgY29uc3QgW3ksbl0gPSBkLnF1ZXJ5U2VsZWN0b3JBbGwoJ2J1dHRvbicpOwogICAgeS5vbmNsaWNrID0gKCkgPT4geyBpdHMuZm9yRWFjaChpPT5zZXRDaG9pY2UoaSwnc2tpcCcpKTsgdXBkYXRlKCk7IH07IG4ub25jbGljayA9ICgpID0+IHsgaXRzLmZvckVhY2goaT0+c2V0Q2hvaWNlKGksJ2Rpc2FibGUnKSk7IHVwZGF0ZSgpOyB9OwogICAgcS5fcGFpbnQgPSAoKSA9PiB7IGNvbnN0IG9mZiA9IGl0cy5ldmVyeShpPT5jaG9pY2VPZihpKSE9PSdza2lwJyk7IHkuc2V0QXR0cmlidXRlKCdhcmlhLXByZXNzZWQnLCAhb2ZmKTsgbi5zZXRBdHRyaWJ1dGUoJ2FyaWEtcHJlc3NlZCcsIG9mZik7IH07CiAgICBib3guYXBwZW5kQ2hpbGQoZCk7CiAgfQogIGNvbnN0IHRlbCA9IHN5c09wdCgndGVsZW1ldHJ5JylbMF07CiAgaWYgKHRlbCkgewogICAgc3ZjLl9pdHMucHVzaCh0ZWwpOwogICAgY29uc3QgZCA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOyBkLmNsYXNzTmFtZSA9ICdxJzsKICAgIGQuaW5uZXJIVE1MID0gJzxkaXY+QWNjZXB0ZXMtdHUgZFwnZW52b3llciBkZXMgZG9ubsOpZXMgZFwndXRpbGlzYXRpb24gw6AgTWljcm9zb2Z0ID88c21hbGw+wqsgTm9uIMK7IHLDqGdsZSBXaW5kb3dzIHBvdXIgZW4gZW52b3llciBsZSBtb2lucyBwb3NzaWJsZS48L3NtYWxsPjwvZGl2PjxkaXYgY2xhc3M9InluIj48YnV0dG9uPk91aTwvYnV0dG9uPjxidXR0b24+Tm9uPC9idXR0b24+PC9kaXY+JzsKICAgIGNvbnN0IFt5LG5dID0gZC5xdWVyeVNlbGVjdG9yQWxsKCdidXR0b24nKTsgeS5vbmNsaWNrID0gKCkgPT4geyBzZXRDaG9pY2UodGVsLCdza2lwJyk7IHVwZGF0ZSgpOyB9OyBuLm9uY2xpY2sgPSAoKSA9PiB7IHNldENob2ljZSh0ZWwsJ2FwcGx5Jyk7IHVwZGF0ZSgpOyB9OwogICAgUVVFU1RJT05TLnB1c2goeyBfcGFpbnQ6KCk9PnsgY29uc3Qgb2ZmID0gY2hvaWNlT2YodGVsKSE9PSdza2lwJzsgeS5zZXRBdHRyaWJ1dGUoJ2FyaWEtcHJlc3NlZCcsICFvZmYpOyBuLnNldEF0dHJpYnV0ZSgnYXJpYS1wcmVzc2VkJywgb2ZmKTsgfSB9KTsKICAgIGJveC5hcHBlbmRDaGlsZChkKTsKICB9CiAgaWYgKG5hbWVzLmxlbmd0aCkgYm94Lmluc2VydEFkamFjZW50SFRNTCgnYmVmb3JlZW5kJywgYDxkZXRhaWxzIHN0eWxlPSJtYXJnaW4tdG9wOjEycHgiPjxzdW1tYXJ5PkNlIHF1ZSBsJ2ludGVycnVwdGV1ciDCqyBTZXJ2aWNlcyBub24gbsOpY2Vzc2FpcmVzIMK7IGTDqXNhY3RpdmUgKCR7bmFtZXMubGVuZ3RofSk8L3N1bW1hcnk+PHVsPiR7bmFtZXMubWFwKG49PmA8bGk+JHtlc2Mobil9PC9saT5gKS5qb2luKCcnKX08L3VsPjwvZGV0YWlscz5gKTsKICBib3guaW5zZXJ0QWRqYWNlbnRIVE1MKCdiZWZvcmVlbmQnLCAnPHAgc3R5bGU9Im1hcmdpbjoxMnB4IDAgMCI+TGEgbGlzdGUgY29tcGzDqHRlIGRlcyBzZXJ2aWNlcyBlc3QgZGFucyBsXCdhZmZpY2hhZ2UgwqsgQXZhbmPDqSDCuy4gTGVzIHNlcnZpY2VzIHZpdGF1eCBuXCd5IHNvbnQgamFtYWlzIHByb3Bvc8Opcy48L3A+Jyk7CiAgY2hhcnREcml2ZSA9IERBVEEubWV0YS5zeXNEcml2ZS50b1VwcGVyQ2FzZSgpOwogIGZvciAoY29uc3QgZCBvZiBEQVRBLm1ldGEuZGlza3MpIHsKICAgIGlmICghQ0hBUlQuc29tZSgoW2NdKT0+aW5DYXQoYykuc29tZShpPT5kcml2ZU9mKGkpPT09ZC5uYW1lLnRvVXBwZXJDYXNlKCkpKSkgY29udGludWU7CiAgICBjb25zdCBiID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnYnV0dG9uJyk7IGIudGV4dENvbnRlbnQgPSBkLm5hbWUrJyAnKyhkLmxhYmVsfHwnJykrKGQubmFtZS50b1VwcGVyQ2FzZSgpPT09Y2hhcnREcml2ZT8nIChXaW5kb3dzKSc6JycpOyBiLmRhdGFzZXQuZCA9IGQubmFtZS50b1VwcGVyQ2FzZSgpOwogICAgYi5vbmNsaWNrID0gKCkgPT4geyBjaGFydERyaXZlID0gYi5kYXRhc2V0LmQ7IHBhaW50Q2F0cygpOyB9OyAkKCdjaGlwcycpLmFwcGVuZENoaWxkKGIpOwogIH0KICBwYWludENhdHMoKTsKICBjb25zdCB0aXAgPSAkKCd0aXAnKTsKICBjb25zdCBzaG93ID0gKGUseCx5KSA9PiB7IGNvbnN0IHQgPSBlLnRhcmdldC5jbG9zZXN0ICYmIGUudGFyZ2V0LmNsb3Nlc3QoJ1tkYXRhLXRpcF0nKTsgaWYgKCF0KSB7IHRpcC5zdHlsZS5kaXNwbGF5PSdub25lJzsgcmV0dXJuOyB9IHRpcC50ZXh0Q29udGVudCA9IHQuZGF0YXNldC50aXA7IHRpcC5zdHlsZS5kaXNwbGF5PSdibG9jayc7CiAgICB0aXAuc3R5bGUubGVmdCA9IE1hdGgubWF4KDgsIE1hdGgubWluKHgrMTIsIGlubmVyV2lkdGgtdGlwLm9mZnNldFdpZHRoLTgpKSsncHgnOyB0aXAuc3R5bGUudG9wID0gKHkrdGlwLm9mZnNldEhlaWdodCsyND5pbm5lckhlaWdodCA/IHktdGlwLm9mZnNldEhlaWdodC0xMCA6IHkrMTYpKydweCc7IH07CiAgZG9jdW1lbnQuYWRkRXZlbnRMaXN0ZW5lcignbW91c2Vtb3ZlJywgZT0+c2hvdyhlLGUuY2xpZW50WCxlLmNsaWVudFkpKTsKICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdmb2N1c2luJywgZT0+eyBjb25zdCBiID0gZS50YXJnZXQuZ2V0Qm91bmRpbmdDbGllbnRSZWN0KCk7IHNob3coZSxiLmxlZnQsYi5ib3R0b20pOyB9KTsKfQpmdW5jdGlvbiBwYWludENhdHMoKXsKICBkb2N1bWVudC5xdWVyeVNlbGVjdG9yQWxsKCcjY2hpcHMgYnV0dG9uJykuZm9yRWFjaChiPT5iLnNldEF0dHJpYnV0ZSgnYXJpYS1wcmVzc2VkJywgYi5kYXRhc2V0LmQ9PT1jaGFydERyaXZlKSk7CiAgY29uc3QgZGF0YSA9IENIQVJULm1hcCgoW2Mscl0pPT57IGNvbnN0IGl0cyA9IGluQ2F0KGMpLmZpbHRlcihpPT5kcml2ZU9mKGkpPT09Y2hhcnREcml2ZSAmJiBpLmFsbG93ZWQubGVuZ3RoKTsgcmV0dXJuIHsgYywgcjpjPT09J2NsZWFuJyAmJiBpdHMuc29tZShpPT4haS5yZWMpID8gJ3NlZScgOiByLCBuOml0cy5sZW5ndGgsIHM6ZHNpemUoaXRzKSB9OyB9KS5maWx0ZXIoeD0+eC5zPjApLnNvcnQoKGEsYik9PmIucy1hLnMpOwogIGNvbnN0IG1heCA9IE1hdGgubWF4KDEsIC4uLmRhdGEubWFwKHg9PngucykpOyAkKCdjYXRDaGFydCcpLmlubmVySFRNTCA9IGRhdGEubGVuZ3RoID8gJycgOiAnPHAgY2xhc3M9InN1YiI+UmllbiBkZSB2b2x1bWluZXV4IHN1ciBjZSBkaXNxdWUuPC9wPic7CiAgZm9yIChjb25zdCB4IG9mIGRhdGEpIHsKICAgIGNvbnN0IGIgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdidXR0b24nKTsgYi5jbGFzc05hbWUgPSAnaGInOyBiLmRhdGFzZXQudGlwID0gYCR7c2VjVGl0bGUoeC5jKX0gOiAke2ZtdCh4LnMpfSwgJHt4Lm59IMOpbMOpbWVudChzKWA7CiAgICBiLmlubmVySFRNTCA9IGA8c3Bhbj4ke2VzYyhzZWNUaXRsZSh4LmMpKX08L3NwYW4+PHNwYW4gY2xhc3M9InRyIj48aSBzdHlsZT0id2lkdGg6JHsoeC5zL21heCo3OCkudG9GaXhlZCgxKX0lIj48L2k+PGI+JHtmbXQoeC5zKX08L2I+PC9zcGFuPjxzcGFuIGNsYXNzPSJwaWxsICR7eC5yfSI+JHtQSUxMW3gucl19PC9zcGFuPmA7CiAgICBiLm9uY2xpY2sgPSAoKSA9PiBzZXRWaWV3KCdkZXRhaWwnLCB7IHRpdGxlOnNlY1RpdGxlKHguYyksIGRlc2M6eC5yPT09J2FkdicgPyAnQ2VzIGRvc3NpZXJzIHNlcnZlbnQgcGV1dC3DqnRyZSDDoCB0ZXMgcHJvZ3JhbW1lcy4gTmUgY2hhbmdlIHF1ZSBjZSBxdWUgdHUgcmVjb25uYWlzLicgOiB4LnI9PT0nc2VlJyA/ICdSZWdhcmRlIGJpZW4gYXZhbnQgZGUgc3VwcHJpbWVyIDogdW4gZmljaGllciBzdXBwcmltw6kgbmUgcmV2aWVudCBwYXMuJyA6ICdUb3V0IHNlIHJlY3LDqWUgdG91dCBzZXVsIGF1IGJlc29pbi4nLCBjYXRzOlt4LmNdIH0pOwogICAgJCgnY2F0Q2hhcnQnKS5hcHBlbmRDaGlsZChiKTsKICB9Cn0KZnVuY3Rpb24gcGFpbnRIb21lKGNoLCBmcmVlZCl7CiAgY29uc3QgbiA9ICQoJ2hlcm9OJyksIHN5c0QgPSBEQVRBLm1ldGEuZGlza3MuZmluZChkPT5kLm5hbWUudG9VcHBlckNhc2UoKT09PURBVEEubWV0YS5zeXNEcml2ZS50b1VwcGVyQ2FzZSgpKTsKICBuLnRleHRDb250ZW50ID0gZm10KGZyZWVkKXx8JzAgR28nOwogIGNvbnN0IGxlZnQgPSBzeXNEID8gc3lzRC5mcmVlL3N5c0QudG90YWwgOiAxOwogICQoJ2hlcm9MJykudGV4dENvbnRlbnQgPSAnZW52aXJvbiDDoCBsaWLDqXJlciBhdmVjIHRlcyBjaG9peC4gJyArIChsZWZ0PC4xID8gYFRvbiBkaXNxdWUgV2luZG93cyBlc3QgcHJlc3F1ZSBwbGVpbiA6IGlsIHJlc3RlICR7Zm10KHN5c0QuZnJlZSl9LmAgOiBzeXNEID8gYElsIHJlc3RlICR7Zm10KHN5c0QuZnJlZSl9IHN1ciB0b24gZGlzcXVlIFdpbmRvd3MuYCA6ICcnKTsKICBjb25zdCBob3N0ID0gJCgnZGtDaGFydCcpOyBob3N0LmlubmVySFRNTCA9ICcnOwogIGZvciAoY29uc3QgZCBvZiBEQVRBLm1ldGEuZGlza3MpIHsKICAgIGlmIChkLnZpcnR1YWwgfHwgIWQudG90YWwpIGNvbnRpbnVlOwogICAgY29uc3QgRCA9IGQubmFtZS50b1VwcGVyQ2FzZSgpOwogICAgY29uc3Qgb3V0ID0gZHNpemUoY2guZmlsdGVyKGM9PmRyaXZlT2YoYy5pdCk9PT1EICYmIChTUEFDRV9GUkVFLmhhcyhjLmNob2ljZSkgfHwgKGMuY2hvaWNlPT09J21vdmUnICYmIGMuZGVzdC5zbGljZSgwLDIpLnRvVXBwZXJDYXNlKCkhPT1EKSkpLm1hcChjPT5jLml0KSk7CiAgICBjb25zdCBpbm4gPSBkc2l6ZShjaC5maWx0ZXIoYz0+Yy5jaG9pY2U9PT0nbW92ZScgJiYgYy5kZXN0LnNsaWNlKDAsMikudG9VcHBlckNhc2UoKT09PUQgJiYgZHJpdmVPZihjLml0KSE9PUQpLm1hcChjPT5jLml0KSk7CiAgICBjb25zdCB1c2VkID0gZC50b3RhbC1kLmZyZWUsIGcgPSBNYXRoLm1pbihvdXQsIHVzZWQpLCB1ID0gTWF0aC5taW4odXNlZC1nK2lubiwgZC50b3RhbCksIGYgPSBNYXRoLm1heCgwLCBkLnRvdGFsLXUtZyksIHBjID0gdj0+KHYvZC50b3RhbCoxMDApLnRvRml4ZWQoMik7CiAgICBjb25zdCBmdWxsID0gdXNlZC1nK2lubiA+IGQudG90YWw7CiAgICBjb25zdCB0ID0gYCR7ZC5uYW1lfSBvY2N1cMOpICR7Zm10KHUpfHwnMCd9LCBsaWLDqXLDqSAke2ZtdChnKXx8JzAnfSwgbGlicmUgJHtmbXQoZil8fCcwJ30sIHN1ciAke2ZtdChkLnRvdGFsKX1gOwogICAgaG9zdC5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsIGA8ZGl2IGNsYXNzPSJkayI+PGRpdiBjbGFzcz0iaCI+PHNwYW4+PGI+JHtlc2MoZC5uYW1lKX08L2I+ICR7ZXNjKGQubGFiZWx8fCcnKX0ke2Q9PT1zeXNEPycgKFdpbmRvd3MpJzonJ308L3NwYW4+PHNwYW4+JHtmdWxsPyfimqAgUGFzIGFzc2V6IGRlIHBsYWNlIHBvdXIgY2VzIGTDqXBsYWNlbWVudHMnOmA8Yj4ke2ZtdChmK2cpfHwnMCd9PC9iPiBsaWJyZXMgc3VyICR7Zm10KGQudG90YWwpfWB9PC9zcGFuPjwvZGl2PgogICAgICA8ZGl2IGNsYXNzPSJzZWciIHJvbGU9ImltZyIgdGFiaW5kZXg9IjAiIGFyaWEtbGFiZWw9IiR7ZXNjKHQpfSIgZGF0YS10aXA9IiR7ZXNjKHQpfSI+JHt1P2A8aSBjbGFzcz0idSIgc3R5bGU9IndpZHRoOiR7cGModSl9JSI+PC9pPmA6Jyd9JHtnP2A8aSBjbGFzcz0iZyIgc3R5bGU9IndpZHRoOm1heCgke3BjKGcpfSUsM3B4KSI+PC9pPmA6Jyd9JHtmP2A8aSBjbGFzcz0iZiIgc3R5bGU9IndpZHRoOiR7cGMoZil9JSI+PC9pPmA6Jyd9PC9kaXY+PC9kaXY+YCk7CiAgfQogIGZvciAoY29uc3QgYyBvZiBDQVJEUykgewogICAgaWYgKCFjLl9lbCkgY29udGludWU7CiAgICBjb25zdCBvbiA9IFsuLi5uZXcgU2V0KGMuX2l0cyldLmZpbHRlcihpPT5jaG9pY2VPZihpKSE9PSdza2lwJyksIHMgPSBkc2l6ZShvbi5maWx0ZXIoaT0+U1BBQ0VfRlJFRS5oYXMoY2hvaWNlT2YoaSkpKSk7CiAgICBjLl9lbC5jbGFzc0xpc3QudG9nZ2xlKCdvbicsICEhb24ubGVuZ3RoKTsKICAgIGMuX2VsLnF1ZXJ5U2VsZWN0b3IoJy5zdCcpLnRleHRDb250ZW50ID0gb24ubGVuZ3RoID8gYCR7b24ubGVuZ3RofSBjaG9peCR7cz9gIMK3IGVudmlyb24gJHtmbXQocyl9YDonJ31gIDogYy5jb3VudCA/IGAke2MuX2l0cy5sZW5ndGh9ICR7Yy5jb3VudH1gIDogJ1JpZW4gZGUgY2hvaXNpJzsKICAgIGNvbnN0IGkgPSBjLl9lbC5xdWVyeVNlbGVjdG9yKCdpbnB1dCcpOyBpZiAoaSkgaS5jaGVja2VkID0gYy5fYXV0by5ldmVyeSh4PT5jaG9pY2VPZih4KSE9PSdza2lwJyk7CiAgfQogIGZvciAoY29uc3QgcSBvZiBRVUVTVElPTlMpIGlmIChxLl9wYWludCkgcS5fcGFpbnQoKTsKfQoKLy8gLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIGxhbmNlbWVudApjb25zdCBQRVJTT05BTCA9IG5ldyBTZXQoWydrbm93bicsJ2NvbnRlbnQnLCdpbnN0YWxsZXJzJywnZHVwcycsJ2JpZ2ZpbGUnLCdmb2xkZXInLCdkcml2ZXMnLCdhcHAnXSk7CmZ1bmN0aW9uIGNoZWNrZWQoKXsKICBjb25zdCBjaCA9IGNob2ljZXMoKTsKICBpZiAoIWNoLmxlbmd0aCkgeyBhbGVydCgnQXVjdW4gw6lsw6ltZW50IG5cJ2EgZFwnYWN0aW9uIGNob2lzaWUuJyk7IHJldHVybiBudWxsOyB9CiAgbGV0IHdhcm5lZFNhbWUgPSBmYWxzZTsKICBmb3IgKGNvbnN0IGMgb2YgY2guZmlsdGVyKGM9PmMuY2hvaWNlPT09J21vdmUnKSkgewogICAgaWYgKCEvXltBLVphLXpdOlxcLy50ZXN0KGMuZGVzdCkgJiYgIS9eXFxcXFteXFxdK1xcW15cXF0rLy50ZXN0KGMuZGVzdCkpIHsgYWxlcnQoJ0NoZW1pbiBkZSBkZXN0aW5hdGlvbiBpbnZhbGlkZSBwb3VyIMKrICcgKyBjLml0LmxhYmVsICsgJyDCuyA6XG4nICsgKGMuZGVzdHx8Jyh2aWRlKScpICsgJ1xuXG5DaG9pc2lzIHVuZSBkZXN0aW5hdGlvbiBkYW5zIGxcJ2FmZmljaGFnZSDCqyBBdmFuY8OpIMK7LicpOyByZXR1cm4gbnVsbDsgfQogICAgY29uc3Qgc3JjID0gKGMuaXQucGF0aHNbMF18fCcnKS50b1VwcGVyQ2FzZSgpOwogICAgaWYgKCF3YXJuZWRTYW1lICYmIGMuZGVzdC5zdWJzdHJpbmcoMCwyKS50b1VwcGVyQ2FzZSgpID09PSBzcmMuc3Vic3RyaW5nKDAsMikpIHsKICAgICAgaWYgKCFjb25maXJtKCfCqyAnICsgYy5pdC5sYWJlbCArICcgwrsgc2VyYWl0IGTDqXBsYWPDqSBzdXIgbGUgbcOqbWUgZGlzcXVlLCBjZSBxdWkgbmUgbGliw6hyZSBwYXMgZGUgcGxhY2UuIENvbnRpbnVlciBxdWFuZCBtw6ptZSA/JykpIHJldHVybiBudWxsOwogICAgICB3YXJuZWRTYW1lID0gdHJ1ZTsKICAgIH0KICB9CiAgY29uc3Qgcmlza3kgPSBjaC5maWx0ZXIoYz0+Yy5pdC5jYXQ9PT0nc3ZjLW1zJyAmJiBjLmNob2ljZT09PSdkZWxldGUnKS5sZW5ndGg7CiAgaWYgKHJpc2t5ICYmICFjb25maXJtKHJpc2t5ICsgJyBzZXJ2aWNlKHMpIFdpbmRvd3Mgc2Vyb250IFNVUFBSSU3DiVMuIFVuZSBzYXV2ZWdhcmRlIC5yZWcgc2VyYSBmYWl0ZSwgbWFpcyBjZXJ0YWluZXMgZm9uY3Rpb25zIGRlIFdpbmRvd3MgcGV1dmVudCBjZXNzZXIgZGUgbWFyY2hlci4gQ29udGludWVyID8nKSkgcmV0dXJuIG51bGw7CiAgcmV0dXJuIGNoOwp9CmZ1bmN0aW9uIHNhdmUodGV4dCwgbmFtZSwgdHlwZSl7CiAgY29uc3QgYSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2EnKTsgYS5ocmVmID0gVVJMLmNyZWF0ZU9iamVjdFVSTChuZXcgQmxvYihbdGV4dF0sIHt0eXBlfSkpOyBhLmRvd25sb2FkID0gbmFtZTsKICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKGEpOyBhLmNsaWNrKCk7IGEucmVtb3ZlKCk7IHNldFRpbWVvdXQoKCk9PlVSTC5yZXZva2VPYmplY3RVUkwoYS5ocmVmKSwgNjAwMDApOwp9CmZ1bmN0aW9uIGRvbmUoc2NyaXB0KXsgJCgncmV2aWV3JykuY2xvc2UoKTsgJCgnYWZHbycpLnN0eWxlLmRpc3BsYXkgPSBzY3JpcHQgPyAnbm9uZScgOiAnJzsgJCgnYWZTY3JpcHQnKS5zdHlsZS5kaXNwbGF5ID0gc2NyaXB0ID8gJycgOiAnbm9uZSc7ICQoJ2FmdGVyJykuc2hvd01vZGFsKCk7IH0KbGV0IHBlbmRpbmcgPSBudWxsOwokKCdnZW4nKS5vbmNsaWNrID0gKCkgPT4gewogIGNvbnN0IGNoID0gcGVuZGluZyA9IGNoZWNrZWQoKTsgaWYgKCFjaCkgcmV0dXJuOwogIGNvbnN0IGxpc3QgPSBhID0+IHsgY29uc3QgbCA9IGEuc2xpY2UoMCw4KS5tYXAoYz0+YDxsaT4ke2VzYyhjLml0LmxhYmVsKX0ke2MuaXQuc2l6ZT9gICgke2ZtdChjLml0LnNpemUpfSlgOicnfSR7Yy5jaG9pY2U9PT0nbW92ZSc/YCDihpIgJHtlc2MoYy5kZXN0KX1gOicnfTwvbGk+YCkuam9pbignJyk7IHJldHVybiBgPHVsPiR7bH0ke2EubGVuZ3RoPjg/YDxsaT7igKYgZXQgJHthLmxlbmd0aC04fSBhdXRyZXM8L2xpPmA6Jyd9PC91bD5gOyB9OwogIGNvbnN0IFQgPSB7IGRlbGV0ZTonU3VwcHJpbWVyJywgbW92ZTonRMOpcGxhY2VyJywgdW5pbnN0YWxsOidEw6lzaW5zdGFsbGVyJywgZGlzYWJsZTonRMOpc2FjdGl2ZXIgKHLDqXZlcnNpYmxlKScsIG1hbnVhbDonUGFzc2VyIGVuIGTDqW1hcnJhZ2UgbWFudWVsIChyw6l2ZXJzaWJsZSknLCBhcHBseTonUsOpZ2xlciBvdSBuZXR0b3llciBXaW5kb3dzJyB9OwogIGxldCBoID0gJyc7CiAgZm9yIChjb25zdCBrIG9mIE9iamVjdC5rZXlzKFQpKSB7IGNvbnN0IGcgPSBjaC5maWx0ZXIoYz0+Yy5jaG9pY2U9PT1rKS5zb3J0KChhLGIpPT4oYi5pdC5zaXplfHwwKS0oYS5pdC5zaXplfHwwKSk7IGlmIChnLmxlbmd0aCkgaCArPSBgPGI+JHtUW2tdfSA6ICR7Zy5sZW5ndGh9PC9iPiR7bGlzdChnKX1gOyB9CiAgY29uc3QgbWluZSA9IGNoLmZpbHRlcihjPT5jLmNob2ljZT09PSdkZWxldGUnICYmIFBFUlNPTkFMLmhhcyhjLml0LmNhdCkpOwogIGlmIChtaW5lLmxlbmd0aCkgaCArPSBgPGRpdiBjbGFzcz0iZGFuZ2VyIj48Yj7imqAgJHttaW5lLmxlbmd0aH0gw6lsw6ltZW50KHMpIHNvbnQgcGV1dC3DqnRyZSBkZXMgZmljaGllcnMgw6AgdG9pICgke2ZtdChkc2l6ZShtaW5lLm1hcChjPT5jLml0KSkpfHwnMCd9KS48L2I+PGJyPklscyBzZXJvbnQgc3VwcHJpbcOpcyBwb3VyIHRvdWpvdXJzLCBzYW5zIHBhc3NlciBwYXIgbGEgY29yYmVpbGxlLjxicj48bGFiZWwgY2xhc3M9ImNoayIgc3R5bGU9Im1hcmdpbi10b3A6OHB4Ij48aW5wdXQgdHlwZT0iY2hlY2tib3giIGlkPSJydk9rIj4gSidhaSB2w6lyaWZpw6ksIGplIG4nZW4gYWkgcGx1cyBiZXNvaW48L2xhYmVsPjwvZGl2PmA7CiAgaCArPSAnPHA+RmVybWUgdGVzIG5hdmlnYXRldXJzIGV0IHRlcyBwcm9ncmFtbWVzIGF2YW50IGRlIGNvbW1lbmNlci4nICsgKCQoJ3Jlc3RvcmVQb2ludCcpLmNoZWNrZWQgPyAnIFVuIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBkZSBXaW5kb3dzIHNlcmEgY3LDqcOpIGRcJ2Fib3JkLicgOiAnIDxiPkF1Y3VuIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBuZSBzZXJhIGNyw6nDqS48L2I+JykgKyAnPC9wPic7CiAgJCgncnZCb2R5JykuaW5uZXJIVE1MID0gaDsKICBjb25zdCBsb2NrID0gKCkgPT4geyAkKCdydkdvJykuZGlzYWJsZWQgPSAkKCdydlNjcmlwdCcpLmRpc2FibGVkID0gISFtaW5lLmxlbmd0aCAmJiAhJCgncnZPaycpLmNoZWNrZWQ7IH07CiAgaWYgKG1pbmUubGVuZ3RoKSAkKCdydk9rJykub25jaGFuZ2UgPSBsb2NrOyBsb2NrKCk7CiAgJCgncmV2aWV3Jykuc2hvd01vZGFsKCk7ICQoJ3JldmlldycpLnNjcm9sbFRvcCA9IDA7ICQoJ3J2VCcpLmZvY3VzKHsgcHJldmVudFNjcm9sbDp0cnVlIH0pOwp9OwokKCdydk5vJykub25jbGljayA9ICgpID0+ICQoJ3JldmlldycpLmNsb3NlKCk7ICQoJ2FmT2snKS5vbmNsaWNrID0gKCkgPT4gJCgnYWZ0ZXInKS5jbG9zZSgpOwokKCdydkdvJykub25jbGljayA9ICgpID0+IHsKICBzYXZlKEpTT04uc3RyaW5naWZ5KHsgYXBwOidEZWJhcnJhcycsIHRva2VuOkRBVEEubWV0YS50b2tlbiwgcmVzdG9yZVBvaW50OiQoJ3Jlc3RvcmVQb2ludCcpLmNoZWNrZWQsIGl0ZW1zOnBlbmRpbmcubWFwKGM9Pih7IGlkOmMuaXQuaWQsIGNob2ljZTpjLmNob2ljZSwgZGVzdDpjLmNob2ljZT09PSdtb3ZlJz9jLmRlc3Q6JycgfSkpIH0pLCAnRGViYXJyYXMtY2hvaXguanNvbicsICdhcHBsaWNhdGlvbi9qc29uJyk7CiAgZG9uZShmYWxzZSk7Cn07CiQoJ3J2U2NyaXB0Jykub25jbGljayA9ICgpID0+IHsKICBjb25zdCBwYXlsb2FkID0gSlNPTi5zdHJpbmdpZnkoeyB2ZXJzaW9uOiBEQVRBLm1ldGEudmVyc2lvbiwgc3lzRHJpdmU6IERBVEEubWV0YS5zeXNEcml2ZSwgc2lkOiBEQVRBLm1ldGEuc2lkLCBwcm9maWxlOiBEQVRBLm1ldGEucHJvZmlsZSwKICAgIHJlc3RvcmVQb2ludDogJCgncmVzdG9yZVBvaW50JykuY2hlY2tlZCwKICAgIGl0ZW1zOiBwZW5kaW5nLm1hcChjPT4oeyBpZDpjLml0LmlkLCBjYXQ6Yy5pdC5jYXQsIGtpbmQ6Yy5pdC5raW5kLCBsYWJlbDpjLml0LmxhYmVsLCBwYXRoczpjLml0LnBhdGhzLCBzaXplOmMuaXQuc2l6ZSwgcmVnOmMuaXQucmVnLCBuYW1lOmMuaXQubmFtZSwKICAgICAgICAgICAgICAgICAgICAgICAgaGl2ZTpjLml0LmhpdmUsIGV4dHJhOmMuaXQuZXh0cmEsIGV4dHJhMjpjLml0LmV4dHJhMiwgY2hvaWNlOmMuY2hvaWNlLCBkZXN0OiBjLmNob2ljZT09PSdtb3ZlJyA/IGMuZGVzdCA6ICcnIH0pKSB9KTsKICBjb25zdCBiNjQgPSBidG9hKHVuZXNjYXBlKGVuY29kZVVSSUNvbXBvbmVudChwYXlsb2FkKSkpOwogIHNhdmUoJ1x1ZmVmZicgKyAkKCdlbmdpbmUnKS50ZXh0Q29udGVudC5yZXBsYWNlKCdfX1NFTEVDVElPTl9CNjRfXycsICgpPT5iNjQpLnJlcGxhY2UoL1xyP1xuL2csICdcclxuJyksICdEZWJhcnJhcy1BcHBsaXF1ZXIucHMxJywgJ2FwcGxpY2F0aW9uL29jdGV0LXN0cmVhbScpOwogIGRvbmUodHJ1ZSk7Cn07CgpyZW5kZXIoKTsKPC9zY3JpcHQ+CjwvYm9keT4KPC9odG1sPgo='))
$html = $tpl.Replace('/*__DATA__*/null', $json.Replace('</', '<\/'))
$htmlFile = Join-Path $Work 'Debarras-rapport.html'
[IO.File]::WriteAllText($htmlFile, $html, (New-Object Text.UTF8Encoding $true))

Write-Host ''
Write-Host ("  Analyse terminée : {0:N0} fichiers parcourus, {1} éléments proposés." -f [DbxScan]::Files, $items.Count) -ForegroundColor Green
Write-Host "  Rapport : $htmlFile"
Start-Process $htmlFile
Write-Host ''
# --- Lancement direct --------------------------------------------------------
# La page enregistre seulement des numéros d'éléments et des actions (Debarras-choix.json). Les chemins, services et
# commandes viennent de l'analyse en mémoire : un fichier modifié ne peut rien faire exécuter d'autre.
function Read-Choice([string]$File) {
    try { $c = [IO.File]::ReadAllText($File, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch { return $null }
    if (-not $c -or $c.token -cne $token) { return $null }
    $map = @{}; foreach ($i in $items) { $map[[int]$i.id] = $i }
    $done = @{}; $list = New-Object System.Collections.Generic.List[object]
    foreach ($x in $c.items) {
        $id = [int]$x.id; $i = $map[$id]; $do = [string]$x.choice; $dest = ''
        if (-not $i -or $done.ContainsKey($id) -or $i.allowed -cnotcontains $do) { continue }
        if ($do -eq 'move') { $dest = [string]$x.dest; if ($dest -notmatch '^([A-Za-z]:\\|\\\\[^\\]+\\[^\\]+)') { continue } }
        $done[$id] = 1
        $list.Add([pscustomobject]@{ id = $id; cat = $i.cat; kind = $i.kind; label = $i.label; paths = @($i.paths); size = $i.size; reg = $i.reg; name = $i.name
            hive = $i.hive; extra = $i.extra; extra2 = $i.extra2; choice = $do; dest = $dest })
    }
    if ($list.Count -eq 0) { return $null }
    $sel = [pscustomobject]@{ version = $DebarrasVersion; sysDrive = $Sys; sid = $Sid; profile = $Prof; restorePoint = ($c.restorePoint -ne $false); items = $list.ToArray() }
    $b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes(($sel | ConvertTo-Json -Depth 6 -Compress)))
    $eng = [regex]::Match($tpl, '(?s)<script type="text/plain" id="engine">(.*?)</script>').Groups[1].Value
    return ($eng.Replace('__SELECTION_B64__', $b64) -replace "`r?`n", "`r`n")
}
# Dossier que seuls les administrateurs peuvent modifier. Refusé s'il a été préparé par un autre compte ou si c'est un lien.
function New-SafeDir([string]$Path, [string]$Owner = 'S-1-5-32-544') {
    $o = New-Object Security.Principal.SecurityIdentifier $Owner
    $acl = New-Object Security.AccessControl.DirectorySecurity
    $acl.SetOwner($o)
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($r in @(@($Owner, 'FullControl'), @('S-1-5-18', 'FullControl'), @('S-1-5-32-545', 'ReadAndExecute'))) {
        $acl.AddAccessRule((New-Object Security.AccessControl.FileSystemAccessRule((New-Object Security.Principal.SecurityIdentifier $r[0]), $r[1], 'ContainerInherit, ObjectInherit', 'None', 'Allow')))
    }
    if (-not (Test-Path -LiteralPath $Path)) { [void][IO.Directory]::CreateDirectory($Path, $acl) }
    $d = New-Object IO.DirectoryInfo $Path
    $who = $d.GetAccessControl('Owner').GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (($d.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $who -notin $Owner, 'S-1-5-18') { throw "Dossier non fiable : $Path" }
    $d.SetAccessControl($acl)
}
function Start-Engine([string]$Code, [string]$Owner = 'S-1-5-32-544') {
    $dir = Join-Path $env:ProgramData ('Debarras-' + [guid]::NewGuid().ToString('N'))
    New-SafeDir $dir $Owner
    $f = Join-Path $dir 'Debarras-Appliquer.ps1'
    [IO.File]::WriteAllText($f, $Code, (New-Object Text.UTF8Encoding $true))
    $lock = [IO.File]::Open($f, 'Open', 'Read', 'Read')     # personne ne peut modifier le fichier pendant qu'il s'exécute
    try {
        if ((New-Object IO.StreamReader($lock, [Text.Encoding]::UTF8)).ReadToEnd() -cne $Code) { throw 'Le script a été modifié par un autre programme.' }
        return (Start-Process powershell.exe -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$f`"" -Wait -PassThru).ExitCode
    } finally { $lock.Close(); Remove-Item -LiteralPath $f -Force -ErrorAction SilentlyContinue; try { [IO.Directory]::Delete($dir) } catch {} }
}

$watch = @(@($downloadsPath, (Join-Path $Prof 'Downloads'), (Join-Path $env:USERPROFILE 'Downloads')) | Where-Object { $_ -and (Test-Path -LiteralPath $_) } | Select-Object -Unique)
Write-Host ''
Write-Host '  La page s''ouvre dans ton navigateur. Fais tes choix, puis clique sur « Lancer le nettoyage ».' -ForegroundColor Cyan
Write-Host '  GARDE CETTE FENÊTRE OUVERTE : c''est elle qui fera le ménage. (Entrée = fermer sans rien faire)'
$tried = @{}
try { while ([Console]::KeyAvailable) { [void][Console]::ReadKey($true) } } catch {}
while ($true) {
    $quit = $false
    try { while ([Console]::KeyAvailable) { if ([Console]::ReadKey($true).Key -eq 'Enter') { $quit = $true } } } catch {}
    if ($quit) { break }
    $code = $null
    foreach ($w in $watch) {
        foreach ($f in @(Get-ChildItem -LiteralPath $w -Filter 'Debarras-choix*.json' -File -ErrorAction SilentlyContinue | Where-Object { $_.Length -lt 5MB })) {
            $k = "$($f.FullName)|$($f.LastWriteTimeUtc.Ticks)|$($f.Length)"
            if ($code -or $tried.ContainsKey($k)) { continue }
            $code = Read-Choice $f.FullName
            # Téléchargement encore en cours : on réessaie tant que le fichier est récent
            if ($code -or $f.LastWriteTime -lt (Get-Date).AddSeconds(-30)) { $tried[$k] = 1 }
        }
    }
    if ($code) {
        Write-Host '  Choix reçus. Une nouvelle fenêtre affiche le résumé et demande une dernière confirmation.' -ForegroundColor Green
        $exit = -1
        try { $exit = Start-Engine $code } catch { Write-Host "  Lancement impossible : $($_.Exception.Message)" -ForegroundColor Red }
        if ($exit -eq 0) { Write-Host '  Nettoyage terminé.' -ForegroundColor Green; Read-Host '  Appuie sur Entrée pour fermer cette fenêtre'; break }
        Write-Host '  Nettoyage annulé ou interrompu. Tu peux changer tes choix dans la page et recommencer, ou appuyer sur Entrée pour fermer.' -ForegroundColor Yellow
    }
    Start-Sleep -Milliseconds 800
}
