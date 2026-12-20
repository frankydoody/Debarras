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

$DebarrasVersion = '1.0.1'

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
$data = [pscustomobject]@{
    meta = [pscustomobject]@{
        version = $DebarrasVersion; computer = $env:COMPUTERNAME; user = $userName; sid = $Sid; profile = $Prof; sysDrive = $Sys
        os = "$($os.Caption) $($os.Version)"; date = (Get-Date -Format 'yyyy-MM-dd HH:mm'); files = [DbxScan]::Files; disks = $disks }
    items = $items
}
$json = $data | ConvertTo-Json -Depth 6 -Compress
[IO.File]::WriteAllText((Join-Path $Work 'analyse.json'), $json, (New-Object Text.UTF8Encoding $false))
$tpl  = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('PCFET0NUWVBFIGh0bWw+CjxodG1sIGxhbmc9ImZyIj4KPGhlYWQ+CjxtZXRhIGNoYXJzZXQ9InV0Zi04Ij4KPHRpdGxlPkRlYmFycmFzIDogbGUgZ3JhbmQgbcOpbmFnZSBkZSBXaW5kb3dzPC90aXRsZT4KPG1ldGEgbmFtZT0idmlld3BvcnQiIGNvbnRlbnQ9IndpZHRoPWRldmljZS13aWR0aCwgaW5pdGlhbC1zY2FsZT0xIj4KPHN0eWxlPgogIDpyb290IHsgLS1iZzojZjVmNmY4OyAtLWNhcmQ6I2ZmZjsgLS1pbms6IzFiMjEyOTsgLS1tdXQ6IzZiNzQ4MDsgLS1saW5lOiNlMmU1ZWE7IC0tYWNjOiMwZjc2NmU7IC0tYWNjMjojMTE1ZTU5OwogICAgICAgICAgLS1kZWw6I2RjMjYyNjsgLS1kZWxiZzojZmVmMmYyOyAtLW1vdjojMjU2M2ViOyAtLW1vdmJnOiNlZmY2ZmY7IC0tc3lzOiNiNDUzMDk7IC0tc3lzYmc6I2ZmZmJlYjsgfQogICogeyBib3gtc2l6aW5nOmJvcmRlci1ib3g7IH0KICBodG1sIHsgc2Nyb2xsLWJlaGF2aW9yOnNtb290aDsgfQogIGJvZHkgeyBtYXJnaW46MDsgZm9udDoxNHB4LzEuNDUgIlNlZ29lIFVJIiwgc3lzdGVtLXVpLCBzYW5zLXNlcmlmOyBiYWNrZ3JvdW5kOnZhcigtLWJnKTsgY29sb3I6dmFyKC0taW5rKTsgcGFkZGluZy1ib3R0b206MTEwcHg7IH0KICAudG9wIHsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZTZmNGYxOyB9CiAgLnRvcCAuaW4geyBtYXgtd2lkdGg6MTI0MHB4OyBtYXJnaW46YXV0bzsgcGFkZGluZzoyMnB4IDI4cHggMThweDsgZGlzcGxheTpmbGV4OyBnYXA6MThweDsgYWxpZ24taXRlbXM6Y2VudGVyOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5sb2dvIHsgZm9udC1zaXplOjI2cHg7IGZvbnQtd2VpZ2h0OjcwMDsgbGV0dGVyLXNwYWNpbmc6LS41cHg7IH0KICAubG9nbyBzcGFuIHsgY29sb3I6IzVlZWFkNDsgfQogIC50YWcgeyBjb2xvcjojOWZjOWMyOyB9CiAgLnRvcCAubWV0YSB7IG1hcmdpbi1sZWZ0OmF1dG87IGNvbG9yOiM5ZmM5YzI7IGZvbnQtc2l6ZToxMnB4OyB0ZXh0LWFsaWduOnJpZ2h0OyB9CiAgLndyYXAgeyBtYXgtd2lkdGg6MTI0MHB4OyBtYXJnaW46YXV0bzsgcGFkZGluZzowIDI4cHg7IGRpc3BsYXk6Z3JpZDsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjIzMHB4IDFmcjsgZ2FwOjI0cHg7IH0KICBuYXYgeyBwb3NpdGlvbjpzdGlja3k7IHRvcDoxNHB4OyBhbGlnbi1zZWxmOnN0YXJ0OyBtYXJnaW4tdG9wOjE4cHg7IG1heC1oZWlnaHQ6Y2FsYygxMDB2aCAtIDE0MHB4KTsgb3ZlcmZsb3c6YXV0bzsgfQogIG5hdiBoNCB7IG1hcmdpbjoxNHB4IDAgNnB4OyBmb250LXNpemU6MTFweDsgdGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlOyBsZXR0ZXItc3BhY2luZzouMDZlbTsgY29sb3I6dmFyKC0tbXV0KTsgfQogIG5hdiBhIHsgZGlzcGxheTpmbGV4OyBqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjsgZ2FwOjhweDsgcGFkZGluZzo1cHggOHB4OyBib3JkZXItcmFkaXVzOjZweDsgY29sb3I6dmFyKC0taW5rKTsgdGV4dC1kZWNvcmF0aW9uOm5vbmU7IGZvbnQtc2l6ZToxM3B4OyB9CiAgbmF2IGE6aG92ZXIgeyBiYWNrZ3JvdW5kOiNlOWVjZWY7IH0KICBuYXYgYSBiIHsgZm9udC13ZWlnaHQ6NjAwOyBjb2xvcjp2YXIoLS1tdXQpOyBmb250LXNpemU6MTJweDsgZm9udC12YXJpYW50LW51bWVyaWM6dGFidWxhci1udW1zOyB9CiAgbmF2IGEgYi5vbiB7IGNvbG9yOnZhcigtLWFjYyk7IH0KICAuZGlza3MgeyBkaXNwbGF5OmZsZXg7IGdhcDoxMHB4OyBtYXJnaW46MThweCAwIDA7IGZsZXgtd3JhcDp3cmFwOyB9CiAgLmRpc2sgeyBiYWNrZ3JvdW5kOnZhcigtLWNhcmQpOyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjEwcHg7IHBhZGRpbmc6OHB4IDEycHg7IG1pbi13aWR0aDoxOTBweDsgZm9udC1zaXplOjEzcHg7IH0KICAuZGlzayBiIHsgZm9udC1zaXplOjE1cHg7IH0KICAuYmFyIHsgaGVpZ2h0OjVweDsgYmFja2dyb3VuZDp2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czozcHg7IG1hcmdpbi10b3A6NXB4OyBvdmVyZmxvdzpoaWRkZW47IH0KICAuYmFyIGkgeyBkaXNwbGF5OmJsb2NrOyBoZWlnaHQ6MTAwJTsgYmFja2dyb3VuZDp2YXIoLS1hY2MpOyB9CiAgLmNvbnRyb2xzIHsgYmFja2dyb3VuZDp2YXIoLS1jYXJkKTsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czoxMnB4OyBwYWRkaW5nOjE0cHggMTZweDsgbWFyZ2luLXRvcDoxNHB4OyBkaXNwbGF5OmdyaWQ7IGdhcDoxMHB4OyB9CiAgLmNvbnRyb2xzIC5yIHsgZGlzcGxheTpmbGV4OyBnYXA6MTBweDsgYWxpZ24taXRlbXM6Y2VudGVyOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5jb250cm9scyBsYWJlbCB7IGZvbnQtd2VpZ2h0OjYwMDsgfQogIC5jb250cm9scyBzZWxlY3QsIC5jb250cm9scyBpbnB1dFt0eXBlPXRleHRdLCAuY29udHJvbHMgaW5wdXRbdHlwZT1zZWFyY2hdIHsgZm9udDppbmhlcml0OyBwYWRkaW5nOjZweCA4cHg7IGJvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7IGJvcmRlci1yYWRpdXM6NnB4OyB9CiAgI2Rlc3RSb290IHsgbWluLXdpZHRoOjI4MHB4OyB9CiAgI2ZpbHRlciB7IGZsZXg6MTsgbWluLXdpZHRoOjI0MHB4OyB9CiAgLmNvbnRyb2xzIHNtYWxsIHsgY29sb3I6dmFyKC0tbXV0KTsgfQogIC5jaGsgeyBkaXNwbGF5OmZsZXg7IGdhcDo2cHg7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZm9udC13ZWlnaHQ6NDAwICFpbXBvcnRhbnQ7IH0KICBzZWN0aW9uIHsgYmFja2dyb3VuZDp2YXIoLS1jYXJkKTsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czoxMnB4OyBtYXJnaW46MTZweCAwOyBvdmVyZmxvdzpoaWRkZW47IHNjcm9sbC1tYXJnaW4tdG9wOjEycHg7IH0KICAuc2ggeyBkaXNwbGF5OmZsZXg7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZ2FwOjhweDsgcGFkZGluZzoxMnB4IDE2cHg7IGJvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5zaCBoMiB7IG1hcmdpbjowOyBmb250LXNpemU6MTZweDsgZmxleDoxOyBtaW4td2lkdGg6MjIwcHg7IH0KICAuc2ggLnRvdCB7IGNvbG9yOnZhcigtLW11dCk7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgbWFyZ2luLXJpZ2h0OjZweDsgZm9udC1zaXplOjEzcHg7IH0KICAuc2ggYnV0dG9uIHsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYmFja2dyb3VuZDojZmZmOyBib3JkZXItcmFkaXVzOjZweDsgcGFkZGluZzo0cHggOXB4OyBjdXJzb3I6cG9pbnRlcjsgZm9udDppbmhlcml0OyBmb250LXNpemU6MTJweDsgfQogIC5zaCBidXR0b246aG92ZXIgeyBiYWNrZ3JvdW5kOiNmMWYzZjU7IH0KICAuZGVzYyB7IHBhZGRpbmc6OHB4IDE2cHggMDsgY29sb3I6dmFyKC0tbXV0KTsgbWFyZ2luOjA7IGZvbnQtc2l6ZToxM3B4OyB9CiAgLndhcm5ib3ggeyBtYXJnaW46OHB4IDE2cHggMDsgcGFkZGluZzo4cHggMTBweDsgYm9yZGVyLXJhZGl1czo4cHg7IGJhY2tncm91bmQ6dmFyKC0tc3lzYmcpOyBjb2xvcjojNzgzNTBmOyBmb250LXNpemU6MTIuNXB4OyB9CiAgLmxpc3QgeyBwYWRkaW5nOjRweCAwOyB9CiAgLnJvdyB7IGRpc3BsYXk6Z3JpZDsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmciA4NnB4IDIyMHB4OyBnYXA6MTJweDsgYWxpZ24taXRlbXM6c3RhcnQ7IHBhZGRpbmc6OXB4IDE2cHg7IGJvcmRlci10b3A6MXB4IHNvbGlkICNmMGYyZjQ7IH0KICAucm93OmZpcnN0LWNoaWxkIHsgYm9yZGVyLXRvcDpub25lOyB9CiAgLnJvdy5oaWRlIHsgZGlzcGxheTpub25lOyB9CiAgLnJvdy5hLWRlbGV0ZSwgLnJvdy5hLXVuaW5zdGFsbCB7IGJhY2tncm91bmQ6dmFyKC0tZGVsYmcpOyB9CiAgLnJvdy5hLW1vdmUgeyBiYWNrZ3JvdW5kOnZhcigtLW1vdmJnKTsgfQogIC5yb3cuYS1kaXNhYmxlLCAucm93LmEtbWFudWFsLCAucm93LmEtYXBwbHkgeyBiYWNrZ3JvdW5kOnZhcigtLXN5c2JnKTsgfQogIC5yb3cgLnQgYiB7IGZvbnQtd2VpZ2h0OjYwMDsgd29yZC1icmVhazpicmVhay13b3JkOyB9CiAgLnJvdyBzbWFsbCB7IGRpc3BsYXk6YmxvY2s7IGNvbG9yOnZhcigtLW11dCk7IHdvcmQtYnJlYWs6YnJlYWstYWxsOyBmb250LXNpemU6MTJweDsgfQogIC5yb3cgZW0geyBkaXNwbGF5OmJsb2NrOyBmb250LXN0eWxlOm5vcm1hbDsgY29sb3I6dmFyKC0tc3lzKTsgZm9udC1zaXplOjEycHg7IH0KICAucm93IC5zeiB7IHRleHQtYWxpZ246cmlnaHQ7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgZm9udC13ZWlnaHQ6NjAwOyBwYWRkaW5nLXRvcDoycHg7IH0KICAucm93IHNlbGVjdCB7IHdpZHRoOjEwMCU7IGZvbnQ6aW5oZXJpdDsgcGFkZGluZzo0cHggNnB4OyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjZweDsgYmFja2dyb3VuZDojZmZmOyB9CiAgLnJvdyAuZHN0IHsgZ3JpZC1jb2x1bW46MSAvIC0xOyBkaXNwbGF5Om5vbmU7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZ2FwOjhweDsgZm9udC1zaXplOjEycHg7IGNvbG9yOnZhcigtLW11dCk7IH0KICAucm93LmEtbW92ZSAuZHN0IHsgZGlzcGxheTpmbGV4OyB9CiAgLnJvdyAuZHN0IGlucHV0IHsgZmxleDoxOyBmb250OmluaGVyaXQ7IGZvbnQtc2l6ZToxMnB4OyBwYWRkaW5nOjRweCA2cHg7IGJvcmRlcjoxcHggc29saWQgI2JmZGJmZTsgYm9yZGVyLXJhZGl1czo2cHg7IH0KICAucmVjIHsgZGlzcGxheTppbmxpbmUtYmxvY2s7IGZvbnQtc2l6ZToxMXB4OyBjb2xvcjojMTU4MDNkOyBib3JkZXI6MXB4IHNvbGlkICNiYmY3ZDA7IGJhY2tncm91bmQ6I2YwZmRmNDsgYm9yZGVyLXJhZGl1czo0cHg7IHBhZGRpbmc6MCA1cHg7IG1hcmdpbi1sZWZ0OjZweDsgdmVydGljYWwtYWxpZ246MXB4OyB9CiAgZm9vdGVyIHsgcG9zaXRpb246Zml4ZWQ7IGxlZnQ6MDsgcmlnaHQ6MDsgYm90dG9tOjA7IGJhY2tncm91bmQ6IzBiMWYxZDsgY29sb3I6I2ZmZjsgcGFkZGluZzoxMnB4IDI4cHg7IGRpc3BsYXk6ZmxleDsgYWxpZ24taXRlbXM6Y2VudGVyOyBnYXA6MjJweDsgZmxleC13cmFwOndyYXA7IHotaW5kZXg6NTsgfQogIGZvb3RlciAucyBiIHsgZm9udC1zaXplOjE3cHg7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgfQogIC5jZCB7IGNvbG9yOiNmY2E1YTU7IH0gLmNtIHsgY29sb3I6IzkzYzVmZDsgfSAuY3MgeyBjb2xvcjojZmNkMzRkOyB9CiAgZm9vdGVyIGJ1dHRvbiB7IG1hcmdpbi1sZWZ0OmF1dG87IGJhY2tncm91bmQ6IzE0YjhhNjsgY29sb3I6IzA0MjAxYzsgYm9yZGVyOjA7IGJvcmRlci1yYWRpdXM6OHB4OyBwYWRkaW5nOjExcHggMThweDsgZm9udDppbmhlcml0OyBmb250LXdlaWdodDo3MDA7IGN1cnNvcjpwb2ludGVyOyB9CiAgZm9vdGVyIGJ1dHRvbjpob3ZlciB7IGJhY2tncm91bmQ6IzJkZDRiZjsgfQogICNhZnRlciB7IGRpc3BsYXk6bm9uZTsgYmFja2dyb3VuZDojZWNmZGY1OyBib3JkZXI6MXB4IHNvbGlkICNhN2YzZDA7IGJvcmRlci1yYWRpdXM6MTJweDsgcGFkZGluZzoxNnB4IDE4cHg7IG1hcmdpbjoxNnB4IDA7IH0KICBjb2RlIHsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZDFmYWU1OyBwYWRkaW5nOjhweCAxMHB4OyBib3JkZXItcmFkaXVzOjZweDsgZGlzcGxheTpibG9jazsgbWFyZ2luOjhweCAwOyB1c2VyLXNlbGVjdDphbGw7IHdvcmQtYnJlYWs6YnJlYWstYWxsOyB9CiAgLmVtcHR5IHsgcGFkZGluZzoxNHB4IDE2cHg7IGNvbG9yOnZhcigtLW11dCk7IH0KICBhLmdoIHsgY29sb3I6IzVlZWFkNDsgfQogIEBtZWRpYSAobWF4LXdpZHRoOiA5MDBweCkgeyAud3JhcCB7IGdyaWQtdGVtcGxhdGUtY29sdW1uczoxZnI7IH0gbmF2IHsgZGlzcGxheTpub25lOyB9IC5yb3cgeyBncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyIDcwcHg7IH0gLnJvdyBzZWxlY3QgeyBncmlkLWNvbHVtbjoxIC8gLTE7IH0gfQo8L3N0eWxlPgo8L2hlYWQ+Cjxib2R5Pgo8ZGl2IGNsYXNzPSJ0b3AiPjxkaXYgY2xhc3M9ImluIj4KICA8ZGl2PjxkaXYgY2xhc3M9ImxvZ28iPkRlYjxzcGFuPmFycmFzPC9zcGFuPjwvZGl2PjxkaXYgY2xhc3M9InRhZyI+TGUgZ3JhbmQgbcOpbmFnZSBkZSBXaW5kb3dzIDogdHUgY2hvaXNpcywgaWwgcmFuZ2UuPC9kaXY+PC9kaXY+CiAgPGRpdiBjbGFzcz0ibWV0YSIgaWQ9Im1ldGEiPjwvZGl2Pgo8L2Rpdj48L2Rpdj4KCjxkaXYgY2xhc3M9IndyYXAiPgogIDxuYXYgaWQ9Im5hdiI+PC9uYXY+CiAgPG1haW4+CiAgICA8ZGl2IGNsYXNzPSJkaXNrcyIgaWQ9ImRpc2tzIj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9ImNvbnRyb2xzIj4KICAgICAgPGRpdiBjbGFzcz0iciI+CiAgICAgICAgPGxhYmVsIGZvcj0iZHJpdmUiPkRlc3RpbmF0aW9uIGRlcyBkw6lwbGFjZW1lbnRzIDo8L2xhYmVsPgogICAgICAgIDxzZWxlY3QgaWQ9ImRyaXZlIj48L3NlbGVjdD4KICAgICAgICA8aW5wdXQgdHlwZT0idGV4dCIgaWQ9ImRlc3RSb290IiBzcGVsbGNoZWNrPSJmYWxzZSI+CiAgICAgIDwvZGl2PgogICAgICA8c21hbGw+Q2hhcXVlIMOpbMOpbWVudCByw6lnbMOpIHN1ciDCqyBEw6lwbGFjZXIgwrsgdmEgZGFucyBjZSBkb3NzaWVyIGVuIGdhcmRhbnQgc29uIGFyYm9yZXNjZW5jZS4gVHUgcGV1eCBjaGFuZ2VyIGxlIGNoZW1pbiDDqWzDqW1lbnQgcGFyIMOpbMOpbWVudC48L3NtYWxsPgogICAgICA8ZGl2IGNsYXNzPSJyIj4KICAgICAgICA8aW5wdXQgdHlwZT0ic2VhcmNoIiBpZD0iZmlsdGVyIiBwbGFjZWhvbGRlcj0iRmlsdHJlciBsYSBsaXN0ZSAobm9tLCBjaGVtaW4sIMOpZGl0ZXVy4oCmKSI+CiAgICAgICAgPGxhYmVsIGNsYXNzPSJjaGsiPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgaWQ9Im9ubHlDaG9zZW4iPiBBZmZpY2hlciBzZXVsZW1lbnQgbGVzIMOpbMOpbWVudHMgY2hvaXNpczwvbGFiZWw+CiAgICAgICAgPGxhYmVsIGNsYXNzPSJjaGsiPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgaWQ9InJlc3RvcmVQb2ludCIgY2hlY2tlZD4gQ3LDqWVyIHVuIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBhdmFudDwvbGFiZWw+CiAgICAgIDwvZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGlkPSJhZnRlciI+CiAgICAgIDxiPlNjcmlwdCBnw6luw6lyw6kgOiBEZWJhcnJhcy1BcHBsaXF1ZXIucHMxPC9iPiAoZGFucyB0b24gZG9zc2llciBkZSB0w6lsw6ljaGFyZ2VtZW50cykuPGJyPgogICAgICBPdXZyZSBQb3dlclNoZWxsIGV0IGxhbmNlIDoKICAgICAgPGNvZGU+cG93ZXJzaGVsbCAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSAiJGVudjpVU0VSUFJPRklMRVxEb3dubG9hZHNcRGViYXJyYXMtQXBwbGlxdWVyLnBzMSI8L2NvZGU+CiAgICAgIElsIGRlbWFuZGVyYSBsZXMgZHJvaXRzIGFkbWluaXN0cmF0ZXVyLCBhZmZpY2hlcmEgdG91dCBjZSBxdWkgdmEgw6p0cmUgZmFpdCBldCBhdHRlbmRyYSBxdWUgdHUgdGFwZXMgPGI+T1VJPC9iPi4KICAgICAgSm91cm5hbCwgc2F1dmVnYXJkZXMgZXQgc2NyaXB0IGRlIHJlc3RhdXJhdGlvbiA6IDxiPkM6XFByb2dyYW1EYXRhXERlYmFycmFzPC9iPi4KICAgIDwvZGl2PgogICAgPGRpdiBpZD0ic2VjdGlvbnMiPjwvZGl2PgogIDwvbWFpbj4KPC9kaXY+Cgo8Zm9vdGVyPgogIDxkaXYgY2xhc3M9InMgY2QiPlN1cHByaW1lciA6IDxiIGlkPSJmRGVsIj4wPC9iPjwvZGl2PgogIDxkaXYgY2xhc3M9InMgY20iPkTDqXBsYWNlciA6IDxiIGlkPSJmTW92Ij4wPC9iPjwvZGl2PgogIDxkaXYgY2xhc3M9InMgY3MiPkNoYW5nZW1lbnRzIHN5c3TDqG1lIDogPGIgaWQ9ImZTeXMiPjA8L2I+PC9kaXY+CiAgPGRpdiBjbGFzcz0icyI+PGIgaWQ9ImZOIj4wPC9iPiDDqWzDqW1lbnRzPC9kaXY+CiAgPGJ1dHRvbiBpZD0iZ2VuIj5Hw6luw6lyZXIgbGUgc2NyaXB0PC9idXR0b24+CjwvZm9vdGVyPgoKPHNjcmlwdCB0eXBlPSJ0ZXh0L3BsYWluIiBpZD0iZW5naW5lIj4jID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQ0KIyAgRGViYXJyYXMtQXBwbGlxdWVyLnBzMSA6IGfDqW7DqXLDqSBwYXIgbGEgcGFnZSBEZWJhcnJhcw0KIyAgaHR0cHM6Ly9naXRodWIuY29tL2ZyYW5reWRvb2R5L2RlYmFycmFzICAgKGxpY2VuY2UgTUlUKQ0KIyAgQXBwbGlxdWUgdW5pcXVlbWVudCBsZXMgY2hvaXggZmFpdHMgZGFucyBsYSBwYWdlLCBhcHLDqHMgY29uZmlybWF0aW9uLg0KIyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT0NCiRpc0FkbWluID0gKFtTZWN1cml0eS5QcmluY2lwYWwuV2luZG93c1ByaW5jaXBhbF1bU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NJZGVudGl0eV06OkdldEN1cnJlbnQoKSkuSXNJblJvbGUoW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzQnVpbHRJblJvbGVdOjpBZG1pbmlzdHJhdG9yKQ0KaWYgKC1ub3QgJGlzQWRtaW4pIHsNCiAgICBTdGFydC1Qcm9jZXNzIHBvd2Vyc2hlbGwuZXhlIC1WZXJiIFJ1bkFzIC1Bcmd1bWVudExpc3QgIi1Ob1Byb2ZpbGUgLUV4ZWN1dGlvblBvbGljeSBCeXBhc3MgLUZpbGUgYCIkUFNDb21tYW5kUGF0aGAiIg0KICAgIGV4aXQNCn0NCiRFcnJvckFjdGlvblByZWZlcmVuY2UgPSAnQ29udGludWUnDQokanNvbiA9IFtUZXh0LkVuY29kaW5nXTo6VVRGOC5HZXRTdHJpbmcoW0NvbnZlcnRdOjpGcm9tQmFzZTY0U3RyaW5nKCdfX1NFTEVDVElPTl9CNjRfXycpKQ0KJHNlbCAgPSAkanNvbiB8IENvbnZlcnRGcm9tLUpzb24NCiRTeXMgID0gJHNlbC5zeXNEcml2ZQ0KJFNpZCAgPSAkc2VsLnNpZA0KJFByb2YgPSAkc2VsLnByb2ZpbGUNCiRIS1UgID0gIlJlZ2lzdHJ5OjpIS0VZX1VTRVJTXCRTaWQiDQp0cnkgeyAkSG9zdC5VSS5SYXdVSS5XaW5kb3dUaXRsZSA9ICdEZWJhcnJhcyA6IGFwcGxpY2F0aW9uIGRlcyBjaG9peCcgfSBjYXRjaCB7fQ0KDQokU3RhbXAgID0gR2V0LURhdGUgLUZvcm1hdCAneXl5eU1NZGQtSEhtbXNzJw0KJEJhc2UgICA9IEpvaW4tUGF0aCAkZW52OlByb2dyYW1EYXRhICdEZWJhcnJhcycNCiRCayAgICAgPSBKb2luLVBhdGggJEJhc2UgInNhdXZlZ2FyZGUtJFN0YW1wIg0KTmV3LUl0ZW0gLUl0ZW1UeXBlIERpcmVjdG9yeSAtRm9yY2UgLVBhdGggJEJrIHwgT3V0LU51bGwNCiRMb2cgICAgID0gSm9pbi1QYXRoICRCayAnam91cm5hbC50eHQnDQokUmVzdG9yZSA9IEpvaW4tUGF0aCAkQmsgJ1Jlc3RhdXJlci5wczEnDQokc2NyaXB0OnJlc3RhcnRFeHBsb3JlciA9ICRmYWxzZQ0KJHNjcmlwdDpyZXN0b3JlSW5pdCA9ICRmYWxzZQ0KDQpmdW5jdGlvbiBMKFtzdHJpbmddJG0sIFtzdHJpbmddJGMgPSAnR3JheScpIHsNCiAgICAkbGluZSA9ICdbezB9XSB7MX0nIC1mIChHZXQtRGF0ZSAtRm9ybWF0ICdISDptbTpzcycpLCAkbQ0KICAgICRjb2wgPSAkYw0KICAgIGlmICgkbS5TdGFydHNXaXRoKCdPSycpKSB7ICRjb2wgPSAnR3JlZW4nIH0gZWxzZWlmICgkbS5TdGFydHNXaXRoKCdFUlInKSkgeyAkY29sID0gJ1JlZCcgfSBlbHNlaWYgKCRtLlN0YXJ0c1dpdGgoJy4uJykpIHsgJGNvbCA9ICdEYXJrR3JheScgfQ0KICAgIFdyaXRlLUhvc3QgJGxpbmUgLUZvcmVncm91bmRDb2xvciAkY29sDQogICAgQWRkLUNvbnRlbnQgLVBhdGggJExvZyAtVmFsdWUgJGxpbmUgLUVuY29kaW5nIFVURjgNCn0NCg0KZnVuY3Rpb24gUihbc3RyaW5nXSRsaW5lKSB7DQogICAgaWYgKC1ub3QgJHNjcmlwdDpyZXN0b3JlSW5pdCkgew0KICAgICAgICBTZXQtQ29udGVudCAtUGF0aCAkUmVzdG9yZSAtRW5jb2RpbmcgVVRGOCAtVmFsdWUgQCcNCiMgRGViYXJyYXMgOiByZXN0YXVyYXRpb24gZGVzIHNlcnZpY2VzLCBwcm9ncmFtbWVzIGF1IGTDqW1hcnJhZ2UsIHTDomNoZXMgZXQgcsOpZ2xhZ2VzIG1vZGlmacOpcy4NCiMgTGFuY2UgY2UgZmljaGllciBhdmVjIDogcG93ZXJzaGVsbCAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSAuXFJlc3RhdXJlci5wczENCiRpc0FkbWluID0gKFtTZWN1cml0eS5QcmluY2lwYWwuV2luZG93c1ByaW5jaXBhbF1bU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NJZGVudGl0eV06OkdldEN1cnJlbnQoKSkuSXNJblJvbGUoW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzQnVpbHRJblJvbGVdOjpBZG1pbmlzdHJhdG9yKQ0KaWYgKC1ub3QgJGlzQWRtaW4pIHsgU3RhcnQtUHJvY2VzcyBwb3dlcnNoZWxsLmV4ZSAtVmVyYiBSdW5BcyAtQXJndW1lbnRMaXN0ICItTm9Qcm9maWxlIC1FeGVjdXRpb25Qb2xpY3kgQnlwYXNzIC1GaWxlIGAiJFBTQ29tbWFuZFBhdGhgIiI7IGV4aXQgfQ0KJEVycm9yQWN0aW9uUHJlZmVyZW5jZSA9ICdDb250aW51ZScNCiRoZXJlID0gU3BsaXQtUGF0aCAtUGFyZW50ICRQU0NvbW1hbmRQYXRoDQonQA0KICAgICAgICAkc2NyaXB0OnJlc3RvcmVJbml0ID0gJHRydWUNCiAgICB9DQogICAgQWRkLUNvbnRlbnQgLVBhdGggJFJlc3RvcmUgLUVuY29kaW5nIFVURjggLVZhbHVlICRsaW5lDQp9DQpmdW5jdGlvbiBRKFtzdHJpbmddJHMpIHsgcmV0dXJuICInIiArICRzLlJlcGxhY2UoIiciLCAiJyciKSArICInIiB9DQoNCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIGZpY2hpZXJzDQpmdW5jdGlvbiBSZW1vdmUtRGlyKFtzdHJpbmddJHApIHsNCiAgICAkaXQgPSBHZXQtSXRlbSAtTGl0ZXJhbFBhdGggJHAgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgaWYgKC1ub3QgJGl0KSB7IHJldHVybiB9DQogICAgaWYgKCRpdC5BdHRyaWJ1dGVzIC1iYW5kIFtJTy5GaWxlQXR0cmlidXRlc106OlJlcGFyc2VQb2ludCkgeyB0cnkgeyBbSU8uRGlyZWN0b3J5XTo6RGVsZXRlKCRwKSB9IGNhdGNoIHt9IDsgcmV0dXJuIH0NCiAgICAmIGNtZC5leGUgL2MgInJkIC9zIC9xIGAiJHBgIiIgMj4kbnVsbCB8IE91dC1OdWxsDQp9DQpmdW5jdGlvbiBDbGVhci1Db250ZW50cyhbc3RyaW5nXSRwKSB7DQogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApKSB7IHJldHVybiB9DQogICAgaWYgKC1ub3QgKEdldC1JdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UpLlBTSXNDb250YWluZXIpIHsgUmVtb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRwIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZTsgTCAiT0sgIHN1cHByaW3DqSA6ICRwIjsgcmV0dXJuIH0NCiAgICBHZXQtQ2hpbGRJdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfCBGb3JFYWNoLU9iamVjdCB7DQogICAgICAgIGlmICgkXy5OYW1lIC1lcSAnZGVza3RvcC5pbmknKSB7IHJldHVybiB9DQogICAgICAgIGlmICgkXy5QU0lzQ29udGFpbmVyKSB7IFJlbW92ZS1EaXIgJF8uRnVsbE5hbWUgfSBlbHNlIHsgUmVtb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRfLkZ1bGxOYW1lIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB9DQogICAgfQ0KICAgIEwgIk9LICB2aWTDqSA6ICRwIg0KfQ0KIyBEb3NzaWVycyBUZW1wIDogbmUgdG91Y2hlIHBhcyBhdXggZmljaGllcnMgZGUgbW9pbnMgZGUgMjQgaGV1cmVzIChpbnN0YWxsYXRpb24gb3UgcHJvZ3JhbW1lIGVuIGNvdXJzKQ0KZnVuY3Rpb24gQ2xlYXItT2xkKFtzdHJpbmddJHAsIFtkYXRldGltZV0kbGltaXQpIHsNCiAgICBmb3JlYWNoICgkYyBpbiBAKEdldC1DaGlsZEl0ZW0gLUxpdGVyYWxQYXRoICRwIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSkpIHsNCiAgICAgICAgaWYgKCRjLkF0dHJpYnV0ZXMgLWJhbmQgW0lPLkZpbGVBdHRyaWJ1dGVzXTo6UmVwYXJzZVBvaW50KSB7IGNvbnRpbnVlIH0NCiAgICAgICAgaWYgKCRjLlBTSXNDb250YWluZXIpIHsNCiAgICAgICAgICAgICRvbGQgPSAkYy5MYXN0V3JpdGVUaW1lIC1sdCAkbGltaXQNCiAgICAgICAgICAgIENsZWFyLU9sZCAkYy5GdWxsTmFtZSAkbGltaXQNCiAgICAgICAgICAgIGlmICgkb2xkKSB7IHRyeSB7IFtJTy5EaXJlY3RvcnldOjpEZWxldGUoJGMuRnVsbE5hbWUpIH0gY2F0Y2gge30gfSAgICMgw6ljaG91ZSBzaSBsZSBkb3NzaWVyIG4nZXN0IHBhcyB2aWRlDQogICAgICAgIH0gZWxzZWlmICgkYy5MYXN0V3JpdGVUaW1lIC1sdCAkbGltaXQgLWFuZCAkYy5DcmVhdGlvblRpbWUgLWx0ICRsaW1pdCkgeyBSZW1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggJGMuRnVsbE5hbWUgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIH0NCiAgICB9DQp9DQpmdW5jdGlvbiBSZW1vdmUtUHJvdGVjdGVkKFtzdHJpbmddJHApIHsNCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkpIHsgcmV0dXJuIH0NCiAgICBSZW1vdmUtRGlyICRwDQogICAgaWYgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApIHsNCiAgICAgICAgZm9yZWFjaCAoJGEgaW4gJ1knLCAnTycsICdTJywgJ0onKSB7ICYgdGFrZW93bi5leGUgL0YgJHAgL1IgL0EgL0QgJGEgMj4mMSB8IE91dC1OdWxsOyBpZiAoJExBU1RFWElUQ09ERSAtZXEgMCkgeyBicmVhayB9IH0NCiAgICAgICAgJiBpY2FjbHMuZXhlICRwIC9ncmFudCAnKlMtMS01LTMyLTU0NDpGJyAvVCAvQyAvUSAyPiYxIHwgT3V0LU51bGwNCiAgICAgICAgUmVtb3ZlLURpciAkcA0KICAgIH0NCiAgICBpZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkgeyBMICIuLiAgc3VwcHJpbcOpIGVuIHBhcnRpZSAoZmljaGllcnMgdmVycm91aWxsw6lzKSA6ICRwIiB9IGVsc2UgeyBMICJPSyAgc3VwcHJpbcOpIDogJHAiIH0NCn0NCmZ1bmN0aW9uIFJlbW92ZS1BbnkoW3N0cmluZ10kcCkgew0KICAgICRpdCA9IEdldC1JdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUNCiAgICBpZiAoLW5vdCAkaXQpIHsgTCAiLS0gIGludHJvdXZhYmxlIDogJHAiOyByZXR1cm4gfQ0KICAgIGlmICgkaXQuUFNJc0NvbnRhaW5lcikgeyBSZW1vdmUtRGlyICRwIH0gZWxzZSB7IFJlbW92ZS1JdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfQ0KICAgIGlmIChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRwKSB7IEwgIi4uICBzdXBwcmltw6kgZW4gcGFydGllIDogJHAiIH0gZWxzZSB7IEwgIk9LICBzdXBwcmltw6kgOiAkcCIgfQ0KfQ0KIyBVbiBkb3VibG9uIG4nZXN0IHN1cHByaW3DqSBxdWUgc2kgbCdvcmlnaW5hbCBleGlzdGUgZW5jb3JlLCBlc3QgdW4gYXV0cmUgZmljaGllciBwaHlzaXF1ZSBldCBhIGV4YWN0ZW1lbnQgbGUgbcOqbWUgY29udGVudS4NCmZ1bmN0aW9uIFRlc3QtU2FtZUNvbnRlbnQoW3N0cmluZ10kYSwgW3N0cmluZ10kYikgew0KICAgIGlmICgtbm90ICgnRGJ4Q21wJyAtYXMgW3R5cGVdKSkgew0KICAgICAgICBBZGQtVHlwZSAtTGFuZ3VhZ2UgQ1NoYXJwIC1UeXBlRGVmaW5pdGlvbiBAJw0KdXNpbmcgU3lzdGVtOw0KdXNpbmcgU3lzdGVtLklPOw0KdXNpbmcgU3lzdGVtLlJ1bnRpbWUuSW50ZXJvcFNlcnZpY2VzOw0KdXNpbmcgTWljcm9zb2Z0LldpbjMyLlNhZmVIYW5kbGVzOw0KcHVibGljIHN0YXRpYyBjbGFzcyBEYnhDbXAgew0KICAgIFtTdHJ1Y3RMYXlvdXQoTGF5b3V0S2luZC5TZXF1ZW50aWFsKV0NCiAgICBzdHJ1Y3QgSW5mbyB7IHB1YmxpYyB1aW50IEF0dHIsIEMxLCBDMiwgQTEsIEEyLCBXMSwgVzIsIFZvbHVtZSwgU2l6ZUhpLCBTaXplTG8sIExpbmtzLCBJbmRleEhpLCBJbmRleExvOyB9DQogICAgW0RsbEltcG9ydCgia2VybmVsMzIuZGxsIiwgU2V0TGFzdEVycm9yID0gdHJ1ZSldIHN0YXRpYyBleHRlcm4gYm9vbCBHZXRGaWxlSW5mb3JtYXRpb25CeUhhbmRsZShTYWZlRmlsZUhhbmRsZSBoLCBvdXQgSW5mbyBpKTsNCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0NCiAgICBzdGF0aWMgZXh0ZXJuIFNhZmVGaWxlSGFuZGxlIENyZWF0ZUZpbGVXKHN0cmluZyBuYW1lLCB1aW50IGFjY2VzcywgdWludCBzaGFyZSwgSW50UHRyIHNlYywgdWludCBtb2RlLCB1aW50IGZsYWdzLCBJbnRQdHIgdHBsKTsNCiAgICBbRGxsSW1wb3J0KCJtc3ZjcnQuZGxsIiwgQ2FsbGluZ0NvbnZlbnRpb24gPSBDYWxsaW5nQ29udmVudGlvbi5DZGVjbCldIHN0YXRpYyBleHRlcm4gaW50IG1lbWNtcChieXRlW10gYSwgYnl0ZVtdIGIsIFVJbnRQdHIgbik7DQogICAgc3RhdGljIFNhZmVGaWxlSGFuZGxlIE9wZW4oc3RyaW5nIHApIHsNCiAgICAgICAgc3RyaW5nIGwgPSBwLlN0YXJ0c1dpdGgoQCJcXCIpID8gQCJcXD9cVU5DXCIgKyBwLlN1YnN0cmluZygyKSA6IEAiXFw/XCIgKyBwOw0KICAgICAgICBTYWZlRmlsZUhhbmRsZSBoID0gQ3JlYXRlRmlsZVcobCwgMHg4MDAwMDAwMCwgMSwgSW50UHRyLlplcm8sIDMsIDB4MDgwMDAwMDAsIEludFB0ci5aZXJvKTsNCiAgICAgICAgaWYgKGguSXNJbnZhbGlkKSB0aHJvdyBuZXcgSU9FeGNlcHRpb24oIm91dmVydHVyZSBpbXBvc3NpYmxlIDogIiArIHApOw0KICAgICAgICByZXR1cm4gaDsNCiAgICB9DQogICAgc3RhdGljIGludCBGaWxsKEZpbGVTdHJlYW0gcywgYnl0ZVtdIGIpIHsgaW50IG4gPSAwLCByOyB3aGlsZSAobiA8IGIuTGVuZ3RoICYmIChyID0gcy5SZWFkKGIsIG4sIGIuTGVuZ3RoIC0gbikpID4gMCkgbiArPSByOyByZXR1cm4gbjsgfQ0KICAgIHB1YmxpYyBzdGF0aWMgYm9vbCBTYW1lKHN0cmluZyBwYSwgc3RyaW5nIHBiKSB7DQogICAgICAgIHVzaW5nIChTYWZlRmlsZUhhbmRsZSBoYSA9IE9wZW4ocGEpKSB1c2luZyAoU2FmZUZpbGVIYW5kbGUgaGIgPSBPcGVuKHBiKSkgew0KICAgICAgICAgICAgSW5mbyBpYSwgaWI7DQogICAgICAgICAgICBpZiAoIUdldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlKGhhLCBvdXQgaWEpIHx8ICFHZXRGaWxlSW5mb3JtYXRpb25CeUhhbmRsZShoYiwgb3V0IGliKSkgcmV0dXJuIGZhbHNlOw0KICAgICAgICAgICAgaWYgKGlhLlZvbHVtZSA9PSBpYi5Wb2x1bWUgJiYgaWEuSW5kZXhIaSA9PSBpYi5JbmRleEhpICYmIGlhLkluZGV4TG8gPT0gaWIuSW5kZXhMbykgcmV0dXJuIGZhbHNlOw0KICAgICAgICAgICAgaWYgKGlhLlNpemVIaSAhPSBpYi5TaXplSGkgfHwgaWEuU2l6ZUxvICE9IGliLlNpemVMbykgcmV0dXJuIGZhbHNlOw0KICAgICAgICAgICAgdXNpbmcgKEZpbGVTdHJlYW0gYSA9IG5ldyBGaWxlU3RyZWFtKGhhLCBGaWxlQWNjZXNzLlJlYWQsIDEpKSB1c2luZyAoRmlsZVN0cmVhbSBiID0gbmV3IEZpbGVTdHJlYW0oaGIsIEZpbGVBY2Nlc3MuUmVhZCwgMSkpIHsNCiAgICAgICAgICAgICAgICBieXRlW10geCA9IG5ldyBieXRlWzggPDwgMjBdLCB5ID0gbmV3IGJ5dGVbOCA8PCAyMF07DQogICAgICAgICAgICAgICAgd2hpbGUgKHRydWUpIHsNCiAgICAgICAgICAgICAgICAgICAgaW50IG4gPSBGaWxsKGEsIHgpLCBtID0gRmlsbChiLCB5KTsNCiAgICAgICAgICAgICAgICAgICAgaWYgKG4gIT0gbSkgcmV0dXJuIGZhbHNlOw0KICAgICAgICAgICAgICAgICAgICBpZiAobiA9PSAwKSByZXR1cm4gdHJ1ZTsNCiAgICAgICAgICAgICAgICAgICAgaWYgKG1lbWNtcCh4LCB5LCAoVUludFB0cikodWludCluKSAhPSAwKSByZXR1cm4gZmFsc2U7DQogICAgICAgICAgICAgICAgfQ0KICAgICAgICAgICAgfQ0KICAgICAgICB9DQogICAgfQ0KfQ0KJ0ANCiAgICB9DQogICAgcmV0dXJuIFtEYnhDbXBdOjpTYW1lKCRhLCAkYikNCn0NCmZ1bmN0aW9uIFJlbW92ZS1EdXBsaWNhdGUoJGl0KSB7DQogICAgJHAgPSAkaXQucGF0aHNbMF07ICRrZWVwID0gW3N0cmluZ10kaXQuZXh0cmENCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkpIHsgTCAiLS0gIGludHJvdXZhYmxlIDogJHAiOyByZXR1cm4gfQ0KICAgIGlmICgtbm90ICRrZWVwIC1vciAtbm90IChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRrZWVwKSkgeyBMICItLSAgZ2FyZMOpLCBjYXIgbCdvcmlnaW5hbCBhIGRpc3BhcnUgOiAkcCI7IHJldHVybiB9DQogICAgTCAiLi4gIGNvbXBhcmFpc29uIGNvbXBsw6h0ZSBhdmVjIGwnb3JpZ2luYWwgOiAkcCINCiAgICAkc2FtZSA9ICRmYWxzZQ0KICAgIHRyeSB7ICRzYW1lID0gVGVzdC1TYW1lQ29udGVudCAkcCAka2VlcCB9IGNhdGNoIHsgTCAiRVJSIGNvbXBhcmFpc29uIGltcG9zc2libGUsIGZpY2hpZXIgZ2FyZMOpIDogJHAgKCQoJF8uRXhjZXB0aW9uLk1lc3NhZ2UpKSI7IHJldHVybiB9DQogICAgaWYgKCRzYW1lKSB7IFJlbW92ZS1BbnkgJHAgfSBlbHNlIHsgTCAiLS0gIGdhcmTDqSwgY2FyIGRpZmbDqXJlbnQgZGUgbCdvcmlnaW5hbCAob3UgbcOqbWUgZmljaGllciBzb3VzIHVuIGF1dHJlIG5vbSkgOiAkcCIgfQ0KfQ0KZnVuY3Rpb24gVGVzdC1EZXN0KFtzdHJpbmddJGRzdCkgew0KICAgICRyb290ID0gW0lPLlBhdGhdOjpHZXRQYXRoUm9vdCgkZHN0KQ0KICAgIGlmICgtbm90ICRyb290IC1vciAtbm90IChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRyb290KSkgeyBMICJFUlIgZGVzdGluYXRpb24gaW5hY2Nlc3NpYmxlIDogJGRzdCI7IHJldHVybiAkZmFsc2UgfQ0KICAgIHJldHVybiAkdHJ1ZQ0KfQ0KZnVuY3Rpb24gSW52b2tlLVJvYm8oW3N0cmluZ10kc3JjLCBbc3RyaW5nXSRkc3QsIFtib29sXSRtb3ZlKSB7DQogICAgJHJhID0gQCgkc3JjLCAkZHN0LCAnL0UnLCAnL0NPUFk6REFUJywgJy9EQ09QWTpUJywgJy9SOjEnLCAnL1c6MScsICcvWEonLCAnL05GTCcsICcvTkRMJywgJy9OUCcsICcvTkpIJywgJy9OSlMnKQ0KICAgIGlmICgkbW92ZSkgeyAkcmEgKz0gJy9NT1ZFJyB9DQogICAgJiByb2JvY29weS5leGUgQHJhIHwgT3V0LU51bGwNCiAgICByZXR1cm4gJExBU1RFWElUQ09ERQ0KfQ0KZnVuY3Rpb24gTW92ZS1Lbm93bkZvbGRlcigkaXQpIHsNCiAgICAkc3JjID0gJGl0LnBhdGhzWzBdOyAkZHN0ID0gJGl0LmRlc3QNCiAgICBpZiAoLW5vdCAoVGVzdC1EZXN0ICRkc3QpKSB7IHJldHVybiB9DQogICAgTmV3LUl0ZW0gLUl0ZW1UeXBlIERpcmVjdG9yeSAtRm9yY2UgLVBhdGggJGRzdCB8IE91dC1OdWxsDQogICAgTCAiLi4gIGTDqXBsYWNlbWVudCBkZSAkc3JjIHZlcnMgJGRzdCAocGV1dCDDqnRyZSBsb25nKSINCiAgICAkcmMgPSBJbnZva2UtUm9ibyAkc3JjICRkc3QgJHRydWUNCiAgICBpZiAoJHJjIC1nZSA4KSB7IEwgIkVSUiBkw6lwbGFjZW1lbnQgZGUgJHNyYyAoY29kZSByb2JvY29weSAkcmMpIDogZW1wbGFjZW1lbnQgV2luZG93cyBpbmNoYW5nw6kiOyByZXR1cm4gfQ0KICAgICRiYXNlID0gIiRIS1VcU29mdHdhcmVcTWljcm9zb2Z0XFdpbmRvd3NcQ3VycmVudFZlcnNpb25cRXhwbG9yZXIiDQogICAgJG9sZCA9IChHZXQtSXRlbVByb3BlcnR5IC1QYXRoICIkYmFzZVxVc2VyIFNoZWxsIEZvbGRlcnMiIC1OYW1lICRpdC5yZWcpLigkaXQucmVnKQ0KICAgIFNldC1JdGVtUHJvcGVydHkgLVBhdGggIiRiYXNlXFVzZXIgU2hlbGwgRm9sZGVycyIgLU5hbWUgJGl0LnJlZyAtVmFsdWUgJGRzdCAtVHlwZSBFeHBhbmRTdHJpbmcNCiAgICBTZXQtSXRlbVByb3BlcnR5IC1QYXRoICIkYmFzZVxTaGVsbCBGb2xkZXJzIiAtTmFtZSAkaXQucmVnIC1WYWx1ZSAkZHN0DQogICAgUiAoIiMgRG9zc2llciDCqyAkKCRpdC5sYWJlbCkgwrsgOiBzZXMgZmljaGllcnMgc29udCBtYWludGVuYW50IGRhbnMgJGRzdC4gUG91ciByZXZlbmlyIMOgIGwnYW5jaWVuIGVtcGxhY2VtZW50LCBkw6lwbGFjZS1sZXMgZXQgbGFuY2UgOiIpDQogICAgUiAoIiMgU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgIiRiYXNlXFVzZXIgU2hlbGwgRm9sZGVycyIpICsgIiAtTmFtZSAiICsgKFEgJGl0LnJlZykgKyAiIC1WYWx1ZSAiICsgKFEgKFtzdHJpbmddJG9sZCkpICsgIiAtVHlwZSBFeHBhbmRTdHJpbmciKQ0KICAgICRzY3JpcHQ6cmVzdGFydEV4cGxvcmVyID0gJHRydWUNCiAgICBMICJPSyAgJCgkaXQubGFiZWwpIC0+ICRkc3QgKGVtcGxhY2VtZW50IFdpbmRvd3MgbWlzIMOgIGpvdXIpIg0KfQ0KZnVuY3Rpb24gTW92ZS1QbGFpbkRpcigkaXQpIHsNCiAgICAkc3JjID0gJGl0LnBhdGhzWzBdOyAkZHN0ID0gJGl0LmRlc3QNCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkc3JjKSkgeyBMICItLSAgaW50cm91dmFibGUgOiAkc3JjIjsgcmV0dXJuIH0NCiAgICBpZiAoLW5vdCAoVGVzdC1EZXN0ICRkc3QpKSB7IHJldHVybiB9DQogICAgTmV3LUl0ZW0gLUl0ZW1UeXBlIERpcmVjdG9yeSAtRm9yY2UgLVBhdGggJGRzdCB8IE91dC1OdWxsDQogICAgTCAiLi4gIGTDqXBsYWNlbWVudCBkZSAkc3JjIHZlcnMgJGRzdCINCiAgICAkcmMgPSBJbnZva2UtUm9ibyAkc3JjICRkc3QgJHRydWUNCiAgICBpZiAoJHJjIC1nZSA4KSB7IEwgIkVSUiBkw6lwbGFjZW1lbnQgZGUgJHNyYyAoY29kZSByb2JvY29weSAkcmMpIDogdW5lIHBhcnRpZSBlc3QgcGV1dC3DqnRyZSByZXN0w6llIGVuIHBsYWNlIiB9IGVsc2UgeyBMICJPSyAgZG9zc2llciBkw6lwbGFjw6kgOiAkc3JjIC0+ICRkc3QiIH0NCn0NCmZ1bmN0aW9uIE1vdmUtV2l0aExpbmsoJGl0KSB7DQogICAgJHNyYyA9ICRpdC5wYXRoc1swXTsgJGRzdCA9ICRpdC5kZXN0DQogICAgJGN1ciA9IEdldC1JdGVtIC1MaXRlcmFsUGF0aCAkc3JjIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQ0KICAgIGlmICgtbm90ICRjdXIpIHsgTCAiLS0gIGludHJvdXZhYmxlIDogJHNyYyI7IHJldHVybiB9DQogICAgaWYgKCRjdXIuQXR0cmlidXRlcyAtYmFuZCBbSU8uRmlsZUF0dHJpYnV0ZXNdOjpSZXBhcnNlUG9pbnQpIHsgTCAiLS0gIGTDqWrDoCB1biBsaWVuIDogJHNyYyI7IHJldHVybiB9DQogICAgaWYgKC1ub3QgKFRlc3QtRGVzdCAkZHN0KSkgeyByZXR1cm4gfQ0KICAgIE5ldy1JdGVtIC1JdGVtVHlwZSBEaXJlY3RvcnkgLUZvcmNlIC1QYXRoICRkc3QgfCBPdXQtTnVsbA0KICAgIEwgIi4uICBjb3BpZSBkZSAkc3JjIHZlcnMgJGRzdCAocGV1dCDDqnRyZSBsb25nKSINCiAgICAkcmMgPSBJbnZva2UtUm9ibyAkc3JjICRkc3QgJGZhbHNlDQogICAgaWYgKCRyYyAtZ2UgOCkgeyBMICJFUlIgY29waWUgZGUgJHNyYyAoY29kZSAkcmMpIDogcmllbiBuJ2Egw6l0w6kgY2hhbmfDqSI7IFJlbW92ZS1EaXIgJGRzdDsgcmV0dXJuIH0NCiAgICAkb2xkTmFtZSA9IChTcGxpdC1QYXRoICRzcmMgLUxlYWYpICsgJy5fX2RlYmFycmFzX2FuY2llbicNCiAgICAkb2xkID0gSm9pbi1QYXRoIChTcGxpdC1QYXRoICRzcmMgLVBhcmVudCkgJG9sZE5hbWUNCiAgICB0cnkgeyBSZW5hbWUtSXRlbSAtTGl0ZXJhbFBhdGggJHNyYyAtTmV3TmFtZSAkb2xkTmFtZSAtRXJyb3JBY3Rpb24gU3RvcCB9DQogICAgY2F0Y2ggeyBMICJFUlIgJHNyYyBlc3QgZW4gY291cnMgZCd1dGlsaXNhdGlvbiA6IGZlcm1lIGxlIHByb2dyYW1tZSBldCByZWxhbmNlLiBDb3BpZSBhbm51bMOpZS4iOyBSZW1vdmUtRGlyICRkc3Q7IHJldHVybiB9DQogICAgJiBjbWQuZXhlIC9jICJta2xpbmsgL0ogYCIkc3JjYCIgYCIkZHN0YCIiIDI+JjEgfCBPdXQtTnVsbA0KICAgIGlmICgtbm90IChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRzcmMpKSB7DQogICAgICAgIEwgIkVSUiBsaWVuIGltcG9zc2libGUgcG91ciAkc3JjIDogcmV0b3VyIMOgIGwnw6l0YXQgaW5pdGlhbCINCiAgICAgICAgUmVuYW1lLUl0ZW0gLUxpdGVyYWxQYXRoICRvbGQgLU5ld05hbWUgKFNwbGl0LVBhdGggJHNyYyAtTGVhZik7IFJlbW92ZS1EaXIgJGRzdDsgcmV0dXJuDQogICAgfQ0KICAgIFJlbW92ZS1EaXIgJG9sZA0KICAgIEwgIk9LICAkc3JjIC0+ICRkc3QgKGxpZW4gY3LDqcOpLCBsZXMgcHJvZ3JhbW1lcyBjb250aW51ZW50IGRlIGZvbmN0aW9ubmVyKSINCn0NCmZ1bmN0aW9uIE1vdmUtRmlsZXMoJGl0KSB7DQogICAgZm9yZWFjaCAoJHNyYyBpbiAkaXQucGF0aHMpIHsNCiAgICAgICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHNyYykpIHsgTCAiLS0gIGludHJvdXZhYmxlIDogJHNyYyI7IGNvbnRpbnVlIH0NCiAgICAgICAgJGRzdCA9ICRpdC5kZXN0DQogICAgICAgIGlmICgkaXQua2luZCAtZXEgJ2ZpbGVzJykgeyAkZHN0ID0gSm9pbi1QYXRoICRpdC5kZXN0IChTcGxpdC1QYXRoICRzcmMgLUxlYWYpIH0NCiAgICAgICAgaWYgKC1ub3QgKFRlc3QtRGVzdCAkZHN0KSkgeyByZXR1cm4gfQ0KICAgICAgICBOZXctSXRlbSAtSXRlbVR5cGUgRGlyZWN0b3J5IC1Gb3JjZSAtUGF0aCAoU3BsaXQtUGF0aCAkZHN0IC1QYXJlbnQpIHwgT3V0LU51bGwNCiAgICAgICAgaWYgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJGRzdCkgeyBMICJFUlIgJGRzdCBleGlzdGUgZMOpasOgIDogJHNyYyBuJ2VzdCBwYXMgZMOpcGxhY8OpIjsgY29udGludWUgfQ0KICAgICAgICB0cnkgeyBNb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRzcmMgLURlc3RpbmF0aW9uICRkc3QgLUZvcmNlIC1FcnJvckFjdGlvbiBTdG9wOyBMICJPSyAgZmljaGllciBkw6lwbGFjw6kgOiAkc3JjIC0+ICRkc3QiIH0NCiAgICAgICAgY2F0Y2ggeyBMICJFUlIgZmljaGllciAkc3JjIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0NCiAgICB9DQp9DQoNCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIHNlcnZpY2VzDQpmdW5jdGlvbiBTZXQtU3ZjKCRpdCkgew0KICAgICRuID0gJGl0Lm5hbWU7ICRrZXkgPSAiSEtMTTpcU1lTVEVNXEN1cnJlbnRDb250cm9sU2V0XFNlcnZpY2VzXCRuIg0KICAgIGlmICgtbm90IChUZXN0LVBhdGggJGtleSkpIHsgTCAiLS0gIHNlcnZpY2UgJG4gYWJzZW50IjsgcmV0dXJuIH0NCiAgICAkcCA9IEdldC1JdGVtUHJvcGVydHkgJGtleQ0KICAgICRvcmlnID0gJ2RlbWFuZCcNCiAgICBpZiAoJHAuU3RhcnQgLWVxIDIpIHsgaWYgKCRwLkRlbGF5ZWRBdXRvc3RhcnQgLWVxIDEpIHsgJG9yaWcgPSAnZGVsYXllZC1hdXRvJyB9IGVsc2UgeyAkb3JpZyA9ICdhdXRvJyB9IH0NCiAgICBlbHNlaWYgKCRwLlN0YXJ0IC1lcSA0KSB7ICRvcmlnID0gJ2Rpc2FibGVkJyB9DQogICAgaWYgKCRpdC5jaG9pY2UgLWVxICdkZWxldGUnKSB7DQogICAgICAgICRyZWcgPSBKb2luLVBhdGggJEJrICJzZXJ2aWNlLSRuLnJlZyINCiAgICAgICAgJiByZWcuZXhlIGV4cG9ydCAiSEtMTVxTWVNURU1cQ3VycmVudENvbnRyb2xTZXRcU2VydmljZXNcJG4iICRyZWcgL3kgMj4mMSB8IE91dC1OdWxsDQogICAgICAgIFN0b3AtU2VydmljZSAtTmFtZSAkbiAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUNCiAgICAgICAgJHIgPSAmIHNjLmV4ZSBkZWxldGUgJG4gMj4mMQ0KICAgICAgICBpZiAoJExBU1RFWElUQ09ERSAtZXEgMCkgew0KICAgICAgICAgICAgUiAoInJlZy5leGUgaW1wb3J0IChKb2luLVBhdGggYCRoZXJlICIgKyAoUSAic2VydmljZS0kbi5yZWciKSArICIpIHwgT3V0LU51bGwgICAjIHNlcnZpY2UgJG4gKHJlZMOpbWFycmFnZSByZXF1aXMpIikNCiAgICAgICAgICAgIEwgIk9LICBzZXJ2aWNlIHN1cHByaW3DqSA6ICRuICgkKCRpdC5sYWJlbCkpIDsgc2F1dmVnYXJkZSA6ICRyZWciDQogICAgICAgIH0gZWxzZSB7IEwgIkVSUiBzdXBwcmVzc2lvbiBkdSBzZXJ2aWNlICRuIDogJHIiIH0NCiAgICAgICAgcmV0dXJuDQogICAgfQ0KICAgICR0YXJnZXQgPSAnZGlzYWJsZWQnOyBpZiAoJGl0LmNob2ljZSAtZXEgJ21hbnVhbCcpIHsgJHRhcmdldCA9ICdkZW1hbmQnIH0NCiAgICBpZiAoJG9yaWcgLWVxICR0YXJnZXQpIHsgTCAiLS0gIHNlcnZpY2UgJG4gZMOpasOgIHLDqWdsw6kiOyByZXR1cm4gfQ0KICAgIGlmICgkdGFyZ2V0IC1lcSAnZGlzYWJsZWQnKSB7IFN0b3AtU2VydmljZSAtTmFtZSAkbiAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfQ0KICAgICRyID0gJiBzYy5leGUgY29uZmlnICRuIHN0YXJ0PSAkdGFyZ2V0IDI+JjENCiAgICBpZiAoJExBU1RFWElUQ09ERSAtbmUgMCkgew0KICAgICAgICAkdmFsID0gNDsgaWYgKCR0YXJnZXQgLWVxICdkZW1hbmQnKSB7ICR2YWwgPSAzIH0NCiAgICAgICAgdHJ5IHsgU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAka2V5IC1OYW1lIFN0YXJ0IC1WYWx1ZSAkdmFsIC1FcnJvckFjdGlvbiBTdG9wIH0gY2F0Y2ggeyBMICJFUlIgc2VydmljZSAkbiBwcm90w6lnw6kgOiAkciI7IHJldHVybiB9DQogICAgfQ0KICAgIFIgKCJzYy5leGUgY29uZmlnICIgKyAoUSAkbikgKyAiIHN0YXJ0PSAkb3JpZyB8IE91dC1OdWxsIikNCiAgICBMICJPSyAgc2VydmljZSAkbiAtPiAkdGFyZ2V0ICgkKCRpdC5sYWJlbCkpIg0KfQ0KDQojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBkw6ltYXJyYWdlDQpmdW5jdGlvbiBTZXQtU3RhcnR1cCgkaXQpIHsNCiAgICAkYmFzZSA9ICdcU29mdHdhcmVcTWljcm9zb2Z0XFdpbmRvd3NcQ3VycmVudFZlcnNpb25cRXhwbG9yZXJcU3RhcnR1cEFwcHJvdmVkXCcNCiAgICAkYXBNYXAgID0gQHsgJ0hLQ1UnID0gIiRIS1UkKCRiYXNlKVJ1biI7ICdIS0xNJyA9ICJIS0xNOiQoJGJhc2UpUnVuIjsgJ0hLTE0zMicgPSAiSEtMTTokKCRiYXNlKVJ1bjMyIjsgJ1VzZXJGb2xkZXInID0gIiRIS1UkKCRiYXNlKVN0YXJ0dXBGb2xkZXIiOyAnQ29tbW9uRm9sZGVyJyA9ICJIS0xNOiQoJGJhc2UpU3RhcnR1cEZvbGRlciIgfQ0KICAgICRydW5NYXAgPSBAeyAnSEtDVScgPSAiJEhLVVxTb2Z0d2FyZVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxSdW4iOyAnSEtMTScgPSAnSEtMTTpcU29mdHdhcmVcTWljcm9zb2Z0XFdpbmRvd3NcQ3VycmVudFZlcnNpb25cUnVuJzsgJ0hLTE0zMicgPSAnSEtMTTpcU29mdHdhcmVcV09XNjQzMk5vZGVcTWljcm9zb2Z0XFdpbmRvd3NcQ3VycmVudFZlcnNpb25cUnVuJyB9DQogICAgaWYgKCRpdC5jaG9pY2UgLWVxICdkaXNhYmxlJykgew0KICAgICAgICAkayA9ICRhcE1hcFskaXQuaGl2ZV0NCiAgICAgICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAkaykpIHsgTmV3LUl0ZW0gLVBhdGggJGsgLUZvcmNlIHwgT3V0LU51bGwgfQ0KICAgICAgICBOZXctSXRlbVByb3BlcnR5IC1QYXRoICRrIC1OYW1lICRpdC5uYW1lIC1Qcm9wZXJ0eVR5cGUgQmluYXJ5IC1WYWx1ZSAoW2J5dGVbXV0oMywwLDAsMCwwLDAsMCwwLDAsMCwwLDApKSAtRm9yY2UgfCBPdXQtTnVsbA0KICAgICAgICBSICgiTmV3LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgJGspICsgIiAtTmFtZSAiICsgKFEgJGl0Lm5hbWUpICsgIiAtUHJvcGVydHlUeXBlIEJpbmFyeSAtVmFsdWUgKFtieXRlW11dKDIsMCwwLDAsMCwwLDAsMCwwLDAsMCwwKSkgLUZvcmNlIHwgT3V0LU51bGwiKQ0KICAgICAgICBMICJPSyAgZMOpbWFycmFnZSBhdXRvbWF0aXF1ZSBkw6lzYWN0aXbDqSA6ICQoJGl0Lm5hbWUpIg0KICAgICAgICByZXR1cm4NCiAgICB9DQogICAgaWYgKCRydW5NYXAuQ29udGFpbnNLZXkoJGl0LmhpdmUpKSB7DQogICAgICAgICRyayA9ICRydW5NYXBbJGl0LmhpdmVdDQogICAgICAgIFJlbW92ZS1JdGVtUHJvcGVydHkgLVBhdGggJHJrIC1OYW1lICRpdC5uYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgICAgIFIgKCJOZXctSXRlbVByb3BlcnR5IC1QYXRoICIgKyAoUSAkcmspICsgIiAtTmFtZSAiICsgKFEgJGl0Lm5hbWUpICsgIiAtVmFsdWUgIiArIChRIChbc3RyaW5nXSRpdC5leHRyYSkpICsgIiAtUHJvcGVydHlUeXBlIFN0cmluZyAtRm9yY2UgfCBPdXQtTnVsbCIpDQogICAgICAgIEwgIk9LICBlbnRyw6llIGRlIGTDqW1hcnJhZ2Ugc3VwcHJpbcOpZSA6ICQoJGl0Lm5hbWUpIg0KICAgIH0gZWxzZSB7DQogICAgICAgICRzcmMgPSAkaXQucGF0aHNbMF0NCiAgICAgICAgJGRzdCA9IEpvaW4tUGF0aCAkQmsgKCdkZW1hcnJhZ2UtJyArIChTcGxpdC1QYXRoICRzcmMgLUxlYWYpKQ0KICAgICAgICB0cnkgeyBNb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRzcmMgLURlc3RpbmF0aW9uICRkc3QgLUZvcmNlIC1FcnJvckFjdGlvbiBTdG9wDQogICAgICAgICAgICAgIFIgKCJNb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoIChKb2luLVBhdGggYCRoZXJlICIgKyAoUSAoU3BsaXQtUGF0aCAkZHN0IC1MZWFmKSkgKyAiKSAtRGVzdGluYXRpb24gIiArIChRICRzcmMpICsgIiAtRm9yY2UiKQ0KICAgICAgICAgICAgICBMICJPSyAgcmFjY291cmNpIGRlIGTDqW1hcnJhZ2UgcmV0aXLDqSA6ICRzcmMiIH0NCiAgICAgICAgY2F0Y2ggeyBMICJFUlIgcmFjY291cmNpICRzcmMgOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfQ0KICAgIH0NCn0NCg0KIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gdMOiY2hlcw0KZnVuY3Rpb24gU2V0LVRhc2soJGl0KSB7DQogICAgJHQgPSBHZXQtU2NoZWR1bGVkVGFzayAtVGFza1BhdGggJGl0LmhpdmUgLVRhc2tOYW1lICRpdC5uYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgaWYgKC1ub3QgJHQpIHsgTCAiLS0gIHTDomNoZSBpbnRyb3V2YWJsZSA6ICQoJGl0LmhpdmUpJCgkaXQubmFtZSkiOyByZXR1cm4gfQ0KICAgIGlmICgkaXQuY2hvaWNlIC1lcSAnZGlzYWJsZScpIHsNCiAgICAgICAgdHJ5IHsgRGlzYWJsZS1TY2hlZHVsZWRUYXNrIC1JbnB1dE9iamVjdCAkdCAtRXJyb3JBY3Rpb24gU3RvcCB8IE91dC1OdWxsDQogICAgICAgICAgICAgIFIgKCJFbmFibGUtU2NoZWR1bGVkVGFzayAtVGFza1BhdGggIiArIChRICRpdC5oaXZlKSArICIgLVRhc2tOYW1lICIgKyAoUSAkaXQubmFtZSkgKyAiIHwgT3V0LU51bGwiKQ0KICAgICAgICAgICAgICBMICJPSyAgdMOiY2hlIGTDqXNhY3RpdsOpZSA6ICQoJGl0LmhpdmUpJCgkaXQubmFtZSkiIH0NCiAgICAgICAgY2F0Y2ggeyBMICJFUlIgdMOiY2hlICQoJGl0Lm5hbWUpIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0NCiAgICAgICAgcmV0dXJuDQogICAgfQ0KICAgICR4bWxGaWxlID0gSm9pbi1QYXRoICRCayAoJ3RhY2hlLScgKyAoJGl0Lm5hbWUgLXJlcGxhY2UgJ1tcXC86Kj8iPD58XScsICdfJykgKyAnLnhtbCcpDQogICAgRXhwb3J0LVNjaGVkdWxlZFRhc2sgLVRhc2tQYXRoICRpdC5oaXZlIC1UYXNrTmFtZSAkaXQubmFtZSB8IFNldC1Db250ZW50IC1QYXRoICR4bWxGaWxlIC1FbmNvZGluZyBVbmljb2RlDQogICAgdHJ5IHsgVW5yZWdpc3Rlci1TY2hlZHVsZWRUYXNrIC1UYXNrUGF0aCAkaXQuaGl2ZSAtVGFza05hbWUgJGl0Lm5hbWUgLUNvbmZpcm06JGZhbHNlIC1FcnJvckFjdGlvbiBTdG9wDQogICAgICAgICAgUiAoIlJlZ2lzdGVyLVNjaGVkdWxlZFRhc2sgLVhtbCAoR2V0LUNvbnRlbnQgLVJhdyAoSm9pbi1QYXRoIGAkaGVyZSAiICsgKFEgKFNwbGl0LVBhdGggJHhtbEZpbGUgLUxlYWYpKSArICIpKSAtVGFza1BhdGggIiArIChRICRpdC5oaXZlKSArICIgLVRhc2tOYW1lICIgKyAoUSAkaXQubmFtZSkgKyAiIHwgT3V0LU51bGwiKQ0KICAgICAgICAgIEwgIk9LICB0w6JjaGUgc3VwcHJpbcOpZSA6ICQoJGl0LmhpdmUpJCgkaXQubmFtZSkiIH0NCiAgICBjYXRjaCB7IEwgIkVSUiB0w6JjaGUgJCgkaXQubmFtZSkgOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfQ0KfQ0KDQojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBwcm9ncmFtbWVzDQpmdW5jdGlvbiBVbmluc3RhbGwtUHJvZ3JhbSgkaXQpIHsNCiAgICAkY21kID0gW3N0cmluZ10kaXQuZXh0cmEyDQogICAgJHF1aWV0ID0gJHRydWUNCiAgICBpZiAoLW5vdCAkY21kKSB7ICRjbWQgPSBbc3RyaW5nXSRpdC5leHRyYTsgJHF1aWV0ID0gJGZhbHNlIH0NCiAgICBpZiAoJGNtZCAtbWF0Y2ggJyg/aSltc2lleGVjKFwuZXhlKT9ccysvW0lYXVxzKihce1swLTlBLUZcLV0rXH0pJykgew0KICAgICAgICBMICIuLiAgZMOpc2luc3RhbGxhdGlvbiBkZSAkKCRpdC5sYWJlbCkgKFdpbmRvd3MgSW5zdGFsbGVyKSINCiAgICAgICAgJHAgPSBTdGFydC1Qcm9jZXNzIG1zaWV4ZWMuZXhlIC1Bcmd1bWVudExpc3QgIi94ICQoJE1hdGNoZXNbMl0pIC9wYXNzaXZlIC9ub3Jlc3RhcnQiIC1XYWl0IC1QYXNzVGhydQ0KICAgICAgICBMICJPSyAgJCgkaXQubGFiZWwpIDogZMOpc2luc3RhbGxhdGlvbiB0ZXJtaW7DqWUgKGNvZGUgJCgkcC5FeGl0Q29kZSkpIg0KICAgICAgICByZXR1cm4NCiAgICB9DQogICAgTCAiLi4gIGTDqXNpbnN0YWxsYXRpb24gZGUgJCgkaXQubGFiZWwpJChpZiAoLW5vdCAkcXVpZXQpIHsgJyAoc3VpcyBsZXMgw6l0YXBlcyBkZSBzb24gYXNzaXN0YW50IHNpIHVuZSBmZW7DqnRyZSBzJydvdXZyZSknIH0pIg0KICAgICRwID0gU3RhcnQtUHJvY2VzcyBjbWQuZXhlIC1Bcmd1bWVudExpc3QgKCcvYyAiJyArICRjbWQgKyAnIicpIC1XYWl0IC1QYXNzVGhydQ0KICAgIEwgIk9LICAkKCRpdC5sYWJlbCkgOiBkw6lzaW5zdGFsbGV1ciB0ZXJtaW7DqSAoY29kZSAkKCRwLkV4aXRDb2RlKSkiDQp9DQpmdW5jdGlvbiBSZW1vdmUtQXBweCgkaXQpIHsNCiAgICAkbiA9ICRpdC5uYW1lDQogICAgR2V0LUFwcHhQYWNrYWdlIC1BbGxVc2VycyAtTmFtZSAkbiB8IEZvckVhY2gtT2JqZWN0IHsNCiAgICAgICAgdHJ5IHsgUmVtb3ZlLUFwcHhQYWNrYWdlIC1QYWNrYWdlICRfLlBhY2thZ2VGdWxsTmFtZSAtQWxsVXNlcnMgLUVycm9yQWN0aW9uIFN0b3AgfSBjYXRjaCB7IHRyeSB7IFJlbW92ZS1BcHB4UGFja2FnZSAtUGFja2FnZSAkXy5QYWNrYWdlRnVsbE5hbWUgLUVycm9yQWN0aW9uIFN0b3AgfSBjYXRjaCB7IEwgIkVSUiBhcHBsaSAkbiA6ICQoJF8uRXhjZXB0aW9uLk1lc3NhZ2UpIiB9IH0NCiAgICB9DQogICAgR2V0LUFwcHhQcm92aXNpb25lZFBhY2thZ2UgLU9ubGluZSB8IFdoZXJlLU9iamVjdCB7ICRfLkRpc3BsYXlOYW1lIC1lcSAkbiB9IHwgRm9yRWFjaC1PYmplY3QgeyBSZW1vdmUtQXBweFByb3Zpc2lvbmVkUGFja2FnZSAtT25saW5lIC1QYWNrYWdlTmFtZSAkXy5QYWNrYWdlTmFtZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB8IE91dC1OdWxsIH0NCiAgICBpZiAoR2V0LUFwcHhQYWNrYWdlIC1BbGxVc2VycyAtTmFtZSAkbikgeyBMICIuLiAgYXBwbGkgJG4gOiByZXRpcsOpZSBlbiBwYXJ0aWUiIH0gZWxzZSB7IEwgIk9LICBhcHBsaSByZXRpcsOpZSA6ICQoJGl0LmxhYmVsKSIgfQ0KfQ0KDQojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSBzeXN0w6htZQ0KZnVuY3Rpb24gU2V0LVJlZ1ZhbHVlKFtzdHJpbmddJFBhdGgsIFtzdHJpbmddJE5hbWUsICRWYWx1ZSwgW3N0cmluZ10kVHlwZSA9ICdEV29yZCcpIHsNCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoICRQYXRoKSkgeyBOZXctSXRlbSAtUGF0aCAkUGF0aCAtRm9yY2UgfCBPdXQtTnVsbCB9DQogICAgJG9sZCA9IChHZXQtSXRlbVByb3BlcnR5IC1QYXRoICRQYXRoIC1OYW1lICROYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlKS4kTmFtZQ0KICAgIGlmICgkbnVsbCAtZXEgJG9sZCkgeyBSICgiUmVtb3ZlLUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgJFBhdGgpICsgIiAtTmFtZSAiICsgKFEgJE5hbWUpICsgIiAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSIpIH0NCiAgICBlbHNlIHsgUiAoIlNldC1JdGVtUHJvcGVydHkgLVBhdGggIiArIChRICRQYXRoKSArICIgLU5hbWUgIiArIChRICROYW1lKSArICIgLVZhbHVlICIgKyAoUSAoW3N0cmluZ10kb2xkKSkpIH0NCiAgICBOZXctSXRlbVByb3BlcnR5IC1QYXRoICRQYXRoIC1OYW1lICROYW1lIC1WYWx1ZSAkVmFsdWUgLVByb3BlcnR5VHlwZSAkVHlwZSAtRm9yY2UgfCBPdXQtTnVsbA0KfQ0KZnVuY3Rpb24gRGlzYWJsZS1TdmNRdWlldChbc3RyaW5nXSRuKSB7IFNldC1TdmMgKFtwc2N1c3RvbW9iamVjdF1AeyBuYW1lID0gJG47IGNob2ljZSA9ICdkaXNhYmxlJzsgbGFiZWwgPSAkbiB9KSB9DQoNCmZ1bmN0aW9uIERvLVN5cygkaXQpIHsNCiAgICBzd2l0Y2ggKCRpdC5uYW1lKSB7DQogICAgICAgICdoaWJlcm5hdGUnIHsgJiBwb3dlcmNmZy5leGUgL2ggb2ZmOyBSICdwb3dlcmNmZy5leGUgL2ggb24nOyBMICdPSyAgbWlzZSBlbiB2ZWlsbGUgcHJvbG9uZ8OpZSBkw6lzYWN0aXbDqWUnIH0NCiAgICAgICAgJ2RucycgICAgICAgeyAmIGlwY29uZmlnLmV4ZSAvZmx1c2hkbnMgfCBPdXQtTnVsbDsgTCAnT0sgIGNhY2hlIEROUyB2aWTDqScgfQ0KICAgICAgICAncHJlZmV0Y2gnICB7IENsZWFyLUNvbnRlbnRzICIkZW52OndpbmRpclxQcmVmZXRjaCIgfQ0KICAgICAgICAnZXZlbnRsb2dzJyB7ICYgd2V2dHV0aWwuZXhlIGVsIHwgRm9yRWFjaC1PYmplY3QgeyAmIHdldnR1dGlsLmV4ZSBjbCAiJF8iIDI+JG51bGwgfTsgTCAnT0sgIGpvdXJuYXV4IGQnJ8OpdsOpbmVtZW50cyBlZmZhY8OpcycgfQ0KICAgICAgICAncmVzdG9yZXBvaW50cycgew0KICAgICAgICAgICAgJHNjID0gQChHZXQtQ2ltSW5zdGFuY2UgV2luMzJfU2hhZG93Q29weSB8IFNvcnQtT2JqZWN0IEluc3RhbGxEYXRlKQ0KICAgICAgICAgICAgaWYgKCRzYy5Db3VudCAtZ3QgMSkgeyAkc2MgfCBTZWxlY3QtT2JqZWN0IC1GaXJzdCAoJHNjLkNvdW50IC0gMSkgfCBGb3JFYWNoLU9iamVjdCB7IFJlbW92ZS1DaW1JbnN0YW5jZSAtSW5wdXRPYmplY3QgJF8gLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfSB9DQogICAgICAgICAgICBMICJPSyAgYW5jaWVucyBwb2ludHMgZGUgcmVzdGF1cmF0aW9uIHN1cHByaW3DqXMgKCQoW21hdGhdOjpNYXgoMCwgJHNjLkNvdW50IC0gMSkpKSINCiAgICAgICAgfQ0KICAgICAgICAndGh1bWJzJyB7DQogICAgICAgICAgICBTdG9wLVByb2Nlc3MgLU5hbWUgZXhwbG9yZXIgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlOyBTdGFydC1TbGVlcCAyDQogICAgICAgICAgICBHZXQtQ2hpbGRJdGVtIC1QYXRoIChKb2luLVBhdGggJFByb2YgJ0FwcERhdGFcTG9jYWxcTWljcm9zb2Z0XFdpbmRvd3NcRXhwbG9yZXInKSAtRmlsdGVyICcqY2FjaGVfKi5kYicgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgUmVtb3ZlLUl0ZW0gLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgICAgICAgICBSZW1vdmUtSXRlbSAoSm9pbi1QYXRoICRQcm9mICdBcHBEYXRhXExvY2FsXEljb25DYWNoZS5kYicpIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQ0KICAgICAgICAgICAgJHNjcmlwdDpyZXN0YXJ0RXhwbG9yZXIgPSAkdHJ1ZQ0KICAgICAgICAgICAgTCAnT0sgIGNhY2hlIGRlcyBtaW5pYXR1cmVzIGV0IGljw7RuZXMgdmlkw6knDQogICAgICAgIH0NCiAgICAgICAgJ3RlbGVtZXRyeScgew0KICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICdIS0xNOlxTT0ZUV0FSRVxQb2xpY2llc1xNaWNyb3NvZnRcV2luZG93c1xEYXRhQ29sbGVjdGlvbicgJ0FsbG93VGVsZW1ldHJ5JyAwDQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJ0hLTE06XFNPRlRXQVJFXFBvbGljaWVzXE1pY3Jvc29mdFxXaW5kb3dzXERhdGFDb2xsZWN0aW9uJyAnRG9Ob3RTaG93RmVlZGJhY2tOb3RpZmljYXRpb25zJyAxDQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJ0hLTE06XFNPRlRXQVJFXFBvbGljaWVzXE1pY3Jvc29mdFxXaW5kb3dzXEFkdmVydGlzaW5nSW5mbycgJ0Rpc2FibGVkQnlHcm91cFBvbGljeScgMQ0KICAgICAgICAgICAgRGlzYWJsZS1TdmNRdWlldCAnRGlhZ1RyYWNrJzsgRGlzYWJsZS1TdmNRdWlldCAnZG13YXBwdXNoc2VydmljZScNCiAgICAgICAgICAgIEwgJ09LICB0w6lsw6ltw6l0cmllIGTDqXNhY3RpdsOpZScNCiAgICAgICAgfQ0KICAgICAgICAnbm91cGRhdGUnIHsNCiAgICAgICAgICAgICR3dSA9ICdIS0xNOlxTT0ZUV0FSRVxQb2xpY2llc1xNaWNyb3NvZnRcV2luZG93c1xXaW5kb3dzVXBkYXRlJw0KICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICIkd3VcQVUiICdOb0F1dG9VcGRhdGUnIDENCiAgICAgICAgICAgIFNldC1SZWdWYWx1ZSAiJHd1XEFVIiAnTm9BdXRvUmVib290V2l0aExvZ2dlZE9uVXNlcnMnIDENCiAgICAgICAgICAgIFNldC1SZWdWYWx1ZSAkd3UgJ0Rpc2FibGVXaW5kb3dzVXBkYXRlQWNjZXNzJyAxDQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJHd1ICdTZXREaXNhYmxlVVhXVUFjY2VzcycgMQ0KICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICR3dSAnRG9Ob3RDb25uZWN0VG9XaW5kb3dzVXBkYXRlSW50ZXJuZXRMb2NhdGlvbnMnIDENCiAgICAgICAgICAgIFNldC1SZWdWYWx1ZSAkd3UgJ0V4Y2x1ZGVXVURyaXZlcnNJblF1YWxpdHlVcGRhdGUnIDENCiAgICAgICAgICAgIGZvcmVhY2ggKCRzIGluICd3dWF1c2VydicsICdVc29TdmMnLCAnRG9TdmMnKSB7IERpc2FibGUtU3ZjUXVpZXQgJHMgfQ0KICAgICAgICAgICAgZm9yZWFjaCAoJHRwIGluICdcTWljcm9zb2Z0XFdpbmRvd3NcV2luZG93c1VwZGF0ZVwnLCAnXE1pY3Jvc29mdFxXaW5kb3dzXFVwZGF0ZU9yY2hlc3RyYXRvclwnKSB7DQogICAgICAgICAgICAgICAgR2V0LVNjaGVkdWxlZFRhc2sgLVRhc2tQYXRoICR0cCAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB8IFdoZXJlLU9iamVjdCBTdGF0ZSAtbmUgJ0Rpc2FibGVkJyB8IEZvckVhY2gtT2JqZWN0IHsNCiAgICAgICAgICAgICAgICAgICAgdHJ5IHsgRGlzYWJsZS1TY2hlZHVsZWRUYXNrIC1JbnB1dE9iamVjdCAkXyAtRXJyb3JBY3Rpb24gU3RvcCB8IE91dC1OdWxsOyBSICgiRW5hYmxlLVNjaGVkdWxlZFRhc2sgLVRhc2tQYXRoICIgKyAoUSAkXy5UYXNrUGF0aCkgKyAiIC1UYXNrTmFtZSAiICsgKFEgJF8uVGFza05hbWUpICsgIiB8IE91dC1OdWxsIikgfSBjYXRjaCB7fQ0KICAgICAgICAgICAgICAgIH0NCiAgICAgICAgICAgIH0NCiAgICAgICAgICAgIEwgJ09LICBXaW5kb3dzIFVwZGF0ZSBkw6lzYWN0aXbDqScNCiAgICAgICAgfQ0KICAgICAgICAnY2xlYW5tZ3InIHsNCiAgICAgICAgICAgICR2YyA9ICdIS0xNOlxTT0ZUV0FSRVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxFeHBsb3JlclxWb2x1bWVDYWNoZXMnDQogICAgICAgICAgICAjIEphbWFpcyBsZSBkb3NzaWVyIFTDqWzDqWNoYXJnZW1lbnRzIDsgbGEgY29yYmVpbGxlIGV0IFdpbmRvd3Mub2xkIG9udCBsZXVyIHByb3ByZSBjaG9peCBkYW5zIGxhIHBhZ2UNCiAgICAgICAgICAgICRuZXZlciA9ICdEb3dubG9hZHNGb2xkZXInLCAnUmVjeWNsZSBCaW4nLCAnUHJldmlvdXMgSW5zdGFsbGF0aW9ucycNCiAgICAgICAgICAgIGZvcmVhY2ggKCRuIGluICRuZXZlcikgeyBSZW1vdmUtSXRlbVByb3BlcnR5IC1QYXRoICIkdmNcJG4iIC1OYW1lICdTdGF0ZUZsYWdzNjU1MycgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfQ0KICAgICAgICAgICAgR2V0LUNoaWxkSXRlbSAkdmMgfCBXaGVyZS1PYmplY3QgeyAkbmV2ZXIgLW5vdGNvbnRhaW5zICRfLlBTQ2hpbGROYW1lIH0gfCBGb3JFYWNoLU9iamVjdCB7IE5ldy1JdGVtUHJvcGVydHkgLVBhdGggJF8uUFNQYXRoIC1OYW1lICdTdGF0ZUZsYWdzNjU1MycgLVZhbHVlIDIgLVByb3BlcnR5VHlwZSBEV29yZCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfCBPdXQtTnVsbCB9DQogICAgICAgICAgICBMICcuLiAgTmV0dG95YWdlIGRlIGRpc3F1ZSBXaW5kb3dzIGVuIGNvdXJzIChwbHVzaWV1cnMgbWludXRlcyBwb3NzaWJsZXMpJw0KICAgICAgICAgICAgU3RhcnQtUHJvY2VzcyBjbGVhbm1nci5leGUgLUFyZ3VtZW50TGlzdCAnL3NhZ2VydW46NjU1MycgLVdhaXQNCiAgICAgICAgICAgIEwgJ09LICBOZXR0b3lhZ2UgZGUgZGlzcXVlIFdpbmRvd3MgdGVybWluw6knDQogICAgICAgIH0NCiAgICAgICAgJ2Rpc20nICAgICAgeyBMICcuLiAgRElTTSA6IG5ldHRveWFnZSBkZSBXaW5TeFMgKDEwIMOgIDMwIG1pbiknOyAmIERpc20uZXhlIC9PbmxpbmUgL0NsZWFudXAtSW1hZ2UgL1N0YXJ0Q29tcG9uZW50Q2xlYW51cCAvTm9SZXN0YXJ0OyBMICJPSyAgRElTTSB0ZXJtaW7DqSAoY29kZSAkTEFTVEVYSVRDT0RFKSIgfQ0KICAgICAgICAnZGlzbXJlc2V0JyB7IEwgJy4uICBESVNNIDogbmV0dG95YWdlIHByb2ZvbmQgL1Jlc2V0QmFzZSAoMTAgw6AgNDAgbWluKSc7ICYgRGlzbS5leGUgL09ubGluZSAvQ2xlYW51cC1JbWFnZSAvU3RhcnRDb21wb25lbnRDbGVhbnVwIC9SZXNldEJhc2UgL05vUmVzdGFydDsgTCAiT0sgIERJU00gL1Jlc2V0QmFzZSB0ZXJtaW7DqSAoY29kZSAkTEFTVEVYSVRDT0RFKSIgfQ0KICAgICAgICAnY29tcGFjdG9zJyB7IEwgJy4uICBDb21wYWN0T1MgOiBjb21wcmVzc2lvbiBkZXMgZmljaGllcnMgV2luZG93cyAoMTAgw6AgMjAgbWluKSc7ICYgY29tcGFjdC5leGUgL0NvbXBhY3RPUzphbHdheXMgfCBPdXQtTnVsbDsgUiAnY29tcGFjdC5leGUgL0NvbXBhY3RPUzpuZXZlcic7IEwgJ09LICBDb21wYWN0T1MgYWN0aXbDqScgfQ0KICAgIH0NCn0NCg0KIyA9PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQ0KJGl0ZW1zID0gQCgkc2VsLml0ZW1zKQ0KJGJ5Q2hvaWNlID0gJGl0ZW1zIHwgR3JvdXAtT2JqZWN0IGNob2ljZQ0KJGxhYmVsID0gQHsgZGVsZXRlID0gJ1N1cHByaW1lcic7IG1vdmUgPSAnRMOpcGxhY2VyJzsgZGlzYWJsZSA9ICdEw6lzYWN0aXZlcic7IG1hbnVhbCA9ICdQYXNzZXIgZW4gbWFudWVsJzsgdW5pbnN0YWxsID0gJ0TDqXNpbnN0YWxsZXInOyBhcHBseSA9ICdBcHBsaXF1ZXInIH0NCldyaXRlLUhvc3QgJycNCldyaXRlLUhvc3QgJyAgPT09PT09PT09PT09PT09PT09IERFQkFSUkFTID09PT09PT09PT09PT09PT09PScgLUZvcmVncm91bmRDb2xvciBDeWFuDQpmb3JlYWNoICgkZyBpbiAoJGJ5Q2hvaWNlIHwgU29ydC1PYmplY3QgTmFtZSkpIHsNCiAgICAkc3ogPSBbbWF0aF06OlJvdW5kKCgoJGcuR3JvdXAgfCBNZWFzdXJlLU9iamVjdCBzaXplIC1TdW0pLlN1bSkgLyAxR0IsIDEpDQogICAgJGNvbCA9ICdDeWFuJzsgaWYgKCRnLk5hbWUgLWluICdkZWxldGUnLCAndW5pbnN0YWxsJykgeyAkY29sID0gJ1JlZCcgfSBlbHNlaWYgKCRnLk5hbWUgLWluICdkaXNhYmxlJywgJ21hbnVhbCcsICdhcHBseScpIHsgJGNvbCA9ICdZZWxsb3cnIH0NCiAgICBXcml0ZS1Ib3N0ICgiICB7MH0gOiB7MX0gw6lsw6ltZW50KHMpezJ9IiAtZiAkbGFiZWxbJGcuTmFtZV0sICRnLkNvdW50LCAkKGlmICgkc3ogLWd0IDApIHsgIiwgfiRzeiBHbyIgfSBlbHNlIHsgJycgfSkpIC1Gb3JlZ3JvdW5kQ29sb3IgJGNvbA0KICAgIGZvcmVhY2ggKCRpIGluICRnLkdyb3VwKSB7DQogICAgICAgICRleHRyYSA9ICcnOyBpZiAoJGkuY2hvaWNlIC1lcSAnbW92ZScpIHsgJGV4dHJhID0gIiAgLT4gICQoJGkuZGVzdCkiIH0NCiAgICAgICAgV3JpdGUtSG9zdCAiICAgICAgLSAkKCRpLmxhYmVsKSRleHRyYSINCiAgICB9DQp9DQppZiAoJHNlbC5yZXN0b3JlUG9pbnQpIHsgV3JpdGUtSG9zdCAnICArIFBvaW50IGRlIHJlc3RhdXJhdGlvbiBjcsOpw6kgYXZhbnQgZGUgY29tbWVuY2VyJyAtRm9yZWdyb3VuZENvbG9yIEdyZWVuIH0NCldyaXRlLUhvc3QgJycNCldyaXRlLUhvc3QgJyAgTGVzIHN1cHByZXNzaW9ucyBzb250IGTDqWZpbml0aXZlcy4gTGVzIHNlcnZpY2VzLCB0w6JjaGVzLCBkw6ltYXJyYWdlIGV0IHLDqWdsYWdlcyBzb250IHNhdXZlZ2FyZMOpcy4nIC1Gb3JlZ3JvdW5kQ29sb3IgRGFya0dyYXkNCiRvayA9IFJlYWQtSG9zdCAnICBUYXBlIE9VSSBwb3VyIGxhbmNlcicNCmlmICgkb2sgLW5lICdPVUknKSB7IFdyaXRlLUhvc3QgJyAgQW5udWzDqS4gUmllbiBuJydhIMOpdMOpIG1vZGlmacOpLic7IFJlbW92ZS1JdGVtICRCayAtUmVjdXJzZSAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWU7IFJlYWQtSG9zdCAnICBFbnRyw6llIHBvdXIgZmVybWVyJzsgZXhpdCB9DQoNCiRkZWxDYWNoZSA9ICRpdGVtcyB8IFdoZXJlLU9iamVjdCB7ICRfLmNhdCAtZXEgJ2NhY2hlJyAtYW5kICRfLmNob2ljZSAtZXEgJ2RlbGV0ZScgfQ0KaWYgKCRkZWxDYWNoZSkgew0KICAgICRiciA9IEdldC1Qcm9jZXNzIGNocm9tZSwgbXNlZGdlLCBicmF2ZSwgZmlyZWZveCwgb3BlcmEsIHZpdmFsZGksIGRpc2NvcmQsIENvZGUsIHNsYWNrLCBzcG90aWZ5LCBUZWFtcyAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQ0KICAgIGlmICgkYnIpIHsNCiAgICAgICAgV3JpdGUtSG9zdCAoJyAgUHJvZ3JhbW1lcyBvdXZlcnRzIGRvbnQgbGUgY2FjaGUgc2VyYSB2aWTDqSA6ICcgKyAoKCRiciB8IFNlbGVjdC1PYmplY3QgLUV4cGFuZFByb3BlcnR5IFByb2Nlc3NOYW1lIC1VbmlxdWUpIC1qb2luICcsICcpKSAtRm9yZWdyb3VuZENvbG9yIFllbGxvdw0KICAgICAgICBSZWFkLUhvc3QgJyAgRmVybWUtbGVzIChzaW5vbiB1bmUgcGFydGllIGR1IGNhY2hlIHNlcmEgaWdub3LDqWUpLCBwdWlzIGFwcHVpZSBzdXIgRW50csOpZScNCiAgICB9DQp9DQoNCiRkcnYgPSAkU3lzLlN1YnN0cmluZygwLCAxKQ0KJGZyZWVCZWZvcmUgPSBAe307IEdldC1QU0RyaXZlIC1QU1Byb3ZpZGVyIEZpbGVTeXN0ZW0gfCBGb3JFYWNoLU9iamVjdCB7ICRmcmVlQmVmb3JlWyRfLk5hbWVdID0gJF8uRnJlZSB9DQpMICI9PT09PSBEZWJhcnJhcyA6IGTDqWJ1dCAoJCgkaXRlbXMuQ291bnQpIMOpbMOpbWVudHMpID09PT09Ig0KDQppZiAoJHNlbC5yZXN0b3JlUG9pbnQpIHsNCiAgICBMICcuLiAgY3LDqWF0aW9uIGQnJ3VuIHBvaW50IGRlIHJlc3RhdXJhdGlvbicNCiAgICB0cnkgew0KICAgICAgICBFbmFibGUtQ29tcHV0ZXJSZXN0b3JlIC1Ecml2ZSAiJFN5c1wiIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgICAgIE5ldy1JdGVtUHJvcGVydHkgLVBhdGggJ0hLTE06XFNPRlRXQVJFXE1pY3Jvc29mdFxXaW5kb3dzIE5UXEN1cnJlbnRWZXJzaW9uXFN5c3RlbVJlc3RvcmUnIC1OYW1lICdTeXN0ZW1SZXN0b3JlUG9pbnRDcmVhdGlvbkZyZXF1ZW5jeScgLVZhbHVlIDAgLVByb3BlcnR5VHlwZSBEV29yZCAtRm9yY2UgfCBPdXQtTnVsbA0KICAgICAgICBDaGVja3BvaW50LUNvbXB1dGVyIC1EZXNjcmlwdGlvbiAiRGViYXJyYXMgJFN0YW1wIiAtUmVzdG9yZVBvaW50VHlwZSAnTU9ESUZZX1NFVFRJTkdTJyAtRXJyb3JBY3Rpb24gU3RvcA0KICAgICAgICBMICdPSyAgcG9pbnQgZGUgcmVzdGF1cmF0aW9uIGNyw6nDqScNCiAgICB9IGNhdGNoIHsgTCAiRVJSIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBpbXBvc3NpYmxlIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0NCn0NCg0KZnVuY3Rpb24gUGljayhbc3RyaW5nW11dJGtpbmRzLCBbc3RyaW5nW11dJGNob2ljZXMpIHsgcmV0dXJuIEAoJGl0ZW1zIHwgV2hlcmUtT2JqZWN0IHsgJGtpbmRzIC1jb250YWlucyAkXy5raW5kIC1hbmQgJGNob2ljZXMgLWNvbnRhaW5zICRfLmNob2ljZSB9KSB9DQoNCiMgMS4gUHJvZ3JhbW1lcyBldCBhcHBsaWNhdGlvbnMgKGwndXRpbGlzYXRldXIgZXN0IHByw6lzZW50IHBvdXIgbGVzIGFzc2lzdGFudHMpDQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ3Byb2dyYW0nICd1bmluc3RhbGwnKSkgeyBVbmluc3RhbGwtUHJvZ3JhbSAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdhcHB4JyAndW5pbnN0YWxsJykpICAgIHsgUmVtb3ZlLUFwcHggJGl0IH0NCiMgMi4gU3VwcHJlc3Npb25zIGRlIGZpY2hpZXJzDQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2NsZWFyJywgJ2tub3duJyAnZGVsZXRlJykpICAgICAgICAgICB7DQogICAgZm9yZWFjaCAoJHAgaW4gJGl0LnBhdGhzKSB7DQogICAgICAgIGlmICgkaXQua2luZCAtZXEgJ2NsZWFyJyAtYW5kICRpdC5jYXQgLWVxICdjbGVhbicgLWFuZCAoU3BsaXQtUGF0aCAkcCAtTGVhZikgLWVxICdUZW1wJykgeyBDbGVhci1PbGQgJHAgKEdldC1EYXRlKS5BZGRIb3VycygtMjQpOyBMICJPSyAgdmlkw6kgKHNhdWYgbGVzIGZpY2hpZXJzIGRlIG1vaW5zIGRlIDI0IGgpIDogJHAiIH0NCiAgICAgICAgZWxzZSB7IENsZWFyLUNvbnRlbnRzICRwIH0NCiAgICB9DQp9DQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2RlbGRpcicgJ2RlbGV0ZScpKSAgICAgICAgICAgICAgICAgICB7IGZvcmVhY2ggKCRwIGluICRpdC5wYXRocykgeyBSZW1vdmUtUHJvdGVjdGVkICRwIH0gfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdkZWxmaWxlJywgJ2ZpbGVzJywgJ2ZpbGUnLCAnZGlyJywgJ2RpcmxpbmsnLCAnZGlybGlua2RlbCcgJ2RlbGV0ZScgfCBXaGVyZS1PYmplY3QgeyAkXy5jYXQgLW5lICdkdXBzJyB9KSkgeyBmb3JlYWNoICgkcCBpbiAkaXQucGF0aHMpIHsgUmVtb3ZlLUFueSAkcCB9IH0NCiMgRG91YmxvbnMgZW4gZGVybmllciA6IHNpIGwnb3JpZ2luYWwgdmllbnQgZCfDqnRyZSBzdXBwcmltw6kgcGFyIHVuIGF1dHJlIGNob2l4LCBsYSBjb3BpZSBlc3QgZ2FyZMOpZQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdmaWxlJyAnZGVsZXRlJyB8IFdoZXJlLU9iamVjdCB7ICRfLmNhdCAtZXEgJ2R1cHMnIH0pKSB7IFJlbW92ZS1EdXBsaWNhdGUgJGl0IH0NCmZvcmVhY2ggKCRpdCBpbiAoUGljayAncmVjeWNsZScgJ2RlbGV0ZScpKSAgICAgICAgICAgICAgICAgIHsgQ2xlYXItUmVjeWNsZUJpbiAtRHJpdmVMZXR0ZXIgJGl0LmV4dHJhIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZTsgTCAiT0sgIGNvcmJlaWxsZSBkdSBkaXNxdWUgJCgkaXQuZXh0cmEpOiB2aWTDqWUiIH0NCiMgMy4gU2VydmljZXMsIGTDqW1hcnJhZ2UsIHTDomNoZXMNCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnc3ZjJyAnbWFudWFsJywgJ2Rpc2FibGUnLCAnZGVsZXRlJykpIHsgU2V0LVN2YyAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdzdGFydHVwJyAnZGlzYWJsZScsICdkZWxldGUnKSkgICAgICAgeyBTZXQtU3RhcnR1cCAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICd0YXNrJyAnZGlzYWJsZScsICdkZWxldGUnKSkgICAgICAgICAgeyBTZXQtVGFzayAkaXQgfQ0KIyA0LiBSw6lnbGFnZXMgc3lzdMOobWUgcmFwaWRlcw0KJGhlYXZ5ID0gQCgnY2xlYW5tZ3InLCAnZGlzbScsICdkaXNtcmVzZXQnLCAnY29tcGFjdG9zJykNCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnc3lzJyAnYXBwbHknIHwgV2hlcmUtT2JqZWN0IHsgJGhlYXZ5IC1ub3Rjb250YWlucyAkXy5uYW1lIH0pKSB7IERvLVN5cyAkaXQgfQ0KIyA1LiBEw6lwbGFjZW1lbnRzDQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2ZpbGUnLCAnZmlsZXMnICdtb3ZlJykpICAgICAgICB7IE1vdmUtRmlsZXMgJGl0IH0NCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnZGlyJyAnbW92ZScpKSAgICAgICAgICAgICAgICAgIHsgTW92ZS1QbGFpbkRpciAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdkaXJsaW5rJywgJ2RpcmxpbmtkZWwnICdtb3ZlJykpIHsgTW92ZS1XaXRoTGluayAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdrbm93bicgJ21vdmUnKSkgICAgICAgICAgICAgICAgeyBNb3ZlLUtub3duRm9sZGVyICRpdCB9DQojIDYuIE9ww6lyYXRpb25zIGxvbmd1ZXMNCmZvcmVhY2ggKCRuIGluICRoZWF2eSkgeyBmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ3N5cycgJ2FwcGx5JyB8IFdoZXJlLU9iamVjdCB7ICRfLm5hbWUgLWVxICRuIH0pKSB7IERvLVN5cyAkaXQgfSB9DQoNCmlmICgkc2NyaXB0OnJlc3RhcnRFeHBsb3JlcikgeyBTdG9wLVByb2Nlc3MgLU5hbWUgZXhwbG9yZXIgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlOyBTdGFydC1TbGVlcCAyOyBpZiAoLW5vdCAoR2V0LVByb2Nlc3MgZXhwbG9yZXIgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUpKSB7IFN0YXJ0LVByb2Nlc3MgZXhwbG9yZXIuZXhlIH07IEwgJ09LICBFeHBsb3JhdGV1ciByZWTDqW1hcnLDqScgfQ0KDQpMICc9PT09PSBUZXJtaW7DqSA9PT09PScNCkdldC1QU0RyaXZlIC1QU1Byb3ZpZGVyIEZpbGVTeXN0ZW0gfCBXaGVyZS1PYmplY3QgeyAkZnJlZUJlZm9yZS5Db250YWluc0tleSgkXy5OYW1lKSB9IHwgRm9yRWFjaC1PYmplY3Qgew0KICAgICRkID0gW21hdGhdOjpSb3VuZCgoJF8uRnJlZSAtICRmcmVlQmVmb3JlWyRfLk5hbWVdKSAvIDFHQiwgMikNCiAgICBpZiAoW21hdGhdOjpBYnMoJGQpIC1nZSAwLjAxKSB7IEwgKCIgICAgIERpc3F1ZSB7MH06IHsxfSBHbyB7Mn0iIC1mICRfLk5hbWUsIFttYXRoXTo6QWJzKCRkKSwgJChpZiAoJGQgLWdlIDApIHsgJ2xpYsOpcsOpcycgfSBlbHNlIHsgJ3V0aWxpc8OpcyAoZmljaGllcnMgZMOpcGxhY8OpcyBpY2kpJyB9KSkgfQ0KfQ0KV3JpdGUtSG9zdCAnJw0KV3JpdGUtSG9zdCAiICBKb3VybmFsIGV0IHNhdXZlZ2FyZGVzIDogJEJrIiAtRm9yZWdyb3VuZENvbG9yIEdyZWVuDQppZiAoJHNjcmlwdDpyZXN0b3JlSW5pdCkgeyBXcml0ZS1Ib3N0ICIgIFBvdXIgYW5udWxlciBsZXMgY2hhbmdlbWVudHMgc3lzdMOobWUgOiAkUmVzdG9yZSIgLUZvcmVncm91bmRDb2xvciBHcmVlbiB9DQpXcml0ZS1Ib3N0ICcgIFVuIHJlZMOpbWFycmFnZSBlc3QgY29uc2VpbGzDqS4nDQpSZWFkLUhvc3QgJyAgQXBwdWllIHN1ciBFbnRyw6llIHBvdXIgZmVybWVyJw0KPC9zY3JpcHQ+Cgo8c2NyaXB0Pgpjb25zdCBEQVRBID0gLypfX0RBVEFfXyovbnVsbDsKY29uc3QgR1JPVVBTID0gWwogIHsgdGl0bGU6J0ZpY2hpZXJzJywgc2VjczpbCiAgICB7Y2F0OidjbGVhbicsICAgICAgdGl0bGU6J1RlbXBvcmFpcmVzIGV0IHJlc3RlcyBkZSBXaW5kb3dzJywgZGVzYzonU2FucyByaXNxdWUgw6Agc3VwcHJpbWVyLid9LAogICAge2NhdDonY2FjaGUnLCAgICAgIHRpdGxlOidDYWNoZXMnLCBkZXNjOidOYXZpZ2F0ZXVycywgb3V0aWxzIGRlIGTDqXZlbG9wcGVtZW50LCBqZXV4LiBUb3V0IHNlIHJlY29uc3RydWl0LiBMZSBzY3JpcHQgZGVtYW5kZXJhIGRlIGZlcm1lciBsZXMgbmF2aWdhdGV1cnMuJ30sCiAgICB7Y2F0Oidrbm93bicsICAgICAgdGl0bGU6J0Rvc3NpZXJzIHBlcnNvbm5lbHMnLCBkZXNjOidEw6lwbGFjZXIgOiB0b3V0IGxlIGRvc3NpZXIgdmEgc3VyIGxhIGRlc3RpbmF0aW9uIGV0IFdpbmRvd3MgbFwndXRpbGlzZXJhIGzDoC4gVmlkZXIgOiBzdXBwcmltZSB0b3V0IHNvbiBjb250ZW51Lid9LAogICAge2NhdDonY29udGVudCcsICAgIHRpdGxlOidDb250ZW51IGRlcyBkb3NzaWVycyBwZXJzb25uZWxzICg+IDEwMCBNbyknLCBkZXNjOidGaWNoaWVycyBldCBzb3VzLWRvc3NpZXJzIGRlIFTDqWzDqWNoYXJnZW1lbnRzLCBCdXJlYXUsIFZpZMOpb3PigKYgw6AgdHJpZXIgdW4gcGFyIHVuLid9LAogICAge2NhdDonaW5zdGFsbGVycycsIHRpdGxlOidBbmNpZW5zIGluc3RhbGxhdGV1cnMnLCBkZXNjOicnfSwKICAgIHtjYXQ6J2R1cHMnLCAgICAgICB0aXRsZTonRG91YmxvbnMnLCBkZXNjOidGaWNoaWVycyBkZSBtw6ptZSB0YWlsbGUgZXQgYXUgY29udGVudSBpZGVudGlxdWUgZFwnYXByw6hzIHBsdXNpZXVycyDDqWNoYW50aWxsb25zLiBBdmFudCBkZSBzdXBwcmltZXIgdW5lIGNvcGllLCBsZSBzY3JpcHQgbGEgY29tcGFyZSBhdSBjb21wbGV0IGF2ZWMgbFwnb3JpZ2luYWwsIGV0IGxhIGdhcmRlIMOgIGxhIG1vaW5kcmUgZGlmZsOpcmVuY2UuJ30sCiAgICB7Y2F0OidiaWdmaWxlJywgICAgdGl0bGU6J0dyb3MgZmljaGllcnMnLCBkZXNjOidTdXIgdG91cyBsZXMgZGlzcXVlcyBhbmFseXPDqXMuJ30sCiAgICB7Y2F0Oidmb2xkZXInLCAgICAgdGl0bGU6J0dyb3MgZG9zc2llcnMgZHUgZGlzcXVlIFdpbmRvd3MnLCBkZXNjOidEw6lwbGFjZXIgbGFpc3NlIHVuIGxpZW4gw6AgbFwnYW5jaWVuIGVtcGxhY2VtZW50IDogcHJvZ3JhbW1lcyBldCByYWNjb3VyY2lzIGNvbnRpbnVlbnQgZGUgZm9uY3Rpb25uZXIuJ30sCiAgICB7Y2F0Oidkcml2ZXMnLCAgICAgdGl0bGU6J0dyb3MgZG9zc2llcnMgZGVzIGF1dHJlcyBkaXNxdWVzJywgZGVzYzonRMOpcGxhY2VtZW50IHNpbXBsZSAoc2FucyBsaWVuKSB2ZXJzIGxhIGRlc3RpbmF0aW9uIGNob2lzaWUuJ30sCiAgICB7Y2F0OidhcHAnLCAgICAgICAgdGl0bGU6J1Byb2dyYW1tZXMgZXQgZG9ubsOpZXMgZFwnYXBwbGljYXRpb25zIHZvbHVtaW5ldXgnLCBkZXNjOidEw6lwbGFjZW1lbnQgYXZlYyBsaWVuLiBGZXJtZSBsZSBwcm9ncmFtbWUgYXZhbnQuIFBvdXIgcmV0aXJlciB1biBwcm9ncmFtbWUsIHV0aWxpc2UgcGx1dMO0dCBsYSBzZWN0aW9uIMKrIFByb2dyYW1tZXMgaW5zdGFsbMOpcyDCuy4nfQogIF19LAogIHsgdGl0bGU6J1N5c3TDqG1lJywgc2VjczpbCiAgICB7Y2F0OidzeXMnLCAgICAgIHRpdGxlOidPcHRpb25zIGRlIG5ldHRveWFnZSBzeXN0w6htZScsIGRlc2M6Jyd9LAogICAge2NhdDoncHJvZ3JhbScsICB0aXRsZTonUHJvZ3JhbW1lcyBpbnN0YWxsw6lzJywgZGVzYzonRMOpc2luc3RhbGxlciBsYW5jZSBsZSBkw6lzaW5zdGFsbGV1ciBkdSBwcm9ncmFtbWUgKGNlcnRhaW5zIGRlbWFuZGVudCBxdWVscXVlcyBjbGljcykuJ30sCiAgICB7Y2F0OidhcHB4JywgICAgIHRpdGxlOidBcHBsaWNhdGlvbnMgV2luZG93cyBwcsOpaW5zdGFsbMOpZXMnLCBkZXNjOidSZXRpcsOpZXMgcG91ciB0b3VzIGxlcyB1dGlsaXNhdGV1cnMgZXQgcG91ciBsZXMgZnV0dXJzIGNvbXB0ZXMuIFLDqWluc3RhbGxhYmxlcyBkZXB1aXMgbGUgTWljcm9zb2Z0IFN0b3JlLid9LAogICAge2NhdDonc3RhcnR1cCcsICB0aXRsZTonUHJvZ3JhbW1lcyBhdSBkw6ltYXJyYWdlJywgZGVzYzonRMOpc2FjdGl2ZXIgPSBjb21tZSBkYW5zIGxlIEdlc3Rpb25uYWlyZSBkZXMgdMOiY2hlcy4gU3VwcHJpbWVyID0gbFwnZW50csOpZSBlc3QgcmV0aXLDqWUgKHNhdXZlZ2FyZMOpZSBwb3VyIHJlc3RhdXJhdGlvbikuJ30sCiAgICB7Y2F0OidzdmMtcmVjJywgIHRpdGxlOidTZXJ2aWNlcyBXaW5kb3dzIHNvdXZlbnQgaW51dGlsZXMnLCBkZXNjOidEw6lzYWN0aXZlciBlc3QgcsOpdmVyc2libGUgYXZlYyBsZSBzY3JpcHQgZGUgcmVzdGF1cmF0aW9uLid9LAogICAge2NhdDonc3ZjLTNwJywgICB0aXRsZTonU2VydmljZXMgZGVzIHByb2dyYW1tZXMgaW5zdGFsbMOpcycsIGRlc2M6J1N1cHByaW1lciByZXRpcmUgbGUgc2VydmljZSAodW5lIGNvcGllIC5yZWcgZXN0IHNhdXZlZ2FyZMOpZSkuJ30sCiAgICB7Y2F0OidzdmMtbXMnLCAgIHRpdGxlOidBdXRyZXMgc2VydmljZXMgV2luZG93cyAoYXZhbmPDqSknLCBkZXNjOidMZXMgc2VydmljZXMgdml0YXV4IHNvbnQgZXhjbHVzIGRlIGxhIGxpc3RlLicsIHdhcm46J01vZGlmaWVyIG91IHN1cHByaW1lciB1biBzZXJ2aWNlIFdpbmRvd3MgcGV1dCBjYXNzZXIgdW5lIGZvbmN0aW9uIChzb24sIHLDqXNlYXUsIGltcHJlc3Npb24sIG1pc2VzIMOgIGpvdXLigKYpLiBDaGFuZ2Ugc2V1bGVtZW50IGNlIHF1ZSB0dSBjb25uYWlzLiBVbmUgc2F1dmVnYXJkZSBldCB1biBzY3JpcHQgZGUgcmVzdGF1cmF0aW9uIHNvbnQgY3LDqcOpcy4nfSwKICAgIHtjYXQ6J3Rhc2stdGVsJywgdGl0bGU6J1TDomNoZXMgcGxhbmlmacOpZXMgZGUgdMOpbMOpbcOpdHJpZSBNaWNyb3NvZnQnLCBkZXNjOicnfSwKICAgIHtjYXQ6J3Rhc2snLCAgICAgdGl0bGU6J1TDomNoZXMgcGxhbmlmacOpZXMgZGVzIHByb2dyYW1tZXMgaW5zdGFsbMOpcycsIGRlc2M6J01pc2VzIMOgIGpvdXIgYXV0b21hdGlxdWVzLCBjb2xsZWN0ZSBkZSBkb25uw6llcywgbGFuY2V1cnPigKYgU3VwcHJpbWVyIHNhdXZlZ2FyZGUgbGEgdMOiY2hlIGVuIFhNTC4nfQogIF19Cl07CmNvbnN0IExCTCA9IHsgc2tpcDonSWdub3JlcicsIGRlbGV0ZTonU3VwcHJpbWVyJywgbW92ZTonRMOpcGxhY2VyJywgbWFudWFsOidEw6ltYXJyYWdlIG1hbnVlbCcsIGRpc2FibGU6J0TDqXNhY3RpdmVyJywgdW5pbnN0YWxsOidEw6lzaW5zdGFsbGVyJywgYXBwbHk6J0FwcGxpcXVlcicgfTsKY29uc3QgU1BBQ0VfRlJFRSA9IG5ldyBTZXQoWydkZWxldGUnLCd1bmluc3RhbGwnXSk7CmNvbnN0IGJ5SWQgPSB7fTsgY29uc3Qgcm93cyA9IFtdOyBjb25zdCBzZWNzID0gW107CgpmdW5jdGlvbiBmbXQoYil7IGlmKCFiKSByZXR1cm4gJyc7IGlmKGI+PTEwNzM3NDE4MjQpIHJldHVybiAoYi8xMDczNzQxODI0KS50b0ZpeGVkKDEpKycgR28nOyBpZihiPj0xMDQ4NTc2KSByZXR1cm4gTWF0aC5yb3VuZChiLzEwNDg1NzYpKycgTW8nOyByZXR1cm4gTWF0aC5tYXgoMSxNYXRoLnJvdW5kKGIvMTAyNCkpKycgS28nOyB9CmZ1bmN0aW9uIGVzYyhzKXsgcmV0dXJuIFN0cmluZyhzPT1udWxsPycnOnMpLnJlcGxhY2UoL1smPD4iXS9nLGM9Pih7JyYnOicmYW1wOycsJzwnOicmbHQ7JywnPic6JyZndDsnLCciJzonJnF1b3Q7J31bY10pKTsgfQpmdW5jdGlvbiByb290KCl7IGxldCByID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2Rlc3RSb290JykudmFsdWUudHJpbSgpOyBpZiAociAmJiAhci5lbmRzV2l0aCgnXFwnKSkgciArPSAnXFwnOyByZXR1cm4gcjsgfQpmdW5jdGlvbiBkZWZEZXN0KGl0KXsgcmV0dXJuIGl0LnJlbCA/IHJvb3QoKSArIGl0LnJlbCA6ICcnOyB9CmZ1bmN0aW9uIG9wdExhYmVsKGl0LCBhKXsKICBpZiAoYT09PSdkZWxldGUnICYmIGl0LmtpbmQ9PT0na25vd24nKSByZXR1cm4gJ1ZpZGVyIChzdXBwcmltZXIgbGUgY29udGVudSknOwogIGlmIChhPT09J2RlbGV0ZScgJiYgaXQua2luZD09PSdzdmMnKSByZXR1cm4gJ1N1cHByaW1lciBsZSBzZXJ2aWNlJzsKICBpZiAoYT09PSdtb3ZlJyAmJiAoaXQua2luZD09PSdkaXJsaW5rJ3x8aXQua2luZD09PSdkaXJsaW5rZGVsJykpIHJldHVybiAnRMOpcGxhY2VyIChnYXJkZXIgdW4gbGllbiknOwogIHJldHVybiBMQkxbYV07Cn0KCmZ1bmN0aW9uIHJlbmRlcigpewogIGNvbnN0IG0gPSBEQVRBLm1ldGE7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ21ldGEnKS5pbm5lckhUTUwgPSBgJHtlc2MobS5jb21wdXRlcil9IMK3ICR7ZXNjKG0udXNlcil9IMK3ICR7ZXNjKG0ub3MpfTxicj5BbmFseXNlIGR1ICR7ZXNjKG0uZGF0ZSl9IMK3ICR7TnVtYmVyKG0uZmlsZXN8fDApLnRvTG9jYWxlU3RyaW5nKCdmci1DQScpfSBmaWNoaWVycyBwYXJjb3VydXMgwrcgdiR7ZXNjKG0udmVyc2lvbil9YDsKICBjb25zdCBkaXNrcyA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdkaXNrcycpLCBkcml2ZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdkcml2ZScpOwogIGNvbnN0IG90aGVycyA9IG0uZGlza3MuZmlsdGVyKGQ9PmQubmFtZS50b1VwcGVyQ2FzZSgpIT09bS5zeXNEcml2ZS50b1VwcGVyQ2FzZSgpKS5zb3J0KChhLGIpPT4oYS52aXJ0dWFsPzE6MCktKGIudmlydHVhbD8xOjApIHx8IGIuZnJlZS1hLmZyZWUpOwogIGZvciAoY29uc3QgZCBvZiBtLmRpc2tzKSB7CiAgICBjb25zdCB1c2VkID0gZC50b3RhbCA/IChkLnRvdGFsLWQuZnJlZSkvZC50b3RhbCoxMDAgOiAwOwogICAgZGlza3MuaW5zZXJ0QWRqYWNlbnRIVE1MKCdiZWZvcmVlbmQnLCBgPGRpdiBjbGFzcz0iZGlzayI+JHtlc2MoZC5uYW1lKX0gJHtlc2MoZC5sYWJlbHx8JycpfSR7ZC5uYW1lLnRvVXBwZXJDYXNlKCk9PT1tLnN5c0RyaXZlLnRvVXBwZXJDYXNlKCk/JyAoV2luZG93cyknOicnfSDigJQgPGI+JHtmbXQoZC5mcmVlKXx8JzAnfTwvYj4gbGlicmVzIC8gJHtmbXQoZC50b3RhbCl9PGRpdiBjbGFzcz0iYmFyIj48aSBzdHlsZT0id2lkdGg6JHt1c2VkLnRvRml4ZWQoMCl9JSI+PC9pPjwvZGl2PjwvZGl2PmApOwogIH0KICBmb3IgKGNvbnN0IGQgb2Ygb3RoZXJzKSBkcml2ZS5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsIGA8b3B0aW9uIHZhbHVlPSIke2VzYyhkLm5hbWUpfVxcIj4ke2VzYyhkLm5hbWUpfSAke2VzYyhkLmxhYmVsfHwnJyl9JHtkLnZpcnR1YWw/JyDCtyB2aXJ0dWVsIG91IGluZm9udWFnaXF1ZSc6Jyd9ICgke2ZtdChkLmZyZWUpfHwnMCd9IGxpYnJlcyk8L29wdGlvbj5gKTsKICBkcml2ZS5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsICc8b3B0aW9uIHZhbHVlPSIiPkF1dHJlIGVtcGxhY2VtZW50IChjaGVtaW4gb3UgcsOpc2VhdSnigKY8L29wdGlvbj4nKTsKICBjb25zdCBkciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdkZXN0Um9vdCcpOwogIGRyLnZhbHVlID0gZHJpdmUudmFsdWUgfHwgJyc7IGRyLnBsYWNlaG9sZGVyID0gJ2V4LiBFOlxcICBvdSAgXFxcXE5BU1xccGFydGFnZVxcJzsKICBkcml2ZS5vbmNoYW5nZSA9ICgpID0+IHsgaWYgKGRyaXZlLnZhbHVlKSBkci52YWx1ZSA9IGRyaXZlLnZhbHVlOyBlbHNlIHsgZHIudmFsdWU9Jyc7IGRyLmZvY3VzKCk7IH0gcmVmcmVzaERlc3RzKCk7IH07CiAgZHIub25pbnB1dCA9IHJlZnJlc2hEZXN0czsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZmlsdGVyJykub25pbnB1dCA9IGFwcGx5RmlsdGVyOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdvbmx5Q2hvc2VuJykub25jaGFuZ2UgPSBhcHBseUZpbHRlcjsKCiAgY29uc3QgbmF2ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ25hdicpLCBob3N0ID0gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ3NlY3Rpb25zJyk7CiAgZm9yIChjb25zdCBnIG9mIEdST1VQUykgewogICAgbmF2Lmluc2VydEFkamFjZW50SFRNTCgnYmVmb3JlZW5kJywgYDxoND4ke2VzYyhnLnRpdGxlKX08L2g0PmApOwogICAgZm9yIChjb25zdCBzIG9mIGcuc2VjcykgewogICAgICBjb25zdCBpdHMgPSBEQVRBLml0ZW1zLmZpbHRlcihpPT5pLmNhdD09PXMuY2F0KTsKICAgICAgaWYgKCFpdHMubGVuZ3RoKSBjb250aW51ZTsKICAgICAgaWYgKCFbJ3Byb2dyYW0nLCdhcHB4Jywnc3RhcnR1cCcsJ3N2Yy1yZWMnLCdzdmMtM3AnLCdzdmMtbXMnLCd0YXNrJywndGFzay10ZWwnLCdzeXMnXS5pbmNsdWRlcyhzLmNhdCkpIGl0cy5zb3J0KChhLGIpPT5iLnNpemUtYS5zaXplKTsKICAgICAgY29uc3QgYWN0cyA9IFsuLi5uZXcgU2V0KGl0cy5mbGF0TWFwKGk9PmkuYWxsb3dlZCkpXTsKICAgICAgY29uc3Qgc2VjID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnc2VjdGlvbicpOyBzZWMuaWQgPSAncy0nK3MuY2F0OwogICAgICBzZWMuaW5uZXJIVE1MID0gYDxkaXYgY2xhc3M9InNoIj48aDI+JHtlc2Mocy50aXRsZSl9PC9oMj48c3BhbiBjbGFzcz0idG90Ij48L3NwYW4+CiAgICAgICAgJHthY3RzLm1hcChhPT5gPGJ1dHRvbiBkYXRhLWE9IiR7YX0iPlRvdXQgOiAke2VzYyhMQkxbYV0pfTwvYnV0dG9uPmApLmpvaW4oJycpfTxidXR0b24gZGF0YS1hPSJza2lwIj5Ub3V0IGlnbm9yZXI8L2J1dHRvbj48YnV0dG9uIGRhdGEtYT0iZGVmIj5QYXIgZMOpZmF1dDwvYnV0dG9uPjwvZGl2PgogICAgICAgICR7cy5kZXNjP2A8cCBjbGFzcz0iZGVzYyI+JHtlc2Mocy5kZXNjKX08L3A+YDonJ30ke3Mud2Fybj9gPGRpdiBjbGFzcz0id2FybmJveCI+JHtlc2Mocy53YXJuKX08L2Rpdj5gOicnfTxkaXYgY2xhc3M9Imxpc3QiPjwvZGl2PmA7CiAgICAgIGNvbnN0IGxpc3QgPSBzZWMucXVlcnlTZWxlY3RvcignLmxpc3QnKTsKICAgICAgZm9yIChjb25zdCBpdCBvZiBpdHMpIHsKICAgICAgICBieUlkW2l0LmlkXSA9IGl0OwogICAgICAgIGNvbnN0IHN1YiA9IFtdOwogICAgICAgIGlmIChpdC5wYXRocyAmJiBpdC5wYXRocy5sZW5ndGggJiYgaXQua2luZCE9PSdzdGFydHVwJykgc3ViLnB1c2goaXQucGF0aHMuc2xpY2UoMCwzKS5tYXAoZXNjKS5qb2luKCc8YnI+JykgKyAoaXQucGF0aHMubGVuZ3RoPjM/YDxicj7igKYgZXQgJHtpdC5wYXRocy5sZW5ndGgtM30gYXV0cmVzYDonJykpOwogICAgICAgIGlmIChpdC5pbmZvKSBzdWIucHVzaChlc2MoaXQuaW5mbykpOwogICAgICAgIGNvbnN0IHJvdyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOyByb3cuY2xhc3NOYW1lPSdyb3cnOyByb3cuZGF0YXNldC5pZCA9IGl0LmlkOwogICAgICAgIHJvdy5fdGV4dCA9IChpdC5sYWJlbCsnICcrKGl0LnBhdGhzfHxbXSkuam9pbignICcpKycgJysoaXQuaW5mb3x8JycpKycgJysoaXQubmFtZXx8JycpKS50b0xvd2VyQ2FzZSgpOwogICAgICAgIHJvdy5pbm5lckhUTUwgPSBgPGRpdiBjbGFzcz0idCI+PGI+JHtlc2MoaXQubGFiZWwpfTwvYj4ke2l0LnJlYz8nPHNwYW4gY2xhc3M9InJlYyI+Y29uc2VpbGzDqTwvc3Bhbj4nOicnfTxzbWFsbD4ke3N1Yi5qb2luKCc8YnI+Jyl9PC9zbWFsbD4ke2l0Lm5vdGU/YDxlbT4ke2VzYyhpdC5ub3RlKX08L2VtPmA6Jyd9PC9kaXY+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJzeiI+JHtmbXQoaXQuc2l6ZSl9PC9kaXY+CiAgICAgICAgICA8c2VsZWN0PiR7Wydza2lwJywuLi5pdC5hbGxvd2VkXS5tYXAoYT0+YDxvcHRpb24gdmFsdWU9IiR7YX0iPiR7ZXNjKG9wdExhYmVsKGl0LGEpKX08L29wdGlvbj5gKS5qb2luKCcnKX08L3NlbGVjdD4KICAgICAgICAgIDxkaXYgY2xhc3M9ImRzdCI+dmVycyA8aW5wdXQgc3BlbGxjaGVjaz0iZmFsc2UiPjwvZGl2PmA7CiAgICAgICAgY29uc3Qgc2VsID0gcm93LnF1ZXJ5U2VsZWN0b3IoJ3NlbGVjdCcpLCBpbnAgPSByb3cucXVlcnlTZWxlY3RvcignLmRzdCBpbnB1dCcpOwogICAgICAgIHNlbC52YWx1ZSA9IGl0LmRlZiB8fCAnc2tpcCc7CiAgICAgICAgaW5wLnZhbHVlID0gZGVmRGVzdChpdCk7IGlucC5kYXRhc2V0LmF1dG8gPSAnMSc7CiAgICAgICAgaW5wLm9uaW5wdXQgPSAoKSA9PiB7IGlucC5kYXRhc2V0LmF1dG8gPSBpbnAudmFsdWUudHJpbSgpID8gJzAnIDogJzEnOyB9OwogICAgICAgIGlucC5vbmJsdXIgPSAoKSA9PiB7IGlmICghaW5wLnZhbHVlLnRyaW0oKSkgeyBpbnAudmFsdWUgPSBkZWZEZXN0KGl0KTsgaW5wLmRhdGFzZXQuYXV0bz0nMSc7IH0gfTsKICAgICAgICBzZWwub25jaGFuZ2UgPSAoKSA9PiB7IHBhaW50KHJvdyk7IHVwZGF0ZSgpOyB9OwogICAgICAgIHBhaW50KHJvdyk7IGxpc3QuYXBwZW5kQ2hpbGQocm93KTsgcm93cy5wdXNoKHJvdyk7CiAgICAgIH0KICAgICAgc2VjLnF1ZXJ5U2VsZWN0b3JBbGwoJy5zaCBidXR0b24nKS5mb3JFYWNoKGI9PmIub25jbGljaz0oKT0+ewogICAgICAgIGxpc3QucXVlcnlTZWxlY3RvckFsbCgnLnJvdzpub3QoLmhpZGUpJykuZm9yRWFjaChyPT57IGNvbnN0IGl0ID0gYnlJZFtyLmRhdGFzZXQuaWRdLCBzID0gci5xdWVyeVNlbGVjdG9yKCdzZWxlY3QnKTsKICAgICAgICAgIGNvbnN0IGEgPSBiLmRhdGFzZXQuYTsgcy52YWx1ZSA9IGE9PT0nZGVmJyA/IChpdC5kZWZ8fCdza2lwJykgOiAoYT09PSdza2lwJ3x8aXQuYWxsb3dlZC5pbmNsdWRlcyhhKSkgPyBhIDogcy52YWx1ZTsgcGFpbnQocik7IH0pOwogICAgICAgIHVwZGF0ZSgpOwogICAgICB9KTsKICAgICAgc2VjLl90b3QgPSBzZWMucXVlcnlTZWxlY3RvcignLnRvdCcpOyBzZWMuX2xpc3QgPSBsaXN0OwogICAgICBjb25zdCBsaW5rID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnYScpOyBsaW5rLmhyZWYgPSAnI3MtJytzLmNhdDsgbGluay5pbm5lckhUTUwgPSBgPHNwYW4+JHtlc2Mocy50aXRsZSl9PC9zcGFuPjxiPjwvYj5gOwogICAgICBzZWMuX25hdiA9IGxpbmsucXVlcnlTZWxlY3RvcignYicpOyBuYXYuYXBwZW5kQ2hpbGQobGluayk7CiAgICAgIGhvc3QuYXBwZW5kQ2hpbGQoc2VjKTsgc2Vjcy5wdXNoKHNlYyk7CiAgICB9CiAgfQogIG5hdi5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsICc8aDQ+UHJvamV0PC9oND48YSBocmVmPSJodHRwczovL2dpdGh1Yi5jb20vZnJhbmt5ZG9vZHkvZGViYXJyYXMiIHRhcmdldD0iX2JsYW5rIiByZWw9Im5vb3BlbmVyIj48c3Bhbj5EZWJhcnJhcyBzdXIgR2l0SHViPC9zcGFuPjwvYT4nKTsKICB1cGRhdGUoKTsKfQoKZnVuY3Rpb24gcGFpbnQocm93KXsgY29uc3QgdiA9IHJvdy5xdWVyeVNlbGVjdG9yKCdzZWxlY3QnKS52YWx1ZTsgcm93LmNsYXNzTmFtZSA9ICdyb3cnICsgKHY9PT0nc2tpcCc/Jyc6JyBhLScrdikgKyAocm93LmNsYXNzTGlzdC5jb250YWlucygnaGlkZScpPycgaGlkZSc6JycpOyB9CmZ1bmN0aW9uIHJlZnJlc2hEZXN0cygpeyBmb3IgKGNvbnN0IHIgb2Ygcm93cykgeyBjb25zdCBpbnAgPSByLnF1ZXJ5U2VsZWN0b3IoJy5kc3QgaW5wdXQnKTsgaWYgKGlucC5kYXRhc2V0LmF1dG89PT0nMScpIGlucC52YWx1ZSA9IGRlZkRlc3QoYnlJZFtyLmRhdGFzZXQuaWRdKTsgfSB9CmZ1bmN0aW9uIGFwcGx5RmlsdGVyKCl7CiAgY29uc3QgcSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmaWx0ZXInKS52YWx1ZS50cmltKCkudG9Mb3dlckNhc2UoKSwgb25seSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdvbmx5Q2hvc2VuJykuY2hlY2tlZDsKICBmb3IgKGNvbnN0IHIgb2Ygcm93cykgeyBjb25zdCBoaWRlID0gKHEgJiYgIXIuX3RleHQuaW5jbHVkZXMocSkpIHx8IChvbmx5ICYmIHIucXVlcnlTZWxlY3Rvcignc2VsZWN0JykudmFsdWU9PT0nc2tpcCcpOyByLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUnLCBoaWRlKTsgfQogIGZvciAoY29uc3QgcyBvZiBzZWNzKSBzLnN0eWxlLmRpc3BsYXkgPSBzLl9saXN0LnF1ZXJ5U2VsZWN0b3IoJy5yb3c6bm90KC5oaWRlKScpID8gJycgOiAnbm9uZSc7Cn0KZnVuY3Rpb24gY2hvaWNlcygpewogIHJldHVybiByb3dzLm1hcChyPT4oeyBpdDpieUlkW3IuZGF0YXNldC5pZF0sIGNob2ljZTpyLnF1ZXJ5U2VsZWN0b3IoJ3NlbGVjdCcpLnZhbHVlLCBkZXN0OnIucXVlcnlTZWxlY3RvcignLmRzdCBpbnB1dCcpLnZhbHVlLnRyaW0oKSB9KSkuZmlsdGVyKGM9PmMuY2hvaWNlIT09J3NraXAnKTsKfQpmdW5jdGlvbiB1cGRhdGUoKXsKICBsZXQgZD0wLCBtdj0wLCBzeT0wOyBjb25zdCBjaCA9IGNob2ljZXMoKTsKICBmb3IgKGNvbnN0IGMgb2YgY2gpIHsgaWYgKGMuY2hvaWNlPT09J21vdmUnKSBtdiArPSBjLml0LnNpemV8fDA7IGVsc2UgaWYgKFNQQUNFX0ZSRUUuaGFzKGMuY2hvaWNlKSkgZCArPSBjLml0LnNpemV8fDA7IGlmIChbJ3N2YycsJ3N0YXJ0dXAnLCd0YXNrJywnc3lzJywnYXBweCcsJ3Byb2dyYW0nXS5pbmNsdWRlcyhjLml0LmtpbmQpKSBzeSsrOyB9CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2ZEZWwnKS50ZXh0Q29udGVudCA9IGZtdChkKXx8JzAnOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmTW92JykudGV4dENvbnRlbnQgPSBmbXQobXYpfHwnMCc7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2ZTeXMnKS50ZXh0Q29udGVudCA9IHN5OwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmTicpLnRleHRDb250ZW50ID0gY2gubGVuZ3RoOwogIGZvciAoY29uc3Qgc2VjIG9mIHNlY3MpIHsKICAgIGxldCBuPTAsIHM9MDsgc2VjLl9saXN0LnF1ZXJ5U2VsZWN0b3JBbGwoJy5yb3cnKS5mb3JFYWNoKHI9PnsgY29uc3Qgdj1yLnF1ZXJ5U2VsZWN0b3IoJ3NlbGVjdCcpLnZhbHVlOyBpZiAodiE9PSdza2lwJyl7IG4rKzsgcyArPSBieUlkW3IuZGF0YXNldC5pZF0uc2l6ZXx8MDsgfSB9KTsKICAgIGNvbnN0IHRvdGFsID0gc2VjLl9saXN0LnF1ZXJ5U2VsZWN0b3JBbGwoJy5yb3cnKS5sZW5ndGg7CiAgICBzZWMuX3RvdC50ZXh0Q29udGVudCA9IGAke259LyR7dG90YWx9IGNob2lzaShzKWAgKyAocz8gYCDCtyAke2ZtdChzKX1gOicnKTsKICAgIHNlYy5fbmF2LnRleHRDb250ZW50ID0gbiA/IGAke259LyR7dG90YWx9YCA6IHRvdGFsOyBzZWMuX25hdi5jbGFzc05hbWUgPSBuID8gJ29uJyA6ICcnOwogIH0KICBpZiAoZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ29ubHlDaG9zZW4nKS5jaGVja2VkKSBhcHBseUZpbHRlcigpOwp9Cgpkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZ2VuJykub25jbGljayA9ICgpID0+IHsKICBjb25zdCBjaCA9IGNob2ljZXMoKTsKICBpZiAoIWNoLmxlbmd0aCkgeyBhbGVydCgnQXVjdW4gw6lsw6ltZW50IG5cJ2EgZFwnYWN0aW9uIGNob2lzaWUuJyk7IHJldHVybjsgfQogIGNvbnN0IHN5cyA9IERBVEEubWV0YS5zeXNEcml2ZS50b1VwcGVyQ2FzZSgpOwogIGxldCB3YXJuZWRTYW1lID0gZmFsc2U7CiAgZm9yIChjb25zdCBjIG9mIGNoLmZpbHRlcihjPT5jLmNob2ljZT09PSdtb3ZlJykpIHsKICAgIGlmICghL15bQS1aYS16XTpcXC8udGVzdChjLmRlc3QpICYmICEvXlxcXFxbXlxcXStcXFteXFxdKy8udGVzdChjLmRlc3QpKSB7IGFsZXJ0KCdDaGVtaW4gZGUgZGVzdGluYXRpb24gaW52YWxpZGUgcG91ciDCqyAnICsgYy5pdC5sYWJlbCArICcgwrsgOlxuJyArIChjLmRlc3R8fCcodmlkZSknKSArICdcblxuQ2hvaXNpcyB1bmUgZGVzdGluYXRpb24gZW4gaGF1dCBkZSBsYSBwYWdlLicpOyByZXR1cm47IH0KICAgIGNvbnN0IHNyYyA9IChjLml0LnBhdGhzWzBdfHwnJykudG9VcHBlckNhc2UoKTsKICAgIGlmICghd2FybmVkU2FtZSAmJiBjLmRlc3Quc3Vic3RyaW5nKDAsMikudG9VcHBlckNhc2UoKSA9PT0gc3JjLnN1YnN0cmluZygwLDIpKSB7CiAgICAgIGlmICghY29uZmlybSgnwqsgJyArIGMuaXQubGFiZWwgKyAnIMK7IHNlcmFpdCBkw6lwbGFjw6kgc3VyIGxlIG3Dqm1lIGRpc3F1ZSwgY2UgcXVpIG5lIGxpYsOocmUgcGFzIGRlIHBsYWNlLiBDb250aW51ZXIgcXVhbmQgbcOqbWUgPycpKSByZXR1cm47CiAgICAgIHdhcm5lZFNhbWUgPSB0cnVlOwogICAgfQogIH0KICBjb25zdCByaXNreSA9IGNoLmZpbHRlcihjPT5jLml0LmNhdD09PSdzdmMtbXMnICYmIGMuY2hvaWNlPT09J2RlbGV0ZScpLmxlbmd0aDsKICBpZiAocmlza3kgJiYgIWNvbmZpcm0ocmlza3kgKyAnIHNlcnZpY2UocykgV2luZG93cyBzZXJvbnQgU1VQUFJJTcOJUy4gVW5lIHNhdXZlZ2FyZGUgLnJlZyBzZXJhIGZhaXRlLCBtYWlzIGNlcnRhaW5lcyBmb25jdGlvbnMgZGUgV2luZG93cyBwZXV2ZW50IGNlc3NlciBkZSBtYXJjaGVyLiBDb250aW51ZXIgPycpKSByZXR1cm47CiAgY29uc3QgcGF5bG9hZCA9IEpTT04uc3RyaW5naWZ5KHsgdmVyc2lvbjogREFUQS5tZXRhLnZlcnNpb24sIHN5c0RyaXZlOiBEQVRBLm1ldGEuc3lzRHJpdmUsIHNpZDogREFUQS5tZXRhLnNpZCwgcHJvZmlsZTogREFUQS5tZXRhLnByb2ZpbGUsCiAgICByZXN0b3JlUG9pbnQ6IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdyZXN0b3JlUG9pbnQnKS5jaGVja2VkLAogICAgaXRlbXM6IGNoLm1hcChjPT4oeyBpZDpjLml0LmlkLCBjYXQ6Yy5pdC5jYXQsIGtpbmQ6Yy5pdC5raW5kLCBsYWJlbDpjLml0LmxhYmVsLCBwYXRoczpjLml0LnBhdGhzLCBzaXplOmMuaXQuc2l6ZSwgcmVnOmMuaXQucmVnLCBuYW1lOmMuaXQubmFtZSwKICAgICAgICAgICAgICAgICAgICAgICAgaGl2ZTpjLml0LmhpdmUsIGV4dHJhOmMuaXQuZXh0cmEsIGV4dHJhMjpjLml0LmV4dHJhMiwgY2hvaWNlOmMuY2hvaWNlLCBkZXN0OiBjLmNob2ljZT09PSdtb3ZlJyA/IGMuZGVzdCA6ICcnIH0pKSB9KTsKICBjb25zdCBiNjQgPSBidG9hKHVuZXNjYXBlKGVuY29kZVVSSUNvbXBvbmVudChwYXlsb2FkKSkpOwogIGNvbnN0IGVuZ2luZSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdlbmdpbmUnKS50ZXh0Q29udGVudC5yZXBsYWNlKCdfX1NFTEVDVElPTl9CNjRfXycsICgpPT5iNjQpLnJlcGxhY2UoL1xyP1xuL2csICdcclxuJyk7CiAgY29uc3QgYmxvYiA9IG5ldyBCbG9iKFsnXHVmZWZmJyArIGVuZ2luZV0sIHt0eXBlOidhcHBsaWNhdGlvbi9vY3RldC1zdHJlYW0nfSk7CiAgY29uc3QgYSA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2EnKTsgYS5ocmVmID0gVVJMLmNyZWF0ZU9iamVjdFVSTChibG9iKTsgYS5kb3dubG9hZCA9ICdEZWJhcnJhcy1BcHBsaXF1ZXIucHMxJzsKICBkb2N1bWVudC5ib2R5LmFwcGVuZENoaWxkKGEpOyBhLmNsaWNrKCk7IGEucmVtb3ZlKCk7CiAgY29uc3QgYWZ0ZXIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnYWZ0ZXInKTsgYWZ0ZXIuc3R5bGUuZGlzcGxheT0nYmxvY2snOyBhZnRlci5zY3JvbGxJbnRvVmlldyh7YmVoYXZpb3I6J3Ntb290aCd9KTsKfTsKCnJlbmRlcigpOwo8L3NjcmlwdD4KPC9ib2R5Pgo8L2h0bWw+Cg=='))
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
