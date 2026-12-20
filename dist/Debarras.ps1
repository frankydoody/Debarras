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

$DebarrasVersion = '1.1.1'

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
$tpl  = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('PCFET0NUWVBFIGh0bWw+CjxodG1sIGxhbmc9ImZyIj4KPGhlYWQ+CjxtZXRhIGNoYXJzZXQ9InV0Zi04Ij4KPHRpdGxlPkRlYmFycmFzIDogbGUgZ3JhbmQgbcOpbmFnZSBkZSBXaW5kb3dzPC90aXRsZT4KPG1ldGEgbmFtZT0idmlld3BvcnQiIGNvbnRlbnQ9IndpZHRoPWRldmljZS13aWR0aCwgaW5pdGlhbC1zY2FsZT0xIj4KPHN0eWxlPgogIDpyb290IHsgLS1iZzojZjVmNmY4OyAtLWNhcmQ6I2ZmZjsgLS1pbms6IzFiMjEyOTsgLS1tdXQ6IzZiNzQ4MDsgLS1saW5lOiNlMmU1ZWE7IC0tYWNjOiMwZjc2NmU7IC0tYWNjMjojMTE1ZTU5OwogICAgICAgICAgLS1kZWw6I2RjMjYyNjsgLS1kZWxiZzojZmVmMmYyOyAtLW1vdjojMjU2M2ViOyAtLW1vdmJnOiNlZmY2ZmY7IC0tc3lzOiNiNDUzMDk7IC0tc3lzYmc6I2ZmZmJlYjsgfQogICogeyBib3gtc2l6aW5nOmJvcmRlci1ib3g7IH0KICBodG1sIHsgc2Nyb2xsLWJlaGF2aW9yOnNtb290aDsgfQogIGJvZHkgeyBtYXJnaW46MDsgZm9udDoxNHB4LzEuNDUgIlNlZ29lIFVJIiwgc3lzdGVtLXVpLCBzYW5zLXNlcmlmOyBiYWNrZ3JvdW5kOnZhcigtLWJnKTsgY29sb3I6dmFyKC0taW5rKTsgcGFkZGluZy1ib3R0b206MTEwcHg7IH0KICAudG9wIHsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZTZmNGYxOyB9CiAgLnRvcCAuaW4geyBtYXgtd2lkdGg6MTI0MHB4OyBtYXJnaW46YXV0bzsgcGFkZGluZzoyMnB4IDI4cHggMThweDsgZGlzcGxheTpmbGV4OyBnYXA6MThweDsgYWxpZ24taXRlbXM6Y2VudGVyOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5sb2dvIHsgZm9udC1zaXplOjI2cHg7IGZvbnQtd2VpZ2h0OjcwMDsgbGV0dGVyLXNwYWNpbmc6LS41cHg7IH0KICAubG9nbyBzcGFuIHsgY29sb3I6IzVlZWFkNDsgfQogIC50YWcgeyBjb2xvcjojOWZjOWMyOyB9CiAgLnRvcCAubWV0YSB7IG1hcmdpbi1sZWZ0OmF1dG87IGNvbG9yOiM5ZmM5YzI7IGZvbnQtc2l6ZToxMnB4OyB0ZXh0LWFsaWduOnJpZ2h0OyB9CiAgLndyYXAgeyBtYXgtd2lkdGg6MTI0MHB4OyBtYXJnaW46YXV0bzsgcGFkZGluZzowIDI4cHg7IGRpc3BsYXk6Z3JpZDsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjIzMHB4IDFmcjsgZ2FwOjI0cHg7IH0KICBuYXYgeyBwb3NpdGlvbjpzdGlja3k7IHRvcDoxNHB4OyBhbGlnbi1zZWxmOnN0YXJ0OyBtYXJnaW4tdG9wOjE4cHg7IG1heC1oZWlnaHQ6Y2FsYygxMDB2aCAtIDE0MHB4KTsgb3ZlcmZsb3c6YXV0bzsgfQogIG5hdiBoNCB7IG1hcmdpbjoxNHB4IDAgNnB4OyBmb250LXNpemU6MTFweDsgdGV4dC10cmFuc2Zvcm06dXBwZXJjYXNlOyBsZXR0ZXItc3BhY2luZzouMDZlbTsgY29sb3I6dmFyKC0tbXV0KTsgfQogIG5hdiBhIHsgZGlzcGxheTpmbGV4OyBqdXN0aWZ5LWNvbnRlbnQ6c3BhY2UtYmV0d2VlbjsgZ2FwOjhweDsgcGFkZGluZzo1cHggOHB4OyBib3JkZXItcmFkaXVzOjZweDsgY29sb3I6dmFyKC0taW5rKTsgdGV4dC1kZWNvcmF0aW9uOm5vbmU7IGZvbnQtc2l6ZToxM3B4OyB9CiAgbmF2IGE6aG92ZXIgeyBiYWNrZ3JvdW5kOiNlOWVjZWY7IH0KICBuYXYgYSBiIHsgZm9udC13ZWlnaHQ6NjAwOyBjb2xvcjp2YXIoLS1tdXQpOyBmb250LXNpemU6MTJweDsgZm9udC12YXJpYW50LW51bWVyaWM6dGFidWxhci1udW1zOyB9CiAgbmF2IGEgYi5vbiB7IGNvbG9yOnZhcigtLWFjYyk7IH0KICAuZGlza3MgeyBkaXNwbGF5OmZsZXg7IGdhcDoxMHB4OyBtYXJnaW46MThweCAwIDA7IGZsZXgtd3JhcDp3cmFwOyB9CiAgLmRpc2sgeyBiYWNrZ3JvdW5kOnZhcigtLWNhcmQpOyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjEwcHg7IHBhZGRpbmc6OHB4IDEycHg7IG1pbi13aWR0aDoxOTBweDsgZm9udC1zaXplOjEzcHg7IH0KICAuZGlzayBiIHsgZm9udC1zaXplOjE1cHg7IH0KICAuYmFyIHsgaGVpZ2h0OjVweDsgYmFja2dyb3VuZDp2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czozcHg7IG1hcmdpbi10b3A6NXB4OyBvdmVyZmxvdzpoaWRkZW47IH0KICAuYmFyIGkgeyBkaXNwbGF5OmJsb2NrOyBoZWlnaHQ6MTAwJTsgYmFja2dyb3VuZDp2YXIoLS1hY2MpOyB9CiAgLmNvbnRyb2xzIHsgYmFja2dyb3VuZDp2YXIoLS1jYXJkKTsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czoxMnB4OyBwYWRkaW5nOjE0cHggMTZweDsgbWFyZ2luLXRvcDoxNHB4OyBkaXNwbGF5OmdyaWQ7IGdhcDoxMHB4OyB9CiAgLmNvbnRyb2xzIC5yIHsgZGlzcGxheTpmbGV4OyBnYXA6MTBweDsgYWxpZ24taXRlbXM6Y2VudGVyOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5jb250cm9scyBsYWJlbCB7IGZvbnQtd2VpZ2h0OjYwMDsgfQogIC5jb250cm9scyBzZWxlY3QsIC5jb250cm9scyBpbnB1dFt0eXBlPXRleHRdLCAuY29udHJvbHMgaW5wdXRbdHlwZT1zZWFyY2hdIHsgZm9udDppbmhlcml0OyBwYWRkaW5nOjZweCA4cHg7IGJvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7IGJvcmRlci1yYWRpdXM6NnB4OyB9CiAgI2Rlc3RSb290IHsgbWluLXdpZHRoOjI4MHB4OyB9CiAgI2ZpbHRlciB7IGZsZXg6MTsgbWluLXdpZHRoOjI0MHB4OyB9CiAgLmNvbnRyb2xzIHNtYWxsIHsgY29sb3I6dmFyKC0tbXV0KTsgfQogIC5jaGsgeyBkaXNwbGF5OmZsZXg7IGdhcDo2cHg7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZm9udC13ZWlnaHQ6NDAwICFpbXBvcnRhbnQ7IH0KICBzZWN0aW9uIHsgYmFja2dyb3VuZDp2YXIoLS1jYXJkKTsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYm9yZGVyLXJhZGl1czoxMnB4OyBtYXJnaW46MTZweCAwOyBvdmVyZmxvdzpoaWRkZW47IHNjcm9sbC1tYXJnaW4tdG9wOjEycHg7IH0KICAuc2ggeyBkaXNwbGF5OmZsZXg7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZ2FwOjhweDsgcGFkZGluZzoxMnB4IDE2cHg7IGJvcmRlci1ib3R0b206MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBmbGV4LXdyYXA6d3JhcDsgfQogIC5zaCBoMiB7IG1hcmdpbjowOyBmb250LXNpemU6MTZweDsgZmxleDoxOyBtaW4td2lkdGg6MjIwcHg7IH0KICAuc2ggLnRvdCB7IGNvbG9yOnZhcigtLW11dCk7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgbWFyZ2luLXJpZ2h0OjZweDsgZm9udC1zaXplOjEzcHg7IH0KICAuc2ggYnV0dG9uIHsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYmFja2dyb3VuZDojZmZmOyBib3JkZXItcmFkaXVzOjZweDsgcGFkZGluZzo0cHggOXB4OyBjdXJzb3I6cG9pbnRlcjsgZm9udDppbmhlcml0OyBmb250LXNpemU6MTJweDsgfQogIC5zaCBidXR0b246aG92ZXIgeyBiYWNrZ3JvdW5kOiNmMWYzZjU7IH0KICAuZGVzYyB7IHBhZGRpbmc6OHB4IDE2cHggMDsgY29sb3I6dmFyKC0tbXV0KTsgbWFyZ2luOjA7IGZvbnQtc2l6ZToxM3B4OyB9CiAgLndhcm5ib3ggeyBtYXJnaW46OHB4IDE2cHggMDsgcGFkZGluZzo4cHggMTBweDsgYm9yZGVyLXJhZGl1czo4cHg7IGJhY2tncm91bmQ6dmFyKC0tc3lzYmcpOyBjb2xvcjojNzgzNTBmOyBmb250LXNpemU6MTIuNXB4OyB9CiAgLmxpc3QgeyBwYWRkaW5nOjRweCAwOyB9CiAgLnJvdyB7IGRpc3BsYXk6Z3JpZDsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmciA4NnB4IDIyMHB4OyBnYXA6MTJweDsgYWxpZ24taXRlbXM6c3RhcnQ7IHBhZGRpbmc6OXB4IDE2cHg7IGJvcmRlci10b3A6MXB4IHNvbGlkICNmMGYyZjQ7IH0KICAucm93OmZpcnN0LWNoaWxkIHsgYm9yZGVyLXRvcDpub25lOyB9CiAgLnJvdy5oaWRlIHsgZGlzcGxheTpub25lOyB9CiAgLnJvdy5hLWRlbGV0ZSwgLnJvdy5hLXVuaW5zdGFsbCB7IGJhY2tncm91bmQ6dmFyKC0tZGVsYmcpOyB9CiAgLnJvdy5hLW1vdmUgeyBiYWNrZ3JvdW5kOnZhcigtLW1vdmJnKTsgfQogIC5yb3cuYS1kaXNhYmxlLCAucm93LmEtbWFudWFsLCAucm93LmEtYXBwbHkgeyBiYWNrZ3JvdW5kOnZhcigtLXN5c2JnKTsgfQogIC5yb3cgLnQgYiB7IGZvbnQtd2VpZ2h0OjYwMDsgd29yZC1icmVhazpicmVhay13b3JkOyB9CiAgLnJvdyBzbWFsbCB7IGRpc3BsYXk6YmxvY2s7IGNvbG9yOnZhcigtLW11dCk7IHdvcmQtYnJlYWs6YnJlYWstYWxsOyBmb250LXNpemU6MTJweDsgfQogIC5yb3cgZW0geyBkaXNwbGF5OmJsb2NrOyBmb250LXN0eWxlOm5vcm1hbDsgY29sb3I6dmFyKC0tc3lzKTsgZm9udC1zaXplOjEycHg7IH0KICAucm93IC5zeiB7IHRleHQtYWxpZ246cmlnaHQ7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgZm9udC13ZWlnaHQ6NjAwOyBwYWRkaW5nLXRvcDoycHg7IH0KICAucm93IHNlbGVjdCB7IHdpZHRoOjEwMCU7IGZvbnQ6aW5oZXJpdDsgcGFkZGluZzo0cHggNnB4OyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjZweDsgYmFja2dyb3VuZDojZmZmOyB9CiAgLnJvdyAuZHN0IHsgZ3JpZC1jb2x1bW46MSAvIC0xOyBkaXNwbGF5Om5vbmU7IGFsaWduLWl0ZW1zOmNlbnRlcjsgZ2FwOjhweDsgZm9udC1zaXplOjEycHg7IGNvbG9yOnZhcigtLW11dCk7IH0KICAucm93LmEtbW92ZSAuZHN0IHsgZGlzcGxheTpmbGV4OyB9CiAgLnJvdyAuZHN0IGlucHV0IHsgZmxleDoxOyBmb250OmluaGVyaXQ7IGZvbnQtc2l6ZToxMnB4OyBwYWRkaW5nOjRweCA2cHg7IGJvcmRlcjoxcHggc29saWQgI2JmZGJmZTsgYm9yZGVyLXJhZGl1czo2cHg7IH0KICAucmVjIHsgZGlzcGxheTppbmxpbmUtYmxvY2s7IGZvbnQtc2l6ZToxMXB4OyBjb2xvcjojMTU4MDNkOyBib3JkZXI6MXB4IHNvbGlkICNiYmY3ZDA7IGJhY2tncm91bmQ6I2YwZmRmNDsgYm9yZGVyLXJhZGl1czo0cHg7IHBhZGRpbmc6MCA1cHg7IG1hcmdpbi1sZWZ0OjZweDsgdmVydGljYWwtYWxpZ246MXB4OyB9CiAgZm9vdGVyIHsgcG9zaXRpb246Zml4ZWQ7IGxlZnQ6MDsgcmlnaHQ6MDsgYm90dG9tOjA7IGJhY2tncm91bmQ6IzBiMWYxZDsgY29sb3I6I2ZmZjsgcGFkZGluZzoxMnB4IDI4cHg7IGRpc3BsYXk6ZmxleDsgYWxpZ24taXRlbXM6Y2VudGVyOyBnYXA6MjJweDsgZmxleC13cmFwOndyYXA7IHotaW5kZXg6NTsgfQogIGZvb3RlciAucyBiIHsgZm9udC1zaXplOjE3cHg7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgfQogIC5jZCB7IGNvbG9yOiNmY2E1YTU7IH0gLmNtIHsgY29sb3I6IzkzYzVmZDsgfSAuY3MgeyBjb2xvcjojZmNkMzRkOyB9CiAgZm9vdGVyIGJ1dHRvbiB7IG1hcmdpbi1sZWZ0OmF1dG87IGJhY2tncm91bmQ6IzE0YjhhNjsgY29sb3I6IzA0MjAxYzsgYm9yZGVyOjA7IGJvcmRlci1yYWRpdXM6OHB4OyBwYWRkaW5nOjExcHggMThweDsgZm9udDppbmhlcml0OyBmb250LXdlaWdodDo3MDA7IGN1cnNvcjpwb2ludGVyOyB9CiAgZm9vdGVyIGJ1dHRvbjpob3ZlciB7IGJhY2tncm91bmQ6IzJkZDRiZjsgfQogIGNvZGUgeyBiYWNrZ3JvdW5kOiMwYjFmMWQ7IGNvbG9yOiNkMWZhZTU7IHBhZGRpbmc6OHB4IDEwcHg7IGJvcmRlci1yYWRpdXM6NnB4OyBkaXNwbGF5OmJsb2NrOyBtYXJnaW46OHB4IDA7IHVzZXItc2VsZWN0OmFsbDsgd29yZC1icmVhazpicmVhay1hbGw7IH0KICAuZW1wdHkgeyBwYWRkaW5nOjE0cHggMTZweDsgY29sb3I6dmFyKC0tbXV0KTsgfQogIGEuZ2ggeyBjb2xvcjojNWVlYWQ0OyB9CiAgQG1lZGlhIChtYXgtd2lkdGg6IDkwMHB4KSB7IC53cmFwIHsgZ3JpZC10ZW1wbGF0ZS1jb2x1bW5zOjFmcjsgfSBuYXYgeyBkaXNwbGF5Om5vbmU7IH0gLnJvdyB7IGdyaWQtdGVtcGxhdGUtY29sdW1uczoxZnIgNzBweDsgfSAucm93IHNlbGVjdCB7IGdyaWQtY29sdW1uOjEgLyAtMTsgfSB9CiAgLyogLS0tIFZ1ZSBzaW1wbGUgLS0tICovCiAgLmhpZGUtdiB7IGRpc3BsYXk6bm9uZSAhaW1wb3J0YW50OyB9CiAgLnZpZXdzIHsgZGlzcGxheTpmbGV4OyBiYWNrZ3JvdW5kOiMxMjMzMmY7IGJvcmRlci1yYWRpdXM6OXB4OyBwYWRkaW5nOjNweDsgfQogIC52aWV3cyBidXR0b24geyBib3JkZXI6MDsgYmFja2dyb3VuZDpub25lOyBjb2xvcjojY2ZlOGUzOyBmb250OmluaGVyaXQ7IGZvbnQtd2VpZ2h0OjYwMDsgcGFkZGluZzo3cHggMTRweDsgYm9yZGVyLXJhZGl1czo3cHg7IGN1cnNvcjpwb2ludGVyOyB9CiAgLnZpZXdzIGJ1dHRvblthcmlhLXByZXNzZWQ9dHJ1ZV0geyBiYWNrZ3JvdW5kOiM1ZWVhZDQ7IGNvbG9yOiMwNDIwMWM7IH0KICBidXR0b246Zm9jdXMtdmlzaWJsZSwgc2VsZWN0OmZvY3VzLXZpc2libGUsIGlucHV0OmZvY3VzLXZpc2libGUsIGE6Zm9jdXMtdmlzaWJsZSB7IG91dGxpbmU6M3B4IHNvbGlkICMyNTYzZWI7IG91dGxpbmUtb2Zmc2V0OjJweDsgfQogICNob21lIHsgbWF4LXdpZHRoOjEwODBweDsgbWFyZ2luOmF1dG87IHBhZGRpbmc6MjJweCAyOHB4OyBmb250LXNpemU6MTUuNXB4OyB9CiAgI2hvbWUgaDIsIC5kbGcgaDIgeyBmb250LXNpemU6MTlweDsgbWFyZ2luOjAgMCA0cHg7IH0KICAjaG9tZSBwLnN1YiB7IG1hcmdpbjowIDAgMTRweDsgY29sb3I6IzU1NjA2YzsgfQogIC5oZXJvIHsgbWFyZ2luOjRweCAwIDIwcHg7IH0KICAuaGVybyAubiB7IGZvbnQtc2l6ZTo1MHB4OyBmb250LXdlaWdodDo3MDA7IGxldHRlci1zcGFjaW5nOi0xcHg7IGxpbmUtaGVpZ2h0OjEuMTsgfQogIC5oZXJvIC5sIHsgZm9udC1zaXplOjE3cHg7IH0KICAucGFuZWwgeyBiYWNrZ3JvdW5kOnZhcigtLWNhcmQpOyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjE0cHg7IHBhZGRpbmc6MThweCAyMHB4OyBtYXJnaW46MCAwIDIwcHg7IH0KICAuZGsgeyBtYXJnaW46MTJweCAwIDE2cHg7IH0KICAuZGsgLmggeyBkaXNwbGF5OmZsZXg7IGp1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuOyBnYXA6MTJweDsgZmxleC13cmFwOndyYXA7IG1hcmdpbi1ib3R0b206NXB4OyB9CiAgLnNlZyB7IGRpc3BsYXk6ZmxleDsgZ2FwOjJweDsgaGVpZ2h0OjIwcHg7IH0KICAuc2VnIGkgeyBkaXNwbGF5OmJsb2NrOyBtaW4td2lkdGg6MDsgYm9yZGVyLXJhZGl1czo0cHg7IH0KICAuc2VnIC51IHsgYmFja2dyb3VuZDojN2M4Nzk0OyB9IC5zZWcgLmcgeyBiYWNrZ3JvdW5kOnZhcigtLWFjYyk7IH0gLnNlZyAuZiB7IGJhY2tncm91bmQ6I2RmZTNlODsgfQogIC5sZWdlbmQgeyBkaXNwbGF5OmZsZXg7IGdhcDoxOHB4OyBmbGV4LXdyYXA6d3JhcDsgZm9udC1zaXplOjEzLjVweDsgY29sb3I6IzU1NjA2YzsgfQogIC5sZWdlbmQgaSB7IGRpc3BsYXk6aW5saW5lLWJsb2NrOyB3aWR0aDoxMnB4OyBoZWlnaHQ6MTJweDsgYm9yZGVyLXJhZGl1czozcHg7IG1hcmdpbi1yaWdodDo2cHg7IHZlcnRpY2FsLWFsaWduOi0xcHg7IH0KICAuY2hpcHMgeyBkaXNwbGF5OmZsZXg7IGdhcDo2cHg7IGZsZXgtd3JhcDp3cmFwOyBtYXJnaW46MCAwIDEwcHg7IH0KICAuY2hpcHMgYnV0dG9uIHsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYmFja2dyb3VuZDojZmZmOyBib3JkZXItcmFkaXVzOjk5cHg7IHBhZGRpbmc6NXB4IDEzcHg7IGZvbnQ6aW5oZXJpdDsgZm9udC1zaXplOjE0cHg7IGN1cnNvcjpwb2ludGVyOyB9CiAgLmNoaXBzIGJ1dHRvblthcmlhLXByZXNzZWQ9dHJ1ZV0geyBiYWNrZ3JvdW5kOiMwYjFmMWQ7IGNvbG9yOiNmZmY7IGJvcmRlci1jb2xvcjojMGIxZjFkOyB9CiAgLmhiIHsgZGlzcGxheTpncmlkOyBncmlkLXRlbXBsYXRlLWNvbHVtbnM6MjUwcHggMWZyIDEwOHB4OyBnYXA6MTJweDsgYWxpZ24taXRlbXM6Y2VudGVyOyB3aWR0aDoxMDAlOyBib3JkZXI6MDsgYmFja2dyb3VuZDpub25lOyBmb250OmluaGVyaXQ7IGNvbG9yOmluaGVyaXQ7IHRleHQtYWxpZ246bGVmdDsgcGFkZGluZzo3cHggOHB4OyBib3JkZXItcmFkaXVzOjhweDsgY3Vyc29yOnBvaW50ZXI7IH0KICAuaGI6aG92ZXIgeyBiYWNrZ3JvdW5kOiNmMWY1ZjU7IH0KICAuaGIgLnRyIHsgZGlzcGxheTpmbGV4OyBhbGlnbi1pdGVtczpjZW50ZXI7IGdhcDo4cHg7IH0KICAuaGIgLnRyIGkgeyBkaXNwbGF5OmJsb2NrOyBoZWlnaHQ6MThweDsgbWluLXdpZHRoOjJweDsgYmFja2dyb3VuZDp2YXIoLS1hY2MpOyBib3JkZXItcmFkaXVzOjAgNHB4IDRweCAwOyB9CiAgLmhiIC50ciBiIHsgZm9udC13ZWlnaHQ6NjAwOyB3aGl0ZS1zcGFjZTpub3dyYXA7IGZvbnQtdmFyaWFudC1udW1lcmljOnRhYnVsYXItbnVtczsgfQogIC5waWxsIHsgZm9udC1zaXplOjEyLjVweDsgd2hpdGUtc3BhY2U6bm93cmFwOyBib3JkZXItcmFkaXVzOjk5cHg7IHBhZGRpbmc6MnB4IDlweDsgYm9yZGVyOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgYmFja2dyb3VuZDojZmZmOyB0ZXh0LWFsaWduOmNlbnRlcjsgfQogIC5waWxsLm9rIHsgYm9yZGVyLWNvbG9yOiM4NmVmYWM7IGJhY2tncm91bmQ6I2YwZmRmNDsgY29sb3I6IzE2NjUzNDsgfSAucGlsbC5zZWUgeyBib3JkZXItY29sb3I6I2ZjZDM0ZDsgYmFja2dyb3VuZDojZmZmYmViOyBjb2xvcjojNzgzNTBmOyB9IC5waWxsLmFkdiB7IGJvcmRlci1jb2xvcjojZmNhNWE1OyBiYWNrZ3JvdW5kOiNmZWYyZjI7IGNvbG9yOiM5OTFiMWI7IH0KICAuY2FyZHMgeyBkaXNwbGF5OmdyaWQ7IGdyaWQtdGVtcGxhdGUtY29sdW1uczpyZXBlYXQoYXV0by1maXQsbWlubWF4KDMyMHB4LDFmcikpOyBnYXA6MTRweDsgbWFyZ2luLWJvdHRvbToyMHB4OyB9CiAgLmNhcmQgeyBiYWNrZ3JvdW5kOnZhcigtLWNhcmQpOyBib3JkZXI6MXB4IHNvbGlkIHZhcigtLWxpbmUpOyBib3JkZXItcmFkaXVzOjE0cHg7IHBhZGRpbmc6MTZweCAxOHB4OyBkaXNwbGF5OmZsZXg7IGZsZXgtZGlyZWN0aW9uOmNvbHVtbjsgZ2FwOjhweDsgfQogIC5jYXJkLm9uIHsgYm9yZGVyLWNvbG9yOnZhcigtLWFjYyk7IGJveC1zaGFkb3c6aW5zZXQgMCAwIDAgMXB4IHZhcigtLWFjYyk7IH0KICAuY2FyZCAuaCB7IGRpc3BsYXk6ZmxleDsgYWxpZ24taXRlbXM6ZmxleC1zdGFydDsgZ2FwOjEwcHg7IGp1c3RpZnktY29udGVudDpzcGFjZS1iZXR3ZWVuOyB9CiAgLmNhcmQgaDMgeyBtYXJnaW46MDsgZm9udC1zaXplOjE3cHg7IH0gLmNhcmQgcCB7IG1hcmdpbjowOyBjb2xvcjojNTU2MDZjOyBmb250LXNpemU6MTQuNXB4OyB9CiAgLmNhcmQgLnN0IHsgZm9udC13ZWlnaHQ6NjAwOyBtYXJnaW4tdG9wOmF1dG87IHBhZGRpbmctdG9wOjRweDsgfQogIC5jYXJkIC5tb3JlLCAuYmFjayB7IGJvcmRlcjoxcHggc29saWQgdmFyKC0tbGluZSk7IGJhY2tncm91bmQ6I2ZmZjsgYm9yZGVyLXJhZGl1czo4cHg7IHBhZGRpbmc6OHB4IDEzcHg7IGZvbnQ6aW5oZXJpdDsgZm9udC13ZWlnaHQ6NjAwOyBjdXJzb3I6cG9pbnRlcjsgYWxpZ24tc2VsZjpmbGV4LXN0YXJ0OyB9CiAgLmNhcmQgLm1vcmU6aG92ZXIsIC5iYWNrOmhvdmVyIHsgYmFja2dyb3VuZDojZjFmNWY1OyB9CiAgLnN3IHsgZGlzcGxheTpmbGV4OyBhbGlnbi1pdGVtczpjZW50ZXI7IGdhcDo4cHg7IGN1cnNvcjpwb2ludGVyOyBmb250LXNpemU6MTRweDsgd2hpdGUtc3BhY2U6bm93cmFwOyB9CiAgLnN3IGlucHV0IHsgYXBwZWFyYW5jZTpub25lOyB3aWR0aDo0NHB4OyBoZWlnaHQ6MjVweDsgYm9yZGVyLXJhZGl1czo5OXB4OyBiYWNrZ3JvdW5kOiNhYWIyYmI7IHBvc2l0aW9uOnJlbGF0aXZlOyBtYXJnaW46MDsgY3Vyc29yOnBvaW50ZXI7IH0KICAuc3cgaW5wdXQ6OmFmdGVyIHsgY29udGVudDonJzsgcG9zaXRpb246YWJzb2x1dGU7IHdpZHRoOjE5cHg7IGhlaWdodDoxOXB4OyBib3JkZXItcmFkaXVzOjUwJTsgYmFja2dyb3VuZDojZmZmOyB0b3A6M3B4OyBsZWZ0OjNweDsgdHJhbnNpdGlvbjpsZWZ0IC4xMnM7IH0KICAuc3cgaW5wdXQ6Y2hlY2tlZCB7IGJhY2tncm91bmQ6dmFyKC0tYWNjKTsgfSAuc3cgaW5wdXQ6Y2hlY2tlZDo6YWZ0ZXIgeyBsZWZ0OjIycHg7IH0KICAjZGV0YWlsSGVhZCB7IG1hcmdpbi10b3A6MThweDsgfSAjZGV0YWlsSGVhZCBoMiB7IG1hcmdpbjoxMnB4IDAgMnB4OyBmb250LXNpemU6MjFweDsgfSAjZGV0YWlsSGVhZCBwIHsgbWFyZ2luOjA7IGNvbG9yOiM1NTYwNmM7IGZvbnQtc2l6ZToxNXB4OyB9CiAgYm9keVtkYXRhLXZpZXc9ZGV0YWlsXSAud3JhcCB7IGdyaWQtdGVtcGxhdGUtY29sdW1uczoxZnI7IG1heC13aWR0aDoxMDgwcHg7IH0KICAucSB7IGRpc3BsYXk6ZmxleDsgZ2FwOjE2cHg7IGFsaWduLWl0ZW1zOmNlbnRlcjsganVzdGlmeS1jb250ZW50OnNwYWNlLWJldHdlZW47IHBhZGRpbmc6MTNweCAwOyBib3JkZXItdG9wOjFweCBzb2xpZCB2YXIoLS1saW5lKTsgZmxleC13cmFwOndyYXA7IGZvbnQtc2l6ZToxNXB4OyB9CiAgLnE6Zmlyc3Qtb2YtdHlwZSB7IGJvcmRlci10b3A6MDsgfSAucSBkaXY6Zmlyc3QtY2hpbGQgeyBmbGV4OjE7IG1pbi13aWR0aDoyNjBweDsgfSAucSBzbWFsbCB7IGRpc3BsYXk6YmxvY2s7IGNvbG9yOiM1NTYwNmM7IGZvbnQtc2l6ZToxMy41cHg7IH0KICAueW4geyBkaXNwbGF5OmZsZXg7IGdhcDo2cHg7IH0gLnluIGJ1dHRvbiB7IGJvcmRlcjoxcHggc29saWQgI2M0Y2FkMTsgYmFja2dyb3VuZDojZmZmOyBib3JkZXItcmFkaXVzOjhweDsgcGFkZGluZzo3cHggMTVweDsgZm9udDppbmhlcml0OyBjdXJzb3I6cG9pbnRlcjsgfQogIC55biBidXR0b25bYXJpYS1wcmVzc2VkPXRydWVdIHsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZmZmOyBib3JkZXItY29sb3I6IzBiMWYxZDsgfQogICN0aXAgeyBwb3NpdGlvbjpmaXhlZDsgei1pbmRleDoyMDsgcG9pbnRlci1ldmVudHM6bm9uZTsgYmFja2dyb3VuZDojMGIxZjFkOyBjb2xvcjojZmZmOyBmb250LXNpemU6MTNweDsgcGFkZGluZzo3cHggMTBweDsgYm9yZGVyLXJhZGl1czo3cHg7IG1heC13aWR0aDozMDBweDsgZGlzcGxheTpub25lOyB9CiAgLmRsZyB7IGJvcmRlcjowOyBib3JkZXItcmFkaXVzOjE2cHg7IHBhZGRpbmc6MjJweCAyNnB4OyB3aWR0aDptaW4oNjYwcHgsOTR2dyk7IG1heC1oZWlnaHQ6ODh2aDsgb3ZlcmZsb3c6YXV0bzsgZm9udC1zaXplOjE1cHg7IGNvbG9yOnZhcigtLWluayk7IH0KICAuZGxnOjpiYWNrZHJvcCB7IGJhY2tncm91bmQ6cmdiYSgxMSwzMSwyOSwuNik7IH0KICAuZGxnIHVsIHsgbWFyZ2luOjZweCAwIDEycHg7IHBhZGRpbmctbGVmdDoyMHB4OyB9IC5kbGcgbGkgeyBtYXJnaW46M3B4IDA7IHdvcmQtYnJlYWs6YnJlYWstd29yZDsgfQogIC5kbGcgLmRhbmdlciB7IGJhY2tncm91bmQ6dmFyKC0tZGVsYmcpOyBib3JkZXI6MXB4IHNvbGlkICNmZWNhY2E7IGJvcmRlci1yYWRpdXM6MTBweDsgcGFkZGluZzoxMXB4IDE0cHg7IG1hcmdpbjoxMnB4IDA7IH0KICAuZGxnIC5hY3QgeyBkaXNwbGF5OmZsZXg7IGdhcDoxMHB4OyBqdXN0aWZ5LWNvbnRlbnQ6ZmxleC1lbmQ7IGZsZXgtd3JhcDp3cmFwOyBtYXJnaW4tdG9wOjE2cHg7IH0KICAuZGxnIC5hY3QgYnV0dG9uIHsgZm9udDppbmhlcml0OyBmb250LXdlaWdodDo2MDA7IGJvcmRlci1yYWRpdXM6OXB4OyBwYWRkaW5nOjEwcHggMTdweDsgY3Vyc29yOnBvaW50ZXI7IGJvcmRlcjoxcHggc29saWQgI2M0Y2FkMTsgYmFja2dyb3VuZDojZmZmOyB9CiAgLmRsZyAuYWN0IC5nbyB7IGJhY2tncm91bmQ6dmFyKC0tYWNjKTsgY29sb3I6I2ZmZjsgYm9yZGVyLWNvbG9yOnZhcigtLWFjYyk7IH0gLmRsZyAuYWN0IC5nbzpkaXNhYmxlZCB7IG9wYWNpdHk6LjQ1OyBjdXJzb3I6bm90LWFsbG93ZWQ7IH0KICAudGlwIHsgZGlzcGxheTpibG9jazsgY29sb3I6IzE2NjUzNDsgZm9udC1zaXplOjEyLjVweDsgfQogIEBtZWRpYSAobWF4LXdpZHRoOiA3MDBweCkgeyAuaGIgeyBncmlkLXRlbXBsYXRlLWNvbHVtbnM6MWZyIGF1dG87IH0gLmhiIC50ciB7IGdyaWQtY29sdW1uOjEgLyAtMTsgZ3JpZC1yb3c6MjsgfSB9CiAgQG1lZGlhIChwcmVmZXJzLXJlZHVjZWQtbW90aW9uOiByZWR1Y2UpIHsgaHRtbCB7IHNjcm9sbC1iZWhhdmlvcjphdXRvOyB9IC5zdyBpbnB1dDo6YWZ0ZXIgeyB0cmFuc2l0aW9uOm5vbmU7IH0gfQo8L3N0eWxlPgo8L2hlYWQ+Cjxib2R5IGRhdGEtdmlldz0iaG9tZSI+CjxkaXYgY2xhc3M9InRvcCI+PGRpdiBjbGFzcz0iaW4iPgogIDxkaXY+PGRpdiBjbGFzcz0ibG9nbyI+RGViPHNwYW4+YXJyYXM8L3NwYW4+PC9kaXY+PGRpdiBjbGFzcz0idGFnIj5MZSBncmFuZCBtw6luYWdlIGRlIFdpbmRvd3MgOiB0dSBjaG9pc2lzLCBpbCByYW5nZS48L2Rpdj48L2Rpdj4KICA8ZGl2IGNsYXNzPSJtZXRhIiBpZD0ibWV0YSI+PC9kaXY+CiAgPGRpdiBjbGFzcz0idmlld3MiIHJvbGU9Imdyb3VwIiBhcmlhLWxhYmVsPSJBZmZpY2hhZ2UiPjxidXR0b24gaWQ9InZTaW1wbGUiIGFyaWEtcHJlc3NlZD0idHJ1ZSI+U2ltcGxlPC9idXR0b24+PGJ1dHRvbiBpZD0idkV4cGVydCIgYXJpYS1wcmVzc2VkPSJmYWxzZSI+QXZhbmPDqTwvYnV0dG9uPjwvZGl2Pgo8L2Rpdj48L2Rpdj4KCjxkaXYgaWQ9ImhvbWUiPgogIDxkaXYgY2xhc3M9Imhlcm8iPjxkaXYgY2xhc3M9Im4iIGlkPSJoZXJvTiI+PC9kaXY+PGRpdiBjbGFzcz0ibCIgaWQ9Imhlcm9MIj48L2Rpdj48L2Rpdj4KICA8ZGl2IGNsYXNzPSJwYW5lbCI+PGgyPlRlcyBkaXNxdWVzIGFwcsOocyBsZSBuZXR0b3lhZ2U8L2gyPjxwIGNsYXNzPSJzdWIiPkxlIGdyYXBoaXF1ZSBjaGFuZ2Ugc2Vsb24gdGVzIGNob2l4LjwvcD4KICAgIDxkaXYgY2xhc3M9ImxlZ2VuZCI+PHNwYW4+PGkgc3R5bGU9ImJhY2tncm91bmQ6IzdjODc5NCI+PC9pPk9jY3Vww6k8L3NwYW4+PHNwYW4+PGkgc3R5bGU9ImJhY2tncm91bmQ6dmFyKC0tYWNjKSI+PC9pPkxpYsOpcsOpIHBhciB0ZXMgY2hvaXg8L3NwYW4+PHNwYW4+PGkgc3R5bGU9ImJhY2tncm91bmQ6I2RmZTNlOCI+PC9pPkxpYnJlPC9zcGFuPjwvZGl2PgogICAgPGRpdiBpZD0iZGtDaGFydCI+PC9kaXY+PC9kaXY+CiAgPGgyPlF1ZSB2ZXV4LXR1IGZhaXJlID88L2gyPjxwIGNsYXNzPSJzdWIiPkxlcyBjaG9peCBzYW5zIHJpc3F1ZSBzb250IGTDqWrDoCBhY3RpdsOpcy4gVHUgcGV1eCB0b3V0IGxhaXNzZXIgY29tbWUgw6dhIGV0IGxhbmNlciBsZSBuZXR0b3lhZ2UuPC9wPgogIDxkaXYgY2xhc3M9ImNhcmRzIiBpZD0iY2FyZHMiPjwvZGl2PgogIDxkaXYgY2xhc3M9InBhbmVsIj48aDI+Q2UgcXVpIHByZW5kIGRlIGxhIHBsYWNlPC9oMj48cCBjbGFzcz0ic3ViIj5DbGlxdWUgc3VyIHVuZSBsaWduZSBwb3VyIHZvaXIgbGVzIGZpY2hpZXJzIGV0IGNob2lzaXIuIFVuIG3Dqm1lIGZpY2hpZXIgcGV1dCBjb21wdGVyIGRhbnMgcGx1c2lldXJzIGxpZ25lcy48L3A+CiAgICA8ZGl2IGNsYXNzPSJjaGlwcyIgaWQ9ImNoaXBzIiByb2xlPSJncm91cCIgYXJpYS1sYWJlbD0iRGlzcXVlIj48L2Rpdj48ZGl2IGlkPSJjYXRDaGFydCI+PC9kaXY+PC9kaXY+CjwvZGl2Pgo8ZGl2IGlkPSJ0aXAiIHJvbGU9InN0YXR1cyI+PC9kaXY+Cgo8ZGl2IGNsYXNzPSJ3cmFwIiBpZD0id29yayI+CiAgPG5hdiBpZD0ibmF2Ij48L25hdj4KICA8bWFpbj4KICAgIDxkaXYgaWQ9ImRldGFpbEhlYWQiPjxidXR0b24gY2xhc3M9ImJhY2siIGlkPSJiYWNrIj7ihpAgUmV0b3VyPC9idXR0b24+PGgyIGlkPSJkVGl0bGUiPjwvaDI+PHAgaWQ9ImREZXNjIj48L3A+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJwYW5lbCIgaWQ9InF1ZXN0aW9ucyIgc3R5bGU9Im1hcmdpbi10b3A6MTRweCI+PC9kaXY+CiAgICA8ZGl2IGNsYXNzPSJkaXNrcyIgaWQ9ImRpc2tzIj48L2Rpdj4KICAgIDxkaXYgY2xhc3M9ImNvbnRyb2xzIiBpZD0iY29udHJvbHMiPgogICAgICA8ZGl2IGNsYXNzPSJyIiBpZD0iZGVzdExpbmUiPgogICAgICAgIDxsYWJlbCBmb3I9ImRyaXZlIj5EZXN0aW5hdGlvbiBkZXMgZMOpcGxhY2VtZW50cyA6PC9sYWJlbD4KICAgICAgICA8c2VsZWN0IGlkPSJkcml2ZSI+PC9zZWxlY3Q+CiAgICAgICAgPGlucHV0IHR5cGU9InRleHQiIGlkPSJkZXN0Um9vdCIgc3BlbGxjaGVjaz0iZmFsc2UiPgogICAgICA8L2Rpdj4KICAgICAgPHNtYWxsIGlkPSJkZXN0SGVscCI+Q2hhcXVlIMOpbMOpbWVudCByw6lnbMOpIHN1ciDCqyBEw6lwbGFjZXIgwrsgdmEgZGFucyBjZSBkb3NzaWVyIGVuIGdhcmRhbnQgc29uIGFyYm9yZXNjZW5jZS4gVHUgcGV1eCBjaGFuZ2VyIGxlIGNoZW1pbiDDqWzDqW1lbnQgcGFyIMOpbMOpbWVudC48L3NtYWxsPgogICAgICA8ZGl2IGNsYXNzPSJyIj4KICAgICAgICA8aW5wdXQgdHlwZT0ic2VhcmNoIiBpZD0iZmlsdGVyIiBwbGFjZWhvbGRlcj0iRmlsdHJlciBsYSBsaXN0ZSAobm9tLCBjaGVtaW4sIMOpZGl0ZXVy4oCmKSI+CiAgICAgICAgPGxhYmVsIGNsYXNzPSJjaGsiPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgaWQ9Im9ubHlDaG9zZW4iPiBBZmZpY2hlciBzZXVsZW1lbnQgbGVzIMOpbMOpbWVudHMgY2hvaXNpczwvbGFiZWw+CiAgICAgICAgPGxhYmVsIGNsYXNzPSJjaGsiPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgaWQ9InJlc3RvcmVQb2ludCIgY2hlY2tlZD4gQ3LDqWVyIHVuIHBvaW50IGRlIHJlc3RhdXJhdGlvbiBhdmFudDwvbGFiZWw+CiAgICAgIDwvZGl2PgogICAgPC9kaXY+CiAgICA8ZGl2IGlkPSJzZWN0aW9ucyI+PC9kaXY+CiAgPC9tYWluPgo8L2Rpdj4KCjxmb290ZXI+CiAgPGRpdiBjbGFzcz0icyBjZCI+U3VwcHJpbWVyIDogPGIgaWQ9ImZEZWwiPjA8L2I+PC9kaXY+CiAgPGRpdiBjbGFzcz0icyBjbSI+RMOpcGxhY2VyIDogPGIgaWQ9ImZNb3YiPjA8L2I+PC9kaXY+CiAgPGRpdiBjbGFzcz0icyBjcyI+Q2hhbmdlbWVudHMgc3lzdMOobWUgOiA8YiBpZD0iZlN5cyI+MDwvYj48L2Rpdj4KICA8ZGl2IGNsYXNzPSJzIj48YiBpZD0iZk4iPjA8L2I+IMOpbMOpbWVudHM8L2Rpdj4KICA8YnV0dG9uIGlkPSJnZW4iPkxhbmNlciBsZSBuZXR0b3lhZ2U8L2J1dHRvbj4KPC9mb290ZXI+Cgo8ZGlhbG9nIGNsYXNzPSJkbGciIGlkPSJyZXZpZXciIGFyaWEtbGFiZWxsZWRieT0icnZUIj4KICA8aDIgaWQ9InJ2VCIgdGFiaW5kZXg9Ii0xIiBzdHlsZT0ib3V0bGluZTpub25lIj5Wb2ljaSBjZSBxdWkgdmEgw6p0cmUgZmFpdDwvaDI+CiAgPGRpdiBpZD0icnZCb2R5Ij48L2Rpdj4KICA8ZGl2IGNsYXNzPSJhY3QiPjxidXR0b24gaWQ9InJ2U2NyaXB0IiB0aXRsZT0iUG91ciBsYW5jZXIgbGUgbmV0dG95YWdlIHBsdXMgdGFyZCBvdSBsZSByZWxpcmUiPkVucmVnaXN0cmVyIHVuIHNjcmlwdDwvYnV0dG9uPjxidXR0b24gaWQ9InJ2Tm8iPk1vZGlmaWVyIG1lcyBjaG9peDwvYnV0dG9uPjxidXR0b24gY2xhc3M9ImdvIiBpZD0icnZHbyI+Qydlc3QgYm9uLCBjb250aW51ZXI8L2J1dHRvbj48L2Rpdj4KPC9kaWFsb2c+CjxkaWFsb2cgY2xhc3M9ImRsZyIgaWQ9ImFmdGVyIiBhcmlhLWxhYmVsbGVkYnk9ImFmVCI+CiAgPGRpdiBpZD0iYWZHbyI+PGgyIGlkPSJhZlQiPlJlZ2FyZGUgbGEgZmVuw6p0cmUgRGViYXJyYXM8L2gyPgogICAgPHA+VGVzIGNob2l4IHNvbnQgZW5yZWdpc3Ryw6lzLiBVbmUgZmVuw6p0cmUgcydvdXZyZSBkYW5zIHF1ZWxxdWVzIHNlY29uZGVzIChyZWdhcmRlIGF1c3NpIGRhbnMgbGEgYmFycmUgZGVzIHTDomNoZXMpLiBFbGxlIGFmZmljaGUgbGUgcsOpc3Vtw6kgOiB0YXBlIDxiPk9VSTwvYj4gcHVpcyBFbnRyw6llIHBvdXIgY29tbWVuY2VyLjwvcD4KICAgIDxwPjxiPlJpZW4gbmUgcydvdXZyZSA/PC9iPiBTaSB0b24gbmF2aWdhdGV1ciBkZW1hbmRlIG/DuSBlbnJlZ2lzdHJlciA8Yj5EZWJhcnJhcy1jaG9peC5qc29uPC9iPiwgY2hvaXNpcyB0b24gZG9zc2llciBUw6lsw6ljaGFyZ2VtZW50cy4gU2kgdHUgYXMgZmVybcOpIGxhIGZlbsOqdHJlIGRlIGwnYW5hbHlzZSwgcmVsYW5jZSBEZWJhcnJhcywgb3UgdXRpbGlzZSDCqyBFbnJlZ2lzdHJlciB1biBzY3JpcHQgwrsuPC9wPjwvZGl2PgogIDxkaXYgaWQ9ImFmU2NyaXB0Ij48aDI+U2NyaXB0IGVucmVnaXN0csOpIDogRGViYXJyYXMtQXBwbGlxdWVyLnBzMTwvaDI+CiAgICA8cD5JbCBlc3QgZGFucyB0b24gZG9zc2llciBkZSB0w6lsw6ljaGFyZ2VtZW50cy4gRmFpcyB1biBjbGljIGRyb2l0IGRlc3N1cywgcHVpcyDCqyBFeMOpY3V0ZXIgYXZlYyBQb3dlclNoZWxsIMK7LiBTaSDDp2EgbmUgbWFyY2hlIHBhcywgb3V2cmUgUG93ZXJTaGVsbCBldCBjb2xsZSA6PC9wPgogICAgPGNvZGU+cG93ZXJzaGVsbCAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSAiJGVudjpVU0VSUFJPRklMRVxEb3dubG9hZHNcRGViYXJyYXMtQXBwbGlxdWVyLnBzMSI8L2NvZGU+CiAgICA8cD5BY2NlcHRlIGxhIGRlbWFuZGUgZGUgV2luZG93cywgcHVpcyB0YXBlIDxiPk9VSTwvYj4uPC9wPjwvZGl2PgogIDxwPkpvdXJuYWwsIHNhdXZlZ2FyZGVzIGV0IHNjcmlwdCBkZSByZXN0YXVyYXRpb24gOiA8Yj5Qcm9ncmFtRGF0YVxEZWJhcnJhczwvYj4sIHN1ciBsZSBkaXNxdWUgV2luZG93cy48L3A+CiAgPGRpdiBjbGFzcz0iYWN0Ij48YnV0dG9uIGNsYXNzPSJnbyIgaWQ9ImFmT2siPkNvbXByaXM8L2J1dHRvbj48L2Rpdj4KPC9kaWFsb2c+Cgo8c2NyaXB0IHR5cGU9InRleHQvcGxhaW4iIGlkPSJlbmdpbmUiPiMgPT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09DQojICBEZWJhcnJhcy1BcHBsaXF1ZXIucHMxIDogZ8OpbsOpcsOpIHBhciBsYSBwYWdlIERlYmFycmFzDQojICBodHRwczovL2dpdGh1Yi5jb20vZnJhbmt5ZG9vZHkvZGViYXJyYXMgICAobGljZW5jZSBNSVQpDQojICBBcHBsaXF1ZSB1bmlxdWVtZW50IGxlcyBjaG9peCBmYWl0cyBkYW5zIGxhIHBhZ2UsIGFwcsOocyBjb25maXJtYXRpb24uDQojID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PQ0KJGlzQWRtaW4gPSAoW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzUHJpbmNpcGFsXVtTZWN1cml0eS5QcmluY2lwYWwuV2luZG93c0lkZW50aXR5XTo6R2V0Q3VycmVudCgpKS5Jc0luUm9sZShbU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NCdWlsdEluUm9sZV06OkFkbWluaXN0cmF0b3IpDQppZiAoLW5vdCAkaXNBZG1pbikgew0KICAgIFN0YXJ0LVByb2Nlc3MgcG93ZXJzaGVsbC5leGUgLVZlcmIgUnVuQXMgLUFyZ3VtZW50TGlzdCAiLU5vUHJvZmlsZSAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSBgIiRQU0NvbW1hbmRQYXRoYCIiDQogICAgZXhpdA0KfQ0KJEVycm9yQWN0aW9uUHJlZmVyZW5jZSA9ICdDb250aW51ZScNCiRqc29uID0gW1RleHQuRW5jb2RpbmddOjpVVEY4LkdldFN0cmluZyhbQ29udmVydF06OkZyb21CYXNlNjRTdHJpbmcoJ19fU0VMRUNUSU9OX0I2NF9fJykpDQokc2VsICA9ICRqc29uIHwgQ29udmVydEZyb20tSnNvbg0KJFN5cyAgPSAkc2VsLnN5c0RyaXZlDQokU2lkICA9ICRzZWwuc2lkDQokUHJvZiA9ICRzZWwucHJvZmlsZQ0KJEhLVSAgPSAiUmVnaXN0cnk6OkhLRVlfVVNFUlNcJFNpZCINCnRyeSB7ICRIb3N0LlVJLlJhd1VJLldpbmRvd1RpdGxlID0gJ0RlYmFycmFzIDogYXBwbGljYXRpb24gZGVzIGNob2l4JyB9IGNhdGNoIHt9DQoNCiRTdGFtcCAgPSBHZXQtRGF0ZSAtRm9ybWF0ICd5eXl5TU1kZC1ISG1tc3MnDQokQmFzZSAgID0gSm9pbi1QYXRoICRlbnY6UHJvZ3JhbURhdGEgJ0RlYmFycmFzJw0KIyBEb3NzaWVyIHF1ZSBzZXVscyBsZXMgYWRtaW5pc3RyYXRldXJzIHBldXZlbnQgbW9kaWZpZXIuIFJlZnVzw6kgcydpbCBhIMOpdMOpIHByw6lwYXLDqSBwYXIgdW4gYXV0cmUgY29tcHRlIG91IHNpIGMnZXN0IHVuIGxpZW4uDQpmdW5jdGlvbiBOZXctU2FmZURpcihbc3RyaW5nXSRQYXRoLCBbc3RyaW5nXSRPd25lciA9ICdTLTEtNS0zMi01NDQnKSB7DQogICAgJG8gPSBOZXctT2JqZWN0IFNlY3VyaXR5LlByaW5jaXBhbC5TZWN1cml0eUlkZW50aWZpZXIgJE93bmVyDQogICAgJGFjbCA9IE5ldy1PYmplY3QgU2VjdXJpdHkuQWNjZXNzQ29udHJvbC5EaXJlY3RvcnlTZWN1cml0eQ0KICAgICRhY2wuU2V0T3duZXIoJG8pDQogICAgJGFjbC5TZXRBY2Nlc3NSdWxlUHJvdGVjdGlvbigkdHJ1ZSwgJGZhbHNlKQ0KICAgIGZvcmVhY2ggKCRyIGluIEAoQCgkT3duZXIsICdGdWxsQ29udHJvbCcpLCBAKCdTLTEtNS0xOCcsICdGdWxsQ29udHJvbCcpLCBAKCdTLTEtNS0zMi01NDUnLCAnUmVhZEFuZEV4ZWN1dGUnKSkpIHsNCiAgICAgICAgJGFjbC5BZGRBY2Nlc3NSdWxlKChOZXctT2JqZWN0IFNlY3VyaXR5LkFjY2Vzc0NvbnRyb2wuRmlsZVN5c3RlbUFjY2Vzc1J1bGUoKE5ldy1PYmplY3QgU2VjdXJpdHkuUHJpbmNpcGFsLlNlY3VyaXR5SWRlbnRpZmllciAkclswXSksICRyWzFdLCAnQ29udGFpbmVySW5oZXJpdCwgT2JqZWN0SW5oZXJpdCcsICdOb25lJywgJ0FsbG93JykpKQ0KICAgIH0NCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkUGF0aCkpIHsgW3ZvaWRdW0lPLkRpcmVjdG9yeV06OkNyZWF0ZURpcmVjdG9yeSgkUGF0aCwgJGFjbCkgfQ0KICAgICRkID0gTmV3LU9iamVjdCBJTy5EaXJlY3RvcnlJbmZvICRQYXRoDQogICAgJHdobyA9ICRkLkdldEFjY2Vzc0NvbnRyb2woJ093bmVyJykuR2V0T3duZXIoW1NlY3VyaXR5LlByaW5jaXBhbC5TZWN1cml0eUlkZW50aWZpZXJdKS5WYWx1ZQ0KICAgIGlmICgoJGQuQXR0cmlidXRlcyAtYmFuZCBbSU8uRmlsZUF0dHJpYnV0ZXNdOjpSZXBhcnNlUG9pbnQpIC1vciAkd2hvIC1ub3RpbiAkT3duZXIsICdTLTEtNS0xOCcpIHsgdGhyb3cgIkRvc3NpZXIgbm9uIGZpYWJsZSA6ICRQYXRoIiB9DQogICAgJGQuU2V0QWNjZXNzQ29udHJvbCgkYWNsKQ0KfQ0KIyBMZXMgc2F1dmVnYXJkZXMgc2VydmVudCDDoCB1biBzY3JpcHQgZGUgcmVzdGF1cmF0aW9uIGxhbmPDqSBlbiBhZG1pbmlzdHJhdGV1ciA6IHBlcnNvbm5lIGQnYXV0cmUgbmUgZG9pdCBwb3V2b2lyIGxlcyBtb2RpZmllcg0KdHJ5IHsgTmV3LVNhZmVEaXIgJEJhc2UgfSBjYXRjaCB7ICRCYXNlID0gSm9pbi1QYXRoICRlbnY6UHJvZ3JhbURhdGEgKCdEZWJhcnJhcy0nICsgW2d1aWRdOjpOZXdHdWlkKCkuVG9TdHJpbmcoJ04nKSk7IE5ldy1TYWZlRGlyICRCYXNlIH0NCiRCayAgICAgPSBKb2luLVBhdGggJEJhc2UgInNhdXZlZ2FyZGUtJFN0YW1wIg0KdHJ5IHsgTmV3LVNhZmVEaXIgJEJrIH0gY2F0Y2ggeyAkQmsgKz0gJy0nICsgW2d1aWRdOjpOZXdHdWlkKCkuVG9TdHJpbmcoJ04nKTsgTmV3LVNhZmVEaXIgJEJrIH0NCiRMb2cgICAgID0gSm9pbi1QYXRoICRCayAnam91cm5hbC50eHQnDQokUmVzdG9yZSA9IEpvaW4tUGF0aCAkQmsgJ1Jlc3RhdXJlci5wczEnDQokc2NyaXB0OnJlc3RhcnRFeHBsb3JlciA9ICRmYWxzZQ0KJHNjcmlwdDpyZXN0b3JlSW5pdCA9ICRmYWxzZQ0KDQpmdW5jdGlvbiBMKFtzdHJpbmddJG0sIFtzdHJpbmddJGMgPSAnR3JheScpIHsNCiAgICAkbGluZSA9ICdbezB9XSB7MX0nIC1mIChHZXQtRGF0ZSAtRm9ybWF0ICdISDptbTpzcycpLCAkbQ0KICAgICRjb2wgPSAkYw0KICAgIGlmICgkbS5TdGFydHNXaXRoKCdPSycpKSB7ICRjb2wgPSAnR3JlZW4nIH0gZWxzZWlmICgkbS5TdGFydHNXaXRoKCdFUlInKSkgeyAkY29sID0gJ1JlZCcgfSBlbHNlaWYgKCRtLlN0YXJ0c1dpdGgoJy4uJykpIHsgJGNvbCA9ICdEYXJrR3JheScgfQ0KICAgIFdyaXRlLUhvc3QgJGxpbmUgLUZvcmVncm91bmRDb2xvciAkY29sDQogICAgQWRkLUNvbnRlbnQgLVBhdGggJExvZyAtVmFsdWUgJGxpbmUgLUVuY29kaW5nIFVURjgNCn0NCg0KZnVuY3Rpb24gUihbc3RyaW5nXSRsaW5lKSB7DQogICAgaWYgKC1ub3QgJHNjcmlwdDpyZXN0b3JlSW5pdCkgew0KICAgICAgICBTZXQtQ29udGVudCAtUGF0aCAkUmVzdG9yZSAtRW5jb2RpbmcgVVRGOCAtVmFsdWUgQCcNCiMgRGViYXJyYXMgOiByZXN0YXVyYXRpb24gZGVzIHNlcnZpY2VzLCBwcm9ncmFtbWVzIGF1IGTDqW1hcnJhZ2UsIHTDomNoZXMgZXQgcsOpZ2xhZ2VzIG1vZGlmacOpcy4NCiMgTGFuY2UgY2UgZmljaGllciBhdmVjIDogcG93ZXJzaGVsbCAtRXhlY3V0aW9uUG9saWN5IEJ5cGFzcyAtRmlsZSAuXFJlc3RhdXJlci5wczENCiRpc0FkbWluID0gKFtTZWN1cml0eS5QcmluY2lwYWwuV2luZG93c1ByaW5jaXBhbF1bU2VjdXJpdHkuUHJpbmNpcGFsLldpbmRvd3NJZGVudGl0eV06OkdldEN1cnJlbnQoKSkuSXNJblJvbGUoW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzQnVpbHRJblJvbGVdOjpBZG1pbmlzdHJhdG9yKQ0KaWYgKC1ub3QgJGlzQWRtaW4pIHsgU3RhcnQtUHJvY2VzcyBwb3dlcnNoZWxsLmV4ZSAtVmVyYiBSdW5BcyAtQXJndW1lbnRMaXN0ICItTm9Qcm9maWxlIC1FeGVjdXRpb25Qb2xpY3kgQnlwYXNzIC1GaWxlIGAiJFBTQ29tbWFuZFBhdGhgIiI7IGV4aXQgfQ0KJEVycm9yQWN0aW9uUHJlZmVyZW5jZSA9ICdDb250aW51ZScNCiRoZXJlID0gU3BsaXQtUGF0aCAtUGFyZW50ICRQU0NvbW1hbmRQYXRoDQonQA0KICAgICAgICAkc2NyaXB0OnJlc3RvcmVJbml0ID0gJHRydWUNCiAgICB9DQogICAgQWRkLUNvbnRlbnQgLVBhdGggJFJlc3RvcmUgLUVuY29kaW5nIFVURjggLVZhbHVlICRsaW5lDQp9DQpmdW5jdGlvbiBRKFtzdHJpbmddJHMpIHsgcmV0dXJuICInIiArICRzLlJlcGxhY2UoIiciLCAiJyciKSArICInIiB9DQoNCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIGZpY2hpZXJzDQpmdW5jdGlvbiBSZW1vdmUtRGlyKFtzdHJpbmddJHApIHsNCiAgICAkaXQgPSBHZXQtSXRlbSAtTGl0ZXJhbFBhdGggJHAgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgaWYgKC1ub3QgJGl0KSB7IHJldHVybiB9DQogICAgaWYgKCRpdC5BdHRyaWJ1dGVzIC1iYW5kIFtJTy5GaWxlQXR0cmlidXRlc106OlJlcGFyc2VQb2ludCkgeyB0cnkgeyBbSU8uRGlyZWN0b3J5XTo6RGVsZXRlKCRwKSB9IGNhdGNoIHt9IDsgcmV0dXJuIH0NCiAgICAmIGNtZC5leGUgL2MgInJkIC9zIC9xIGAiJHBgIiIgMj4kbnVsbCB8IE91dC1OdWxsDQp9DQpmdW5jdGlvbiBDbGVhci1Db250ZW50cyhbc3RyaW5nXSRwKSB7DQogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApKSB7IHJldHVybiB9DQogICAgaWYgKC1ub3QgKEdldC1JdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UpLlBTSXNDb250YWluZXIpIHsgUmVtb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRwIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZTsgTCAiT0sgIHN1cHByaW3DqSA6ICRwIjsgcmV0dXJuIH0NCiAgICBHZXQtQ2hpbGRJdGVtIC1MaXRlcmFsUGF0aCAkcCAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfCBGb3JFYWNoLU9iamVjdCB7DQogICAgICAgIGlmICgkXy5OYW1lIC1lcSAnZGVza3RvcC5pbmknKSB7IHJldHVybiB9DQogICAgICAgIGlmICgkXy5QU0lzQ29udGFpbmVyKSB7IFJlbW92ZS1EaXIgJF8uRnVsbE5hbWUgfSBlbHNlIHsgUmVtb3ZlLUl0ZW0gLUxpdGVyYWxQYXRoICRfLkZ1bGxOYW1lIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB9DQogICAgfQ0KICAgIEwgIk9LICB2aWTDqSA6ICRwIg0KfQ0KIyBWaWRlIHVuIGRvc3NpZXIgdGVtcG9yYWlyZSBvdSB1biBjYWNoZS4gQ2VzIGRvc3NpZXJzIGFwcGFydGllbm5lbnQgw6AgdW4gdXRpbGlzYXRldXIgYWxvcnMgcXVlIGxlIHNjcmlwdCBlc3QgYWRtaW5pc3RyYXRldXIgOg0KIyBjaGFxdWUgZmljaGllciBlc3Qgb3V2ZXJ0LCBzb24gZW1wbGFjZW1lbnQgcsOpZWwgZXN0IHbDqXJpZmnDqSwgcHVpcyBjJ2VzdCBjZSBmaWNoaWVyIG91dmVydCBxdWkgZXN0IHN1cHByaW3DqS4NCiMgVW4gbGllbiBvdSB1bmUgam9uY3Rpb24sIG3Dqm1lIHBsYWPDqSBwZW5kYW50IGxlIG5ldHRveWFnZSwgbmUgcGV1dCBkb25jIHBhcyBmYWlyZSBzdXBwcmltZXIgZGVzIGZpY2hpZXJzIGFpbGxldXJzLg0KZnVuY3Rpb24gSW5pdGlhbGl6ZS1DbGVhbiB7DQogICAgaWYgKCdEYnhDbGVhbicgLWFzIFt0eXBlXSkgeyByZXR1cm4gfQ0KICAgIEFkZC1UeXBlIC1MYW5ndWFnZSBDU2hhcnAgLVR5cGVEZWZpbml0aW9uIEAnDQp1c2luZyBTeXN0ZW07DQp1c2luZyBTeXN0ZW0uVGV4dDsNCnVzaW5nIFN5c3RlbS5Db2xsZWN0aW9ucy5HZW5lcmljOw0KdXNpbmcgU3lzdGVtLlJ1bnRpbWUuSW50ZXJvcFNlcnZpY2VzOw0KdXNpbmcgTWljcm9zb2Z0LldpbjMyLlNhZmVIYW5kbGVzOw0KcHVibGljIHN0YXRpYyBjbGFzcyBEYnhDbGVhbiB7DQogICAgW1N0cnVjdExheW91dChMYXlvdXRLaW5kLlNlcXVlbnRpYWwpXQ0KICAgIHN0cnVjdCBJbmZvIHsgcHVibGljIHVpbnQgQXR0ciwgQ0xvLCBDSGksIEFMbywgQUhpLCBXTG8sIFdIaSwgVm9sdW1lLCBTaXplSGksIFNpemVMbywgTGlua3MsIEluZGV4SGksIEluZGV4TG87IH0NCiAgICBbU3RydWN0TGF5b3V0KExheW91dEtpbmQuU2VxdWVudGlhbCldDQogICAgc3RydWN0IEJhc2ljIHsgcHVibGljIGxvbmcgQ3JlYXRpb24sIEFjY2VzcywgV3JpdGUsIENoYW5nZTsgcHVibGljIHVpbnQgQXR0cjsgfQ0KICAgIFtTdHJ1Y3RMYXlvdXQoTGF5b3V0S2luZC5TZXF1ZW50aWFsLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlKV0NCiAgICBzdHJ1Y3QgRmluZCB7DQogICAgICAgIHB1YmxpYyB1aW50IEF0dHIsIENMbywgQ0hpLCBBTG8sIEFIaSwgV0xvLCBXSGksIFNpemVIaSwgU2l6ZUxvLCBSMCwgUjE7DQogICAgICAgIFtNYXJzaGFsQXMoVW5tYW5hZ2VkVHlwZS5CeVZhbFRTdHIsIFNpemVDb25zdCA9IDI2MCldIHB1YmxpYyBzdHJpbmcgTmFtZTsNCiAgICAgICAgW01hcnNoYWxBcyhVbm1hbmFnZWRUeXBlLkJ5VmFsVFN0ciwgU2l6ZUNvbnN0ID0gMTQpXSBwdWJsaWMgc3RyaW5nIFNob3J0Ow0KICAgIH0NCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBDaGFyU2V0ID0gQ2hhclNldC5Vbmljb2RlLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0NCiAgICBzdGF0aWMgZXh0ZXJuIFNhZmVGaWxlSGFuZGxlIENyZWF0ZUZpbGVXKHN0cmluZyBuYW1lLCB1aW50IGFjY2VzcywgdWludCBzaGFyZSwgSW50UHRyIHNlYywgdWludCBtb2RlLCB1aW50IGZsYWdzLCBJbnRQdHIgdHBsKTsNCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0gc3RhdGljIGV4dGVybiBib29sIEdldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlKFNhZmVGaWxlSGFuZGxlIGgsIG91dCBJbmZvIGkpOw0KICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIsIENoYXJTZXQgPSBDaGFyU2V0LlVuaWNvZGUsIFNldExhc3RFcnJvciA9IHRydWUpXQ0KICAgIHN0YXRpYyBleHRlcm4gdWludCBHZXRGaW5hbFBhdGhOYW1lQnlIYW5kbGVXKFNhZmVGaWxlSGFuZGxlIGgsIFN0cmluZ0J1aWxkZXIgYiwgdWludCBuLCB1aW50IGZsYWdzKTsNCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiLCBFbnRyeVBvaW50ID0gIlNldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlIiwgU2V0TGFzdEVycm9yID0gdHJ1ZSldDQogICAgc3RhdGljIGV4dGVybiBib29sIFNldEJhc2ljKFNhZmVGaWxlSGFuZGxlIGgsIGludCBjbHMsIHJlZiBCYXNpYyBiLCB1aW50IG4pOw0KICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIsIEVudHJ5UG9pbnQgPSAiU2V0RmlsZUluZm9ybWF0aW9uQnlIYW5kbGUiLCBTZXRMYXN0RXJyb3IgPSB0cnVlKV0NCiAgICBzdGF0aWMgZXh0ZXJuIGJvb2wgU2V0RGVsZXRlKFNhZmVGaWxlSGFuZGxlIGgsIGludCBjbHMsIHJlZiBpbnQgZGVsLCB1aW50IG4pOw0KICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIsIENoYXJTZXQgPSBDaGFyU2V0LlVuaWNvZGUsIFNldExhc3RFcnJvciA9IHRydWUpXSBzdGF0aWMgZXh0ZXJuIEludFB0ciBGaW5kRmlyc3RGaWxlVyhzdHJpbmcgcCwgb3V0IEZpbmQgZik7DQogICAgW0RsbEltcG9ydCgia2VybmVsMzIuZGxsIiwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSwgU2V0TGFzdEVycm9yID0gdHJ1ZSldIHN0YXRpYyBleHRlcm4gYm9vbCBGaW5kTmV4dEZpbGVXKEludFB0ciBoLCBvdXQgRmluZCBmKTsNCiAgICBbRGxsSW1wb3J0KCJrZXJuZWwzMi5kbGwiKV0gc3RhdGljIGV4dGVybiBib29sIEZpbmRDbG9zZShJbnRQdHIgaCk7DQogICAgW0RsbEltcG9ydCgiYWR2YXBpMzIuZGxsIildDQogICAgc3RhdGljIGV4dGVybiB1aW50IEdldFNlY3VyaXR5SW5mbyhTYWZlRmlsZUhhbmRsZSBoLCBpbnQgdHlwZSwgdWludCBpbmZvLCBvdXQgSW50UHRyIG93bmVyLCBJbnRQdHIgZ3JwLCBJbnRQdHIgZGFjbCwgSW50UHRyIHNhY2wsIG91dCBJbnRQdHIgc2QpOw0KICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIpXSBzdGF0aWMgZXh0ZXJuIEludFB0ciBMb2NhbEZyZWUoSW50UHRyIHApOw0KDQogICAgY29uc3QgdWludCBSRUFEID0gMHg4MCwgUkVBRFdSSVRFREVMRVRFID0gMHgxMDE4MCwgTElOSyA9IDB4NDAwLCBESVIgPSAweDEwOw0KICAgIHN0YXRpYyBTYWZlRmlsZUhhbmRsZSBPcGVuKHN0cmluZyBwLCB1aW50IGFjY2VzcywgYm9vbCBmb2xsb3cpIHsNCiAgICAgICAgcmV0dXJuIENyZWF0ZUZpbGVXKHAsIGFjY2VzcywgNywgSW50UHRyLlplcm8sIDMsIGZvbGxvdyA/IDB4MDIwMDAwMDB1IDogMHgwMjIwMDAwMHUsIEludFB0ci5aZXJvKTsNCiAgICB9DQogICAgc3RhdGljIHN0cmluZyBGaW5hbChTYWZlRmlsZUhhbmRsZSBoKSB7DQogICAgICAgIFN0cmluZ0J1aWxkZXIgYiA9IG5ldyBTdHJpbmdCdWlsZGVyKDMyNzY4KTsNCiAgICAgICAgdWludCBuID0gR2V0RmluYWxQYXRoTmFtZUJ5SGFuZGxlVyhoLCBiLCAzMjc2OCwgMCk7DQogICAgICAgIHJldHVybiBuID09IDAgfHwgbiA+PSAzMjc2OCA/IG51bGwgOiBiLlRvU3RyaW5nKCk7DQogICAgfQ0KICAgIHN0YXRpYyBzdHJpbmcgTG9uZyhzdHJpbmcgcCkgeyBwID0gcC5UcmltRW5kKCdcXCcpOyByZXR1cm4gcC5TdGFydHNXaXRoKEAiXFwiKSA/IEAiXFw/XFVOQ1wiICsgcC5TdWJzdHJpbmcoMikgOiBAIlxcP1wiICsgcDsgfQ0KICAgIC8vIEVtcGxhY2VtZW50IHLDqWVsIGQndW4gZG9zc2llciwgdW5lIGZvaXMgbGVzIGxpZW5zIHN1aXZpcw0KICAgIHB1YmxpYyBzdGF0aWMgc3RyaW5nIFJlYWwoc3RyaW5nIHApIHsNCiAgICAgICAgdXNpbmcgKFNhZmVGaWxlSGFuZGxlIGggPSBPcGVuKExvbmcocCksIFJFQUQsIHRydWUpKSB7DQogICAgICAgICAgICBzdHJpbmcgZiA9IGguSXNJbnZhbGlkID8gbnVsbCA6IEZpbmFsKGgpOw0KICAgICAgICAgICAgaWYgKGYgPT0gbnVsbCkgcmV0dXJuIG51bGw7DQogICAgICAgICAgICByZXR1cm4gZi5TdGFydHNXaXRoKEAiXFw/XFVOQ1wiKSA/IEAiXFwiICsgZi5TdWJzdHJpbmcoOCkgOiBmLlN1YnN0cmluZyg0KTsNCiAgICAgICAgfQ0KICAgIH0NCiAgICAvLyBQcm9wcmnDqXRhaXJlIGRlIGNoYXF1ZSBsaWVuIG91IGpvbmN0aW9uIHJlbmNvbnRyw6kgbGUgbG9uZyBkJ3VuIGNoZW1pbiAoIj8iIHNpIGlsbGlzaWJsZSkNCiAgICBwdWJsaWMgc3RhdGljIHN0cmluZ1tdIExpbmtPd25lcnMoc3RyaW5nIHApIHsNCiAgICAgICAgTGlzdDxzdHJpbmc+IHIgPSBuZXcgTGlzdDxzdHJpbmc+KCk7DQogICAgICAgIGlmIChwLlN0YXJ0c1dpdGgoQCJcXCIpKSB7IHIuQWRkKCI/Iik7IHJldHVybiByLlRvQXJyYXkoKTsgfQ0KICAgICAgICBzdHJpbmdbXSBwYXJ0cyA9IHAuVHJpbUVuZCgnXFwnKS5TcGxpdCgnXFwnKTsNCiAgICAgICAgc3RyaW5nIGN1ciA9IHBhcnRzWzBdOw0KICAgICAgICBmb3IgKGludCBrID0gMTsgayA8IHBhcnRzLkxlbmd0aDsgaysrKSB7DQogICAgICAgICAgICBjdXIgKz0gQCJcIiArIHBhcnRzW2tdOw0KICAgICAgICAgICAgdXNpbmcgKFNhZmVGaWxlSGFuZGxlIGggPSBPcGVuKExvbmcoY3VyKSwgUkVBRCB8IDB4MjAwMDAsIGZhbHNlKSkgew0KICAgICAgICAgICAgICAgIEluZm8gaTsNCiAgICAgICAgICAgICAgICBpZiAoaC5Jc0ludmFsaWQgfHwgIUdldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlKGgsIG91dCBpKSkgeyByLkFkZCgiPyIpOyBicmVhazsgfQ0KICAgICAgICAgICAgICAgIGlmICgoaS5BdHRyICYgTElOSykgPT0gMCkgY29udGludWU7DQogICAgICAgICAgICAgICAgSW50UHRyIG93bmVyLCBzZDsNCiAgICAgICAgICAgICAgICBpZiAoR2V0U2VjdXJpdHlJbmZvKGgsIDEsIDEsIG91dCBvd25lciwgSW50UHRyLlplcm8sIEludFB0ci5aZXJvLCBJbnRQdHIuWmVybywgb3V0IHNkKSAhPSAwKSB7IHIuQWRkKCI/Iik7IGNvbnRpbnVlOyB9DQogICAgICAgICAgICAgICAgdHJ5IHsgci5BZGQobmV3IFN5c3RlbS5TZWN1cml0eS5QcmluY2lwYWwuU2VjdXJpdHlJZGVudGlmaWVyKG93bmVyKS5WYWx1ZSk7IH0gZmluYWxseSB7IExvY2FsRnJlZShzZCk7IH0NCiAgICAgICAgICAgIH0NCiAgICAgICAgfQ0KICAgICAgICByZXR1cm4gci5Ub0FycmF5KCk7DQogICAgfQ0KICAgIHN0YXRpYyBsb25nIFRpbWUodWludCBsbywgdWludCBoaSkgeyByZXR1cm4gKChsb25nKWhpIDw8IDMyKSB8IGxvOyB9DQogICAgc3RhdGljIGJvb2wgRGVsZXRlKFNhZmVGaWxlSGFuZGxlIGgsIHVpbnQgYXR0cikgew0KICAgICAgICBpZiAoKGF0dHIgJiAxKSAhPSAwKSB7IEJhc2ljIGIgPSBuZXcgQmFzaWMoKTsgYi5BdHRyID0gMHg4MDsgU2V0QmFzaWMoaCwgMCwgcmVmIGIsICh1aW50KU1hcnNoYWwuU2l6ZU9mKHR5cGVvZihCYXNpYykpKTsgfQ0KICAgICAgICBpbnQgeWVzID0gMTsNCiAgICAgICAgcmV0dXJuIFNldERlbGV0ZShoLCA0LCByZWYgeWVzLCAxKTsNCiAgICB9DQogICAgc3RhdGljIGludCBXYWxrKHN0cmluZyBkaXIsIGxvbmcgbGltaXQpIHsNCiAgICAgICAgTGlzdDxzdHJpbmc+IG5hbWVzID0gbmV3IExpc3Q8c3RyaW5nPigpOw0KICAgICAgICBGaW5kIGY7DQogICAgICAgIEludFB0ciBzID0gRmluZEZpcnN0RmlsZVcoZGlyICsgQCJcKiIsIG91dCBmKTsNCiAgICAgICAgaWYgKHMgPT0gbmV3IEludFB0cigtMSkpIHJldHVybiAwOw0KICAgICAgICB0cnkgeyBkbyB7IGlmIChmLk5hbWUgIT0gIi4iICYmIGYuTmFtZSAhPSAiLi4iKSBuYW1lcy5BZGQoZi5OYW1lKTsgfSB3aGlsZSAoRmluZE5leHRGaWxlVyhzLCBvdXQgZikpOyB9IGZpbmFsbHkgeyBGaW5kQ2xvc2Uocyk7IH0NCiAgICAgICAgaW50IG4gPSAwOw0KICAgICAgICBmb3JlYWNoIChzdHJpbmcgbmFtZSBpbiBuYW1lcykgew0KICAgICAgICAgICAgc3RyaW5nIHAgPSBkaXIgKyBAIlwiICsgbmFtZTsNCiAgICAgICAgICAgIGJvb2wgY2FuRGVsZXRlID0gdHJ1ZTsNCiAgICAgICAgICAgIFNhZmVGaWxlSGFuZGxlIGggPSBPcGVuKHAsIFJFQURXUklURURFTEVURSwgZmFsc2UpOw0KICAgICAgICAgICAgaWYgKGguSXNJbnZhbGlkKSB7IGguRGlzcG9zZSgpOyBjYW5EZWxldGUgPSBmYWxzZTsgaCA9IE9wZW4ocCwgUkVBRCwgZmFsc2UpOyB9DQogICAgICAgICAgICB1c2luZyAoaCkgew0KICAgICAgICAgICAgICAgIEluZm8gaTsNCiAgICAgICAgICAgICAgICBpZiAoaC5Jc0ludmFsaWQgfHwgIUdldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlKGgsIG91dCBpKSB8fCAoaS5BdHRyICYgTElOSykgIT0gMCkgY29udGludWU7DQogICAgICAgICAgICAgICAgaWYgKCFTdHJpbmcuRXF1YWxzKEZpbmFsKGgpLCBwLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkgY29udGludWU7DQogICAgICAgICAgICAgICAgYm9vbCBvbGQgPSBUaW1lKGkuV0xvLCBpLldIaSkgPCBsaW1pdDsNCiAgICAgICAgICAgICAgICBpZiAoKGkuQXR0ciAmIERJUikgIT0gMCkgeyBuICs9IFdhbGsocCwgbGltaXQpOyBpZiAob2xkICYmIGNhbkRlbGV0ZSkgRGVsZXRlKGgsIGkuQXR0cik7IH0NCiAgICAgICAgICAgICAgICBlbHNlIGlmIChvbGQgJiYgVGltZShpLkNMbywgaS5DSGkpIDwgbGltaXQgJiYgY2FuRGVsZXRlICYmIERlbGV0ZShoLCBpLkF0dHIpKSBuKys7DQogICAgICAgICAgICB9DQogICAgICAgIH0NCiAgICAgICAgcmV0dXJuIG47DQogICAgfQ0KICAgIC8vIFJlbnZvaWUgbGUgbm9tYnJlIGRlIGZpY2hpZXJzIHN1cHByaW3DqXMsIG91IC0xIHNpIGxlIGRvc3NpZXIgbidlc3QgcGFzIChvdSBwbHVzKSDDoCBjZXQgZW1wbGFjZW1lbnQNCiAgICBwdWJsaWMgc3RhdGljIGludCBDbGVhcihzdHJpbmcgcm9vdCwgRGF0ZVRpbWUgbGltaXQpIHsNCiAgICAgICAgc3RyaW5nIHAgPSBMb25nKHJvb3QpOw0KICAgICAgICB1c2luZyAoU2FmZUZpbGVIYW5kbGUgaCA9IE9wZW4ocCwgUkVBRCwgZmFsc2UpKSB7DQogICAgICAgICAgICBJbmZvIGk7DQogICAgICAgICAgICBpZiAoaC5Jc0ludmFsaWQgfHwgIUdldEZpbGVJbmZvcm1hdGlvbkJ5SGFuZGxlKGgsIG91dCBpKSB8fCAoaS5BdHRyICYgTElOSykgIT0gMCkgcmV0dXJuIC0xOw0KICAgICAgICAgICAgaWYgKCFTdHJpbmcuRXF1YWxzKEZpbmFsKGgpLCBwLCBTdHJpbmdDb21wYXJpc29uLk9yZGluYWxJZ25vcmVDYXNlKSkgcmV0dXJuIC0xOw0KICAgICAgICAgICAgcmV0dXJuIFdhbGsocCwgbGltaXQuVG9GaWxlVGltZVV0YygpKTsNCiAgICAgICAgfQ0KICAgIH0NCn0NCidADQp9DQpmdW5jdGlvbiBDbGVhci1TYWZlKFtzdHJpbmddJHAsIFtkYXRldGltZV0kbGltaXQpIHsNCiAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkpIHsgcmV0dXJuIH0NCiAgICBJbml0aWFsaXplLUNsZWFuDQogICAgJHJlYWwgPSBbRGJ4Q2xlYW5dOjpSZWFsKCRwKQ0KICAgIGlmICgtbm90ICRyZWFsKSB7IEwgIi4uICBpbmFjY2Vzc2libGUsIGlnbm9yw6kgOiAkcCI7IHJldHVybiB9DQogICAgIyBVbiBjYWNoZSBkw6lwbGFjw6kgc3VyIHVuIGF1dHJlIGRpc3F1ZSBlc3Qgdmlkw6kgbMOgLWJhcyA7IHVuZSByZWRpcmVjdGlvbiB2ZXJzIGxlIGRpc3F1ZSBXaW5kb3dzIGVzdCBzdXNwZWN0ZQ0KICAgIGlmICgkcmVhbC5UcmltRW5kKCdcJykgLW5lICRwLlRyaW1FbmQoJ1wnKSkgew0KICAgICAgICBpZiAoJHJlYWwuU3RhcnRzV2l0aCgkU3lzLCBbU3RyaW5nQ29tcGFyaXNvbl06Ok9yZGluYWxJZ25vcmVDYXNlKSkgeyBMICItLSAgaWdub3LDqSBwYXIgc8OpY3VyaXTDqSA6ICRwIGVzdCByZWRpcmlnw6kgdmVycyAkcmVhbCI7IHJldHVybiB9DQogICAgICAgICMgU3Vpdmkgc2V1bGVtZW50IHNpIGNoYXF1ZSBsaWVuIGVuIGNoZW1pbiBhIMOpdMOpIGNyw6nDqSBwYXIgdW4gYWRtaW5pc3RyYXRldXIsIGxlIHN5c3TDqG1lIG91IGxhIHBlcnNvbm5lIHF1aSBsYW5jZSBsZSBuZXR0b3lhZ2UgOg0KICAgICAgICAjIHVuIGF1dHJlIGNvbXB0ZSBuZSBwZXV0IHBhcyBmYWlyZSB2aWRlciB1biBkb3NzaWVyIHF1aSBuZSBsdWkgYXBwYXJ0aWVudCBwYXMNCiAgICAgICAgJG1lID0gW1NlY3VyaXR5LlByaW5jaXBhbC5XaW5kb3dzSWRlbnRpdHldOjpHZXRDdXJyZW50KCkuVXNlci5WYWx1ZQ0KICAgICAgICAkdHJ1c3RlZCA9ICdTLTEtNS0zMi01NDQnLCAnUy0xLTUtMTgnLCAnUy0xLTUtODAtOTU2MDA4ODg1LTM0MTg1MjI2NDktMTgzMTAzODA0NC0xODUzMjkyNjMxLTIyNzE0Nzg0NjQnLCAkbWUNCiAgICAgICAgaWYgKEAoW0RieENsZWFuXTo6TGlua093bmVycygkcCkgfCBXaGVyZS1PYmplY3QgeyAkdHJ1c3RlZCAtbm90Y29udGFpbnMgJF8gfSkuQ291bnQpIHsgTCAiLS0gIGlnbm9yw6kgcGFyIHPDqWN1cml0w6kgOiAkcCBlc3QgcmVkaXJpZ8OpIHZlcnMgJHJlYWwgcGFyIHVuIGxpZW4gY3LDqcOpIHBhciB1biBhdXRyZSBjb21wdGUiOyByZXR1cm4gfQ0KICAgIH0NCiAgICAkbiA9IFtEYnhDbGVhbl06OkNsZWFyKCRyZWFsLCAkbGltaXQpDQogICAgaWYgKCRuIC1sdCAwKSB7IEwgIi0tICBpZ25vcsOpIHBhciBzw6ljdXJpdMOpIDogJHAgYSBjaGFuZ8OpIGQnZW1wbGFjZW1lbnQiIH0gZWxzZSB7IEwgIk9LICB2aWTDqSA6ICRwICgkbiBmaWNoaWVycyBzdXBwcmltw6lzKSIgfQ0KfQ0KZnVuY3Rpb24gUmVtb3ZlLVByb3RlY3RlZChbc3RyaW5nXSRwKSB7DQogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApKSB7IHJldHVybiB9DQogICAgUmVtb3ZlLURpciAkcA0KICAgIGlmIChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRwKSB7DQogICAgICAgIGZvcmVhY2ggKCRhIGluICdZJywgJ08nLCAnUycsICdKJykgeyAmIHRha2Vvd24uZXhlIC9GICRwIC9SIC9BIC9EICRhIDI+JjEgfCBPdXQtTnVsbDsgaWYgKCRMQVNURVhJVENPREUgLWVxIDApIHsgYnJlYWsgfSB9DQogICAgICAgICYgaWNhY2xzLmV4ZSAkcCAvZ3JhbnQgJypTLTEtNS0zMi01NDQ6RicgL1QgL0MgL1EgMj4mMSB8IE91dC1OdWxsDQogICAgICAgIFJlbW92ZS1EaXIgJHANCiAgICB9DQogICAgaWYgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApIHsgTCAiLi4gIHN1cHByaW3DqSBlbiBwYXJ0aWUgKGZpY2hpZXJzIHZlcnJvdWlsbMOpcykgOiAkcCIgfSBlbHNlIHsgTCAiT0sgIHN1cHByaW3DqSA6ICRwIiB9DQp9DQpmdW5jdGlvbiBSZW1vdmUtQW55KFtzdHJpbmddJHApIHsNCiAgICAkaXQgPSBHZXQtSXRlbSAtTGl0ZXJhbFBhdGggJHAgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgaWYgKC1ub3QgJGl0KSB7IEwgIi0tICBpbnRyb3V2YWJsZSA6ICRwIjsgcmV0dXJuIH0NCiAgICBpZiAoJGl0LlBTSXNDb250YWluZXIpIHsgUmVtb3ZlLURpciAkcCB9IGVsc2UgeyBSZW1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggJHAgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIH0NCiAgICBpZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcCkgeyBMICIuLiAgc3VwcHJpbcOpIGVuIHBhcnRpZSA6ICRwIiB9IGVsc2UgeyBMICJPSyAgc3VwcHJpbcOpIDogJHAiIH0NCn0NCiMgVW4gZG91YmxvbiBuJ2VzdCBzdXBwcmltw6kgcXVlIHNpIGwnb3JpZ2luYWwgZXhpc3RlIGVuY29yZSwgZXN0IHVuIGF1dHJlIGZpY2hpZXIgcGh5c2lxdWUgZXQgYSBleGFjdGVtZW50IGxlIG3Dqm1lIGNvbnRlbnUuDQpmdW5jdGlvbiBUZXN0LVNhbWVDb250ZW50KFtzdHJpbmddJGEsIFtzdHJpbmddJGIpIHsNCiAgICBpZiAoLW5vdCAoJ0RieENtcCcgLWFzIFt0eXBlXSkpIHsNCiAgICAgICAgQWRkLVR5cGUgLUxhbmd1YWdlIENTaGFycCAtVHlwZURlZmluaXRpb24gQCcNCnVzaW5nIFN5c3RlbTsNCnVzaW5nIFN5c3RlbS5JTzsNCnVzaW5nIFN5c3RlbS5SdW50aW1lLkludGVyb3BTZXJ2aWNlczsNCnVzaW5nIE1pY3Jvc29mdC5XaW4zMi5TYWZlSGFuZGxlczsNCnB1YmxpYyBzdGF0aWMgY2xhc3MgRGJ4Q21wIHsNCiAgICBbU3RydWN0TGF5b3V0KExheW91dEtpbmQuU2VxdWVudGlhbCldDQogICAgc3RydWN0IEluZm8geyBwdWJsaWMgdWludCBBdHRyLCBDMSwgQzIsIEExLCBBMiwgVzEsIFcyLCBWb2x1bWUsIFNpemVIaSwgU2l6ZUxvLCBMaW5rcywgSW5kZXhIaSwgSW5kZXhMbzsgfQ0KICAgIFtEbGxJbXBvcnQoImtlcm5lbDMyLmRsbCIsIFNldExhc3RFcnJvciA9IHRydWUpXSBzdGF0aWMgZXh0ZXJuIGJvb2wgR2V0RmlsZUluZm9ybWF0aW9uQnlIYW5kbGUoU2FmZUZpbGVIYW5kbGUgaCwgb3V0IEluZm8gaSk7DQogICAgW0RsbEltcG9ydCgia2VybmVsMzIuZGxsIiwgQ2hhclNldCA9IENoYXJTZXQuVW5pY29kZSwgU2V0TGFzdEVycm9yID0gdHJ1ZSldDQogICAgc3RhdGljIGV4dGVybiBTYWZlRmlsZUhhbmRsZSBDcmVhdGVGaWxlVyhzdHJpbmcgbmFtZSwgdWludCBhY2Nlc3MsIHVpbnQgc2hhcmUsIEludFB0ciBzZWMsIHVpbnQgbW9kZSwgdWludCBmbGFncywgSW50UHRyIHRwbCk7DQogICAgW0RsbEltcG9ydCgibXN2Y3J0LmRsbCIsIENhbGxpbmdDb252ZW50aW9uID0gQ2FsbGluZ0NvbnZlbnRpb24uQ2RlY2wpXSBzdGF0aWMgZXh0ZXJuIGludCBtZW1jbXAoYnl0ZVtdIGEsIGJ5dGVbXSBiLCBVSW50UHRyIG4pOw0KICAgIHN0YXRpYyBTYWZlRmlsZUhhbmRsZSBPcGVuKHN0cmluZyBwKSB7DQogICAgICAgIHN0cmluZyBsID0gcC5TdGFydHNXaXRoKEAiXFwiKSA/IEAiXFw/XFVOQ1wiICsgcC5TdWJzdHJpbmcoMikgOiBAIlxcP1wiICsgcDsNCiAgICAgICAgU2FmZUZpbGVIYW5kbGUgaCA9IENyZWF0ZUZpbGVXKGwsIDB4ODAwMDAwMDAsIDEsIEludFB0ci5aZXJvLCAzLCAweDA4MDAwMDAwLCBJbnRQdHIuWmVybyk7DQogICAgICAgIGlmIChoLklzSW52YWxpZCkgdGhyb3cgbmV3IElPRXhjZXB0aW9uKCJvdXZlcnR1cmUgaW1wb3NzaWJsZSA6ICIgKyBwKTsNCiAgICAgICAgcmV0dXJuIGg7DQogICAgfQ0KICAgIHN0YXRpYyBpbnQgRmlsbChGaWxlU3RyZWFtIHMsIGJ5dGVbXSBiKSB7IGludCBuID0gMCwgcjsgd2hpbGUgKG4gPCBiLkxlbmd0aCAmJiAociA9IHMuUmVhZChiLCBuLCBiLkxlbmd0aCAtIG4pKSA+IDApIG4gKz0gcjsgcmV0dXJuIG47IH0NCiAgICBwdWJsaWMgc3RhdGljIGJvb2wgU2FtZShzdHJpbmcgcGEsIHN0cmluZyBwYikgew0KICAgICAgICB1c2luZyAoU2FmZUZpbGVIYW5kbGUgaGEgPSBPcGVuKHBhKSkgdXNpbmcgKFNhZmVGaWxlSGFuZGxlIGhiID0gT3BlbihwYikpIHsNCiAgICAgICAgICAgIEluZm8gaWEsIGliOw0KICAgICAgICAgICAgaWYgKCFHZXRGaWxlSW5mb3JtYXRpb25CeUhhbmRsZShoYSwgb3V0IGlhKSB8fCAhR2V0RmlsZUluZm9ybWF0aW9uQnlIYW5kbGUoaGIsIG91dCBpYikpIHJldHVybiBmYWxzZTsNCiAgICAgICAgICAgIGlmIChpYS5Wb2x1bWUgPT0gaWIuVm9sdW1lICYmIGlhLkluZGV4SGkgPT0gaWIuSW5kZXhIaSAmJiBpYS5JbmRleExvID09IGliLkluZGV4TG8pIHJldHVybiBmYWxzZTsNCiAgICAgICAgICAgIGlmIChpYS5TaXplSGkgIT0gaWIuU2l6ZUhpIHx8IGlhLlNpemVMbyAhPSBpYi5TaXplTG8pIHJldHVybiBmYWxzZTsNCiAgICAgICAgICAgIHVzaW5nIChGaWxlU3RyZWFtIGEgPSBuZXcgRmlsZVN0cmVhbShoYSwgRmlsZUFjY2Vzcy5SZWFkLCAxKSkgdXNpbmcgKEZpbGVTdHJlYW0gYiA9IG5ldyBGaWxlU3RyZWFtKGhiLCBGaWxlQWNjZXNzLlJlYWQsIDEpKSB7DQogICAgICAgICAgICAgICAgYnl0ZVtdIHggPSBuZXcgYnl0ZVs4IDw8IDIwXSwgeSA9IG5ldyBieXRlWzggPDwgMjBdOw0KICAgICAgICAgICAgICAgIHdoaWxlICh0cnVlKSB7DQogICAgICAgICAgICAgICAgICAgIGludCBuID0gRmlsbChhLCB4KSwgbSA9IEZpbGwoYiwgeSk7DQogICAgICAgICAgICAgICAgICAgIGlmIChuICE9IG0pIHJldHVybiBmYWxzZTsNCiAgICAgICAgICAgICAgICAgICAgaWYgKG4gPT0gMCkgcmV0dXJuIHRydWU7DQogICAgICAgICAgICAgICAgICAgIGlmIChtZW1jbXAoeCwgeSwgKFVJbnRQdHIpKHVpbnQpbikgIT0gMCkgcmV0dXJuIGZhbHNlOw0KICAgICAgICAgICAgICAgIH0NCiAgICAgICAgICAgIH0NCiAgICAgICAgfQ0KICAgIH0NCn0NCidADQogICAgfQ0KICAgIHJldHVybiBbRGJ4Q21wXTo6U2FtZSgkYSwgJGIpDQp9DQpmdW5jdGlvbiBSZW1vdmUtRHVwbGljYXRlKCRpdCkgew0KICAgICRwID0gJGl0LnBhdGhzWzBdOyAka2VlcCA9IFtzdHJpbmddJGl0LmV4dHJhDQogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHApKSB7IEwgIi0tICBpbnRyb3V2YWJsZSA6ICRwIjsgcmV0dXJuIH0NCiAgICBpZiAoLW5vdCAka2VlcCAtb3IgLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAka2VlcCkpIHsgTCAiLS0gIGdhcmTDqSwgY2FyIGwnb3JpZ2luYWwgYSBkaXNwYXJ1IDogJHAiOyByZXR1cm4gfQ0KICAgIEwgIi4uICBjb21wYXJhaXNvbiBjb21wbMOodGUgYXZlYyBsJ29yaWdpbmFsIDogJHAiDQogICAgJHNhbWUgPSAkZmFsc2UNCiAgICB0cnkgeyAkc2FtZSA9IFRlc3QtU2FtZUNvbnRlbnQgJHAgJGtlZXAgfSBjYXRjaCB7IEwgIkVSUiBjb21wYXJhaXNvbiBpbXBvc3NpYmxlLCBmaWNoaWVyIGdhcmTDqSA6ICRwICgkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSkiOyByZXR1cm4gfQ0KICAgIGlmICgkc2FtZSkgeyBSZW1vdmUtQW55ICRwIH0gZWxzZSB7IEwgIi0tICBnYXJkw6ksIGNhciBkaWZmw6lyZW50IGRlIGwnb3JpZ2luYWwgKG91IG3Dqm1lIGZpY2hpZXIgc291cyB1biBhdXRyZSBub20pIDogJHAiIH0NCn0NCmZ1bmN0aW9uIFRlc3QtRGVzdChbc3RyaW5nXSRkc3QpIHsNCiAgICAkcm9vdCA9IFtJTy5QYXRoXTo6R2V0UGF0aFJvb3QoJGRzdCkNCiAgICBpZiAoLW5vdCAkcm9vdCAtb3IgLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkcm9vdCkpIHsgTCAiRVJSIGRlc3RpbmF0aW9uIGluYWNjZXNzaWJsZSA6ICRkc3QiOyByZXR1cm4gJGZhbHNlIH0NCiAgICAjIEphbWFpcyBkYW5zIGxlcyBkb3NzaWVycyBkZSBXaW5kb3dzIG91IGRlcyBwcm9ncmFtbWVzLCBtw6ptZSBwYXIgdW4gbGllbiBwbGFjw6kgZW4gY2hlbWluDQogICAgdHJ5IHsgJGZ1bGwgPSBbSU8uUGF0aF06OkdldEZ1bGxQYXRoKCRkc3QpIH0gY2F0Y2ggeyBMICJFUlIgZGVzdGluYXRpb24gaW52YWxpZGUgOiAkZHN0IjsgcmV0dXJuICRmYWxzZSB9DQogICAgJG5lYXIgPSAkZnVsbA0KICAgIHdoaWxlICgkbmVhciAtYW5kIC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJG5lYXIpKSB7ICRuZWFyID0gU3BsaXQtUGF0aCAkbmVhciAtUGFyZW50IH0NCiAgICAkY2hlY2sgPSBAKCRmdWxsKQ0KICAgIGlmICgkbmVhcikgeyBJbml0aWFsaXplLUNsZWFuOyAkciA9IFtEYnhDbGVhbl06OlJlYWwoJG5lYXIpOyBpZiAoJHIpIHsgJGNoZWNrICs9ICRyIH0gfQ0KICAgIGZvcmVhY2ggKCRwIGluICRjaGVjaykgew0KICAgICAgICAkcCA9ICRwLlRyaW1FbmQoJ1wnKSArICdcJw0KICAgICAgICBmb3JlYWNoICgkYiBpbiBAKCRlbnY6d2luZGlyLCAkZW52OlByb2dyYW1GaWxlcywgJGVudjpQcm9ncmFtVzY0MzIsICR7ZW52OlByb2dyYW1GaWxlcyh4ODYpfSwgJGVudjpQcm9ncmFtRGF0YSkpIHsNCiAgICAgICAgICAgIGlmICgkYiAtYW5kICRwLlN0YXJ0c1dpdGgoJGIuVHJpbUVuZCgnXCcpICsgJ1wnLCBbU3RyaW5nQ29tcGFyaXNvbl06Ok9yZGluYWxJZ25vcmVDYXNlKSkgeyBMICJFUlIgZGVzdGluYXRpb24gcmVmdXPDqWUgKGRvc3NpZXIgZGUgV2luZG93cyBvdSBkZXMgcHJvZ3JhbW1lcykgOiAkZHN0IjsgcmV0dXJuICRmYWxzZSB9DQogICAgICAgIH0NCiAgICB9DQogICAgcmV0dXJuICR0cnVlDQp9DQpmdW5jdGlvbiBJbnZva2UtUm9ibyhbc3RyaW5nXSRzcmMsIFtzdHJpbmddJGRzdCwgW2Jvb2xdJG1vdmUpIHsNCiAgICAkcmEgPSBAKCRzcmMsICRkc3QsICcvRScsICcvQ09QWTpEQVQnLCAnL0RDT1BZOlQnLCAnL1I6MScsICcvVzoxJywgJy9YSicsICcvTkZMJywgJy9OREwnLCAnL05QJywgJy9OSkgnLCAnL05KUycpDQogICAgaWYgKCRtb3ZlKSB7ICRyYSArPSAnL01PVkUnIH0NCiAgICAmIHJvYm9jb3B5LmV4ZSBAcmEgfCBPdXQtTnVsbA0KICAgIHJldHVybiAkTEFTVEVYSVRDT0RFDQp9DQpmdW5jdGlvbiBNb3ZlLUtub3duRm9sZGVyKCRpdCkgew0KICAgICRzcmMgPSAkaXQucGF0aHNbMF07ICRkc3QgPSAkaXQuZGVzdA0KICAgIGlmICgtbm90IChUZXN0LURlc3QgJGRzdCkpIHsgcmV0dXJuIH0NCiAgICBOZXctSXRlbSAtSXRlbVR5cGUgRGlyZWN0b3J5IC1Gb3JjZSAtUGF0aCAkZHN0IHwgT3V0LU51bGwNCiAgICBMICIuLiAgZMOpcGxhY2VtZW50IGRlICRzcmMgdmVycyAkZHN0IChwZXV0IMOqdHJlIGxvbmcpIg0KICAgICRyYyA9IEludm9rZS1Sb2JvICRzcmMgJGRzdCAkdHJ1ZQ0KICAgIGlmICgkcmMgLWdlIDgpIHsgTCAiRVJSIGTDqXBsYWNlbWVudCBkZSAkc3JjIChjb2RlIHJvYm9jb3B5ICRyYykgOiBlbXBsYWNlbWVudCBXaW5kb3dzIGluY2hhbmfDqSI7IHJldHVybiB9DQogICAgJGJhc2UgPSAiJEhLVVxTb2Z0d2FyZVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxFeHBsb3JlciINCiAgICAkb2xkID0gKEdldC1JdGVtUHJvcGVydHkgLVBhdGggIiRiYXNlXFVzZXIgU2hlbGwgRm9sZGVycyIgLU5hbWUgJGl0LnJlZykuKCRpdC5yZWcpDQogICAgU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiJGJhc2VcVXNlciBTaGVsbCBGb2xkZXJzIiAtTmFtZSAkaXQucmVnIC1WYWx1ZSAkZHN0IC1UeXBlIEV4cGFuZFN0cmluZw0KICAgIFNldC1JdGVtUHJvcGVydHkgLVBhdGggIiRiYXNlXFNoZWxsIEZvbGRlcnMiIC1OYW1lICRpdC5yZWcgLVZhbHVlICRkc3QNCiAgICBSICgiIyBEb3NzaWVyIMKrICQoJGl0LmxhYmVsKSDCuyA6IHNlcyBmaWNoaWVycyBzb250IG1haW50ZW5hbnQgZGFucyAkZHN0LiBQb3VyIHJldmVuaXIgw6AgbCdhbmNpZW4gZW1wbGFjZW1lbnQsIGTDqXBsYWNlLWxlcyBldCBsYW5jZSA6IikNCiAgICBSICgiIyBTZXQtSXRlbVByb3BlcnR5IC1QYXRoICIgKyAoUSAiJGJhc2VcVXNlciBTaGVsbCBGb2xkZXJzIikgKyAiIC1OYW1lICIgKyAoUSAkaXQucmVnKSArICIgLVZhbHVlICIgKyAoUSAoW3N0cmluZ10kb2xkKSkgKyAiIC1UeXBlIEV4cGFuZFN0cmluZyIpDQogICAgJHNjcmlwdDpyZXN0YXJ0RXhwbG9yZXIgPSAkdHJ1ZQ0KICAgIEwgIk9LICAkKCRpdC5sYWJlbCkgLT4gJGRzdCAoZW1wbGFjZW1lbnQgV2luZG93cyBtaXMgw6Agam91cikiDQp9DQpmdW5jdGlvbiBNb3ZlLVBsYWluRGlyKCRpdCkgew0KICAgICRzcmMgPSAkaXQucGF0aHNbMF07ICRkc3QgPSAkaXQuZGVzdA0KICAgIGlmICgtbm90IChUZXN0LVBhdGggLUxpdGVyYWxQYXRoICRzcmMpKSB7IEwgIi0tICBpbnRyb3V2YWJsZSA6ICRzcmMiOyByZXR1cm4gfQ0KICAgIGlmICgtbm90IChUZXN0LURlc3QgJGRzdCkpIHsgcmV0dXJuIH0NCiAgICBOZXctSXRlbSAtSXRlbVR5cGUgRGlyZWN0b3J5IC1Gb3JjZSAtUGF0aCAkZHN0IHwgT3V0LU51bGwNCiAgICBMICIuLiAgZMOpcGxhY2VtZW50IGRlICRzcmMgdmVycyAkZHN0Ig0KICAgICRyYyA9IEludm9rZS1Sb2JvICRzcmMgJGRzdCAkdHJ1ZQ0KICAgIGlmICgkcmMgLWdlIDgpIHsgTCAiRVJSIGTDqXBsYWNlbWVudCBkZSAkc3JjIChjb2RlIHJvYm9jb3B5ICRyYykgOiB1bmUgcGFydGllIGVzdCBwZXV0LcOqdHJlIHJlc3TDqWUgZW4gcGxhY2UiIH0gZWxzZSB7IEwgIk9LICBkb3NzaWVyIGTDqXBsYWPDqSA6ICRzcmMgLT4gJGRzdCIgfQ0KfQ0KZnVuY3Rpb24gTW92ZS1XaXRoTGluaygkaXQpIHsNCiAgICAkc3JjID0gJGl0LnBhdGhzWzBdOyAkZHN0ID0gJGl0LmRlc3QNCiAgICAkY3VyID0gR2V0LUl0ZW0gLUxpdGVyYWxQYXRoICRzcmMgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgaWYgKC1ub3QgJGN1cikgeyBMICItLSAgaW50cm91dmFibGUgOiAkc3JjIjsgcmV0dXJuIH0NCiAgICBpZiAoJGN1ci5BdHRyaWJ1dGVzIC1iYW5kIFtJTy5GaWxlQXR0cmlidXRlc106OlJlcGFyc2VQb2ludCkgeyBMICItLSAgZMOpasOgIHVuIGxpZW4gOiAkc3JjIjsgcmV0dXJuIH0NCiAgICBpZiAoLW5vdCAoVGVzdC1EZXN0ICRkc3QpKSB7IHJldHVybiB9DQogICAgTmV3LUl0ZW0gLUl0ZW1UeXBlIERpcmVjdG9yeSAtRm9yY2UgLVBhdGggJGRzdCB8IE91dC1OdWxsDQogICAgTCAiLi4gIGNvcGllIGRlICRzcmMgdmVycyAkZHN0IChwZXV0IMOqdHJlIGxvbmcpIg0KICAgICRyYyA9IEludm9rZS1Sb2JvICRzcmMgJGRzdCAkZmFsc2UNCiAgICBpZiAoJHJjIC1nZSA4KSB7IEwgIkVSUiBjb3BpZSBkZSAkc3JjIChjb2RlICRyYykgOiByaWVuIG4nYSDDqXTDqSBjaGFuZ8OpIjsgUmVtb3ZlLURpciAkZHN0OyByZXR1cm4gfQ0KICAgICRvbGROYW1lID0gKFNwbGl0LVBhdGggJHNyYyAtTGVhZikgKyAnLl9fZGViYXJyYXNfYW5jaWVuJw0KICAgICRvbGQgPSBKb2luLVBhdGggKFNwbGl0LVBhdGggJHNyYyAtUGFyZW50KSAkb2xkTmFtZQ0KICAgIHRyeSB7IFJlbmFtZS1JdGVtIC1MaXRlcmFsUGF0aCAkc3JjIC1OZXdOYW1lICRvbGROYW1lIC1FcnJvckFjdGlvbiBTdG9wIH0NCiAgICBjYXRjaCB7IEwgIkVSUiAkc3JjIGVzdCBlbiBjb3VycyBkJ3V0aWxpc2F0aW9uIDogZmVybWUgbGUgcHJvZ3JhbW1lIGV0IHJlbGFuY2UuIENvcGllIGFubnVsw6llLiI7IFJlbW92ZS1EaXIgJGRzdDsgcmV0dXJuIH0NCiAgICAmIGNtZC5leGUgL2MgIm1rbGluayAvSiBgIiRzcmNgIiBgIiRkc3RgIiIgMj4mMSB8IE91dC1OdWxsDQogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHNyYykpIHsNCiAgICAgICAgTCAiRVJSIGxpZW4gaW1wb3NzaWJsZSBwb3VyICRzcmMgOiByZXRvdXIgw6AgbCfDqXRhdCBpbml0aWFsIg0KICAgICAgICBSZW5hbWUtSXRlbSAtTGl0ZXJhbFBhdGggJG9sZCAtTmV3TmFtZSAoU3BsaXQtUGF0aCAkc3JjIC1MZWFmKTsgUmVtb3ZlLURpciAkZHN0OyByZXR1cm4NCiAgICB9DQogICAgUmVtb3ZlLURpciAkb2xkDQogICAgTCAiT0sgICRzcmMgLT4gJGRzdCAobGllbiBjcsOpw6ksIGxlcyBwcm9ncmFtbWVzIGNvbnRpbnVlbnQgZGUgZm9uY3Rpb25uZXIpIg0KfQ0KZnVuY3Rpb24gTW92ZS1GaWxlcygkaXQpIHsNCiAgICBmb3JlYWNoICgkc3JjIGluICRpdC5wYXRocykgew0KICAgICAgICBpZiAoLW5vdCAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkc3JjKSkgeyBMICItLSAgaW50cm91dmFibGUgOiAkc3JjIjsgY29udGludWUgfQ0KICAgICAgICAkZHN0ID0gJGl0LmRlc3QNCiAgICAgICAgaWYgKCRpdC5raW5kIC1lcSAnZmlsZXMnKSB7ICRkc3QgPSBKb2luLVBhdGggJGl0LmRlc3QgKFNwbGl0LVBhdGggJHNyYyAtTGVhZikgfQ0KICAgICAgICBpZiAoLW5vdCAoVGVzdC1EZXN0ICRkc3QpKSB7IHJldHVybiB9DQogICAgICAgIE5ldy1JdGVtIC1JdGVtVHlwZSBEaXJlY3RvcnkgLUZvcmNlIC1QYXRoIChTcGxpdC1QYXRoICRkc3QgLVBhcmVudCkgfCBPdXQtTnVsbA0KICAgICAgICBpZiAoVGVzdC1QYXRoIC1MaXRlcmFsUGF0aCAkZHN0KSB7IEwgIkVSUiAkZHN0IGV4aXN0ZSBkw6lqw6AgOiAkc3JjIG4nZXN0IHBhcyBkw6lwbGFjw6kiOyBjb250aW51ZSB9DQogICAgICAgIHRyeSB7IE1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggJHNyYyAtRGVzdGluYXRpb24gJGRzdCAtRm9yY2UgLUVycm9yQWN0aW9uIFN0b3A7IEwgIk9LICBmaWNoaWVyIGTDqXBsYWPDqSA6ICRzcmMgLT4gJGRzdCIgfQ0KICAgICAgICBjYXRjaCB7IEwgIkVSUiBmaWNoaWVyICRzcmMgOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfQ0KICAgIH0NCn0NCg0KIyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gc2VydmljZXMNCmZ1bmN0aW9uIFNldC1TdmMoJGl0KSB7DQogICAgJG4gPSAkaXQubmFtZTsgJGtleSA9ICJIS0xNOlxTWVNURU1cQ3VycmVudENvbnRyb2xTZXRcU2VydmljZXNcJG4iDQogICAgaWYgKC1ub3QgKFRlc3QtUGF0aCAka2V5KSkgeyBMICItLSAgc2VydmljZSAkbiBhYnNlbnQiOyByZXR1cm4gfQ0KICAgICRwID0gR2V0LUl0ZW1Qcm9wZXJ0eSAka2V5DQogICAgJG9yaWcgPSAnZGVtYW5kJw0KICAgIGlmICgkcC5TdGFydCAtZXEgMikgeyBpZiAoJHAuRGVsYXllZEF1dG9zdGFydCAtZXEgMSkgeyAkb3JpZyA9ICdkZWxheWVkLWF1dG8nIH0gZWxzZSB7ICRvcmlnID0gJ2F1dG8nIH0gfQ0KICAgIGVsc2VpZiAoJHAuU3RhcnQgLWVxIDQpIHsgJG9yaWcgPSAnZGlzYWJsZWQnIH0NCiAgICBpZiAoJGl0LmNob2ljZSAtZXEgJ2RlbGV0ZScpIHsNCiAgICAgICAgJHJlZyA9IEpvaW4tUGF0aCAkQmsgInNlcnZpY2UtJG4ucmVnIg0KICAgICAgICAmIHJlZy5leGUgZXhwb3J0ICJIS0xNXFNZU1RFTVxDdXJyZW50Q29udHJvbFNldFxTZXJ2aWNlc1wkbiIgJHJlZyAveSAyPiYxIHwgT3V0LU51bGwNCiAgICAgICAgU3RvcC1TZXJ2aWNlIC1OYW1lICRuIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZQ0KICAgICAgICAkciA9ICYgc2MuZXhlIGRlbGV0ZSAkbiAyPiYxDQogICAgICAgIGlmICgkTEFTVEVYSVRDT0RFIC1lcSAwKSB7DQogICAgICAgICAgICBSICgicmVnLmV4ZSBpbXBvcnQgKEpvaW4tUGF0aCBgJGhlcmUgIiArIChRICJzZXJ2aWNlLSRuLnJlZyIpICsgIikgfCBPdXQtTnVsbCAgICMgc2VydmljZSAkbiAocmVkw6ltYXJyYWdlIHJlcXVpcykiKQ0KICAgICAgICAgICAgTCAiT0sgIHNlcnZpY2Ugc3VwcHJpbcOpIDogJG4gKCQoJGl0LmxhYmVsKSkgOyBzYXV2ZWdhcmRlIDogJHJlZyINCiAgICAgICAgfSBlbHNlIHsgTCAiRVJSIHN1cHByZXNzaW9uIGR1IHNlcnZpY2UgJG4gOiAkciIgfQ0KICAgICAgICByZXR1cm4NCiAgICB9DQogICAgJHRhcmdldCA9ICdkaXNhYmxlZCc7IGlmICgkaXQuY2hvaWNlIC1lcSAnbWFudWFsJykgeyAkdGFyZ2V0ID0gJ2RlbWFuZCcgfQ0KICAgIGlmICgkb3JpZyAtZXEgJHRhcmdldCkgeyBMICItLSAgc2VydmljZSAkbiBkw6lqw6AgcsOpZ2zDqSI7IHJldHVybiB9DQogICAgaWYgKCR0YXJnZXQgLWVxICdkaXNhYmxlZCcpIHsgU3RvcC1TZXJ2aWNlIC1OYW1lICRuIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB9DQogICAgJHIgPSAmIHNjLmV4ZSBjb25maWcgJG4gc3RhcnQ9ICR0YXJnZXQgMj4mMQ0KICAgIGlmICgkTEFTVEVYSVRDT0RFIC1uZSAwKSB7DQogICAgICAgICR2YWwgPSA0OyBpZiAoJHRhcmdldCAtZXEgJ2RlbWFuZCcpIHsgJHZhbCA9IDMgfQ0KICAgICAgICB0cnkgeyBTZXQtSXRlbVByb3BlcnR5IC1QYXRoICRrZXkgLU5hbWUgU3RhcnQgLVZhbHVlICR2YWwgLUVycm9yQWN0aW9uIFN0b3AgfSBjYXRjaCB7IEwgIkVSUiBzZXJ2aWNlICRuIHByb3TDqWfDqSA6ICRyIjsgcmV0dXJuIH0NCiAgICB9DQogICAgUiAoInNjLmV4ZSBjb25maWcgIiArIChRICRuKSArICIgc3RhcnQ9ICRvcmlnIHwgT3V0LU51bGwiKQ0KICAgIEwgIk9LICBzZXJ2aWNlICRuIC0+ICR0YXJnZXQgKCQoJGl0LmxhYmVsKSkiDQp9DQoNCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIGTDqW1hcnJhZ2UNCmZ1bmN0aW9uIFNldC1TdGFydHVwKCRpdCkgew0KICAgICRiYXNlID0gJ1xTb2Z0d2FyZVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxFeHBsb3JlclxTdGFydHVwQXBwcm92ZWRcJw0KICAgICRhcE1hcCAgPSBAeyAnSEtDVScgPSAiJEhLVSQoJGJhc2UpUnVuIjsgJ0hLTE0nID0gIkhLTE06JCgkYmFzZSlSdW4iOyAnSEtMTTMyJyA9ICJIS0xNOiQoJGJhc2UpUnVuMzIiOyAnVXNlckZvbGRlcicgPSAiJEhLVSQoJGJhc2UpU3RhcnR1cEZvbGRlciI7ICdDb21tb25Gb2xkZXInID0gIkhLTE06JCgkYmFzZSlTdGFydHVwRm9sZGVyIiB9DQogICAgJHJ1bk1hcCA9IEB7ICdIS0NVJyA9ICIkSEtVXFNvZnR3YXJlXE1pY3Jvc29mdFxXaW5kb3dzXEN1cnJlbnRWZXJzaW9uXFJ1biI7ICdIS0xNJyA9ICdIS0xNOlxTb2Z0d2FyZVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxSdW4nOyAnSEtMTTMyJyA9ICdIS0xNOlxTb2Z0d2FyZVxXT1c2NDMyTm9kZVxNaWNyb3NvZnRcV2luZG93c1xDdXJyZW50VmVyc2lvblxSdW4nIH0NCiAgICBpZiAoJGl0LmNob2ljZSAtZXEgJ2Rpc2FibGUnKSB7DQogICAgICAgICRrID0gJGFwTWFwWyRpdC5oaXZlXQ0KICAgICAgICBpZiAoLW5vdCAoVGVzdC1QYXRoICRrKSkgeyBOZXctSXRlbSAtUGF0aCAkayAtRm9yY2UgfCBPdXQtTnVsbCB9DQogICAgICAgIE5ldy1JdGVtUHJvcGVydHkgLVBhdGggJGsgLU5hbWUgJGl0Lm5hbWUgLVByb3BlcnR5VHlwZSBCaW5hcnkgLVZhbHVlIChbYnl0ZVtdXSgzLDAsMCwwLDAsMCwwLDAsMCwwLDAsMCkpIC1Gb3JjZSB8IE91dC1OdWxsDQogICAgICAgIFIgKCJOZXctSXRlbVByb3BlcnR5IC1QYXRoICIgKyAoUSAkaykgKyAiIC1OYW1lICIgKyAoUSAkaXQubmFtZSkgKyAiIC1Qcm9wZXJ0eVR5cGUgQmluYXJ5IC1WYWx1ZSAoW2J5dGVbXV0oMiwwLDAsMCwwLDAsMCwwLDAsMCwwLDApKSAtRm9yY2UgfCBPdXQtTnVsbCIpDQogICAgICAgIEwgIk9LICBkw6ltYXJyYWdlIGF1dG9tYXRpcXVlIGTDqXNhY3RpdsOpIDogJCgkaXQubmFtZSkiDQogICAgICAgIHJldHVybg0KICAgIH0NCiAgICBpZiAoJHJ1bk1hcC5Db250YWluc0tleSgkaXQuaGl2ZSkpIHsNCiAgICAgICAgJHJrID0gJHJ1bk1hcFskaXQuaGl2ZV0NCiAgICAgICAgUmVtb3ZlLUl0ZW1Qcm9wZXJ0eSAtUGF0aCAkcmsgLU5hbWUgJGl0Lm5hbWUgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUNCiAgICAgICAgUiAoIk5ldy1JdGVtUHJvcGVydHkgLVBhdGggIiArIChRICRyaykgKyAiIC1OYW1lICIgKyAoUSAkaXQubmFtZSkgKyAiIC1WYWx1ZSAiICsgKFEgKFtzdHJpbmddJGl0LmV4dHJhKSkgKyAiIC1Qcm9wZXJ0eVR5cGUgU3RyaW5nIC1Gb3JjZSB8IE91dC1OdWxsIikNCiAgICAgICAgTCAiT0sgIGVudHLDqWUgZGUgZMOpbWFycmFnZSBzdXBwcmltw6llIDogJCgkaXQubmFtZSkiDQogICAgfSBlbHNlIHsNCiAgICAgICAgJHNyYyA9ICRpdC5wYXRoc1swXQ0KICAgICAgICAkZHN0ID0gSm9pbi1QYXRoICRCayAoJ2RlbWFycmFnZS0nICsgKFNwbGl0LVBhdGggJHNyYyAtTGVhZikpDQogICAgICAgIHRyeSB7IE1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggJHNyYyAtRGVzdGluYXRpb24gJGRzdCAtRm9yY2UgLUVycm9yQWN0aW9uIFN0b3ANCiAgICAgICAgICAgICAgUiAoIk1vdmUtSXRlbSAtTGl0ZXJhbFBhdGggKEpvaW4tUGF0aCBgJGhlcmUgIiArIChRIChTcGxpdC1QYXRoICRkc3QgLUxlYWYpKSArICIpIC1EZXN0aW5hdGlvbiAiICsgKFEgJHNyYykgKyAiIC1Gb3JjZSIpDQogICAgICAgICAgICAgIEwgIk9LICByYWNjb3VyY2kgZGUgZMOpbWFycmFnZSByZXRpcsOpIDogJHNyYyIgfQ0KICAgICAgICBjYXRjaCB7IEwgIkVSUiByYWNjb3VyY2kgJHNyYyA6ICQoJF8uRXhjZXB0aW9uLk1lc3NhZ2UpIiB9DQogICAgfQ0KfQ0KDQojIC0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLSB0w6JjaGVzDQpmdW5jdGlvbiBTZXQtVGFzaygkaXQpIHsNCiAgICAkdCA9IEdldC1TY2hlZHVsZWRUYXNrIC1UYXNrUGF0aCAkaXQuaGl2ZSAtVGFza05hbWUgJGl0Lm5hbWUgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUNCiAgICBpZiAoLW5vdCAkdCkgeyBMICItLSAgdMOiY2hlIGludHJvdXZhYmxlIDogJCgkaXQuaGl2ZSkkKCRpdC5uYW1lKSI7IHJldHVybiB9DQogICAgaWYgKCRpdC5jaG9pY2UgLWVxICdkaXNhYmxlJykgew0KICAgICAgICB0cnkgeyBEaXNhYmxlLVNjaGVkdWxlZFRhc2sgLUlucHV0T2JqZWN0ICR0IC1FcnJvckFjdGlvbiBTdG9wIHwgT3V0LU51bGwNCiAgICAgICAgICAgICAgUiAoIkVuYWJsZS1TY2hlZHVsZWRUYXNrIC1UYXNrUGF0aCAiICsgKFEgJGl0LmhpdmUpICsgIiAtVGFza05hbWUgIiArIChRICRpdC5uYW1lKSArICIgfCBPdXQtTnVsbCIpDQogICAgICAgICAgICAgIEwgIk9LICB0w6JjaGUgZMOpc2FjdGl2w6llIDogJCgkaXQuaGl2ZSkkKCRpdC5uYW1lKSIgfQ0KICAgICAgICBjYXRjaCB7IEwgIkVSUiB0w6JjaGUgJCgkaXQubmFtZSkgOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfQ0KICAgICAgICByZXR1cm4NCiAgICB9DQogICAgJHhtbEZpbGUgPSBKb2luLVBhdGggJEJrICgndGFjaGUtJyArICgkaXQubmFtZSAtcmVwbGFjZSAnW1xcLzoqPyI8PnxdJywgJ18nKSArICcueG1sJykNCiAgICBFeHBvcnQtU2NoZWR1bGVkVGFzayAtVGFza1BhdGggJGl0LmhpdmUgLVRhc2tOYW1lICRpdC5uYW1lIHwgU2V0LUNvbnRlbnQgLVBhdGggJHhtbEZpbGUgLUVuY29kaW5nIFVuaWNvZGUNCiAgICB0cnkgeyBVbnJlZ2lzdGVyLVNjaGVkdWxlZFRhc2sgLVRhc2tQYXRoICRpdC5oaXZlIC1UYXNrTmFtZSAkaXQubmFtZSAtQ29uZmlybTokZmFsc2UgLUVycm9yQWN0aW9uIFN0b3ANCiAgICAgICAgICBSICgiUmVnaXN0ZXItU2NoZWR1bGVkVGFzayAtWG1sIChHZXQtQ29udGVudCAtUmF3IChKb2luLVBhdGggYCRoZXJlICIgKyAoUSAoU3BsaXQtUGF0aCAkeG1sRmlsZSAtTGVhZikpICsgIikpIC1UYXNrUGF0aCAiICsgKFEgJGl0LmhpdmUpICsgIiAtVGFza05hbWUgIiArIChRICRpdC5uYW1lKSArICIgfCBPdXQtTnVsbCIpDQogICAgICAgICAgTCAiT0sgIHTDomNoZSBzdXBwcmltw6llIDogJCgkaXQuaGl2ZSkkKCRpdC5uYW1lKSIgfQ0KICAgIGNhdGNoIHsgTCAiRVJSIHTDomNoZSAkKCRpdC5uYW1lKSA6ICQoJF8uRXhjZXB0aW9uLk1lc3NhZ2UpIiB9DQp9DQoNCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIHByb2dyYW1tZXMNCmZ1bmN0aW9uIFVuaW5zdGFsbC1Qcm9ncmFtKCRpdCkgew0KICAgICRjbWQgPSBbc3RyaW5nXSRpdC5leHRyYTINCiAgICAkcXVpZXQgPSAkdHJ1ZQ0KICAgIGlmICgtbm90ICRjbWQpIHsgJGNtZCA9IFtzdHJpbmddJGl0LmV4dHJhOyAkcXVpZXQgPSAkZmFsc2UgfQ0KICAgIGlmICgkY21kIC1tYXRjaCAnKD9pKW1zaWV4ZWMoXC5leGUpP1xzKy9bSVhdXHMqKFx7WzAtOUEtRlwtXStcfSknKSB7DQogICAgICAgIEwgIi4uICBkw6lzaW5zdGFsbGF0aW9uIGRlICQoJGl0LmxhYmVsKSAoV2luZG93cyBJbnN0YWxsZXIpIg0KICAgICAgICAkcCA9IFN0YXJ0LVByb2Nlc3MgbXNpZXhlYy5leGUgLUFyZ3VtZW50TGlzdCAiL3ggJCgkTWF0Y2hlc1syXSkgL3Bhc3NpdmUgL25vcmVzdGFydCIgLVdhaXQgLVBhc3NUaHJ1DQogICAgICAgIEwgIk9LICAkKCRpdC5sYWJlbCkgOiBkw6lzaW5zdGFsbGF0aW9uIHRlcm1pbsOpZSAoY29kZSAkKCRwLkV4aXRDb2RlKSkiDQogICAgICAgIHJldHVybg0KICAgIH0NCiAgICBMICIuLiAgZMOpc2luc3RhbGxhdGlvbiBkZSAkKCRpdC5sYWJlbCkkKGlmICgtbm90ICRxdWlldCkgeyAnIChzdWlzIGxlcyDDqXRhcGVzIGRlIHNvbiBhc3Npc3RhbnQgc2kgdW5lIGZlbsOqdHJlIHMnJ291dnJlKScgfSkiDQogICAgJHAgPSBTdGFydC1Qcm9jZXNzIGNtZC5leGUgLUFyZ3VtZW50TGlzdCAoJy9jICInICsgJGNtZCArICciJykgLVdhaXQgLVBhc3NUaHJ1DQogICAgTCAiT0sgICQoJGl0LmxhYmVsKSA6IGTDqXNpbnN0YWxsZXVyIHRlcm1pbsOpIChjb2RlICQoJHAuRXhpdENvZGUpKSINCn0NCmZ1bmN0aW9uIFJlbW92ZS1BcHB4KCRpdCkgew0KICAgICRuID0gJGl0Lm5hbWUNCiAgICBHZXQtQXBweFBhY2thZ2UgLUFsbFVzZXJzIC1OYW1lICRuIHwgRm9yRWFjaC1PYmplY3Qgew0KICAgICAgICB0cnkgeyBSZW1vdmUtQXBweFBhY2thZ2UgLVBhY2thZ2UgJF8uUGFja2FnZUZ1bGxOYW1lIC1BbGxVc2VycyAtRXJyb3JBY3Rpb24gU3RvcCB9IGNhdGNoIHsgdHJ5IHsgUmVtb3ZlLUFwcHhQYWNrYWdlIC1QYWNrYWdlICRfLlBhY2thZ2VGdWxsTmFtZSAtRXJyb3JBY3Rpb24gU3RvcCB9IGNhdGNoIHsgTCAiRVJSIGFwcGxpICRuIDogJCgkXy5FeGNlcHRpb24uTWVzc2FnZSkiIH0gfQ0KICAgIH0NCiAgICBHZXQtQXBweFByb3Zpc2lvbmVkUGFja2FnZSAtT25saW5lIHwgV2hlcmUtT2JqZWN0IHsgJF8uRGlzcGxheU5hbWUgLWVxICRuIH0gfCBGb3JFYWNoLU9iamVjdCB7IFJlbW92ZS1BcHB4UHJvdmlzaW9uZWRQYWNrYWdlIC1PbmxpbmUgLVBhY2thZ2VOYW1lICRfLlBhY2thZ2VOYW1lIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgT3V0LU51bGwgfQ0KICAgIGlmIChHZXQtQXBweFBhY2thZ2UgLUFsbFVzZXJzIC1OYW1lICRuKSB7IEwgIi4uICBhcHBsaSAkbiA6IHJldGlyw6llIGVuIHBhcnRpZSIgfSBlbHNlIHsgTCAiT0sgIGFwcGxpIHJldGlyw6llIDogJCgkaXQubGFiZWwpIiB9DQp9DQoNCiMgLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tIHN5c3TDqG1lDQpmdW5jdGlvbiBTZXQtUmVnVmFsdWUoW3N0cmluZ10kUGF0aCwgW3N0cmluZ10kTmFtZSwgJFZhbHVlLCBbc3RyaW5nXSRUeXBlID0gJ0RXb3JkJykgew0KICAgIGlmICgtbm90IChUZXN0LVBhdGggJFBhdGgpKSB7IE5ldy1JdGVtIC1QYXRoICRQYXRoIC1Gb3JjZSB8IE91dC1OdWxsIH0NCiAgICAkb2xkID0gKEdldC1JdGVtUHJvcGVydHkgLVBhdGggJFBhdGggLU5hbWUgJE5hbWUgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUpLiROYW1lDQogICAgaWYgKCRudWxsIC1lcSAkb2xkKSB7IFIgKCJSZW1vdmUtSXRlbVByb3BlcnR5IC1QYXRoICIgKyAoUSAkUGF0aCkgKyAiIC1OYW1lICIgKyAoUSAkTmFtZSkgKyAiIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIikgfQ0KICAgIGVsc2UgeyBSICgiU2V0LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAiICsgKFEgJFBhdGgpICsgIiAtTmFtZSAiICsgKFEgJE5hbWUpICsgIiAtVmFsdWUgIiArIChRIChbc3RyaW5nXSRvbGQpKSkgfQ0KICAgIE5ldy1JdGVtUHJvcGVydHkgLVBhdGggJFBhdGggLU5hbWUgJE5hbWUgLVZhbHVlICRWYWx1ZSAtUHJvcGVydHlUeXBlICRUeXBlIC1Gb3JjZSB8IE91dC1OdWxsDQp9DQpmdW5jdGlvbiBEaXNhYmxlLVN2Y1F1aWV0KFtzdHJpbmddJG4pIHsgU2V0LVN2YyAoW3BzY3VzdG9tb2JqZWN0XUB7IG5hbWUgPSAkbjsgY2hvaWNlID0gJ2Rpc2FibGUnOyBsYWJlbCA9ICRuIH0pIH0NCg0KZnVuY3Rpb24gRG8tU3lzKCRpdCkgew0KICAgIHN3aXRjaCAoJGl0Lm5hbWUpIHsNCiAgICAgICAgJ2hpYmVybmF0ZScgeyAmIHBvd2VyY2ZnLmV4ZSAvaCBvZmY7IFIgJ3Bvd2VyY2ZnLmV4ZSAvaCBvbic7IEwgJ09LICBtaXNlIGVuIHZlaWxsZSBwcm9sb25nw6llIGTDqXNhY3RpdsOpZScgfQ0KICAgICAgICAnZG5zJyAgICAgICB7ICYgaXBjb25maWcuZXhlIC9mbHVzaGRucyB8IE91dC1OdWxsOyBMICdPSyAgY2FjaGUgRE5TIHZpZMOpJyB9DQogICAgICAgICdwcmVmZXRjaCcgIHsgQ2xlYXItQ29udGVudHMgIiRlbnY6d2luZGlyXFByZWZldGNoIiB9DQogICAgICAgICdldmVudGxvZ3MnIHsgJiB3ZXZ0dXRpbC5leGUgZWwgfCBGb3JFYWNoLU9iamVjdCB7ICYgd2V2dHV0aWwuZXhlIGNsICIkXyIgMj4kbnVsbCB9OyBMICdPSyAgam91cm5hdXggZCcnw6l2w6luZW1lbnRzIGVmZmFjw6lzJyB9DQogICAgICAgICdyZXN0b3JlcG9pbnRzJyB7DQogICAgICAgICAgICAkc2MgPSBAKEdldC1DaW1JbnN0YW5jZSBXaW4zMl9TaGFkb3dDb3B5IHwgU29ydC1PYmplY3QgSW5zdGFsbERhdGUpDQogICAgICAgICAgICBpZiAoJHNjLkNvdW50IC1ndCAxKSB7ICRzYyB8IFNlbGVjdC1PYmplY3QgLUZpcnN0ICgkc2MuQ291bnQgLSAxKSB8IEZvckVhY2gtT2JqZWN0IHsgUmVtb3ZlLUNpbUluc3RhbmNlIC1JbnB1dE9iamVjdCAkXyAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB9IH0NCiAgICAgICAgICAgIEwgIk9LICBhbmNpZW5zIHBvaW50cyBkZSByZXN0YXVyYXRpb24gc3VwcHJpbcOpcyAoJChbbWF0aF06Ok1heCgwLCAkc2MuQ291bnQgLSAxKSkpIg0KICAgICAgICB9DQogICAgICAgICd0aHVtYnMnIHsNCiAgICAgICAgICAgIFN0b3AtUHJvY2VzcyAtTmFtZSBleHBsb3JlciAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWU7IFN0YXJ0LVNsZWVwIDINCiAgICAgICAgICAgIEdldC1DaGlsZEl0ZW0gLVBhdGggKEpvaW4tUGF0aCAkUHJvZiAnQXBwRGF0YVxMb2NhbFxNaWNyb3NvZnRcV2luZG93c1xFeHBsb3JlcicpIC1GaWx0ZXIgJypjYWNoZV8qLmRiJyAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUgfCBSZW1vdmUtSXRlbSAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUNCiAgICAgICAgICAgIFJlbW92ZS1JdGVtIChKb2luLVBhdGggJFByb2YgJ0FwcERhdGFcTG9jYWxcSWNvbkNhY2hlLmRiJykgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgICAgICAgICAkc2NyaXB0OnJlc3RhcnRFeHBsb3JlciA9ICR0cnVlDQogICAgICAgICAgICBMICdPSyAgY2FjaGUgZGVzIG1pbmlhdHVyZXMgZXQgaWPDtG5lcyB2aWTDqScNCiAgICAgICAgfQ0KICAgICAgICAndGVsZW1ldHJ5JyB7DQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJ0hLTE06XFNPRlRXQVJFXFBvbGljaWVzXE1pY3Jvc29mdFxXaW5kb3dzXERhdGFDb2xsZWN0aW9uJyAnQWxsb3dUZWxlbWV0cnknIDANCiAgICAgICAgICAgIFNldC1SZWdWYWx1ZSAnSEtMTTpcU09GVFdBUkVcUG9saWNpZXNcTWljcm9zb2Z0XFdpbmRvd3NcRGF0YUNvbGxlY3Rpb24nICdEb05vdFNob3dGZWVkYmFja05vdGlmaWNhdGlvbnMnIDENCiAgICAgICAgICAgIFNldC1SZWdWYWx1ZSAnSEtMTTpcU09GVFdBUkVcUG9saWNpZXNcTWljcm9zb2Z0XFdpbmRvd3NcQWR2ZXJ0aXNpbmdJbmZvJyAnRGlzYWJsZWRCeUdyb3VwUG9saWN5JyAxDQogICAgICAgICAgICBEaXNhYmxlLVN2Y1F1aWV0ICdEaWFnVHJhY2snOyBEaXNhYmxlLVN2Y1F1aWV0ICdkbXdhcHB1c2hzZXJ2aWNlJw0KICAgICAgICAgICAgTCAnT0sgIHTDqWzDqW3DqXRyaWUgZMOpc2FjdGl2w6llJw0KICAgICAgICB9DQogICAgICAgICdub3VwZGF0ZScgew0KICAgICAgICAgICAgJHd1ID0gJ0hLTE06XFNPRlRXQVJFXFBvbGljaWVzXE1pY3Jvc29mdFxXaW5kb3dzXFdpbmRvd3NVcGRhdGUnDQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgIiR3dVxBVSIgJ05vQXV0b1VwZGF0ZScgMQ0KICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICIkd3VcQVUiICdOb0F1dG9SZWJvb3RXaXRoTG9nZ2VkT25Vc2VycycgMQ0KICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICR3dSAnRGlzYWJsZVdpbmRvd3NVcGRhdGVBY2Nlc3MnIDENCiAgICAgICAgICAgIFNldC1SZWdWYWx1ZSAkd3UgJ1NldERpc2FibGVVWFdVQWNjZXNzJyAxDQogICAgICAgICAgICBTZXQtUmVnVmFsdWUgJHd1ICdEb05vdENvbm5lY3RUb1dpbmRvd3NVcGRhdGVJbnRlcm5ldExvY2F0aW9ucycgMQ0KICAgICAgICAgICAgU2V0LVJlZ1ZhbHVlICR3dSAnRXhjbHVkZVdVRHJpdmVyc0luUXVhbGl0eVVwZGF0ZScgMQ0KICAgICAgICAgICAgZm9yZWFjaCAoJHMgaW4gJ3d1YXVzZXJ2JywgJ1Vzb1N2YycsICdEb1N2YycpIHsgRGlzYWJsZS1TdmNRdWlldCAkcyB9DQogICAgICAgICAgICBmb3JlYWNoICgkdHAgaW4gJ1xNaWNyb3NvZnRcV2luZG93c1xXaW5kb3dzVXBkYXRlXCcsICdcTWljcm9zb2Z0XFdpbmRvd3NcVXBkYXRlT3JjaGVzdHJhdG9yXCcpIHsNCiAgICAgICAgICAgICAgICBHZXQtU2NoZWR1bGVkVGFzayAtVGFza1BhdGggJHRwIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlIHwgV2hlcmUtT2JqZWN0IFN0YXRlIC1uZSAnRGlzYWJsZWQnIHwgRm9yRWFjaC1PYmplY3Qgew0KICAgICAgICAgICAgICAgICAgICB0cnkgeyBEaXNhYmxlLVNjaGVkdWxlZFRhc2sgLUlucHV0T2JqZWN0ICRfIC1FcnJvckFjdGlvbiBTdG9wIHwgT3V0LU51bGw7IFIgKCJFbmFibGUtU2NoZWR1bGVkVGFzayAtVGFza1BhdGggIiArIChRICRfLlRhc2tQYXRoKSArICIgLVRhc2tOYW1lICIgKyAoUSAkXy5UYXNrTmFtZSkgKyAiIHwgT3V0LU51bGwiKSB9IGNhdGNoIHt9DQogICAgICAgICAgICAgICAgfQ0KICAgICAgICAgICAgfQ0KICAgICAgICAgICAgTCAnT0sgIFdpbmRvd3MgVXBkYXRlIGTDqXNhY3RpdsOpJw0KICAgICAgICB9DQogICAgICAgICdjbGVhbm1ncicgew0KICAgICAgICAgICAgJHZjID0gJ0hLTE06XFNPRlRXQVJFXE1pY3Jvc29mdFxXaW5kb3dzXEN1cnJlbnRWZXJzaW9uXEV4cGxvcmVyXFZvbHVtZUNhY2hlcycNCiAgICAgICAgICAgICMgSmFtYWlzIGxlIGRvc3NpZXIgVMOpbMOpY2hhcmdlbWVudHMgOyBsYSBjb3JiZWlsbGUgZXQgV2luZG93cy5vbGQgb250IGxldXIgcHJvcHJlIGNob2l4IGRhbnMgbGEgcGFnZQ0KICAgICAgICAgICAgJG5ldmVyID0gJ0Rvd25sb2Fkc0ZvbGRlcicsICdSZWN5Y2xlIEJpbicsICdQcmV2aW91cyBJbnN0YWxsYXRpb25zJw0KICAgICAgICAgICAgZm9yZWFjaCAoJG4gaW4gJG5ldmVyKSB7IFJlbW92ZS1JdGVtUHJvcGVydHkgLVBhdGggIiR2Y1wkbiIgLU5hbWUgJ1N0YXRlRmxhZ3M2NTUzJyAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB9DQogICAgICAgICAgICBHZXQtQ2hpbGRJdGVtICR2YyB8IFdoZXJlLU9iamVjdCB7ICRuZXZlciAtbm90Y29udGFpbnMgJF8uUFNDaGlsZE5hbWUgfSB8IEZvckVhY2gtT2JqZWN0IHsgTmV3LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAkXy5QU1BhdGggLU5hbWUgJ1N0YXRlRmxhZ3M2NTUzJyAtVmFsdWUgMiAtUHJvcGVydHlUeXBlIERXb3JkIC1Gb3JjZSAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSB8IE91dC1OdWxsIH0NCiAgICAgICAgICAgIEwgJy4uICBOZXR0b3lhZ2UgZGUgZGlzcXVlIFdpbmRvd3MgZW4gY291cnMgKHBsdXNpZXVycyBtaW51dGVzIHBvc3NpYmxlcyknDQogICAgICAgICAgICBTdGFydC1Qcm9jZXNzIGNsZWFubWdyLmV4ZSAtQXJndW1lbnRMaXN0ICcvc2FnZXJ1bjo2NTUzJyAtV2FpdA0KICAgICAgICAgICAgTCAnT0sgIE5ldHRveWFnZSBkZSBkaXNxdWUgV2luZG93cyB0ZXJtaW7DqScNCiAgICAgICAgfQ0KICAgICAgICAnZGlzbScgICAgICB7IEwgJy4uICBESVNNIDogbmV0dG95YWdlIGRlIFdpblN4UyAoMTAgw6AgMzAgbWluKSc7ICYgRGlzbS5leGUgL09ubGluZSAvQ2xlYW51cC1JbWFnZSAvU3RhcnRDb21wb25lbnRDbGVhbnVwIC9Ob1Jlc3RhcnQ7IEwgIk9LICBESVNNIHRlcm1pbsOpIChjb2RlICRMQVNURVhJVENPREUpIiB9DQogICAgICAgICdkaXNtcmVzZXQnIHsgTCAnLi4gIERJU00gOiBuZXR0b3lhZ2UgcHJvZm9uZCAvUmVzZXRCYXNlICgxMCDDoCA0MCBtaW4pJzsgJiBEaXNtLmV4ZSAvT25saW5lIC9DbGVhbnVwLUltYWdlIC9TdGFydENvbXBvbmVudENsZWFudXAgL1Jlc2V0QmFzZSAvTm9SZXN0YXJ0OyBMICJPSyAgRElTTSAvUmVzZXRCYXNlIHRlcm1pbsOpIChjb2RlICRMQVNURVhJVENPREUpIiB9DQogICAgICAgICdjb21wYWN0b3MnIHsgTCAnLi4gIENvbXBhY3RPUyA6IGNvbXByZXNzaW9uIGRlcyBmaWNoaWVycyBXaW5kb3dzICgxMCDDoCAyMCBtaW4pJzsgJiBjb21wYWN0LmV4ZSAvQ29tcGFjdE9TOmFsd2F5cyB8IE91dC1OdWxsOyBSICdjb21wYWN0LmV4ZSAvQ29tcGFjdE9TOm5ldmVyJzsgTCAnT0sgIENvbXBhY3RPUyBhY3RpdsOpJyB9DQogICAgfQ0KfQ0KDQojID09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09PT09DQokaXRlbXMgPSBAKCRzZWwuaXRlbXMpDQokYnlDaG9pY2UgPSAkaXRlbXMgfCBHcm91cC1PYmplY3QgY2hvaWNlDQokbGFiZWwgPSBAeyBkZWxldGUgPSAnU3VwcHJpbWVyJzsgbW92ZSA9ICdEw6lwbGFjZXInOyBkaXNhYmxlID0gJ0TDqXNhY3RpdmVyJzsgbWFudWFsID0gJ1Bhc3NlciBlbiBtYW51ZWwnOyB1bmluc3RhbGwgPSAnRMOpc2luc3RhbGxlcic7IGFwcGx5ID0gJ0FwcGxpcXVlcicgfQ0KV3JpdGUtSG9zdCAnJw0KV3JpdGUtSG9zdCAnICA9PT09PT09PT09PT09PT09PT0gREVCQVJSQVMgPT09PT09PT09PT09PT09PT09JyAtRm9yZWdyb3VuZENvbG9yIEN5YW4NCmZvcmVhY2ggKCRnIGluICgkYnlDaG9pY2UgfCBTb3J0LU9iamVjdCBOYW1lKSkgew0KICAgICRzeiA9IFttYXRoXTo6Um91bmQoKCgkZy5Hcm91cCB8IE1lYXN1cmUtT2JqZWN0IHNpemUgLVN1bSkuU3VtKSAvIDFHQiwgMSkNCiAgICAkY29sID0gJ0N5YW4nOyBpZiAoJGcuTmFtZSAtaW4gJ2RlbGV0ZScsICd1bmluc3RhbGwnKSB7ICRjb2wgPSAnUmVkJyB9IGVsc2VpZiAoJGcuTmFtZSAtaW4gJ2Rpc2FibGUnLCAnbWFudWFsJywgJ2FwcGx5JykgeyAkY29sID0gJ1llbGxvdycgfQ0KICAgIFdyaXRlLUhvc3QgKCIgIHswfSA6IHsxfSDDqWzDqW1lbnQocyl7Mn0iIC1mICRsYWJlbFskZy5OYW1lXSwgJGcuQ291bnQsICQoaWYgKCRzeiAtZ3QgMCkgeyAiLCB+JHN6IEdvIiB9IGVsc2UgeyAnJyB9KSkgLUZvcmVncm91bmRDb2xvciAkY29sDQogICAgZm9yZWFjaCAoJGkgaW4gJGcuR3JvdXApIHsNCiAgICAgICAgJGV4dHJhID0gJyc7IGlmICgkaS5jaG9pY2UgLWVxICdtb3ZlJykgeyAkZXh0cmEgPSAiICAtPiAgJCgkaS5kZXN0KSIgfQ0KICAgICAgICBXcml0ZS1Ib3N0ICIgICAgICAtICQoJGkubGFiZWwpJGV4dHJhIg0KICAgIH0NCn0NCmlmICgkc2VsLnJlc3RvcmVQb2ludCkgeyBXcml0ZS1Ib3N0ICcgICsgUG9pbnQgZGUgcmVzdGF1cmF0aW9uIGNyw6nDqSBhdmFudCBkZSBjb21tZW5jZXInIC1Gb3JlZ3JvdW5kQ29sb3IgR3JlZW4gfQ0KV3JpdGUtSG9zdCAnJw0KV3JpdGUtSG9zdCAnICBMZXMgc3VwcHJlc3Npb25zIHNvbnQgZMOpZmluaXRpdmVzLiBMZXMgc2VydmljZXMsIHTDomNoZXMsIGTDqW1hcnJhZ2UgZXQgcsOpZ2xhZ2VzIHNvbnQgc2F1dmVnYXJkw6lzLicgLUZvcmVncm91bmRDb2xvciBEYXJrR3JheQ0KJG9rID0gUmVhZC1Ib3N0ICcgIFRhcGUgT1VJIHBvdXIgbGFuY2VyJw0KaWYgKCRvayAtbmUgJ09VSScpIHsgV3JpdGUtSG9zdCAnICBBbm51bMOpLiBSaWVuIG4nJ2Egw6l0w6kgbW9kaWZpw6kuJzsgUmVtb3ZlLURpciAkQms7IFJlYWQtSG9zdCAnICBFbnRyw6llIHBvdXIgZmVybWVyJzsgZXhpdCAzIH0NCg0KJGRlbENhY2hlID0gJGl0ZW1zIHwgV2hlcmUtT2JqZWN0IHsgJF8uY2F0IC1lcSAnY2FjaGUnIC1hbmQgJF8uY2hvaWNlIC1lcSAnZGVsZXRlJyB9DQppZiAoJGRlbENhY2hlKSB7DQogICAgJGJyID0gR2V0LVByb2Nlc3MgY2hyb21lLCBtc2VkZ2UsIGJyYXZlLCBmaXJlZm94LCBvcGVyYSwgdml2YWxkaSwgZGlzY29yZCwgQ29kZSwgc2xhY2ssIHNwb3RpZnksIFRlYW1zIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlDQogICAgaWYgKCRicikgew0KICAgICAgICBXcml0ZS1Ib3N0ICgnICBQcm9ncmFtbWVzIG91dmVydHMgZG9udCBsZSBjYWNoZSBzZXJhIHZpZMOpIDogJyArICgoJGJyIHwgU2VsZWN0LU9iamVjdCAtRXhwYW5kUHJvcGVydHkgUHJvY2Vzc05hbWUgLVVuaXF1ZSkgLWpvaW4gJywgJykpIC1Gb3JlZ3JvdW5kQ29sb3IgWWVsbG93DQogICAgICAgIFJlYWQtSG9zdCAnICBGZXJtZS1sZXMgKHNpbm9uIHVuZSBwYXJ0aWUgZHUgY2FjaGUgc2VyYSBpZ25vcsOpZSksIHB1aXMgYXBwdWllIHN1ciBFbnRyw6llJw0KICAgIH0NCn0NCg0KJGRydiA9ICRTeXMuU3Vic3RyaW5nKDAsIDEpDQokZnJlZUJlZm9yZSA9IEB7fTsgR2V0LVBTRHJpdmUgLVBTUHJvdmlkZXIgRmlsZVN5c3RlbSB8IEZvckVhY2gtT2JqZWN0IHsgJGZyZWVCZWZvcmVbJF8uTmFtZV0gPSAkXy5GcmVlIH0NCkwgIj09PT09IERlYmFycmFzIDogZMOpYnV0ICgkKCRpdGVtcy5Db3VudCkgw6lsw6ltZW50cykgPT09PT0iDQoNCmlmICgkc2VsLnJlc3RvcmVQb2ludCkgew0KICAgIEwgJy4uICBjcsOpYXRpb24gZCcndW4gcG9pbnQgZGUgcmVzdGF1cmF0aW9uJw0KICAgIHRyeSB7DQogICAgICAgIEVuYWJsZS1Db21wdXRlclJlc3RvcmUgLURyaXZlICIkU3lzXCIgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWUNCiAgICAgICAgTmV3LUl0ZW1Qcm9wZXJ0eSAtUGF0aCAnSEtMTTpcU09GVFdBUkVcTWljcm9zb2Z0XFdpbmRvd3MgTlRcQ3VycmVudFZlcnNpb25cU3lzdGVtUmVzdG9yZScgLU5hbWUgJ1N5c3RlbVJlc3RvcmVQb2ludENyZWF0aW9uRnJlcXVlbmN5JyAtVmFsdWUgMCAtUHJvcGVydHlUeXBlIERXb3JkIC1Gb3JjZSB8IE91dC1OdWxsDQogICAgICAgIENoZWNrcG9pbnQtQ29tcHV0ZXIgLURlc2NyaXB0aW9uICJEZWJhcnJhcyAkU3RhbXAiIC1SZXN0b3JlUG9pbnRUeXBlICdNT0RJRllfU0VUVElOR1MnIC1FcnJvckFjdGlvbiBTdG9wDQogICAgICAgIEwgJ09LICBwb2ludCBkZSByZXN0YXVyYXRpb24gY3LDqcOpJw0KICAgIH0gY2F0Y2ggeyBMICJFUlIgcG9pbnQgZGUgcmVzdGF1cmF0aW9uIGltcG9zc2libGUgOiAkKCRfLkV4Y2VwdGlvbi5NZXNzYWdlKSIgfQ0KfQ0KDQpmdW5jdGlvbiBQaWNrKFtzdHJpbmdbXV0ka2luZHMsIFtzdHJpbmdbXV0kY2hvaWNlcykgeyByZXR1cm4gQCgkaXRlbXMgfCBXaGVyZS1PYmplY3QgeyAka2luZHMgLWNvbnRhaW5zICRfLmtpbmQgLWFuZCAkY2hvaWNlcyAtY29udGFpbnMgJF8uY2hvaWNlIH0pIH0NCg0KIyAxLiBQcm9ncmFtbWVzIGV0IGFwcGxpY2F0aW9ucyAobCd1dGlsaXNhdGV1ciBlc3QgcHLDqXNlbnQgcG91ciBsZXMgYXNzaXN0YW50cykNCmZvcmVhY2ggKCRpdCBpbiAoUGljayAncHJvZ3JhbScgJ3VuaW5zdGFsbCcpKSB7IFVuaW5zdGFsbC1Qcm9ncmFtICRpdCB9DQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2FwcHgnICd1bmluc3RhbGwnKSkgICAgeyBSZW1vdmUtQXBweCAkaXQgfQ0KIyAyLiBTdXBwcmVzc2lvbnMgZGUgZmljaGllcnMNCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnY2xlYXInLCAna25vd24nICdkZWxldGUnKSkgICAgICAgICAgIHsNCiAgICBmb3JlYWNoICgkcCBpbiAkaXQucGF0aHMpIHsNCiAgICAgICAgaWYgKCRpdC5raW5kIC1lcSAnY2xlYXInIC1hbmQgKFRlc3QtUGF0aCAtTGl0ZXJhbFBhdGggJHAgLVBhdGhUeXBlIENvbnRhaW5lcikpIHsNCiAgICAgICAgICAgICMgRG9zc2llcnMgVGVtcCA6IGdhcmRlIGxlcyBmaWNoaWVycyBkZSBtb2lucyBkZSAyNCBoZXVyZXMgKGluc3RhbGxhdGlvbiBvdSBwcm9ncmFtbWUgZW4gY291cnMpDQogICAgICAgICAgICAkbGltaXQgPSAoR2V0LURhdGUpLkFkZERheXMoMSk7IGlmICgoU3BsaXQtUGF0aCAkcCAtTGVhZikgLWVxICdUZW1wJykgeyAkbGltaXQgPSAoR2V0LURhdGUpLkFkZEhvdXJzKC0yNCkgfQ0KICAgICAgICAgICAgQ2xlYXItU2FmZSAkcCAkbGltaXQNCiAgICAgICAgfQ0KICAgICAgICBlbHNlIHsgQ2xlYXItQ29udGVudHMgJHAgfQ0KICAgIH0NCn0NCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnZGVsZGlyJyAnZGVsZXRlJykpICAgICAgICAgICAgICAgICAgIHsgZm9yZWFjaCAoJHAgaW4gJGl0LnBhdGhzKSB7IFJlbW92ZS1Qcm90ZWN0ZWQgJHAgfSB9DQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2RlbGZpbGUnLCAnZmlsZXMnLCAnZmlsZScsICdkaXInLCAnZGlybGluaycsICdkaXJsaW5rZGVsJyAnZGVsZXRlJyB8IFdoZXJlLU9iamVjdCB7ICRfLmNhdCAtbmUgJ2R1cHMnIH0pKSB7IGZvcmVhY2ggKCRwIGluICRpdC5wYXRocykgeyBSZW1vdmUtQW55ICRwIH0gfQ0KIyBEb3VibG9ucyBlbiBkZXJuaWVyIDogc2kgbCdvcmlnaW5hbCB2aWVudCBkJ8OqdHJlIHN1cHByaW3DqSBwYXIgdW4gYXV0cmUgY2hvaXgsIGxhIGNvcGllIGVzdCBnYXJkw6llDQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2ZpbGUnICdkZWxldGUnIHwgV2hlcmUtT2JqZWN0IHsgJF8uY2F0IC1lcSAnZHVwcycgfSkpIHsgUmVtb3ZlLUR1cGxpY2F0ZSAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdyZWN5Y2xlJyAnZGVsZXRlJykpICAgICAgICAgICAgICAgICAgeyBDbGVhci1SZWN5Y2xlQmluIC1Ecml2ZUxldHRlciAkaXQuZXh0cmEgLUZvcmNlIC1FcnJvckFjdGlvbiBTaWxlbnRseUNvbnRpbnVlOyBMICJPSyAgY29yYmVpbGxlIGR1IGRpc3F1ZSAkKCRpdC5leHRyYSk6IHZpZMOpZSIgfQ0KIyAzLiBTZXJ2aWNlcywgZMOpbWFycmFnZSwgdMOiY2hlcw0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdzdmMnICdtYW51YWwnLCAnZGlzYWJsZScsICdkZWxldGUnKSkgeyBTZXQtU3ZjICRpdCB9DQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ3N0YXJ0dXAnICdkaXNhYmxlJywgJ2RlbGV0ZScpKSAgICAgICB7IFNldC1TdGFydHVwICRpdCB9DQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ3Rhc2snICdkaXNhYmxlJywgJ2RlbGV0ZScpKSAgICAgICAgICB7IFNldC1UYXNrICRpdCB9DQojIDQuIFLDqWdsYWdlcyBzeXN0w6htZSByYXBpZGVzDQokaGVhdnkgPSBAKCdjbGVhbm1ncicsICdkaXNtJywgJ2Rpc21yZXNldCcsICdjb21wYWN0b3MnKQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdzeXMnICdhcHBseScgfCBXaGVyZS1PYmplY3QgeyAkaGVhdnkgLW5vdGNvbnRhaW5zICRfLm5hbWUgfSkpIHsgRG8tU3lzICRpdCB9DQojIDUuIETDqXBsYWNlbWVudHMNCmZvcmVhY2ggKCRpdCBpbiAoUGljayAnZmlsZScsICdmaWxlcycgJ21vdmUnKSkgICAgICAgIHsgTW92ZS1GaWxlcyAkaXQgfQ0KZm9yZWFjaCAoJGl0IGluIChQaWNrICdkaXInICdtb3ZlJykpICAgICAgICAgICAgICAgICAgeyBNb3ZlLVBsYWluRGlyICRpdCB9DQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2RpcmxpbmsnLCAnZGlybGlua2RlbCcgJ21vdmUnKSkgeyBNb3ZlLVdpdGhMaW5rICRpdCB9DQpmb3JlYWNoICgkaXQgaW4gKFBpY2sgJ2tub3duJyAnbW92ZScpKSAgICAgICAgICAgICAgICB7IE1vdmUtS25vd25Gb2xkZXIgJGl0IH0NCiMgNi4gT3DDqXJhdGlvbnMgbG9uZ3Vlcw0KZm9yZWFjaCAoJG4gaW4gJGhlYXZ5KSB7IGZvcmVhY2ggKCRpdCBpbiAoUGljayAnc3lzJyAnYXBwbHknIHwgV2hlcmUtT2JqZWN0IHsgJF8ubmFtZSAtZXEgJG4gfSkpIHsgRG8tU3lzICRpdCB9IH0NCg0KaWYgKCRzY3JpcHQ6cmVzdGFydEV4cGxvcmVyKSB7IFN0b3AtUHJvY2VzcyAtTmFtZSBleHBsb3JlciAtRm9yY2UgLUVycm9yQWN0aW9uIFNpbGVudGx5Q29udGludWU7IFN0YXJ0LVNsZWVwIDI7IGlmICgtbm90IChHZXQtUHJvY2VzcyBleHBsb3JlciAtRXJyb3JBY3Rpb24gU2lsZW50bHlDb250aW51ZSkpIHsgU3RhcnQtUHJvY2VzcyBleHBsb3Jlci5leGUgfTsgTCAnT0sgIEV4cGxvcmF0ZXVyIHJlZMOpbWFycsOpJyB9DQoNCkwgJz09PT09IFRlcm1pbsOpID09PT09Jw0KR2V0LVBTRHJpdmUgLVBTUHJvdmlkZXIgRmlsZVN5c3RlbSB8IFdoZXJlLU9iamVjdCB7ICRmcmVlQmVmb3JlLkNvbnRhaW5zS2V5KCRfLk5hbWUpIH0gfCBGb3JFYWNoLU9iamVjdCB7DQogICAgJGQgPSBbbWF0aF06OlJvdW5kKCgkXy5GcmVlIC0gJGZyZWVCZWZvcmVbJF8uTmFtZV0pIC8gMUdCLCAyKQ0KICAgIGlmIChbbWF0aF06OkFicygkZCkgLWdlIDAuMDEpIHsgTCAoIiAgICAgRGlzcXVlIHswfTogezF9IEdvIHsyfSIgLWYgJF8uTmFtZSwgW21hdGhdOjpBYnMoJGQpLCAkKGlmICgkZCAtZ2UgMCkgeyAnbGliw6lyw6lzJyB9IGVsc2UgeyAndXRpbGlzw6lzIChmaWNoaWVycyBkw6lwbGFjw6lzIGljaSknIH0pKSB9DQp9DQpXcml0ZS1Ib3N0ICcnDQpXcml0ZS1Ib3N0ICIgIEpvdXJuYWwgZXQgc2F1dmVnYXJkZXMgOiAkQmsiIC1Gb3JlZ3JvdW5kQ29sb3IgR3JlZW4NCmlmICgkc2NyaXB0OnJlc3RvcmVJbml0KSB7IFdyaXRlLUhvc3QgIiAgUG91ciBhbm51bGVyIGxlcyBjaGFuZ2VtZW50cyBzeXN0w6htZSA6ICRSZXN0b3JlIiAtRm9yZWdyb3VuZENvbG9yIEdyZWVuIH0NCldyaXRlLUhvc3QgJyAgVW4gcmVkw6ltYXJyYWdlIGVzdCBjb25zZWlsbMOpLicNClJlYWQtSG9zdCAnICBBcHB1aWUgc3VyIEVudHLDqWUgcG91ciBmZXJtZXInDQo8L3NjcmlwdD4KCjxzY3JpcHQ+CmNvbnN0IERBVEEgPSAvKl9fREFUQV9fKi9udWxsOwpjb25zdCBHUk9VUFMgPSBbCiAgeyB0aXRsZTonRmljaGllcnMnLCBzZWNzOlsKICAgIHtjYXQ6J2NsZWFuJywgICAgICB0aXRsZTonVGVtcG9yYWlyZXMgZXQgcmVzdGVzIGRlIFdpbmRvd3MnLCBkZXNjOidMZXMgw6lsw6ltZW50cyBjb25zZWlsbMOpcyBzb250IHNhbnMgcmlzcXVlLid9LAogICAge2NhdDonY2FjaGUnLCAgICAgIHRpdGxlOidDYWNoZXMnLCBkZXNjOidOYXZpZ2F0ZXVycywgb3V0aWxzIGRlIGTDqXZlbG9wcGVtZW50LCBqZXV4LiBUb3V0IHNlIHJlY29uc3RydWl0LiBMZSBzY3JpcHQgZGVtYW5kZXJhIGRlIGZlcm1lciBsZXMgbmF2aWdhdGV1cnMuJ30sCiAgICB7Y2F0Oidrbm93bicsICAgICAgdGl0bGU6J0Rvc3NpZXJzIHBlcnNvbm5lbHMnLCBkZXNjOidEw6lwbGFjZXIgOiB0b3V0IGxlIGRvc3NpZXIgdmEgc3VyIGxhIGRlc3RpbmF0aW9uIGV0IFdpbmRvd3MgbFwndXRpbGlzZXJhIGzDoC4gVmlkZXIgOiBzdXBwcmltZSB0b3V0IHNvbiBjb250ZW51Lid9LAogICAge2NhdDonY29udGVudCcsICAgIHRpdGxlOidDb250ZW51IGRlcyBkb3NzaWVycyBwZXJzb25uZWxzICg+IDEwMCBNbyknLCBkZXNjOidGaWNoaWVycyBldCBzb3VzLWRvc3NpZXJzIGRlIFTDqWzDqWNoYXJnZW1lbnRzLCBCdXJlYXUsIFZpZMOpb3PigKYgw6AgdHJpZXIgdW4gcGFyIHVuLid9LAogICAge2NhdDonaW5zdGFsbGVycycsIHRpdGxlOidBbmNpZW5zIGluc3RhbGxhdGV1cnMnLCBkZXNjOicnfSwKICAgIHtjYXQ6J2R1cHMnLCAgICAgICB0aXRsZTonRG91YmxvbnMnLCBkZXNjOidGaWNoaWVycyBkZSBtw6ptZSB0YWlsbGUgZXQgYXUgY29udGVudSBpZGVudGlxdWUgZFwnYXByw6hzIHBsdXNpZXVycyDDqWNoYW50aWxsb25zLiBBdmFudCBkZSBzdXBwcmltZXIgdW5lIGNvcGllLCBsZSBzY3JpcHQgbGEgY29tcGFyZSBhdSBjb21wbGV0IGF2ZWMgbFwnb3JpZ2luYWwsIGV0IGxhIGdhcmRlIMOgIGxhIG1vaW5kcmUgZGlmZsOpcmVuY2UuJ30sCiAgICB7Y2F0OidiaWdmaWxlJywgICAgdGl0bGU6J0dyb3MgZmljaGllcnMnLCBkZXNjOidTdXIgdG91cyBsZXMgZGlzcXVlcyBhbmFseXPDqXMuJ30sCiAgICB7Y2F0Oidmb2xkZXInLCAgICAgdGl0bGU6J0dyb3MgZG9zc2llcnMgZHUgZGlzcXVlIFdpbmRvd3MnLCBkZXNjOidEw6lwbGFjZXIgbGFpc3NlIHVuIGxpZW4gw6AgbFwnYW5jaWVuIGVtcGxhY2VtZW50IDogcHJvZ3JhbW1lcyBldCByYWNjb3VyY2lzIGNvbnRpbnVlbnQgZGUgZm9uY3Rpb25uZXIuJ30sCiAgICB7Y2F0Oidkcml2ZXMnLCAgICAgdGl0bGU6J0dyb3MgZG9zc2llcnMgZGVzIGF1dHJlcyBkaXNxdWVzJywgZGVzYzonRMOpcGxhY2VtZW50IHNpbXBsZSAoc2FucyBsaWVuKSB2ZXJzIGxhIGRlc3RpbmF0aW9uIGNob2lzaWUuJ30sCiAgICB7Y2F0OidhcHAnLCAgICAgICAgdGl0bGU6J1Byb2dyYW1tZXMgZXQgZG9ubsOpZXMgZFwnYXBwbGljYXRpb25zIHZvbHVtaW5ldXgnLCBkZXNjOidEw6lwbGFjZW1lbnQgYXZlYyBsaWVuLiBGZXJtZSBsZSBwcm9ncmFtbWUgYXZhbnQuIFBvdXIgcmV0aXJlciB1biBwcm9ncmFtbWUsIHV0aWxpc2UgcGx1dMO0dCBsYSBzZWN0aW9uIMKrIFByb2dyYW1tZXMgaW5zdGFsbMOpcyDCuy4nfQogIF19LAogIHsgdGl0bGU6J1N5c3TDqG1lJywgc2VjczpbCiAgICB7Y2F0OidzeXMnLCAgICAgIHRpdGxlOidPcHRpb25zIGRlIG5ldHRveWFnZSBzeXN0w6htZScsIGRlc2M6Jyd9LAogICAge2NhdDoncHJvZ3JhbScsICB0aXRsZTonUHJvZ3JhbW1lcyBpbnN0YWxsw6lzJywgZGVzYzonRMOpc2luc3RhbGxlciBsYW5jZSBsZSBkw6lzaW5zdGFsbGV1ciBkdSBwcm9ncmFtbWUgKGNlcnRhaW5zIGRlbWFuZGVudCBxdWVscXVlcyBjbGljcykuJ30sCiAgICB7Y2F0OidhcHB4JywgICAgIHRpdGxlOidBcHBsaWNhdGlvbnMgV2luZG93cyBwcsOpaW5zdGFsbMOpZXMnLCBkZXNjOidSZXRpcsOpZXMgcG91ciB0b3VzIGxlcyB1dGlsaXNhdGV1cnMgZXQgcG91ciBsZXMgZnV0dXJzIGNvbXB0ZXMuIFLDqWluc3RhbGxhYmxlcyBkZXB1aXMgbGUgTWljcm9zb2Z0IFN0b3JlLid9LAogICAge2NhdDonc3RhcnR1cCcsICB0aXRsZTonUHJvZ3JhbW1lcyBhdSBkw6ltYXJyYWdlJywgZGVzYzonRMOpc2FjdGl2ZXIgPSBjb21tZSBkYW5zIGxlIEdlc3Rpb25uYWlyZSBkZXMgdMOiY2hlcy4gU3VwcHJpbWVyID0gbFwnZW50csOpZSBlc3QgcmV0aXLDqWUgKHNhdXZlZ2FyZMOpZSBwb3VyIHJlc3RhdXJhdGlvbikuJ30sCiAgICB7Y2F0OidzdmMtcmVjJywgIHRpdGxlOidTZXJ2aWNlcyBXaW5kb3dzIHNvdXZlbnQgaW51dGlsZXMnLCBkZXNjOidEw6lzYWN0aXZlciBlc3QgcsOpdmVyc2libGUgYXZlYyBsZSBzY3JpcHQgZGUgcmVzdGF1cmF0aW9uLid9LAogICAge2NhdDonc3ZjLTNwJywgICB0aXRsZTonU2VydmljZXMgZGVzIHByb2dyYW1tZXMgaW5zdGFsbMOpcycsIGRlc2M6J1N1cHByaW1lciByZXRpcmUgbGUgc2VydmljZSAodW5lIGNvcGllIC5yZWcgZXN0IHNhdXZlZ2FyZMOpZSkuJ30sCiAgICB7Y2F0OidzdmMtbXMnLCAgIHRpdGxlOidBdXRyZXMgc2VydmljZXMgV2luZG93cyAoYXZhbmPDqSknLCBkZXNjOidMZXMgc2VydmljZXMgdml0YXV4IHNvbnQgZXhjbHVzIGRlIGxhIGxpc3RlLicsIHdhcm46J01vZGlmaWVyIG91IHN1cHByaW1lciB1biBzZXJ2aWNlIFdpbmRvd3MgcGV1dCBjYXNzZXIgdW5lIGZvbmN0aW9uIChzb24sIHLDqXNlYXUsIGltcHJlc3Npb24sIG1pc2VzIMOgIGpvdXLigKYpLiBDaGFuZ2Ugc2V1bGVtZW50IGNlIHF1ZSB0dSBjb25uYWlzLiBVbmUgc2F1dmVnYXJkZSBldCB1biBzY3JpcHQgZGUgcmVzdGF1cmF0aW9uIHNvbnQgY3LDqcOpcy4nfSwKICAgIHtjYXQ6J3Rhc2stdGVsJywgdGl0bGU6J1TDomNoZXMgcGxhbmlmacOpZXMgZGUgdMOpbMOpbcOpdHJpZSBNaWNyb3NvZnQnLCBkZXNjOicnfSwKICAgIHtjYXQ6J3Rhc2snLCAgICAgdGl0bGU6J1TDomNoZXMgcGxhbmlmacOpZXMgZGVzIHByb2dyYW1tZXMgaW5zdGFsbMOpcycsIGRlc2M6J01pc2VzIMOgIGpvdXIgYXV0b21hdGlxdWVzLCBjb2xsZWN0ZSBkZSBkb25uw6llcywgbGFuY2V1cnPigKYgU3VwcHJpbWVyIHNhdXZlZ2FyZGUgbGEgdMOiY2hlIGVuIFhNTC4nfQogIF19Cl07CmNvbnN0IExCTCA9IHsgc2tpcDonTmUgcmllbiBjaGFuZ2VyJywgZGVsZXRlOidTdXBwcmltZXInLCBtb3ZlOidEw6lwbGFjZXInLCBtYW51YWw6J0TDqW1hcnJhZ2UgbWFudWVsJywgZGlzYWJsZTonRMOpc2FjdGl2ZXInLCB1bmluc3RhbGw6J0TDqXNpbnN0YWxsZXInLCBhcHBseTonQXBwbGlxdWVyJyB9Owpjb25zdCBTUEFDRV9GUkVFID0gbmV3IFNldChbJ2RlbGV0ZScsJ3VuaW5zdGFsbCddKTsKY29uc3QgYnlJZCA9IHt9OyBjb25zdCByb3dzID0gW107IGNvbnN0IHNlY3MgPSBbXTsKCmZ1bmN0aW9uIGZtdChiKXsgaWYoIWIpIHJldHVybiAnJzsgaWYoYj49MTA5OTUxMTYyNzc3NikgcmV0dXJuIChiLzEwOTk1MTE2Mjc3NzYpLnRvRml4ZWQoMikucmVwbGFjZSgnLicsJywnKSsnIFRvJzsgaWYoYj49MTA3Mzc0MTgyNCkgcmV0dXJuIChiLzEwNzM3NDE4MjQpLnRvRml4ZWQoMSkucmVwbGFjZSgnLicsJywnKSsnIEdvJzsgaWYoYj49MTA0ODU3NikgcmV0dXJuIE1hdGgucm91bmQoYi8xMDQ4NTc2KSsnIE1vJzsgcmV0dXJuIE1hdGgubWF4KDEsTWF0aC5yb3VuZChiLzEwMjQpKSsnIEtvJzsgfQpmdW5jdGlvbiBlc2Mocyl7IHJldHVybiBTdHJpbmcocz09bnVsbD8nJzpzKS5yZXBsYWNlKC9bJjw+Il0vZyxjPT4oeycmJzonJmFtcDsnLCc8JzonJmx0OycsJz4nOicmZ3Q7JywnIic6JyZxdW90Oyd9W2NdKSk7IH0KZnVuY3Rpb24gcm9vdCgpeyBsZXQgciA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdkZXN0Um9vdCcpLnZhbHVlLnRyaW0oKTsgaWYgKHIgJiYgIXIuZW5kc1dpdGgoJ1xcJykpIHIgKz0gJ1xcJzsgcmV0dXJuIHI7IH0KZnVuY3Rpb24gZGVmRGVzdChpdCl7IHJldHVybiBpdC5yZWwgPyByb290KCkgKyBpdC5yZWwgOiAnJzsgfQpmdW5jdGlvbiBvcHRMYWJlbChpdCwgYSl7CiAgaWYgKGE9PT0nZGVsZXRlJyAmJiBpdC5raW5kPT09J2tub3duJykgcmV0dXJuICdWaWRlciAoc3VwcHJpbWVyIGxlIGNvbnRlbnUpJzsKICBpZiAoYT09PSdkZWxldGUnICYmIGl0LmtpbmQ9PT0nc3ZjJykgcmV0dXJuICdTdXBwcmltZXIgbGUgc2VydmljZSc7CiAgaWYgKGE9PT0nbW92ZScgJiYgKGl0LmtpbmQ9PT0nZGlybGluayd8fGl0LmtpbmQ9PT0nZGlybGlua2RlbCcpKSByZXR1cm4gJ0TDqXBsYWNlciAoZ2FyZGVyIHVuIGxpZW4pJzsKICByZXR1cm4gTEJMW2FdOwp9CgpmdW5jdGlvbiByZW5kZXIoKXsKICBjb25zdCBtID0gREFUQS5tZXRhOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdtZXRhJykuaW5uZXJIVE1MID0gYCR7ZXNjKG0uY29tcHV0ZXIpfSDCtyAke2VzYyhtLnVzZXIpfSDCtyAke2VzYyhtLm9zKX08YnI+QW5hbHlzZSBkdSAke2VzYyhtLmRhdGUpfSDCtyAke051bWJlcihtLmZpbGVzfHwwKS50b0xvY2FsZVN0cmluZygnZnItQ0EnKX0gZmljaGllcnMgcGFyY291cnVzIMK3IHYke2VzYyhtLnZlcnNpb24pfWA7CiAgY29uc3QgZGlza3MgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZGlza3MnKSwgZHJpdmUgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZHJpdmUnKTsKICBjb25zdCBvdGhlcnMgPSBtLmRpc2tzLmZpbHRlcihkPT5kLm5hbWUudG9VcHBlckNhc2UoKSE9PW0uc3lzRHJpdmUudG9VcHBlckNhc2UoKSkuc29ydCgoYSxiKT0+KGEudmlydHVhbD8xOjApLShiLnZpcnR1YWw/MTowKSB8fCBiLmZyZWUtYS5mcmVlKTsKICBmb3IgKGNvbnN0IGQgb2YgbS5kaXNrcykgewogICAgY29uc3QgdXNlZCA9IGQudG90YWwgPyAoZC50b3RhbC1kLmZyZWUpL2QudG90YWwqMTAwIDogMDsKICAgIGRpc2tzLmluc2VydEFkamFjZW50SFRNTCgnYmVmb3JlZW5kJywgYDxkaXYgY2xhc3M9ImRpc2siPiR7ZXNjKGQubmFtZSl9ICR7ZXNjKGQubGFiZWx8fCcnKX0ke2QubmFtZS50b1VwcGVyQ2FzZSgpPT09bS5zeXNEcml2ZS50b1VwcGVyQ2FzZSgpPycgKFdpbmRvd3MpJzonJ30g4oCUIDxiPiR7Zm10KGQuZnJlZSl8fCcwJ308L2I+IGxpYnJlcyAvICR7Zm10KGQudG90YWwpfTxkaXYgY2xhc3M9ImJhciI+PGkgc3R5bGU9IndpZHRoOiR7dXNlZC50b0ZpeGVkKDApfSUiPjwvaT48L2Rpdj48L2Rpdj5gKTsKICB9CiAgZm9yIChjb25zdCBkIG9mIG90aGVycykgZHJpdmUuaW5zZXJ0QWRqYWNlbnRIVE1MKCdiZWZvcmVlbmQnLCBgPG9wdGlvbiB2YWx1ZT0iJHtlc2MoZC5uYW1lKX1cXCI+JHtlc2MoZC5uYW1lKX0gJHtlc2MoZC5sYWJlbHx8JycpfSR7ZC52aXJ0dWFsPycgwrcgdmlydHVlbCBvdSBpbmZvbnVhZ2lxdWUnOicnfSAoJHtmbXQoZC5mcmVlKXx8JzAnfSBsaWJyZXMpPC9vcHRpb24+YCk7CiAgZHJpdmUuaW5zZXJ0QWRqYWNlbnRIVE1MKCdiZWZvcmVlbmQnLCAnPG9wdGlvbiB2YWx1ZT0iIj5BdXRyZSBlbXBsYWNlbWVudCAoY2hlbWluIG91IHLDqXNlYXUp4oCmPC9vcHRpb24+Jyk7CiAgY29uc3QgZHIgPSBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZGVzdFJvb3QnKTsKICBkci52YWx1ZSA9IGRyaXZlLnZhbHVlIHx8ICcnOyBkci5wbGFjZWhvbGRlciA9ICdleC4gRTpcXCAgb3UgIFxcXFxOQVNcXHBhcnRhZ2VcXCc7CiAgZHJpdmUub25jaGFuZ2UgPSAoKSA9PiB7IGlmIChkcml2ZS52YWx1ZSkgZHIudmFsdWUgPSBkcml2ZS52YWx1ZTsgZWxzZSB7IGRyLnZhbHVlPScnOyBkci5mb2N1cygpOyB9IHJlZnJlc2hEZXN0cygpOyB9OwogIGRyLm9uaW5wdXQgPSByZWZyZXNoRGVzdHM7CiAgZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoJ2ZpbHRlcicpLm9uaW5wdXQgPSBhcHBseUZpbHRlcjsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnb25seUNob3NlbicpLm9uY2hhbmdlID0gYXBwbHlGaWx0ZXI7CgogIGNvbnN0IG5hdiA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCduYXYnKSwgaG9zdCA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdzZWN0aW9ucycpOwogIGZvciAoY29uc3QgZyBvZiBHUk9VUFMpIHsKICAgIG5hdi5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsIGA8aDQ+JHtlc2MoZy50aXRsZSl9PC9oND5gKTsKICAgIGZvciAoY29uc3QgcyBvZiBnLnNlY3MpIHsKICAgICAgY29uc3QgaXRzID0gREFUQS5pdGVtcy5maWx0ZXIoaT0+aS5jYXQ9PT1zLmNhdCk7CiAgICAgIGlmICghaXRzLmxlbmd0aCkgY29udGludWU7CiAgICAgIGlmICghWydwcm9ncmFtJywnYXBweCcsJ3N0YXJ0dXAnLCdzdmMtcmVjJywnc3ZjLTNwJywnc3ZjLW1zJywndGFzaycsJ3Rhc2stdGVsJywnc3lzJ10uaW5jbHVkZXMocy5jYXQpKSBpdHMuc29ydCgoYSxiKT0+Yi5zaXplLWEuc2l6ZSk7CiAgICAgIGNvbnN0IGFjdHMgPSBbLi4ubmV3IFNldChpdHMuZmxhdE1hcChpPT5pLmFsbG93ZWQpKV07CiAgICAgIGNvbnN0IHNlYyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ3NlY3Rpb24nKTsgc2VjLmlkID0gJ3MtJytzLmNhdDsKICAgICAgc2VjLmlubmVySFRNTCA9IGA8ZGl2IGNsYXNzPSJzaCI+PGgyPiR7ZXNjKHMudGl0bGUpfTwvaDI+PHNwYW4gY2xhc3M9InRvdCI+PC9zcGFuPgogICAgICAgICR7YWN0cy5tYXAoYT0+YDxidXR0b24gZGF0YS1hPSIke2F9Ij5Ub3V0IDogJHtlc2MoTEJMW2FdKX08L2J1dHRvbj5gKS5qb2luKCcnKX0ke2l0cy5zb21lKGk9PmkucmVjKT8nPGJ1dHRvbiBkYXRhLWE9InJlYyI+Q2hvaXNpciBsZXMgY29uc2VpbGzDqXM8L2J1dHRvbj4nOicnfTxidXR0b24gZGF0YS1hPSJza2lwIj5OZSByaWVuIGNoYW5nZXI8L2J1dHRvbj48YnV0dG9uIGRhdGEtYT0iZGVmIj5QYXIgZMOpZmF1dDwvYnV0dG9uPjwvZGl2PgogICAgICAgICR7cy5kZXNjP2A8cCBjbGFzcz0iZGVzYyI+JHtlc2Mocy5kZXNjKX08L3A+YDonJ30ke3Mud2Fybj9gPGRpdiBjbGFzcz0id2FybmJveCI+JHtlc2Mocy53YXJuKX08L2Rpdj5gOicnfTxkaXYgY2xhc3M9Imxpc3QiPjwvZGl2PmA7CiAgICAgIGNvbnN0IGxpc3QgPSBzZWMucXVlcnlTZWxlY3RvcignLmxpc3QnKTsKICAgICAgZm9yIChjb25zdCBpdCBvZiBpdHMpIHsKICAgICAgICBieUlkW2l0LmlkXSA9IGl0OwogICAgICAgIGNvbnN0IHN1YiA9IFtdOwogICAgICAgIGlmIChpdC5wYXRocyAmJiBpdC5wYXRocy5sZW5ndGggJiYgaXQua2luZCE9PSdzdGFydHVwJykgc3ViLnB1c2goaXQucGF0aHMuc2xpY2UoMCwzKS5tYXAoZXNjKS5qb2luKCc8YnI+JykgKyAoaXQucGF0aHMubGVuZ3RoPjM/YDxicj7igKYgZXQgJHtpdC5wYXRocy5sZW5ndGgtM30gYXV0cmVzYDonJykpOwogICAgICAgIGlmIChpdC5pbmZvKSBzdWIucHVzaChlc2MoaXQuaW5mbykpOwogICAgICAgIGNvbnN0IHJvdyA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2RpdicpOyByb3cuY2xhc3NOYW1lPSdyb3cnOyByb3cuZGF0YXNldC5pZCA9IGl0LmlkOwogICAgICAgIHJvdy5fdGV4dCA9IChpdC5sYWJlbCsnICcrKGl0LnBhdGhzfHxbXSkuam9pbignICcpKycgJysoaXQuaW5mb3x8JycpKycgJysoaXQubmFtZXx8JycpKS50b0xvd2VyQ2FzZSgpOwogICAgICAgIHJvdy5pbm5lckhUTUwgPSBgPGRpdiBjbGFzcz0idCI+PGI+JHtlc2MoaXQubGFiZWwpfTwvYj4ke2l0LnJlYz8nPHNwYW4gY2xhc3M9InJlYyI+Y29uc2VpbGzDqTwvc3Bhbj4nOicnfTxzbWFsbD4ke3N1Yi5qb2luKCc8YnI+Jyl9PC9zbWFsbD4ke2l0Lm5vdGU/YDxlbT4ke2VzYyhpdC5ub3RlKX08L2VtPmA6Jyd9JHtzdGFydEhpbnQoaXQpfTwvZGl2PgogICAgICAgICAgPGRpdiBjbGFzcz0ic3oiPiR7Zm10KGl0LnNpemUpfTwvZGl2PgogICAgICAgICAgPHNlbGVjdCBhcmlhLWxhYmVsPSJBY3Rpb24gcG91ciAke2VzYyhpdC5sYWJlbCl9Ij4ke1snc2tpcCcsLi4uaXQuYWxsb3dlZF0ubWFwKGE9PmA8b3B0aW9uIHZhbHVlPSIke2F9Ij4ke2VzYyhvcHRMYWJlbChpdCxhKSl9PC9vcHRpb24+YCkuam9pbignJyl9PC9zZWxlY3Q+CiAgICAgICAgICA8ZGl2IGNsYXNzPSJkc3QiPnZlcnMgPGlucHV0IHNwZWxsY2hlY2s9ImZhbHNlIj48L2Rpdj5gOwogICAgICAgIGNvbnN0IHNlbCA9IHJvdy5xdWVyeVNlbGVjdG9yKCdzZWxlY3QnKSwgaW5wID0gcm93LnF1ZXJ5U2VsZWN0b3IoJy5kc3QgaW5wdXQnKTsKICAgICAgICBzZWwudmFsdWUgPSBpdC5kZWYgfHwgJ3NraXAnOwogICAgICAgIGlucC52YWx1ZSA9IGRlZkRlc3QoaXQpOyBpbnAuZGF0YXNldC5hdXRvID0gJzEnOwogICAgICAgIGlucC5vbmlucHV0ID0gKCkgPT4geyBpbnAuZGF0YXNldC5hdXRvID0gaW5wLnZhbHVlLnRyaW0oKSA/ICcwJyA6ICcxJzsgfTsKICAgICAgICBpbnAub25ibHVyID0gKCkgPT4geyBpZiAoIWlucC52YWx1ZS50cmltKCkpIHsgaW5wLnZhbHVlID0gZGVmRGVzdChpdCk7IGlucC5kYXRhc2V0LmF1dG89JzEnOyB9IH07CiAgICAgICAgc2VsLm9uY2hhbmdlID0gKCkgPT4geyBwYWludChyb3cpOyB1cGRhdGUoKTsgfTsKICAgICAgICBwYWludChyb3cpOyBsaXN0LmFwcGVuZENoaWxkKHJvdyk7IHJvd3MucHVzaChyb3cpOyByb3dPZltpdC5pZF0gPSByb3c7CiAgICAgIH0KICAgICAgc2VjLnF1ZXJ5U2VsZWN0b3JBbGwoJy5zaCBidXR0b24nKS5mb3JFYWNoKGI9PmIub25jbGljaz0oKT0+ewogICAgICAgIGxpc3QucXVlcnlTZWxlY3RvckFsbCgnLnJvdzpub3QoLmhpZGUpJykuZm9yRWFjaChyPT57IGNvbnN0IGl0ID0gYnlJZFtyLmRhdGFzZXQuaWRdLCBzID0gci5xdWVyeVNlbGVjdG9yKCdzZWxlY3QnKTsKICAgICAgICAgIGNvbnN0IGEgPSBiLmRhdGFzZXQuYTsgcy52YWx1ZSA9IGE9PT0nZGVmJyA/IChpdC5kZWZ8fCdza2lwJykgOiBhPT09J3JlYycgPyAoaXQucmVjID8gcmVjQWN0KGl0KSA6IHMudmFsdWUpIDogKGE9PT0nc2tpcCd8fGl0LmFsbG93ZWQuaW5jbHVkZXMoYSkpID8gYSA6IHMudmFsdWU7IHBhaW50KHIpOyB9KTsKICAgICAgICB1cGRhdGUoKTsKICAgICAgfSk7CiAgICAgIHNlYy5fdG90ID0gc2VjLnF1ZXJ5U2VsZWN0b3IoJy50b3QnKTsgc2VjLl9saXN0ID0gbGlzdDsKICAgICAgY29uc3QgbGluayA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2EnKTsgbGluay5ocmVmID0gJyNzLScrcy5jYXQ7IGxpbmsuaW5uZXJIVE1MID0gYDxzcGFuPiR7ZXNjKHMudGl0bGUpfTwvc3Bhbj48Yj48L2I+YDsKICAgICAgc2VjLl9jYXQgPSBzLmNhdDsgc2VjLl9uYXYgPSBsaW5rLnF1ZXJ5U2VsZWN0b3IoJ2InKTsgbmF2LmFwcGVuZENoaWxkKGxpbmspOwogICAgICBob3N0LmFwcGVuZENoaWxkKHNlYyk7IHNlY3MucHVzaChzZWMpOwogICAgfQogIH0KICBuYXYuaW5zZXJ0QWRqYWNlbnRIVE1MKCdiZWZvcmVlbmQnLCAnPGg0PlByb2pldDwvaDQ+PGEgaHJlZj0iaHR0cHM6Ly9naXRodWIuY29tL2ZyYW5reWRvb2R5L2RlYmFycmFzIiB0YXJnZXQ9Il9ibGFuayIgcmVsPSJub29wZW5lciI+PHNwYW4+RGViYXJyYXMgc3VyIEdpdEh1Yjwvc3Bhbj48L2E+Jyk7CiAgYnVpbGRIb21lKCk7IHVwZGF0ZSgpOyBzZXRWaWV3KCdob21lJyk7Cn0KCmZ1bmN0aW9uIHBhaW50KHJvdyl7IGNvbnN0IGhpZCA9IHJvdy5jbGFzc0xpc3QuY29udGFpbnMoJ2hpZGUnKSwgdiA9IHJvdy5xdWVyeVNlbGVjdG9yKCdzZWxlY3QnKS52YWx1ZTsgcm93LmNsYXNzTmFtZSA9ICdyb3cnICsgKHY9PT0nc2tpcCc/Jyc6JyBhLScrdikgKyAoaGlkPycgaGlkZSc6JycpOyB9CmZ1bmN0aW9uIHJlZnJlc2hEZXN0cygpeyBmb3IgKGNvbnN0IHIgb2Ygcm93cykgeyBjb25zdCBpbnAgPSByLnF1ZXJ5U2VsZWN0b3IoJy5kc3QgaW5wdXQnKTsgaWYgKGlucC5kYXRhc2V0LmF1dG89PT0nMScpIGlucC52YWx1ZSA9IGRlZkRlc3QoYnlJZFtyLmRhdGFzZXQuaWRdKTsgfSB9CmZ1bmN0aW9uIGFwcGx5RmlsdGVyKCl7CiAgY29uc3QgcSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmaWx0ZXInKS52YWx1ZS50cmltKCkudG9Mb3dlckNhc2UoKSwgb25seSA9IGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdvbmx5Q2hvc2VuJykuY2hlY2tlZDsKICBmb3IgKGNvbnN0IHIgb2Ygcm93cykgeyBjb25zdCBoaWRlID0gKHEgJiYgIXIuX3RleHQuaW5jbHVkZXMocSkpIHx8IChvbmx5ICYmIHIucXVlcnlTZWxlY3Rvcignc2VsZWN0JykudmFsdWU9PT0nc2tpcCcpIHx8IChzaG93biAmJiAhc2ltcGxlT2soYnlJZFtyLmRhdGFzZXQuaWRdKSk7IHIuY2xhc3NMaXN0LnRvZ2dsZSgnaGlkZScsIGhpZGUpOyB9CiAgZm9yIChjb25zdCBzIG9mIHNlY3MpIHMuc3R5bGUuZGlzcGxheSA9ICghc2hvd24gfHwgc2hvd24uaW5jbHVkZXMocy5fY2F0KSkgJiYgcy5fbGlzdC5xdWVyeVNlbGVjdG9yKCcucm93Om5vdCguaGlkZSknKSA/ICcnIDogJ25vbmUnOwp9CmZ1bmN0aW9uIGNob2ljZXMoKXsKICByZXR1cm4gcm93cy5tYXAocj0+KHsgaXQ6YnlJZFtyLmRhdGFzZXQuaWRdLCBjaG9pY2U6ci5xdWVyeVNlbGVjdG9yKCdzZWxlY3QnKS52YWx1ZSwgZGVzdDpyLnF1ZXJ5U2VsZWN0b3IoJy5kc3QgaW5wdXQnKS52YWx1ZS50cmltKCkgfSkpLmZpbHRlcihjPT5jLmNob2ljZSE9PSdza2lwJyk7Cn0KZnVuY3Rpb24gdXBkYXRlKCl7CiAgbGV0IHN5PTA7IGNvbnN0IGNoID0gY2hvaWNlcygpOwogIGNvbnN0IGQgPSBkc2l6ZShjaC5maWx0ZXIoYz0+U1BBQ0VfRlJFRS5oYXMoYy5jaG9pY2UpKS5tYXAoYz0+Yy5pdCkpLCBtdiA9IGRzaXplKGNoLmZpbHRlcihjPT5jLmNob2ljZT09PSdtb3ZlJykubWFwKGM9PmMuaXQpKTsKICBmb3IgKGNvbnN0IGMgb2YgY2gpIGlmIChbJ3N2YycsJ3N0YXJ0dXAnLCd0YXNrJywnc3lzJywnYXBweCcsJ3Byb2dyYW0nXS5pbmNsdWRlcyhjLml0LmtpbmQpKSBzeSsrOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmRGVsJykudGV4dENvbnRlbnQgPSBmbXQoZCl8fCcwJzsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZk1vdicpLnRleHRDb250ZW50ID0gZm10KG12KXx8JzAnOwogIGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdmU3lzJykudGV4dENvbnRlbnQgPSBzeTsKICBkb2N1bWVudC5nZXRFbGVtZW50QnlJZCgnZk4nKS50ZXh0Q29udGVudCA9IGNoLmxlbmd0aDsKICBmb3IgKGNvbnN0IHNlYyBvZiBzZWNzKSB7CiAgICBsZXQgbj0wLCBzPTA7IHNlYy5fbGlzdC5xdWVyeVNlbGVjdG9yQWxsKCcucm93JykuZm9yRWFjaChyPT57IGNvbnN0IHY9ci5xdWVyeVNlbGVjdG9yKCdzZWxlY3QnKS52YWx1ZTsgaWYgKHYhPT0nc2tpcCcpeyBuKys7IHMgKz0gYnlJZFtyLmRhdGFzZXQuaWRdLnNpemV8fDA7IH0gfSk7CiAgICBjb25zdCB0b3RhbCA9IHNlYy5fbGlzdC5xdWVyeVNlbGVjdG9yQWxsKCcucm93JykubGVuZ3RoOwogICAgc2VjLl90b3QudGV4dENvbnRlbnQgPSBgJHtufS8ke3RvdGFsfSBjaG9pc2kocylgICsgKHM/IGAgwrcgJHtmbXQocyl9YDonJyk7CiAgICBzZWMuX25hdi50ZXh0Q29udGVudCA9IG4gPyBgJHtufS8ke3RvdGFsfWAgOiB0b3RhbDsgc2VjLl9uYXYuY2xhc3NOYW1lID0gbiA/ICdvbicgOiAnJzsKICB9CiAgaWYgKGRvY3VtZW50LmdldEVsZW1lbnRCeUlkKCdvbmx5Q2hvc2VuJykuY2hlY2tlZCkgYXBwbHlGaWx0ZXIoKTsKICBwYWludEhvbWUoY2gsIGQpOwp9CgovLyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gdnVlIHNpbXBsZQpjb25zdCAkID0gaWQgPT4gZG9jdW1lbnQuZ2V0RWxlbWVudEJ5SWQoaWQpOwpjb25zdCByb3dPZiA9IHt9OwovLyBFbiBhZmZpY2hhZ2Ugc2ltcGxlIDogcGFzIGQnw6lsw6ltZW50IHNhbnMgYWN0aW9uIHBvc3NpYmxlIG5pIGRlIHLDqWdsYWdlIGTDqWxpY2F0CmNvbnN0IERFTElDQVRFID0gbmV3IFNldChbJ25vdXBkYXRlJywnZGlzbXJlc2V0JywnZXZlbnRsb2dzJywncHJlZmV0Y2gnLCdyZXN0b3JlcG9pbnRzJywnY29tcGFjdG9zJ10pOwpjb25zdCBzaW1wbGVPayA9IGl0ID0+IGl0LmFsbG93ZWQubGVuZ3RoPjAgJiYgIShpdC5raW5kPT09J3N5cycgJiYgREVMSUNBVEUuaGFzKGl0Lm5hbWUpKSAmJiAhKGl0LmtpbmQ9PT0nc3RhcnR1cCcgJiYgIWl0LmFsbG93ZWQuaW5jbHVkZXMoJ2Rpc2FibGUnKSk7CmxldCBzaG93biA9IG51bGwsIGNoYXJ0RHJpdmUgPSAnJzsKY29uc3QgY2hvaWNlT2YgPSBpdCA9PiByb3dPZltpdC5pZF0ucXVlcnlTZWxlY3Rvcignc2VsZWN0JykudmFsdWU7CmZ1bmN0aW9uIHNldENob2ljZShpdCwgYSl7IGNvbnN0IHIgPSByb3dPZltpdC5pZF07IHIucXVlcnlTZWxlY3Rvcignc2VsZWN0JykudmFsdWUgPSBhPT09J3NraXAnfHxpdC5hbGxvd2VkLmluY2x1ZGVzKGEpID8gYSA6ICdza2lwJzsgcGFpbnQocik7IH0KZnVuY3Rpb24gcmVjQWN0KGl0KXsgaWYgKGl0LmRlZiAmJiBpdC5kZWYhPT0nc2tpcCcpIHJldHVybiBpdC5kZWY7IHJldHVybiBbJ2RlbGV0ZScsJ2Rpc2FibGUnLCd1bmluc3RhbGwnLCdhcHBseSddLmZpbmQoYT0+aXQuYWxsb3dlZC5pbmNsdWRlcyhhKSAmJiAoYSE9PSdkZWxldGUnIHx8ICFpdC5hbGxvd2VkLmluY2x1ZGVzKCdkaXNhYmxlJykpKSB8fCAnc2tpcCc7IH0KLy8gU29tbWUgc2FucyBjb21wdGVyIGRldXggZm9pcyB1biBmaWNoaWVyIGRvbnQgbGUgZG9zc2llciBlc3QgYXVzc2kgZGFucyBsYSBsaXN0ZQpmdW5jdGlvbiBkc2l6ZShpdHMpewogIGNvbnN0IHNlZW4gPSBuZXcgU2V0KCk7IGxldCBuID0gMDsKICBmb3IgKGNvbnN0IGl0IG9mIFsuLi5pdHNdLnNvcnQoKGEsYik9PigoYS5wYXRoc3x8W10pWzBdfHwnJykubGVuZ3RoLSgoYi5wYXRoc3x8W10pWzBdfHwnJykubGVuZ3RoKSkgewogICAgbGV0IHAgPSAoKGl0LnBhdGhzfHxbXSlbMF18fCcnKS50b1VwcGVyQ2FzZSgpOwogICAgaWYgKCFwIHx8IGl0LmtpbmQ9PT0nc3RhcnR1cCcpIHsgbiArPSBpdC5zaXplfHwwOyBjb250aW51ZTsgfQogICAgbGV0IHEgPSBwLCBkdXAgPSBzZWVuLmhhcyhwKTsgd2hpbGUgKCFkdXAgJiYgcS5sYXN0SW5kZXhPZignXFwnKT4yKSB7IHEgPSBxLnNsaWNlKDAsIHEubGFzdEluZGV4T2YoJ1xcJykpOyBkdXAgPSBzZWVuLmhhcyhxKTsgfQogICAgaWYgKCFkdXApIHsgc2Vlbi5hZGQocCk7IG4gKz0gaXQuc2l6ZXx8MDsgfQogIH0KICByZXR1cm4gbjsKfQpmdW5jdGlvbiBkcml2ZU9mKGl0KXsgY29uc3QgcCA9IChpdC5wYXRoc3x8W10pWzBdfHwnJzsgcmV0dXJuIGl0LmtpbmQ9PT0ncHJvZ3JhbScgPyBEQVRBLm1ldGEuc3lzRHJpdmUudG9VcHBlckNhc2UoKSA6IHAuc2xpY2UoMCwyKS50b1VwcGVyQ2FzZSgpOyB9CmZ1bmN0aW9uIHN0YXJ0SGludChpdCl7CiAgaWYgKGl0LmtpbmQhPT0nc3RhcnR1cCcpIHJldHVybiAnJzsKICBjb25zdCB0ID0gKGl0LmxhYmVsKycgJysoaXQuaW5mb3x8JycpKS50b0xvd2VyQ2FzZSgpOwogIGNvbnN0IGggPSAvZGVmZW5kZXJ8YXZhc3R8YXZnfG5vcnRvbnxtY2FmZWV8Yml0ZGVmZW5kZXJ8a2FzcGVyc2t5fG1hbHdhcmVieXRlc3xlc2V0fGFudGl2aXJ1cy8udGVzdCh0KSA/ICfDgCBnYXJkZXIgOiBwcm90w6hnZSB0b24gUEMuJwogICAgOiAvcmVhbHRla3xydGhkfHJ0a2F1ZHxuYWhpbWljfHN5bmFwdGljc3xlbGFufHRvdWNocGFkfHdhdmVzfGF1ZGlvLy50ZXN0KHQpID8gJ8OAIGdhcmRlciA6IHByb2JhYmxlbWVudCB1biBwaWxvdGUgKHNvbiwgcGF2w6kgdGFjdGlsZSkuJwogICAgOiAvb25lZHJpdmV8ZHJvcGJveHxnb29nbGVkcml2ZXxnb29nbGUgZHJpdmV8ZHJpdmVmc3xpY2xvdWR8bmV4dGNsb3VkfG1lZ2FzeW5jLy50ZXN0KHQpID8gJ1N5bmNocm9uaXNlIHRlcyBmaWNoaWVycyA6IMOgIGdhcmRlciBzaSB0dSB0XCdlbiBzZXJzLicKICAgIDogL3N0ZWFtfGVwaWN8ZGlzY29yZHxzcG90aWZ5fHRlYW1zfHNreXBlfHpvb218c2xhY2t8YWRvYmV8b3BlcmF8YnJhdmV8bXNlZGdlfGNocm9tZXxpdHVuZXN8YmF0dGxlXC5uZXR8ZWEgZGVza3RvcHxlYWRlc2t0b3B8dWJpc29mdHxnb2d8dXBkYXRlLy50ZXN0KHQpID8gJ1JhcmVtZW50IHV0aWxlIGF1IGTDqW1hcnJhZ2UgOiB0dSBwZXV4IGxcJ291dnJpciB0b2ktbcOqbWUgcXVhbmQgdHUgZW4gYXMgYmVzb2luLicgOiAnJzsKICByZXR1cm4gaCA/IGA8c3BhbiBjbGFzcz0idGlwIj4ke2VzYyhoKX08L3NwYW4+YCA6ICcnOwp9CmNvbnN0IGluQ2F0ID0gKC4uLmMpID0+IERBVEEuaXRlbXMuZmlsdGVyKGk9PmMuaW5jbHVkZXMoaS5jYXQpKTsKY29uc3Qgc3lzT3B0ID0gKC4uLm4pID0+IERBVEEuaXRlbXMuZmlsdGVyKGk9PmkuY2F0PT09J3N5cycgJiYgbi5pbmNsdWRlcyhpLm5hbWUpKTsKY29uc3QgQ0FSRFMgPSBbCiAgeyBpZDonc2FmZScsIHRpdGxlOidOZXR0b3lhZ2Ugc2FucyByaXNxdWUnLCBkZXNjOidGaWNoaWVycyB0ZW1wb3JhaXJlcywgY2FjaGVzIGRlcyBuYXZpZ2F0ZXVycyBldCBkZXMgbG9naWNpZWxzLCBjb3JiZWlsbGVzLiBUZXMgbW90cyBkZSBwYXNzZSwgZmF2b3JpcyBldCBkb2N1bWVudHMgbmUgc29udCBwYXMgdG91Y2jDqXMuJywgY2F0czpbJ2NsZWFuJywnY2FjaGUnXSwgYXV0bzooKT0+Wy4uLmluQ2F0KCdjbGVhbicsJ2NhY2hlJykuZmlsdGVyKGk9PmkucmVjKSwgLi4uc3lzT3B0KCdkbnMnKV0gfSwKICB7IGlkOidkZWVwJywgdGl0bGU6J05ldHRveWFnZSBlbiBwcm9mb25kZXVyJywgZGVzYzonTGFuY2UgbGVzIG91dGlscyBkZSBXaW5kb3dzIHBvdXIgcmV0aXJlciBsZXMgcmVzdGVzIGRlIG1pc2VzIMOgIGpvdXIuIFBldXQgcHJlbmRyZSAzMCBtaW51dGVzIG91IHBsdXMgOyBsYWlzc2UgbGUgUEMgYWxsdW3DqS4nLCBjYXRzOlsnc3lzJ10sIGV4cGVydDp0cnVlLCBhdXRvOigpPT5zeXNPcHQoJ2NsZWFubWdyJywnZGlzbScpIH0sCiAgeyBpZDonc3ZjJywgdGl0bGU6J1NlcnZpY2VzIG5vbiBuw6ljZXNzYWlyZXMnLCBkZXNjOidBcnLDqnRlIGNlIHF1ZSBwcmVzcXVlIHBlcnNvbm5lIG5cJ3V0aWxpc2UgZXQgbGEgY29sbGVjdGUgZGUgZG9ubsOpZXMgZGUgTWljcm9zb2Z0LiBSw6lwb25kcyDDoCBxdWVscXVlcyBxdWVzdGlvbnMgcG91ciBhbGxlciBwbHVzIGxvaW4uIFLDqXZlcnNpYmxlLicsIGNhdHM6W10sIGFzazp0cnVlLCBhdXRvOigpPT5bLi4uaW5DYXQoJ3N2Yy1yZWMnLCd0YXNrLXRlbCcpLmZpbHRlcihpPT5pLnJlYyldIH0sCiAgeyBpZDonc3RhcnQnLCB0aXRsZTonRMOpbWFycmFnZSBwbHVzIHJhcGlkZScsIGRlc2M6J0NlcyBwcm9ncmFtbWVzIHNcJ291dnJlbnQgw6AgY2hhcXVlIGFsbHVtYWdlIGR1IFBDLiBEw6lzYWN0aXZlIGNldXggZG9udCB0dSBuXCdhcyBwYXMgYmVzb2luIHRvdXQgZGUgc3VpdGUgOyBpbHMgcmVzdGVudCBpbnN0YWxsw6lzLicsIGNhdHM6WydzdGFydHVwJ10sIGNvdW50Oidwcm9ncmFtbWUocykgYXUgZMOpbWFycmFnZScgfSwKICB7IGlkOidmaWxlcycsIHRpdGxlOidHcm9zIGZpY2hpZXJzIGV0IGRvdWJsb25zJywgZGVzYzonVMOpbMOpY2hhcmdlbWVudHMgb3VibGnDqXMsIHZpZXV4IGluc3RhbGxhdGV1cnMsIGNvcGllcyBlbiBkb3VibGUuIMOAIHRvaSBkZSBjaG9pc2lyIDogdW4gZmljaGllciBzdXBwcmltw6kgbmUgcmV2aWVudCBwYXMuJywgY2F0czpbJ2luc3RhbGxlcnMnLCdkdXBzJywnY29udGVudCcsJ2JpZ2ZpbGUnXSwgY291bnQ6J2ZpY2hpZXIocykgw6AgcmVnYXJkZXInIH0sCiAgeyBpZDonYXBwcycsIHRpdGxlOidQcm9ncmFtbWVzIGV0IGFwcGxpY2F0aW9ucycsIGRlc2M6J0TDqXNpbnN0YWxsZSBjZSBxdWUgdHUgblwndXRpbGlzZXMgcGx1cy4nLCBjYXRzOlsnYXBweCcsJ3Byb2dyYW0nXSwgY291bnQ6J3Byb2dyYW1tZShzKSBpbnN0YWxsw6kocyknIH0KXTsKY29uc3QgUVVFU1RJT05TID0gWwogIHsgcTonQXMtdHUgdW5lIGltcHJpbWFudGUsIG91IGNyw6llcy10dSBkZXMgUERGIGF2ZWMgwqsgSW1wcmltZXIgwrsgPycsIHN2YzpbJ1Nwb29sZXInXSwgaGludDpoPT5oLnByaW50ZXJzJiZoLnByaW50ZXJzLmxlbmd0aCA/ICdJbXByaW1hbnRlIHRyb3V2w6llIDogJytoLnByaW50ZXJzLnNsaWNlKDAsMykuam9pbignLCAnKSA6ICdBdWN1bmUgaW1wcmltYW50ZSB0cm91dsOpZS4nIH0sCiAgeyBxOidVdGlsaXNlcy10dSBkZXMgYXBwYXJlaWxzIEJsdWV0b290aCA/Jywgc3ZjOlsnYnRoc2VydiddLCBoaW50Omg9PihoLmJsdWV0b290aCA/ICdDZSBQQyBhIGxlIEJsdWV0b290aC4gJyA6ICdBdWN1biBCbHVldG9vdGggdHJvdXbDqS4gJykrJ1NpIHRhIHNvdXJpcyBvdSB0b24gY2xhdmllciBlc3QgZW4gQmx1ZXRvb3RoLCByw6lwb25kcyBPdWkgOiBzaW5vbiBpbHMgbmUgbWFyY2hlcm9udCBwbHVzLicgfSwKICB7IHE6J091dnJlcy10dSBXaW5kb3dzIGF2ZWMgdG9uIGVtcHJlaW50ZSBvdSB0b24gdmlzYWdlID8nLCBzdmM6WydXYmlvU3J2YyddLCBoaW50Omg9PmguYmlvbWV0cmljID8gJ1VuIGxlY3RldXIgYSDDqXTDqSB0cm91dsOpIHN1ciBjZSBQQy4nIDogJ0F1Y3VuIGxlY3RldXIgdHJvdXbDqS4nIH0sCiAgeyBxOidKb3Vlcy10dSBhdmVjIGxlIGNvbXB0ZSBYYm94LCBsZSBHYW1lIFBhc3Mgb3UgdW5lIG1hbmV0dGUgWGJveCA/Jywgc3ZjOlsnWGJsQXV0aE1hbmFnZXInLCdYYmxHYW1lU2F2ZScsJ1hib3hOZXRBcGlTdmMnLCdYYm94R2lwU3ZjJ10gfSwKICB7IHE6J1RlIGNvbm5lY3Rlcy10dSDDoCBjZSBQQyDDoCBkaXN0YW5jZSA/Jywgc3ZjOlsnVGVybVNlcnZpY2UnXSwgaGludDooKT0+J0J1cmVhdSDDoCBkaXN0YW5jZSBkZSBXaW5kb3dzLiBUZWFtVmlld2VyIGV0IEFueURlc2sgbmUgc29udCBwYXMgdG91Y2jDqXMuJyB9LAogIHsgcTonVXRpbGlzZXMtdHUgbGEgcG9zaXRpb24gZHUgUEMgKG3DqXTDqW8sIMKrIExvY2FsaXNlciBtb24gYXBwYXJlaWwgwrspID8nLCBzdmM6WydsZnN2YyddIH0sCiAgeyBxOidQYXJ0YWdlcy10dSBsYSBjb25uZXhpb24gSW50ZXJuZXQgZGUgY2UgUEMgZW4gV2ktRmkgPycsIHN2YzpbJ2ljc3N2YyddIH0sCiAgeyBxOidVdGlsaXNlcy10dSBsZSBjb250csO0bGUgcGFyZW50YWwgZGUgTWljcm9zb2Z0ID8nLCBzdmM6WydXcGNNb25TdmMnXSB9Cl07CmNvbnN0IENIQVJUID0gW1snY2xlYW4nLCdvayddLFsnY2FjaGUnLCdvayddLFsnaW5zdGFsbGVycycsJ3NlZSddLFsnZHVwcycsJ3NlZSddLFsnY29udGVudCcsJ3NlZSddLFsnYmlnZmlsZScsJ3NlZSddLFsnZm9sZGVyJywnYWR2J10sWydhcHAnLCdhZHYnXSxbJ2RyaXZlcycsJ2FkdiddXTsKY29uc3QgUElMTCA9IHsgb2s6J+KckyBTYW5zIHJpc3F1ZScsIHNlZTonPyDDgCB2w6lyaWZpZXInLCBhZHY6JyEgQXZhbmPDqScgfTsKY29uc3Qgc2VjVGl0bGUgPSBjID0+IEdST1VQUy5mbGF0TWFwKGc9Pmcuc2VjcykuZmluZChzPT5zLmNhdD09PWMpLnRpdGxlOwoKZnVuY3Rpb24gc2V0Vmlldyh2LCBjYXJkKXsKICBkb2N1bWVudC5ib2R5LmRhdGFzZXQudmlldyA9IHY7CiAgJCgnaG9tZScpLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUtdicsIHYhPT0naG9tZScpOyAkKCd3b3JrJykuY2xhc3NMaXN0LnRvZ2dsZSgnaGlkZS12Jywgdj09PSdob21lJyk7CiAgZm9yIChjb25zdCBpZCBvZiBbJ25hdicsJ2Rpc2tzJ10pICQoaWQpLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUtdicsIHYhPT0nZXhwZXJ0Jyk7CiAgJCgnZGV0YWlsSGVhZCcpLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUtdicsIHYhPT0nZGV0YWlsJyk7CiAgJCgncXVlc3Rpb25zJykuY2xhc3NMaXN0LnRvZ2dsZSgnaGlkZS12JywgIShjYXJkICYmIGNhcmQuYXNrKSk7CiAgc2hvd24gPSB2PT09J2RldGFpbCcgPyBjYXJkLmNhdHMgOiBudWxsOwogIGNvbnN0IGNhbk1vdmUgPSAhc2hvd24gfHwgaW5DYXQoLi4uc2hvd24pLnNvbWUoaT0+aS5hbGxvd2VkLmluY2x1ZGVzKCdtb3ZlJykpOwogICQoJ2Rlc3RMaW5lJykuY2xhc3NMaXN0LnRvZ2dsZSgnaGlkZS12JywgIWNhbk1vdmUpOyAkKCdkZXN0SGVscCcpLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUtdicsICFjYW5Nb3ZlKTsKICAkKCdjb250cm9scycpLmNsYXNzTGlzdC50b2dnbGUoJ2hpZGUtdicsICEhKHNob3duICYmICFzaG93bi5sZW5ndGgpKTsKICBpZiAoY2FyZCkgeyAkKCdkVGl0bGUnKS50ZXh0Q29udGVudCA9IGNhcmQudGl0bGU7ICQoJ2REZXNjJykudGV4dENvbnRlbnQgPSBjYXJkLmRlc2M7IH0KICAkKCd2U2ltcGxlJykuc2V0QXR0cmlidXRlKCdhcmlhLXByZXNzZWQnLCB2IT09J2V4cGVydCcpOyAkKCd2RXhwZXJ0Jykuc2V0QXR0cmlidXRlKCdhcmlhLXByZXNzZWQnLCB2PT09J2V4cGVydCcpOwogICQoJ2ZpbHRlcicpLnZhbHVlID0gJyc7ICQoJ29ubHlDaG9zZW4nKS5jaGVja2VkID0gZmFsc2U7IGFwcGx5RmlsdGVyKCk7IHNjcm9sbFRvKHsgdG9wOjAsIGJlaGF2aW9yOidpbnN0YW50JyB9KTsKfQpmdW5jdGlvbiBidWlsZEhvbWUoKXsKICAkKCd2U2ltcGxlJykub25jbGljayA9ICQoJ2JhY2snKS5vbmNsaWNrID0gKCkgPT4gc2V0VmlldygnaG9tZScpOyAkKCd2RXhwZXJ0Jykub25jbGljayA9ICgpID0+IHNldFZpZXcoJ2V4cGVydCcpOwogIGZvciAoY29uc3QgYyBvZiBDQVJEUykgewogICAgY29uc3QgaXRzID0gYy5jYXRzLmxlbmd0aCA/IGluQ2F0KC4uLmMuY2F0cykuZmlsdGVyKGk9PnNpbXBsZU9rKGkpICYmICEoYy5leHBlcnQgJiYgaS5uYW1lPT09J2RucycpKSA6IFtdLCBhdXRvID0gYy5hdXRvID8gYy5hdXRvKCkgOiBbXTsKICAgIGlmICghaXRzLmxlbmd0aCAmJiAhYXV0by5sZW5ndGggJiYgIWMuYXNrKSBjb250aW51ZTsKICAgIGNvbnN0IGVsID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7IGVsLmNsYXNzTmFtZSA9ICdjYXJkJzsgYy5fZWwgPSBlbDsgYy5fYXV0byA9IGF1dG87IGMuX2l0cyA9IFsuLi5uZXcgU2V0KFsuLi5pdHMsIC4uLmF1dG9dKV07CiAgICBlbC5pbm5lckhUTUwgPSBgPGRpdiBjbGFzcz0iaCI+PGgzPiR7ZXNjKGMudGl0bGUpfTwvaDM+JHthdXRvLmxlbmd0aD9gPGxhYmVsIGNsYXNzPSJzdyI+PGlucHV0IHR5cGU9ImNoZWNrYm94IiByb2xlPSJzd2l0Y2giIGFyaWEtbGFiZWw9IiR7ZXNjKGMudGl0bGUpfSI+PC9sYWJlbD5gOicnfTwvZGl2PjxwPiR7ZXNjKGMuZGVzYyl9PC9wPjxkaXYgY2xhc3M9InN0Ij48L2Rpdj48YnV0dG9uIGNsYXNzPSJtb3JlIj4ke2MuYXNrPydSw6lwb25kcmUgYXV4IHF1ZXN0aW9ucyc6YXV0by5sZW5ndGg/J1ZvaXIgbGUgZMOpdGFpbCc6J1ZvaXIgZXQgY2hvaXNpcid9PC9idXR0b24+YDsKICAgIGlmIChhdXRvLmxlbmd0aCkgZWwucXVlcnlTZWxlY3RvcignaW5wdXQnKS5vbmNoYW5nZSA9IGUgPT4geyBhdXRvLmZvckVhY2goaT0+c2V0Q2hvaWNlKGksIGUudGFyZ2V0LmNoZWNrZWQgPyByZWNBY3QoaSkgOiAnc2tpcCcpKTsgdXBkYXRlKCk7IH07CiAgICBlbC5xdWVyeVNlbGVjdG9yKCcubW9yZScpLm9uY2xpY2sgPSAoKSA9PiBzZXRWaWV3KCdkZXRhaWwnLCBjKTsKICAgICQoJ2NhcmRzJykuYXBwZW5kQ2hpbGQoZWwpOwogIH0KICBjb25zdCBzdmMgPSBDQVJEUy5maW5kKGM9PmMuYXNrKSwgaCA9IERBVEEubWV0YS5oaW50cyB8fCB7fSwgYm94ID0gJCgncXVlc3Rpb25zJyk7CiAgY29uc3QgbmFtZXMgPSAoc3ZjLl9hdXRvfHxbXSkubWFwKGk9PmkubGFiZWwpOwogIGJveC5pbm5lckhUTUwgPSAnPGgyPlF1XCd1dGlsaXNlcy10dSBzdXIgY2UgUEMgPzwvaDI+PHA+RGFucyBsZSBkb3V0ZSwgcsOpcG9uZHMgwqsgT3VpIMK7IDogcmllbiBuZSBjaGFuZ2UuIMKrIE5vbiDCuyBkw6lzYWN0aXZlIGxlIHNlcnZpY2UgOyBsZSBzY3JpcHQgZGUgcmVzdGF1cmF0aW9uIHBlcm1ldCBkZSByZXZlbmlyIGVuIGFycmnDqHJlLjwvcD4nOwogIHN2Yy5faXRzID0gWy4uLnN2Yy5faXRzXTsKICBmb3IgKGNvbnN0IHEgb2YgUVVFU1RJT05TKSB7CiAgICBjb25zdCBpdHMgPSBEQVRBLml0ZW1zLmZpbHRlcihpPT5pLmtpbmQ9PT0nc3ZjJyAmJiBxLnN2Yy5pbmNsdWRlcyhpLm5hbWUpKTsgaWYgKCFpdHMubGVuZ3RoKSBjb250aW51ZTsKICAgIHN2Yy5faXRzLnB1c2goLi4uaXRzKTsKICAgIGNvbnN0IGQgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdkaXYnKTsgZC5jbGFzc05hbWUgPSAncSc7IGNvbnN0IHQgPSBxLmhpbnQgPyBxLmhpbnQoaCkgOiAnJzsKICAgIGQuaW5uZXJIVE1MID0gYDxkaXY+JHtlc2MocS5xKX0ke3QmJkRBVEEubWV0YS5oaW50cz9gPHNtYWxsPiR7ZXNjKHQpfTwvc21hbGw+YDonJ308L2Rpdj48ZGl2IGNsYXNzPSJ5biI+PGJ1dHRvbj5PdWk8L2J1dHRvbj48YnV0dG9uPk5vbjwvYnV0dG9uPjwvZGl2PmA7CiAgICBjb25zdCBbeSxuXSA9IGQucXVlcnlTZWxlY3RvckFsbCgnYnV0dG9uJyk7CiAgICB5Lm9uY2xpY2sgPSAoKSA9PiB7IGl0cy5mb3JFYWNoKGk9PnNldENob2ljZShpLCdza2lwJykpOyB1cGRhdGUoKTsgfTsgbi5vbmNsaWNrID0gKCkgPT4geyBpdHMuZm9yRWFjaChpPT5zZXRDaG9pY2UoaSwnZGlzYWJsZScpKTsgdXBkYXRlKCk7IH07CiAgICBxLl9wYWludCA9ICgpID0+IHsgY29uc3Qgb2ZmID0gaXRzLmV2ZXJ5KGk9PmNob2ljZU9mKGkpIT09J3NraXAnKTsgeS5zZXRBdHRyaWJ1dGUoJ2FyaWEtcHJlc3NlZCcsICFvZmYpOyBuLnNldEF0dHJpYnV0ZSgnYXJpYS1wcmVzc2VkJywgb2ZmKTsgfTsKICAgIGJveC5hcHBlbmRDaGlsZChkKTsKICB9CiAgY29uc3QgdGVsID0gc3lzT3B0KCd0ZWxlbWV0cnknKVswXTsKICBpZiAodGVsKSB7CiAgICBzdmMuX2l0cy5wdXNoKHRlbCk7CiAgICBjb25zdCBkID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnZGl2Jyk7IGQuY2xhc3NOYW1lID0gJ3EnOwogICAgZC5pbm5lckhUTUwgPSAnPGRpdj5BY2NlcHRlcy10dSBkXCdlbnZveWVyIGRlcyBkb25uw6llcyBkXCd1dGlsaXNhdGlvbiDDoCBNaWNyb3NvZnQgPzxzbWFsbD7CqyBOb24gwrsgcsOoZ2xlIFdpbmRvd3MgcG91ciBlbiBlbnZveWVyIGxlIG1vaW5zIHBvc3NpYmxlLjwvc21hbGw+PC9kaXY+PGRpdiBjbGFzcz0ieW4iPjxidXR0b24+T3VpPC9idXR0b24+PGJ1dHRvbj5Ob248L2J1dHRvbj48L2Rpdj4nOwogICAgY29uc3QgW3ksbl0gPSBkLnF1ZXJ5U2VsZWN0b3JBbGwoJ2J1dHRvbicpOyB5Lm9uY2xpY2sgPSAoKSA9PiB7IHNldENob2ljZSh0ZWwsJ3NraXAnKTsgdXBkYXRlKCk7IH07IG4ub25jbGljayA9ICgpID0+IHsgc2V0Q2hvaWNlKHRlbCwnYXBwbHknKTsgdXBkYXRlKCk7IH07CiAgICBRVUVTVElPTlMucHVzaCh7IF9wYWludDooKT0+eyBjb25zdCBvZmYgPSBjaG9pY2VPZih0ZWwpIT09J3NraXAnOyB5LnNldEF0dHJpYnV0ZSgnYXJpYS1wcmVzc2VkJywgIW9mZik7IG4uc2V0QXR0cmlidXRlKCdhcmlhLXByZXNzZWQnLCBvZmYpOyB9IH0pOwogICAgYm94LmFwcGVuZENoaWxkKGQpOwogIH0KICBpZiAobmFtZXMubGVuZ3RoKSBib3guaW5zZXJ0QWRqYWNlbnRIVE1MKCdiZWZvcmVlbmQnLCBgPGRldGFpbHMgc3R5bGU9Im1hcmdpbi10b3A6MTJweCI+PHN1bW1hcnk+Q2UgcXVlIGwnaW50ZXJydXB0ZXVyIMKrIFNlcnZpY2VzIG5vbiBuw6ljZXNzYWlyZXMgwrsgZMOpc2FjdGl2ZSAoJHtuYW1lcy5sZW5ndGh9KTwvc3VtbWFyeT48dWw+JHtuYW1lcy5tYXAobj0+YDxsaT4ke2VzYyhuKX08L2xpPmApLmpvaW4oJycpfTwvdWw+PC9kZXRhaWxzPmApOwogIGJveC5pbnNlcnRBZGphY2VudEhUTUwoJ2JlZm9yZWVuZCcsICc8cCBzdHlsZT0ibWFyZ2luOjEycHggMCAwIj5MYSBsaXN0ZSBjb21wbMOodGUgZGVzIHNlcnZpY2VzIGVzdCBkYW5zIGxcJ2FmZmljaGFnZSDCqyBBdmFuY8OpIMK7LiBMZXMgc2VydmljZXMgdml0YXV4IG5cJ3kgc29udCBqYW1haXMgcHJvcG9zw6lzLjwvcD4nKTsKICBjaGFydERyaXZlID0gREFUQS5tZXRhLnN5c0RyaXZlLnRvVXBwZXJDYXNlKCk7CiAgZm9yIChjb25zdCBkIG9mIERBVEEubWV0YS5kaXNrcykgewogICAgaWYgKCFDSEFSVC5zb21lKChbY10pPT5pbkNhdChjKS5zb21lKGk9PmRyaXZlT2YoaSk9PT1kLm5hbWUudG9VcHBlckNhc2UoKSkpKSBjb250aW51ZTsKICAgIGNvbnN0IGIgPSBkb2N1bWVudC5jcmVhdGVFbGVtZW50KCdidXR0b24nKTsgYi50ZXh0Q29udGVudCA9IGQubmFtZSsnICcrKGQubGFiZWx8fCcnKSsoZC5uYW1lLnRvVXBwZXJDYXNlKCk9PT1jaGFydERyaXZlPycgKFdpbmRvd3MpJzonJyk7IGIuZGF0YXNldC5kID0gZC5uYW1lLnRvVXBwZXJDYXNlKCk7CiAgICBiLm9uY2xpY2sgPSAoKSA9PiB7IGNoYXJ0RHJpdmUgPSBiLmRhdGFzZXQuZDsgcGFpbnRDYXRzKCk7IH07ICQoJ2NoaXBzJykuYXBwZW5kQ2hpbGQoYik7CiAgfQogIHBhaW50Q2F0cygpOwogIGNvbnN0IHRpcCA9ICQoJ3RpcCcpOwogIGNvbnN0IHNob3cgPSAoZSx4LHkpID0+IHsgY29uc3QgdCA9IGUudGFyZ2V0LmNsb3Nlc3QgJiYgZS50YXJnZXQuY2xvc2VzdCgnW2RhdGEtdGlwXScpOyBpZiAoIXQpIHsgdGlwLnN0eWxlLmRpc3BsYXk9J25vbmUnOyByZXR1cm47IH0gdGlwLnRleHRDb250ZW50ID0gdC5kYXRhc2V0LnRpcDsgdGlwLnN0eWxlLmRpc3BsYXk9J2Jsb2NrJzsKICAgIHRpcC5zdHlsZS5sZWZ0ID0gTWF0aC5tYXgoOCwgTWF0aC5taW4oeCsxMiwgaW5uZXJXaWR0aC10aXAub2Zmc2V0V2lkdGgtOCkpKydweCc7IHRpcC5zdHlsZS50b3AgPSAoeSt0aXAub2Zmc2V0SGVpZ2h0KzI0PmlubmVySGVpZ2h0ID8geS10aXAub2Zmc2V0SGVpZ2h0LTEwIDogeSsxNikrJ3B4JzsgfTsKICBkb2N1bWVudC5hZGRFdmVudExpc3RlbmVyKCdtb3VzZW1vdmUnLCBlPT5zaG93KGUsZS5jbGllbnRYLGUuY2xpZW50WSkpOwogIGRvY3VtZW50LmFkZEV2ZW50TGlzdGVuZXIoJ2ZvY3VzaW4nLCBlPT57IGNvbnN0IGIgPSBlLnRhcmdldC5nZXRCb3VuZGluZ0NsaWVudFJlY3QoKTsgc2hvdyhlLGIubGVmdCxiLmJvdHRvbSk7IH0pOwp9CmZ1bmN0aW9uIHBhaW50Q2F0cygpewogIGRvY3VtZW50LnF1ZXJ5U2VsZWN0b3JBbGwoJyNjaGlwcyBidXR0b24nKS5mb3JFYWNoKGI9PmIuc2V0QXR0cmlidXRlKCdhcmlhLXByZXNzZWQnLCBiLmRhdGFzZXQuZD09PWNoYXJ0RHJpdmUpKTsKICBjb25zdCBkYXRhID0gQ0hBUlQubWFwKChbYyxyXSk9PnsgY29uc3QgaXRzID0gaW5DYXQoYykuZmlsdGVyKGk9PmRyaXZlT2YoaSk9PT1jaGFydERyaXZlICYmIGkuYWxsb3dlZC5sZW5ndGgpOyByZXR1cm4geyBjLCByOmM9PT0nY2xlYW4nICYmIGl0cy5zb21lKGk9PiFpLnJlYykgPyAnc2VlJyA6IHIsIG46aXRzLmxlbmd0aCwgczpkc2l6ZShpdHMpIH07IH0pLmZpbHRlcih4PT54LnM+MCkuc29ydCgoYSxiKT0+Yi5zLWEucyk7CiAgY29uc3QgbWF4ID0gTWF0aC5tYXgoMSwgLi4uZGF0YS5tYXAoeD0+eC5zKSk7ICQoJ2NhdENoYXJ0JykuaW5uZXJIVE1MID0gZGF0YS5sZW5ndGggPyAnJyA6ICc8cCBjbGFzcz0ic3ViIj5SaWVuIGRlIHZvbHVtaW5ldXggc3VyIGNlIGRpc3F1ZS48L3A+JzsKICBmb3IgKGNvbnN0IHggb2YgZGF0YSkgewogICAgY29uc3QgYiA9IGRvY3VtZW50LmNyZWF0ZUVsZW1lbnQoJ2J1dHRvbicpOyBiLmNsYXNzTmFtZSA9ICdoYic7IGIuZGF0YXNldC50aXAgPSBgJHtzZWNUaXRsZSh4LmMpfSA6ICR7Zm10KHgucyl9LCAke3gubn0gw6lsw6ltZW50KHMpYDsKICAgIGIuaW5uZXJIVE1MID0gYDxzcGFuPiR7ZXNjKHNlY1RpdGxlKHguYykpfTwvc3Bhbj48c3BhbiBjbGFzcz0idHIiPjxpIHN0eWxlPSJ3aWR0aDokeyh4LnMvbWF4Kjc4KS50b0ZpeGVkKDEpfSUiPjwvaT48Yj4ke2ZtdCh4LnMpfTwvYj48L3NwYW4+PHNwYW4gY2xhc3M9InBpbGwgJHt4LnJ9Ij4ke1BJTExbeC5yXX08L3NwYW4+YDsKICAgIGIub25jbGljayA9ICgpID0+IHNldFZpZXcoJ2RldGFpbCcsIHsgdGl0bGU6c2VjVGl0bGUoeC5jKSwgZGVzYzp4LnI9PT0nYWR2JyA/ICdDZXMgZG9zc2llcnMgc2VydmVudCBwZXV0LcOqdHJlIMOgIHRlcyBwcm9ncmFtbWVzLiBOZSBjaGFuZ2UgcXVlIGNlIHF1ZSB0dSByZWNvbm5haXMuJyA6IHgucj09PSdzZWUnID8gJ1JlZ2FyZGUgYmllbiBhdmFudCBkZSBzdXBwcmltZXIgOiB1biBmaWNoaWVyIHN1cHByaW3DqSBuZSByZXZpZW50IHBhcy4nIDogJ1RvdXQgc2UgcmVjcsOpZSB0b3V0IHNldWwgYXUgYmVzb2luLicsIGNhdHM6W3guY10gfSk7CiAgICAkKCdjYXRDaGFydCcpLmFwcGVuZENoaWxkKGIpOwogIH0KfQpmdW5jdGlvbiBwYWludEhvbWUoY2gsIGZyZWVkKXsKICBjb25zdCBuID0gJCgnaGVyb04nKSwgc3lzRCA9IERBVEEubWV0YS5kaXNrcy5maW5kKGQ9PmQubmFtZS50b1VwcGVyQ2FzZSgpPT09REFUQS5tZXRhLnN5c0RyaXZlLnRvVXBwZXJDYXNlKCkpOwogIG4udGV4dENvbnRlbnQgPSBmbXQoZnJlZWQpfHwnMCBHbyc7CiAgY29uc3QgbGVmdCA9IHN5c0QgPyBzeXNELmZyZWUvc3lzRC50b3RhbCA6IDE7CiAgJCgnaGVyb0wnKS50ZXh0Q29udGVudCA9ICdlbnZpcm9uIMOgIGxpYsOpcmVyIGF2ZWMgdGVzIGNob2l4LiAnICsgKGxlZnQ8LjEgPyBgVG9uIGRpc3F1ZSBXaW5kb3dzIGVzdCBwcmVzcXVlIHBsZWluIDogaWwgcmVzdGUgJHtmbXQoc3lzRC5mcmVlKX0uYCA6IHN5c0QgPyBgSWwgcmVzdGUgJHtmbXQoc3lzRC5mcmVlKX0gc3VyIHRvbiBkaXNxdWUgV2luZG93cy5gIDogJycpOwogIGNvbnN0IGhvc3QgPSAkKCdka0NoYXJ0Jyk7IGhvc3QuaW5uZXJIVE1MID0gJyc7CiAgZm9yIChjb25zdCBkIG9mIERBVEEubWV0YS5kaXNrcykgewogICAgaWYgKGQudmlydHVhbCB8fCAhZC50b3RhbCkgY29udGludWU7CiAgICBjb25zdCBEID0gZC5uYW1lLnRvVXBwZXJDYXNlKCk7CiAgICBjb25zdCBvdXQgPSBkc2l6ZShjaC5maWx0ZXIoYz0+ZHJpdmVPZihjLml0KT09PUQgJiYgKFNQQUNFX0ZSRUUuaGFzKGMuY2hvaWNlKSB8fCAoYy5jaG9pY2U9PT0nbW92ZScgJiYgYy5kZXN0LnNsaWNlKDAsMikudG9VcHBlckNhc2UoKSE9PUQpKSkubWFwKGM9PmMuaXQpKTsKICAgIGNvbnN0IGlubiA9IGRzaXplKGNoLmZpbHRlcihjPT5jLmNob2ljZT09PSdtb3ZlJyAmJiBjLmRlc3Quc2xpY2UoMCwyKS50b1VwcGVyQ2FzZSgpPT09RCAmJiBkcml2ZU9mKGMuaXQpIT09RCkubWFwKGM9PmMuaXQpKTsKICAgIGNvbnN0IHVzZWQgPSBkLnRvdGFsLWQuZnJlZSwgZyA9IE1hdGgubWluKG91dCwgdXNlZCksIHUgPSBNYXRoLm1pbih1c2VkLWcraW5uLCBkLnRvdGFsKSwgZiA9IE1hdGgubWF4KDAsIGQudG90YWwtdS1nKSwgcGMgPSB2PT4odi9kLnRvdGFsKjEwMCkudG9GaXhlZCgyKTsKICAgIGNvbnN0IGZ1bGwgPSB1c2VkLWcraW5uID4gZC50b3RhbDsKICAgIGNvbnN0IHQgPSBgJHtkLm5hbWV9IG9jY3Vww6kgJHtmbXQodSl8fCcwJ30sIGxpYsOpcsOpICR7Zm10KGcpfHwnMCd9LCBsaWJyZSAke2ZtdChmKXx8JzAnfSwgc3VyICR7Zm10KGQudG90YWwpfWA7CiAgICBob3N0Lmluc2VydEFkamFjZW50SFRNTCgnYmVmb3JlZW5kJywgYDxkaXYgY2xhc3M9ImRrIj48ZGl2IGNsYXNzPSJoIj48c3Bhbj48Yj4ke2VzYyhkLm5hbWUpfTwvYj4gJHtlc2MoZC5sYWJlbHx8JycpfSR7ZD09PXN5c0Q/JyAoV2luZG93cyknOicnfTwvc3Bhbj48c3Bhbj4ke2Z1bGw/J+KaoCBQYXMgYXNzZXogZGUgcGxhY2UgcG91ciBjZXMgZMOpcGxhY2VtZW50cyc6YDxiPiR7Zm10KGYrZyl8fCcwJ308L2I+IGxpYnJlcyBzdXIgJHtmbXQoZC50b3RhbCl9YH08L3NwYW4+PC9kaXY+CiAgICAgIDxkaXYgY2xhc3M9InNlZyIgcm9sZT0iaW1nIiB0YWJpbmRleD0iMCIgYXJpYS1sYWJlbD0iJHtlc2ModCl9IiBkYXRhLXRpcD0iJHtlc2ModCl9Ij4ke3U/YDxpIGNsYXNzPSJ1IiBzdHlsZT0id2lkdGg6JHtwYyh1KX0lIj48L2k+YDonJ30ke2c/YDxpIGNsYXNzPSJnIiBzdHlsZT0id2lkdGg6bWF4KCR7cGMoZyl9JSwzcHgpIj48L2k+YDonJ30ke2Y/YDxpIGNsYXNzPSJmIiBzdHlsZT0id2lkdGg6JHtwYyhmKX0lIj48L2k+YDonJ308L2Rpdj48L2Rpdj5gKTsKICB9CiAgZm9yIChjb25zdCBjIG9mIENBUkRTKSB7CiAgICBpZiAoIWMuX2VsKSBjb250aW51ZTsKICAgIGNvbnN0IG9uID0gWy4uLm5ldyBTZXQoYy5faXRzKV0uZmlsdGVyKGk9PmNob2ljZU9mKGkpIT09J3NraXAnKSwgcyA9IGRzaXplKG9uLmZpbHRlcihpPT5TUEFDRV9GUkVFLmhhcyhjaG9pY2VPZihpKSkpKTsKICAgIGMuX2VsLmNsYXNzTGlzdC50b2dnbGUoJ29uJywgISFvbi5sZW5ndGgpOwogICAgYy5fZWwucXVlcnlTZWxlY3RvcignLnN0JykudGV4dENvbnRlbnQgPSBvbi5sZW5ndGggPyBgJHtvbi5sZW5ndGh9IGNob2l4JHtzP2AgwrcgZW52aXJvbiAke2ZtdChzKX1gOicnfWAgOiBjLmNvdW50ID8gYCR7Yy5faXRzLmxlbmd0aH0gJHtjLmNvdW50fWAgOiAnUmllbiBkZSBjaG9pc2knOwogICAgY29uc3QgaSA9IGMuX2VsLnF1ZXJ5U2VsZWN0b3IoJ2lucHV0Jyk7IGlmIChpKSBpLmNoZWNrZWQgPSBjLl9hdXRvLmV2ZXJ5KHg9PmNob2ljZU9mKHgpIT09J3NraXAnKTsKICB9CiAgZm9yIChjb25zdCBxIG9mIFFVRVNUSU9OUykgaWYgKHEuX3BhaW50KSBxLl9wYWludCgpOwp9CgovLyAtLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0tLS0gbGFuY2VtZW50CmNvbnN0IFBFUlNPTkFMID0gbmV3IFNldChbJ2tub3duJywnY29udGVudCcsJ2luc3RhbGxlcnMnLCdkdXBzJywnYmlnZmlsZScsJ2ZvbGRlcicsJ2RyaXZlcycsJ2FwcCddKTsKZnVuY3Rpb24gY2hlY2tlZCgpewogIGNvbnN0IGNoID0gY2hvaWNlcygpOwogIGlmICghY2gubGVuZ3RoKSB7IGFsZXJ0KCdBdWN1biDDqWzDqW1lbnQgblwnYSBkXCdhY3Rpb24gY2hvaXNpZS4nKTsgcmV0dXJuIG51bGw7IH0KICBsZXQgd2FybmVkU2FtZSA9IGZhbHNlOwogIGZvciAoY29uc3QgYyBvZiBjaC5maWx0ZXIoYz0+Yy5jaG9pY2U9PT0nbW92ZScpKSB7CiAgICBpZiAoIS9eW0EtWmEtel06XFwvLnRlc3QoYy5kZXN0KSAmJiAhL15cXFxcW15cXF0rXFxbXlxcXSsvLnRlc3QoYy5kZXN0KSkgeyBhbGVydCgnQ2hlbWluIGRlIGRlc3RpbmF0aW9uIGludmFsaWRlIHBvdXIgwqsgJyArIGMuaXQubGFiZWwgKyAnIMK7IDpcbicgKyAoYy5kZXN0fHwnKHZpZGUpJykgKyAnXG5cbkNob2lzaXMgdW5lIGRlc3RpbmF0aW9uIGRhbnMgbFwnYWZmaWNoYWdlIMKrIEF2YW5jw6kgwrsuJyk7IHJldHVybiBudWxsOyB9CiAgICBjb25zdCBzcmMgPSAoYy5pdC5wYXRoc1swXXx8JycpLnRvVXBwZXJDYXNlKCk7CiAgICBpZiAoIXdhcm5lZFNhbWUgJiYgYy5kZXN0LnN1YnN0cmluZygwLDIpLnRvVXBwZXJDYXNlKCkgPT09IHNyYy5zdWJzdHJpbmcoMCwyKSkgewogICAgICBpZiAoIWNvbmZpcm0oJ8KrICcgKyBjLml0LmxhYmVsICsgJyDCuyBzZXJhaXQgZMOpcGxhY8OpIHN1ciBsZSBtw6ptZSBkaXNxdWUsIGNlIHF1aSBuZSBsaWLDqHJlIHBhcyBkZSBwbGFjZS4gQ29udGludWVyIHF1YW5kIG3Dqm1lID8nKSkgcmV0dXJuIG51bGw7CiAgICAgIHdhcm5lZFNhbWUgPSB0cnVlOwogICAgfQogIH0KICBjb25zdCByaXNreSA9IGNoLmZpbHRlcihjPT5jLml0LmNhdD09PSdzdmMtbXMnICYmIGMuY2hvaWNlPT09J2RlbGV0ZScpLmxlbmd0aDsKICBpZiAocmlza3kgJiYgIWNvbmZpcm0ocmlza3kgKyAnIHNlcnZpY2UocykgV2luZG93cyBzZXJvbnQgU1VQUFJJTcOJUy4gVW5lIHNhdXZlZ2FyZGUgLnJlZyBzZXJhIGZhaXRlLCBtYWlzIGNlcnRhaW5lcyBmb25jdGlvbnMgZGUgV2luZG93cyBwZXV2ZW50IGNlc3NlciBkZSBtYXJjaGVyLiBDb250aW51ZXIgPycpKSByZXR1cm4gbnVsbDsKICByZXR1cm4gY2g7Cn0KZnVuY3Rpb24gc2F2ZSh0ZXh0LCBuYW1lLCB0eXBlKXsKICBjb25zdCBhID0gZG9jdW1lbnQuY3JlYXRlRWxlbWVudCgnYScpOyBhLmhyZWYgPSBVUkwuY3JlYXRlT2JqZWN0VVJMKG5ldyBCbG9iKFt0ZXh0XSwge3R5cGV9KSk7IGEuZG93bmxvYWQgPSBuYW1lOwogIGRvY3VtZW50LmJvZHkuYXBwZW5kQ2hpbGQoYSk7IGEuY2xpY2soKTsgYS5yZW1vdmUoKTsgc2V0VGltZW91dCgoKT0+VVJMLnJldm9rZU9iamVjdFVSTChhLmhyZWYpLCA2MDAwMCk7Cn0KZnVuY3Rpb24gZG9uZShzY3JpcHQpeyAkKCdyZXZpZXcnKS5jbG9zZSgpOyAkKCdhZkdvJykuc3R5bGUuZGlzcGxheSA9IHNjcmlwdCA/ICdub25lJyA6ICcnOyAkKCdhZlNjcmlwdCcpLnN0eWxlLmRpc3BsYXkgPSBzY3JpcHQgPyAnJyA6ICdub25lJzsgJCgnYWZ0ZXInKS5zaG93TW9kYWwoKTsgfQpsZXQgcGVuZGluZyA9IG51bGw7CiQoJ2dlbicpLm9uY2xpY2sgPSAoKSA9PiB7CiAgY29uc3QgY2ggPSBwZW5kaW5nID0gY2hlY2tlZCgpOyBpZiAoIWNoKSByZXR1cm47CiAgY29uc3QgbGlzdCA9IGEgPT4geyBjb25zdCBsID0gYS5zbGljZSgwLDgpLm1hcChjPT5gPGxpPiR7ZXNjKGMuaXQubGFiZWwpfSR7Yy5pdC5zaXplP2AgKCR7Zm10KGMuaXQuc2l6ZSl9KWA6Jyd9JHtjLmNob2ljZT09PSdtb3ZlJz9gIOKGkiAke2VzYyhjLmRlc3QpfWA6Jyd9PC9saT5gKS5qb2luKCcnKTsgcmV0dXJuIGA8dWw+JHtsfSR7YS5sZW5ndGg+OD9gPGxpPuKApiBldCAke2EubGVuZ3RoLTh9IGF1dHJlczwvbGk+YDonJ308L3VsPmA7IH07CiAgY29uc3QgVCA9IHsgZGVsZXRlOidTdXBwcmltZXInLCBtb3ZlOidEw6lwbGFjZXInLCB1bmluc3RhbGw6J0TDqXNpbnN0YWxsZXInLCBkaXNhYmxlOidEw6lzYWN0aXZlciAocsOpdmVyc2libGUpJywgbWFudWFsOidQYXNzZXIgZW4gZMOpbWFycmFnZSBtYW51ZWwgKHLDqXZlcnNpYmxlKScsIGFwcGx5OidSw6lnbGVyIG91IG5ldHRveWVyIFdpbmRvd3MnIH07CiAgbGV0IGggPSAnJzsKICBmb3IgKGNvbnN0IGsgb2YgT2JqZWN0LmtleXMoVCkpIHsgY29uc3QgZyA9IGNoLmZpbHRlcihjPT5jLmNob2ljZT09PWspLnNvcnQoKGEsYik9PihiLml0LnNpemV8fDApLShhLml0LnNpemV8fDApKTsgaWYgKGcubGVuZ3RoKSBoICs9IGA8Yj4ke1Rba119IDogJHtnLmxlbmd0aH08L2I+JHtsaXN0KGcpfWA7IH0KICBjb25zdCBtaW5lID0gY2guZmlsdGVyKGM9PmMuY2hvaWNlPT09J2RlbGV0ZScgJiYgUEVSU09OQUwuaGFzKGMuaXQuY2F0KSk7CiAgaWYgKG1pbmUubGVuZ3RoKSBoICs9IGA8ZGl2IGNsYXNzPSJkYW5nZXIiPjxiPuKaoCAke21pbmUubGVuZ3RofSDDqWzDqW1lbnQocykgc29udCBwZXV0LcOqdHJlIGRlcyBmaWNoaWVycyDDoCB0b2kgKCR7Zm10KGRzaXplKG1pbmUubWFwKGM9PmMuaXQpKSl8fCcwJ30pLjwvYj48YnI+SWxzIHNlcm9udCBzdXBwcmltw6lzIHBvdXIgdG91am91cnMsIHNhbnMgcGFzc2VyIHBhciBsYSBjb3JiZWlsbGUuPGJyPjxsYWJlbCBjbGFzcz0iY2hrIiBzdHlsZT0ibWFyZ2luLXRvcDo4cHgiPjxpbnB1dCB0eXBlPSJjaGVja2JveCIgaWQ9InJ2T2siPiBKJ2FpIHbDqXJpZmnDqSwgamUgbidlbiBhaSBwbHVzIGJlc29pbjwvbGFiZWw+PC9kaXY+YDsKICBoICs9ICc8cD5GZXJtZSB0ZXMgbmF2aWdhdGV1cnMgZXQgdGVzIHByb2dyYW1tZXMgYXZhbnQgZGUgY29tbWVuY2VyLicgKyAoJCgncmVzdG9yZVBvaW50JykuY2hlY2tlZCA/ICcgVW4gcG9pbnQgZGUgcmVzdGF1cmF0aW9uIGRlIFdpbmRvd3Mgc2VyYSBjcsOpw6kgZFwnYWJvcmQuJyA6ICcgPGI+QXVjdW4gcG9pbnQgZGUgcmVzdGF1cmF0aW9uIG5lIHNlcmEgY3LDqcOpLjwvYj4nKSArICc8L3A+JzsKICAkKCdydkJvZHknKS5pbm5lckhUTUwgPSBoOwogIGNvbnN0IGxvY2sgPSAoKSA9PiB7ICQoJ3J2R28nKS5kaXNhYmxlZCA9ICQoJ3J2U2NyaXB0JykuZGlzYWJsZWQgPSAhIW1pbmUubGVuZ3RoICYmICEkKCdydk9rJykuY2hlY2tlZDsgfTsKICBpZiAobWluZS5sZW5ndGgpICQoJ3J2T2snKS5vbmNoYW5nZSA9IGxvY2s7IGxvY2soKTsKICAkKCdyZXZpZXcnKS5zaG93TW9kYWwoKTsgJCgncmV2aWV3Jykuc2Nyb2xsVG9wID0gMDsgJCgncnZUJykuZm9jdXMoeyBwcmV2ZW50U2Nyb2xsOnRydWUgfSk7Cn07CiQoJ3J2Tm8nKS5vbmNsaWNrID0gKCkgPT4gJCgncmV2aWV3JykuY2xvc2UoKTsgJCgnYWZPaycpLm9uY2xpY2sgPSAoKSA9PiAkKCdhZnRlcicpLmNsb3NlKCk7CiQoJ3J2R28nKS5vbmNsaWNrID0gKCkgPT4gewogIHNhdmUoSlNPTi5zdHJpbmdpZnkoeyBhcHA6J0RlYmFycmFzJywgdG9rZW46REFUQS5tZXRhLnRva2VuLCByZXN0b3JlUG9pbnQ6JCgncmVzdG9yZVBvaW50JykuY2hlY2tlZCwgaXRlbXM6cGVuZGluZy5tYXAoYz0+KHsgaWQ6Yy5pdC5pZCwgY2hvaWNlOmMuY2hvaWNlLCBkZXN0OmMuY2hvaWNlPT09J21vdmUnP2MuZGVzdDonJyB9KSkgfSksICdEZWJhcnJhcy1jaG9peC5qc29uJywgJ2FwcGxpY2F0aW9uL2pzb24nKTsKICBkb25lKGZhbHNlKTsKfTsKJCgncnZTY3JpcHQnKS5vbmNsaWNrID0gKCkgPT4gewogIGNvbnN0IHBheWxvYWQgPSBKU09OLnN0cmluZ2lmeSh7IHZlcnNpb246IERBVEEubWV0YS52ZXJzaW9uLCBzeXNEcml2ZTogREFUQS5tZXRhLnN5c0RyaXZlLCBzaWQ6IERBVEEubWV0YS5zaWQsIHByb2ZpbGU6IERBVEEubWV0YS5wcm9maWxlLAogICAgcmVzdG9yZVBvaW50OiAkKCdyZXN0b3JlUG9pbnQnKS5jaGVja2VkLAogICAgaXRlbXM6IHBlbmRpbmcubWFwKGM9Pih7IGlkOmMuaXQuaWQsIGNhdDpjLml0LmNhdCwga2luZDpjLml0LmtpbmQsIGxhYmVsOmMuaXQubGFiZWwsIHBhdGhzOmMuaXQucGF0aHMsIHNpemU6Yy5pdC5zaXplLCByZWc6Yy5pdC5yZWcsIG5hbWU6Yy5pdC5uYW1lLAogICAgICAgICAgICAgICAgICAgICAgICBoaXZlOmMuaXQuaGl2ZSwgZXh0cmE6Yy5pdC5leHRyYSwgZXh0cmEyOmMuaXQuZXh0cmEyLCBjaG9pY2U6Yy5jaG9pY2UsIGRlc3Q6IGMuY2hvaWNlPT09J21vdmUnID8gYy5kZXN0IDogJycgfSkpIH0pOwogIGNvbnN0IGI2NCA9IGJ0b2EodW5lc2NhcGUoZW5jb2RlVVJJQ29tcG9uZW50KHBheWxvYWQpKSk7CiAgc2F2ZSgnXHVmZWZmJyArICQoJ2VuZ2luZScpLnRleHRDb250ZW50LnJlcGxhY2UoJ19fU0VMRUNUSU9OX0I2NF9fJywgKCk9PmI2NCkucmVwbGFjZSgvXHI/XG4vZywgJ1xyXG4nKSwgJ0RlYmFycmFzLUFwcGxpcXVlci5wczEnLCAnYXBwbGljYXRpb24vb2N0ZXQtc3RyZWFtJyk7CiAgZG9uZSh0cnVlKTsKfTsKCnJlbmRlcigpOwo8L3NjcmlwdD4KPC9ib2R5Pgo8L2h0bWw+Cg=='))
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
# Destination d'un déplacement : jamais dans les dossiers de Windows ou des programmes
function Test-SafeDest([string]$Dest) {
    if ($Dest -notmatch '^([A-Za-z]:\\|\\\\(?![?.]\\)[^\\]+\\[^\\]+)') { return $false }
    try { $full = [IO.Path]::GetFullPath($Dest).TrimEnd('\') + '\' } catch { return $false }
    foreach ($b in @($env:windir, $env:ProgramFiles, $env:ProgramW6432, ${env:ProgramFiles(x86)}, $env:ProgramData)) {
        if ($b -and $full.StartsWith($b.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { return $false }
    }
    return $true
}
function Read-Choice([string]$File) {
    try { $c = [IO.File]::ReadAllText($File, [Text.Encoding]::UTF8) | ConvertFrom-Json } catch { return $null }
    # Comparaison stricte : avec -cne, une valeur true (ou d'un autre type) passait pour le bon jeton
    if (-not $c -or -not ($c.token -is [string]) -or -not [string]::Equals($c.token, $token, [StringComparison]::Ordinal)) { return $null }
    $map = @{}; foreach ($i in $items) { $map[[int]$i.id] = $i }
    $done = @{}; $list = New-Object System.Collections.Generic.List[object]
    foreach ($x in @($c.items)) {
        $id = 0; if (-not [int]::TryParse([string]$x.id, [ref]$id)) { continue }
        $i = $map[$id]; $do = [string]$x.choice; $dest = ''
        if (-not $i -or $done.ContainsKey($id) -or $i.allowed -cnotcontains $do) { continue }
        if ($do -eq 'move') { $dest = [string]$x.dest; if (-not (Test-SafeDest $dest)) { continue } }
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
