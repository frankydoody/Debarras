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

$DebarrasVersion = '__VERSION__'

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
$tpl  = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__REPORT_B64__'))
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
