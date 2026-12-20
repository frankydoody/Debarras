# =====================================================================
#  Debarras-Appliquer.ps1 : généré par la page Debarras
#  https://github.com/frankydoody/debarras   (licence MIT)
#  Applique uniquement les choix faits dans la page, après confirmation.
# =====================================================================
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    exit
}
$ErrorActionPreference = 'Continue'
$json = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__SELECTION_B64__'))
$sel  = $json | ConvertFrom-Json
$Sys  = $sel.sysDrive
$Sid  = $sel.sid
$Prof = $sel.profile
$HKU  = "Registry::HKEY_USERS\$Sid"
try { $Host.UI.RawUI.WindowTitle = 'Debarras : application des choix' } catch {}

$Stamp  = Get-Date -Format 'yyyyMMdd-HHmmss'
$Base   = Join-Path $env:ProgramData 'Debarras'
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
# Les sauvegardes servent à un script de restauration lancé en administrateur : personne d'autre ne doit pouvoir les modifier
try { New-SafeDir $Base } catch { $Base = Join-Path $env:ProgramData ('Debarras-' + [guid]::NewGuid().ToString('N')); New-SafeDir $Base }
$Bk     = Join-Path $Base "sauvegarde-$Stamp"
try { New-SafeDir $Bk } catch { $Bk += '-' + [guid]::NewGuid().ToString('N'); New-SafeDir $Bk }
$Log     = Join-Path $Bk 'journal.txt'
$Restore = Join-Path $Bk 'Restaurer.ps1'
$script:restartExplorer = $false
$script:restoreInit = $false

function L([string]$m, [string]$c = 'Gray') {
    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $m
    $col = $c
    if ($m.StartsWith('OK')) { $col = 'Green' } elseif ($m.StartsWith('ERR')) { $col = 'Red' } elseif ($m.StartsWith('..')) { $col = 'DarkGray' }
    Write-Host $line -ForegroundColor $col
    Add-Content -Path $Log -Value $line -Encoding UTF8
}

function R([string]$line) {
    if (-not $script:restoreInit) {
        Set-Content -Path $Restore -Encoding UTF8 -Value @'
# Debarras : restauration des services, programmes au démarrage, tâches et réglages modifiés.
# Lance ce fichier avec : powershell -ExecutionPolicy Bypass -File .\Restaurer.ps1
$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Start-Process powershell.exe -Verb RunAs -ArgumentList "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""; exit }
$ErrorActionPreference = 'Continue'
$here = Split-Path -Parent $PSCommandPath
'@
        $script:restoreInit = $true
    }
    Add-Content -Path $Restore -Encoding UTF8 -Value $line
}
function Q([string]$s) { return "'" + $s.Replace("'", "''") + "'" }

# --------------------------------------------------------------------- fichiers
function Remove-Dir([string]$p) {
    $it = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
    if (-not $it) { return }
    if ($it.Attributes -band [IO.FileAttributes]::ReparsePoint) { try { [IO.Directory]::Delete($p) } catch {} ; return }
    & cmd.exe /c "rd /s /q `"$p`"" 2>$null | Out-Null
}
function Clear-Contents([string]$p) {
    if (-not (Test-Path -LiteralPath $p)) { return }
    if (-not (Get-Item -LiteralPath $p -Force).PSIsContainer) { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue; L "OK  supprimé : $p"; return }
    Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue | ForEach-Object {
        if ($_.Name -eq 'desktop.ini') { return }
        if ($_.PSIsContainer) { Remove-Dir $_.FullName } else { Remove-Item -LiteralPath $_.FullName -Force -ErrorAction SilentlyContinue }
    }
    L "OK  vidé : $p"
}
# Vide un dossier temporaire ou un cache. Ces dossiers appartiennent à un utilisateur alors que le script est administrateur :
# chaque fichier est ouvert, son emplacement réel est vérifié, puis c'est ce fichier ouvert qui est supprimé.
# Un lien ou une jonction, même placé pendant le nettoyage, ne peut donc pas faire supprimer des fichiers ailleurs.
function Initialize-Clean {
    if ('DbxClean' -as [type]) { return }
    Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class DbxClean {
    [StructLayout(LayoutKind.Sequential)]
    struct Info { public uint Attr, CLo, CHi, ALo, AHi, WLo, WHi, Volume, SizeHi, SizeLo, Links, IndexHi, IndexLo; }
    [StructLayout(LayoutKind.Sequential)]
    struct Basic { public long Creation, Access, Write, Change; public uint Attr; }
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    struct Find {
        public uint Attr, CLo, CHi, ALo, AHi, WLo, WHi, SizeHi, SizeLo, R0, R1;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string Name;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 14)] public string Short;
    }
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint mode, uint flags, IntPtr tpl);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out Info i);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h, StringBuilder b, uint n, uint flags);
    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    static extern bool SetBasic(SafeFileHandle h, int cls, ref Basic b, uint n);
    [DllImport("kernel32.dll", EntryPoint = "SetFileInformationByHandle", SetLastError = true)]
    static extern bool SetDelete(SafeFileHandle h, int cls, ref int del, uint n);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern IntPtr FindFirstFileW(string p, out Find f);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] static extern bool FindNextFileW(IntPtr h, out Find f);
    [DllImport("kernel32.dll")] static extern bool FindClose(IntPtr h);
    [DllImport("advapi32.dll")]
    static extern uint GetSecurityInfo(SafeFileHandle h, int type, uint info, out IntPtr owner, IntPtr grp, IntPtr dacl, IntPtr sacl, out IntPtr sd);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);

    const uint READ = 0x80, READWRITEDELETE = 0x10180, LINK = 0x400, DIR = 0x10;
    static SafeFileHandle Open(string p, uint access, bool follow) {
        return CreateFileW(p, access, 7, IntPtr.Zero, 3, follow ? 0x02000000u : 0x02200000u, IntPtr.Zero);
    }
    static string Final(SafeFileHandle h) {
        StringBuilder b = new StringBuilder(32768);
        uint n = GetFinalPathNameByHandleW(h, b, 32768, 0);
        return n == 0 || n >= 32768 ? null : b.ToString();
    }
    static string Long(string p) { p = p.TrimEnd('\\'); return p.StartsWith(@"\\") ? @"\\?\UNC\" + p.Substring(2) : @"\\?\" + p; }
    // Emplacement réel d'un dossier, une fois les liens suivis
    public static string Real(string p) {
        using (SafeFileHandle h = Open(Long(p), READ, true)) {
            string f = h.IsInvalid ? null : Final(h);
            if (f == null) return null;
            return f.StartsWith(@"\\?\UNC\") ? @"\\" + f.Substring(8) : f.Substring(4);
        }
    }
    // Propriétaire de chaque lien ou jonction rencontré le long d'un chemin ("?" si illisible)
    public static string[] LinkOwners(string p) {
        List<string> r = new List<string>();
        if (p.StartsWith(@"\\")) { r.Add("?"); return r.ToArray(); }
        string[] parts = p.TrimEnd('\\').Split('\\');
        string cur = parts[0];
        for (int k = 1; k < parts.Length; k++) {
            cur += @"\" + parts[k];
            using (SafeFileHandle h = Open(Long(cur), READ | 0x20000, false)) {
                Info i;
                if (h.IsInvalid || !GetFileInformationByHandle(h, out i)) { r.Add("?"); break; }
                if ((i.Attr & LINK) == 0) continue;
                IntPtr owner, sd;
                if (GetSecurityInfo(h, 1, 1, out owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sd) != 0) { r.Add("?"); continue; }
                try { r.Add(new System.Security.Principal.SecurityIdentifier(owner).Value); } finally { LocalFree(sd); }
            }
        }
        return r.ToArray();
    }
    static long Time(uint lo, uint hi) { return ((long)hi << 32) | lo; }
    static bool Delete(SafeFileHandle h, uint attr) {
        if ((attr & 1) != 0) { Basic b = new Basic(); b.Attr = 0x80; SetBasic(h, 0, ref b, (uint)Marshal.SizeOf(typeof(Basic))); }
        int yes = 1;
        return SetDelete(h, 4, ref yes, 1);
    }
    static int Walk(string dir, long limit) {
        List<string> names = new List<string>();
        Find f;
        IntPtr s = FindFirstFileW(dir + @"\*", out f);
        if (s == new IntPtr(-1)) return 0;
        try { do { if (f.Name != "." && f.Name != "..") names.Add(f.Name); } while (FindNextFileW(s, out f)); } finally { FindClose(s); }
        int n = 0;
        foreach (string name in names) {
            string p = dir + @"\" + name;
            bool canDelete = true;
            SafeFileHandle h = Open(p, READWRITEDELETE, false);
            if (h.IsInvalid) { h.Dispose(); canDelete = false; h = Open(p, READ, false); }
            using (h) {
                Info i;
                if (h.IsInvalid || !GetFileInformationByHandle(h, out i) || (i.Attr & LINK) != 0) continue;
                if (!String.Equals(Final(h), p, StringComparison.OrdinalIgnoreCase)) continue;
                bool old = Time(i.WLo, i.WHi) < limit;
                if ((i.Attr & DIR) != 0) { n += Walk(p, limit); if (old && canDelete) Delete(h, i.Attr); }
                else if (old && Time(i.CLo, i.CHi) < limit && canDelete && Delete(h, i.Attr)) n++;
            }
        }
        return n;
    }
    // Renvoie le nombre de fichiers supprimés, ou -1 si le dossier n'est pas (ou plus) à cet emplacement
    public static int Clear(string root, DateTime limit) {
        string p = Long(root);
        using (SafeFileHandle h = Open(p, READ, false)) {
            Info i;
            if (h.IsInvalid || !GetFileInformationByHandle(h, out i) || (i.Attr & LINK) != 0) return -1;
            if (!String.Equals(Final(h), p, StringComparison.OrdinalIgnoreCase)) return -1;
            return Walk(p, limit.ToFileTimeUtc());
        }
    }
}
'@
}
function Clear-Safe([string]$p, [datetime]$limit) {
    if (-not (Test-Path -LiteralPath $p)) { return }
    Initialize-Clean
    $real = [DbxClean]::Real($p)
    if (-not $real) { L "..  inaccessible, ignoré : $p"; return }
    # Un cache déplacé sur un autre disque est vidé là-bas ; une redirection vers le disque Windows est suspecte
    if ($real.TrimEnd('\') -ne $p.TrimEnd('\')) {
        if ($real.StartsWith($Sys, [StringComparison]::OrdinalIgnoreCase)) { L "--  ignoré par sécurité : $p est redirigé vers $real"; return }
        # Suivi seulement si chaque lien en chemin a été créé par un administrateur, le système ou la personne qui lance le nettoyage :
        # un autre compte ne peut pas faire vider un dossier qui ne lui appartient pas
        $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
        $trusted = 'S-1-5-32-544', 'S-1-5-18', 'S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464', $me
        if (@([DbxClean]::LinkOwners($p) | Where-Object { $trusted -notcontains $_ }).Count) { L "--  ignoré par sécurité : $p est redirigé vers $real par un lien créé par un autre compte"; return }
    }
    $n = [DbxClean]::Clear($real, $limit)
    if ($n -lt 0) { L "--  ignoré par sécurité : $p a changé d'emplacement" } else { L "OK  vidé : $p ($n fichiers supprimés)" }
}
function Remove-Protected([string]$p) {
    if (-not (Test-Path -LiteralPath $p)) { return }
    Remove-Dir $p
    if (Test-Path -LiteralPath $p) {
        foreach ($a in 'Y', 'O', 'S', 'J') { & takeown.exe /F $p /R /A /D $a 2>&1 | Out-Null; if ($LASTEXITCODE -eq 0) { break } }
        & icacls.exe $p /grant '*S-1-5-32-544:F' /T /C /Q 2>&1 | Out-Null
        Remove-Dir $p
    }
    if (Test-Path -LiteralPath $p) { L "..  supprimé en partie (fichiers verrouillés) : $p" } else { L "OK  supprimé : $p" }
}
function Remove-Any([string]$p) {
    $it = Get-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue
    if (-not $it) { L "--  introuvable : $p"; return }
    if ($it.PSIsContainer) { Remove-Dir $p } else { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $p) { L "..  supprimé en partie : $p" } else { L "OK  supprimé : $p" }
}
# Un doublon n'est supprimé que si l'original existe encore, est un autre fichier physique et a exactement le même contenu.
function Test-SameContent([string]$a, [string]$b) {
    if (-not ('DbxCmp' -as [type])) {
        Add-Type -Language CSharp -TypeDefinition @'
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class DbxCmp {
    [StructLayout(LayoutKind.Sequential)]
    struct Info { public uint Attr, C1, C2, A1, A2, W1, W2, Volume, SizeHi, SizeLo, Links, IndexHi, IndexLo; }
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out Info i);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern SafeFileHandle CreateFileW(string name, uint access, uint share, IntPtr sec, uint mode, uint flags, IntPtr tpl);
    [DllImport("msvcrt.dll", CallingConvention = CallingConvention.Cdecl)] static extern int memcmp(byte[] a, byte[] b, UIntPtr n);
    static SafeFileHandle Open(string p) {
        string l = p.StartsWith(@"\\") ? @"\\?\UNC\" + p.Substring(2) : @"\\?\" + p;
        SafeFileHandle h = CreateFileW(l, 0x80000000, 1, IntPtr.Zero, 3, 0x08000000, IntPtr.Zero);
        if (h.IsInvalid) throw new IOException("ouverture impossible : " + p);
        return h;
    }
    static int Fill(FileStream s, byte[] b) { int n = 0, r; while (n < b.Length && (r = s.Read(b, n, b.Length - n)) > 0) n += r; return n; }
    public static bool Same(string pa, string pb) {
        using (SafeFileHandle ha = Open(pa)) using (SafeFileHandle hb = Open(pb)) {
            Info ia, ib;
            if (!GetFileInformationByHandle(ha, out ia) || !GetFileInformationByHandle(hb, out ib)) return false;
            if (ia.Volume == ib.Volume && ia.IndexHi == ib.IndexHi && ia.IndexLo == ib.IndexLo) return false;
            if (ia.SizeHi != ib.SizeHi || ia.SizeLo != ib.SizeLo) return false;
            using (FileStream a = new FileStream(ha, FileAccess.Read, 1)) using (FileStream b = new FileStream(hb, FileAccess.Read, 1)) {
                byte[] x = new byte[8 << 20], y = new byte[8 << 20];
                while (true) {
                    int n = Fill(a, x), m = Fill(b, y);
                    if (n != m) return false;
                    if (n == 0) return true;
                    if (memcmp(x, y, (UIntPtr)(uint)n) != 0) return false;
                }
            }
        }
    }
}
'@
    }
    return [DbxCmp]::Same($a, $b)
}
function Remove-Duplicate($it) {
    $p = $it.paths[0]; $keep = [string]$it.extra
    if (-not (Test-Path -LiteralPath $p)) { L "--  introuvable : $p"; return }
    if (-not $keep -or -not (Test-Path -LiteralPath $keep)) { L "--  gardé, car l'original a disparu : $p"; return }
    L "..  comparaison complète avec l'original : $p"
    $same = $false
    try { $same = Test-SameContent $p $keep } catch { L "ERR comparaison impossible, fichier gardé : $p ($($_.Exception.Message))"; return }
    if ($same) { Remove-Any $p } else { L "--  gardé, car différent de l'original (ou même fichier sous un autre nom) : $p" }
}
function Test-Dest([string]$dst) {
    $root = [IO.Path]::GetPathRoot($dst)
    if (-not $root -or -not (Test-Path -LiteralPath $root)) { L "ERR destination inaccessible : $dst"; return $false }
    # Jamais dans les dossiers de Windows ou des programmes, même par un lien placé en chemin
    try { $full = [IO.Path]::GetFullPath($dst) } catch { L "ERR destination invalide : $dst"; return $false }
    $near = $full
    while ($near -and -not (Test-Path -LiteralPath $near)) { $near = Split-Path $near -Parent }
    $check = @($full)
    if ($near) { Initialize-Clean; $r = [DbxClean]::Real($near); if ($r) { $check += $r } }
    foreach ($p in $check) {
        $p = $p.TrimEnd('\') + '\'
        foreach ($b in @($env:windir, $env:ProgramFiles, $env:ProgramW6432, ${env:ProgramFiles(x86)}, $env:ProgramData)) {
            if ($b -and $p.StartsWith($b.TrimEnd('\') + '\', [StringComparison]::OrdinalIgnoreCase)) { L "ERR destination refusée (dossier de Windows ou des programmes) : $dst"; return $false }
        }
    }
    return $true
}
function Invoke-Robo([string]$src, [string]$dst, [bool]$move) {
    $ra = @($src, $dst, '/E', '/COPY:DAT', '/DCOPY:T', '/R:1', '/W:1', '/XJ', '/NFL', '/NDL', '/NP', '/NJH', '/NJS')
    if ($move) { $ra += '/MOVE' }
    & robocopy.exe @ra | Out-Null
    return $LASTEXITCODE
}
function Move-KnownFolder($it) {
    $src = $it.paths[0]; $dst = $it.dest
    if (-not (Test-Dest $dst)) { return }
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    L "..  déplacement de $src vers $dst (peut être long)"
    $rc = Invoke-Robo $src $dst $true
    if ($rc -ge 8) { L "ERR déplacement de $src (code robocopy $rc) : emplacement Windows inchangé"; return }
    $base = "$HKU\Software\Microsoft\Windows\CurrentVersion\Explorer"
    $old = (Get-ItemProperty -Path "$base\User Shell Folders" -Name $it.reg).($it.reg)
    Set-ItemProperty -Path "$base\User Shell Folders" -Name $it.reg -Value $dst -Type ExpandString
    Set-ItemProperty -Path "$base\Shell Folders" -Name $it.reg -Value $dst
    R ("# Dossier « $($it.label) » : ses fichiers sont maintenant dans $dst. Pour revenir à l'ancien emplacement, déplace-les et lance :")
    R ("# Set-ItemProperty -Path " + (Q "$base\User Shell Folders") + " -Name " + (Q $it.reg) + " -Value " + (Q ([string]$old)) + " -Type ExpandString")
    $script:restartExplorer = $true
    L "OK  $($it.label) -> $dst (emplacement Windows mis à jour)"
}
function Move-PlainDir($it) {
    $src = $it.paths[0]; $dst = $it.dest
    if (-not (Test-Path -LiteralPath $src)) { L "--  introuvable : $src"; return }
    if (-not (Test-Dest $dst)) { return }
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    L "..  déplacement de $src vers $dst"
    $rc = Invoke-Robo $src $dst $true
    if ($rc -ge 8) { L "ERR déplacement de $src (code robocopy $rc) : une partie est peut-être restée en place" } else { L "OK  dossier déplacé : $src -> $dst" }
}
function Move-WithLink($it) {
    $src = $it.paths[0]; $dst = $it.dest
    $cur = Get-Item -LiteralPath $src -Force -ErrorAction SilentlyContinue
    if (-not $cur) { L "--  introuvable : $src"; return }
    if ($cur.Attributes -band [IO.FileAttributes]::ReparsePoint) { L "--  déjà un lien : $src"; return }
    if (-not (Test-Dest $dst)) { return }
    New-Item -ItemType Directory -Force -Path $dst | Out-Null
    L "..  copie de $src vers $dst (peut être long)"
    $rc = Invoke-Robo $src $dst $false
    if ($rc -ge 8) { L "ERR copie de $src (code $rc) : rien n'a été changé"; Remove-Dir $dst; return }
    $oldName = (Split-Path $src -Leaf) + '.__debarras_ancien'
    $old = Join-Path (Split-Path $src -Parent) $oldName
    try { Rename-Item -LiteralPath $src -NewName $oldName -ErrorAction Stop }
    catch { L "ERR $src est en cours d'utilisation : ferme le programme et relance. Copie annulée."; Remove-Dir $dst; return }
    & cmd.exe /c "mklink /J `"$src`" `"$dst`"" 2>&1 | Out-Null
    if (-not (Test-Path -LiteralPath $src)) {
        L "ERR lien impossible pour $src : retour à l'état initial"
        Rename-Item -LiteralPath $old -NewName (Split-Path $src -Leaf); Remove-Dir $dst; return
    }
    Remove-Dir $old
    L "OK  $src -> $dst (lien créé, les programmes continuent de fonctionner)"
}
function Move-Files($it) {
    foreach ($src in $it.paths) {
        if (-not (Test-Path -LiteralPath $src)) { L "--  introuvable : $src"; continue }
        $dst = $it.dest
        if ($it.kind -eq 'files') { $dst = Join-Path $it.dest (Split-Path $src -Leaf) }
        if (-not (Test-Dest $dst)) { return }
        New-Item -ItemType Directory -Force -Path (Split-Path $dst -Parent) | Out-Null
        if (Test-Path -LiteralPath $dst) { L "ERR $dst existe déjà : $src n'est pas déplacé"; continue }
        try { Move-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop; L "OK  fichier déplacé : $src -> $dst" }
        catch { L "ERR fichier $src : $($_.Exception.Message)" }
    }
}

# --------------------------------------------------------------------- services
function Set-Svc($it) {
    $n = $it.name; $key = "HKLM:\SYSTEM\CurrentControlSet\Services\$n"
    if (-not (Test-Path $key)) { L "--  service $n absent"; return }
    $p = Get-ItemProperty $key
    $orig = 'demand'
    if ($p.Start -eq 2) { if ($p.DelayedAutostart -eq 1) { $orig = 'delayed-auto' } else { $orig = 'auto' } }
    elseif ($p.Start -eq 4) { $orig = 'disabled' }
    if ($it.choice -eq 'delete') {
        $reg = Join-Path $Bk "service-$n.reg"
        & reg.exe export "HKLM\SYSTEM\CurrentControlSet\Services\$n" $reg /y 2>&1 | Out-Null
        Stop-Service -Name $n -Force -ErrorAction SilentlyContinue
        $r = & sc.exe delete $n 2>&1
        if ($LASTEXITCODE -eq 0) {
            R ("reg.exe import (Join-Path `$here " + (Q "service-$n.reg") + ") | Out-Null   # service $n (redémarrage requis)")
            L "OK  service supprimé : $n ($($it.label)) ; sauvegarde : $reg"
        } else { L "ERR suppression du service $n : $r" }
        return
    }
    $target = 'disabled'; if ($it.choice -eq 'manual') { $target = 'demand' }
    if ($orig -eq $target) { L "--  service $n déjà réglé"; return }
    if ($target -eq 'disabled') { Stop-Service -Name $n -Force -ErrorAction SilentlyContinue }
    $r = & sc.exe config $n start= $target 2>&1
    if ($LASTEXITCODE -ne 0) {
        $val = 4; if ($target -eq 'demand') { $val = 3 }
        try { Set-ItemProperty -Path $key -Name Start -Value $val -ErrorAction Stop } catch { L "ERR service $n protégé : $r"; return }
    }
    R ("sc.exe config " + (Q $n) + " start= $orig | Out-Null")
    L "OK  service $n -> $target ($($it.label))"
}

# --------------------------------------------------------------------- démarrage
function Set-Startup($it) {
    $base = '\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\'
    $apMap  = @{ 'HKCU' = "$HKU$($base)Run"; 'HKLM' = "HKLM:$($base)Run"; 'HKLM32' = "HKLM:$($base)Run32"; 'UserFolder' = "$HKU$($base)StartupFolder"; 'CommonFolder' = "HKLM:$($base)StartupFolder" }
    $runMap = @{ 'HKCU' = "$HKU\Software\Microsoft\Windows\CurrentVersion\Run"; 'HKLM' = 'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'; 'HKLM32' = 'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run' }
    if ($it.choice -eq 'disable') {
        $k = $apMap[$it.hive]
        if (-not (Test-Path $k)) { New-Item -Path $k -Force | Out-Null }
        New-ItemProperty -Path $k -Name $it.name -PropertyType Binary -Value ([byte[]](3,0,0,0,0,0,0,0,0,0,0,0)) -Force | Out-Null
        R ("New-ItemProperty -Path " + (Q $k) + " -Name " + (Q $it.name) + " -PropertyType Binary -Value ([byte[]](2,0,0,0,0,0,0,0,0,0,0,0)) -Force | Out-Null")
        L "OK  démarrage automatique désactivé : $($it.name)"
        return
    }
    if ($runMap.ContainsKey($it.hive)) {
        $rk = $runMap[$it.hive]
        Remove-ItemProperty -Path $rk -Name $it.name -ErrorAction SilentlyContinue
        R ("New-ItemProperty -Path " + (Q $rk) + " -Name " + (Q $it.name) + " -Value " + (Q ([string]$it.extra)) + " -PropertyType String -Force | Out-Null")
        L "OK  entrée de démarrage supprimée : $($it.name)"
    } else {
        $src = $it.paths[0]
        $dst = Join-Path $Bk ('demarrage-' + (Split-Path $src -Leaf))
        try { Move-Item -LiteralPath $src -Destination $dst -Force -ErrorAction Stop
              R ("Move-Item -LiteralPath (Join-Path `$here " + (Q (Split-Path $dst -Leaf)) + ") -Destination " + (Q $src) + " -Force")
              L "OK  raccourci de démarrage retiré : $src" }
        catch { L "ERR raccourci $src : $($_.Exception.Message)" }
    }
}

# --------------------------------------------------------------------- tâches
function Set-Task($it) {
    $t = Get-ScheduledTask -TaskPath $it.hive -TaskName $it.name -ErrorAction SilentlyContinue
    if (-not $t) { L "--  tâche introuvable : $($it.hive)$($it.name)"; return }
    if ($it.choice -eq 'disable') {
        try { Disable-ScheduledTask -InputObject $t -ErrorAction Stop | Out-Null
              R ("Enable-ScheduledTask -TaskPath " + (Q $it.hive) + " -TaskName " + (Q $it.name) + " | Out-Null")
              L "OK  tâche désactivée : $($it.hive)$($it.name)" }
        catch { L "ERR tâche $($it.name) : $($_.Exception.Message)" }
        return
    }
    $xmlFile = Join-Path $Bk ('tache-' + ($it.name -replace '[\\/:*?"<>|]', '_') + '.xml')
    Export-ScheduledTask -TaskPath $it.hive -TaskName $it.name | Set-Content -Path $xmlFile -Encoding Unicode
    try { Unregister-ScheduledTask -TaskPath $it.hive -TaskName $it.name -Confirm:$false -ErrorAction Stop
          R ("Register-ScheduledTask -Xml (Get-Content -Raw (Join-Path `$here " + (Q (Split-Path $xmlFile -Leaf)) + ")) -TaskPath " + (Q $it.hive) + " -TaskName " + (Q $it.name) + " | Out-Null")
          L "OK  tâche supprimée : $($it.hive)$($it.name)" }
    catch { L "ERR tâche $($it.name) : $($_.Exception.Message)" }
}

# --------------------------------------------------------------------- programmes
function Uninstall-Program($it) {
    $cmd = [string]$it.extra2
    $quiet = $true
    if (-not $cmd) { $cmd = [string]$it.extra; $quiet = $false }
    if ($cmd -match '(?i)msiexec(\.exe)?\s+/[IX]\s*(\{[0-9A-F\-]+\})') {
        L "..  désinstallation de $($it.label) (Windows Installer)"
        $p = Start-Process msiexec.exe -ArgumentList "/x $($Matches[2]) /passive /norestart" -Wait -PassThru
        L "OK  $($it.label) : désinstallation terminée (code $($p.ExitCode))"
        return
    }
    L "..  désinstallation de $($it.label)$(if (-not $quiet) { ' (suis les étapes de son assistant si une fenêtre s''ouvre)' })"
    $p = Start-Process cmd.exe -ArgumentList ('/c "' + $cmd + '"') -Wait -PassThru
    L "OK  $($it.label) : désinstalleur terminé (code $($p.ExitCode))"
}
function Remove-Appx($it) {
    $n = $it.name
    Get-AppxPackage -AllUsers -Name $n | ForEach-Object {
        try { Remove-AppxPackage -Package $_.PackageFullName -AllUsers -ErrorAction Stop } catch { try { Remove-AppxPackage -Package $_.PackageFullName -ErrorAction Stop } catch { L "ERR appli $n : $($_.Exception.Message)" } }
    }
    Get-AppxProvisionedPackage -Online | Where-Object { $_.DisplayName -eq $n } | ForEach-Object { Remove-AppxProvisionedPackage -Online -PackageName $_.PackageName -ErrorAction SilentlyContinue | Out-Null }
    if (Get-AppxPackage -AllUsers -Name $n) { L "..  appli $n : retirée en partie" } else { L "OK  appli retirée : $($it.label)" }
}

# --------------------------------------------------------------------- système
function Set-RegValue([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force | Out-Null }
    $old = (Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue).$Name
    if ($null -eq $old) { R ("Remove-ItemProperty -Path " + (Q $Path) + " -Name " + (Q $Name) + " -ErrorAction SilentlyContinue") }
    else { R ("Set-ItemProperty -Path " + (Q $Path) + " -Name " + (Q $Name) + " -Value " + (Q ([string]$old))) }
    New-ItemProperty -Path $Path -Name $Name -Value $Value -PropertyType $Type -Force | Out-Null
}
function Disable-SvcQuiet([string]$n) { Set-Svc ([pscustomobject]@{ name = $n; choice = 'disable'; label = $n }) }

function Do-Sys($it) {
    switch ($it.name) {
        'hibernate' { & powercfg.exe /h off; R 'powercfg.exe /h on'; L 'OK  mise en veille prolongée désactivée' }
        'dns'       { & ipconfig.exe /flushdns | Out-Null; L 'OK  cache DNS vidé' }
        'prefetch'  { Clear-Contents "$env:windir\Prefetch" }
        'eventlogs' { & wevtutil.exe el | ForEach-Object { & wevtutil.exe cl "$_" 2>$null }; L 'OK  journaux d''événements effacés' }
        'restorepoints' {
            $sc = @(Get-CimInstance Win32_ShadowCopy | Sort-Object InstallDate)
            if ($sc.Count -gt 1) { $sc | Select-Object -First ($sc.Count - 1) | ForEach-Object { Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue } }
            L "OK  anciens points de restauration supprimés ($([math]::Max(0, $sc.Count - 1)))"
        }
        'thumbs' {
            Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep 2
            Get-ChildItem -Path (Join-Path $Prof 'AppData\Local\Microsoft\Windows\Explorer') -Filter '*cache_*.db' -Force -ErrorAction SilentlyContinue | Remove-Item -Force -ErrorAction SilentlyContinue
            Remove-Item (Join-Path $Prof 'AppData\Local\IconCache.db') -Force -ErrorAction SilentlyContinue
            $script:restartExplorer = $true
            L 'OK  cache des miniatures et icônes vidé'
        }
        'telemetry' {
            Set-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry' 0
            Set-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'DoNotShowFeedbackNotifications' 1
            Set-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\AdvertisingInfo' 'DisabledByGroupPolicy' 1
            Disable-SvcQuiet 'DiagTrack'; Disable-SvcQuiet 'dmwappushservice'
            L 'OK  télémétrie désactivée'
        }
        'noupdate' {
            $wu = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
            Set-RegValue "$wu\AU" 'NoAutoUpdate' 1
            Set-RegValue "$wu\AU" 'NoAutoRebootWithLoggedOnUsers' 1
            Set-RegValue $wu 'DisableWindowsUpdateAccess' 1
            Set-RegValue $wu 'SetDisableUXWUAccess' 1
            Set-RegValue $wu 'DoNotConnectToWindowsUpdateInternetLocations' 1
            Set-RegValue $wu 'ExcludeWUDriversInQualityUpdate' 1
            foreach ($s in 'wuauserv', 'UsoSvc', 'DoSvc') { Disable-SvcQuiet $s }
            foreach ($tp in '\Microsoft\Windows\WindowsUpdate\', '\Microsoft\Windows\UpdateOrchestrator\') {
                Get-ScheduledTask -TaskPath $tp -ErrorAction SilentlyContinue | Where-Object State -ne 'Disabled' | ForEach-Object {
                    try { Disable-ScheduledTask -InputObject $_ -ErrorAction Stop | Out-Null; R ("Enable-ScheduledTask -TaskPath " + (Q $_.TaskPath) + " -TaskName " + (Q $_.TaskName) + " | Out-Null") } catch {}
                }
            }
            L 'OK  Windows Update désactivé'
        }
        'cleanmgr' {
            $vc = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\VolumeCaches'
            # Jamais le dossier Téléchargements ; la corbeille et Windows.old ont leur propre choix dans la page
            $never = 'DownloadsFolder', 'Recycle Bin', 'Previous Installations'
            foreach ($n in $never) { Remove-ItemProperty -Path "$vc\$n" -Name 'StateFlags6553' -ErrorAction SilentlyContinue }
            Get-ChildItem $vc | Where-Object { $never -notcontains $_.PSChildName } | ForEach-Object { New-ItemProperty -Path $_.PSPath -Name 'StateFlags6553' -Value 2 -PropertyType DWord -Force -ErrorAction SilentlyContinue | Out-Null }
            L '..  Nettoyage de disque Windows en cours (plusieurs minutes possibles)'
            Start-Process cleanmgr.exe -ArgumentList '/sagerun:6553' -Wait
            L 'OK  Nettoyage de disque Windows terminé'
        }
        'dism'      { L '..  DISM : nettoyage de WinSxS (10 à 30 min)'; & Dism.exe /Online /Cleanup-Image /StartComponentCleanup /NoRestart; L "OK  DISM terminé (code $LASTEXITCODE)" }
        'dismreset' { L '..  DISM : nettoyage profond /ResetBase (10 à 40 min)'; & Dism.exe /Online /Cleanup-Image /StartComponentCleanup /ResetBase /NoRestart; L "OK  DISM /ResetBase terminé (code $LASTEXITCODE)" }
        'compactos' { L '..  CompactOS : compression des fichiers Windows (10 à 20 min)'; & compact.exe /CompactOS:always | Out-Null; R 'compact.exe /CompactOS:never'; L 'OK  CompactOS activé' }
    }
}

# =============================================================================
$items = @($sel.items)
$byChoice = $items | Group-Object choice
$label = @{ delete = 'Supprimer'; move = 'Déplacer'; disable = 'Désactiver'; manual = 'Passer en manuel'; uninstall = 'Désinstaller'; apply = 'Appliquer' }
Write-Host ''
Write-Host '  ================== DEBARRAS ==================' -ForegroundColor Cyan
foreach ($g in ($byChoice | Sort-Object Name)) {
    $sz = [math]::Round((($g.Group | Measure-Object size -Sum).Sum) / 1GB, 1)
    $col = 'Cyan'; if ($g.Name -in 'delete', 'uninstall') { $col = 'Red' } elseif ($g.Name -in 'disable', 'manual', 'apply') { $col = 'Yellow' }
    Write-Host ("  {0} : {1} élément(s){2}" -f $label[$g.Name], $g.Count, $(if ($sz -gt 0) { ", ~$sz Go" } else { '' })) -ForegroundColor $col
    foreach ($i in $g.Group) {
        $extra = ''; if ($i.choice -eq 'move') { $extra = "  ->  $($i.dest)" }
        Write-Host "      - $($i.label)$extra"
    }
}
if ($sel.restorePoint) { Write-Host '  + Point de restauration créé avant de commencer' -ForegroundColor Green }
Write-Host ''
Write-Host '  Les suppressions sont définitives. Les services, tâches, démarrage et réglages sont sauvegardés.' -ForegroundColor DarkGray
$ok = Read-Host '  Tape OUI pour lancer'
if ($ok -ne 'OUI') { Write-Host '  Annulé. Rien n''a été modifié.'; Remove-Dir $Bk; Read-Host '  Entrée pour fermer'; exit 3 }

$delCache = $items | Where-Object { $_.cat -eq 'cache' -and $_.choice -eq 'delete' }
if ($delCache) {
    $br = Get-Process chrome, msedge, brave, firefox, opera, vivaldi, discord, Code, slack, spotify, Teams -ErrorAction SilentlyContinue
    if ($br) {
        Write-Host ('  Programmes ouverts dont le cache sera vidé : ' + (($br | Select-Object -ExpandProperty ProcessName -Unique) -join ', ')) -ForegroundColor Yellow
        Read-Host '  Ferme-les (sinon une partie du cache sera ignorée), puis appuie sur Entrée'
    }
}

$drv = $Sys.Substring(0, 1)
$freeBefore = @{}; Get-PSDrive -PSProvider FileSystem | ForEach-Object { $freeBefore[$_.Name] = $_.Free }
L "===== Debarras : début ($($items.Count) éléments) ====="

if ($sel.restorePoint) {
    L '..  création d''un point de restauration'
    try {
        Enable-ComputerRestore -Drive "$Sys\" -ErrorAction SilentlyContinue
        New-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SystemRestore' -Name 'SystemRestorePointCreationFrequency' -Value 0 -PropertyType DWord -Force | Out-Null
        Checkpoint-Computer -Description "Debarras $Stamp" -RestorePointType 'MODIFY_SETTINGS' -ErrorAction Stop
        L 'OK  point de restauration créé'
    } catch { L "ERR point de restauration impossible : $($_.Exception.Message)" }
}

function Pick([string[]]$kinds, [string[]]$choices) { return @($items | Where-Object { $kinds -contains $_.kind -and $choices -contains $_.choice }) }

# 1. Programmes et applications (l'utilisateur est présent pour les assistants)
foreach ($it in (Pick 'program' 'uninstall')) { Uninstall-Program $it }
foreach ($it in (Pick 'appx' 'uninstall'))    { Remove-Appx $it }
# 2. Suppressions de fichiers
foreach ($it in (Pick 'clear', 'known' 'delete'))           {
    foreach ($p in $it.paths) {
        if ($it.kind -eq 'clear' -and (Test-Path -LiteralPath $p -PathType Container)) {
            # Dossiers Temp : garde les fichiers de moins de 24 heures (installation ou programme en cours)
            $limit = (Get-Date).AddDays(1); if ((Split-Path $p -Leaf) -eq 'Temp') { $limit = (Get-Date).AddHours(-24) }
            Clear-Safe $p $limit
        }
        else { Clear-Contents $p }
    }
}
foreach ($it in (Pick 'deldir' 'delete'))                   { foreach ($p in $it.paths) { Remove-Protected $p } }
foreach ($it in (Pick 'delfile', 'files', 'file', 'dir', 'dirlink', 'dirlinkdel' 'delete' | Where-Object { $_.cat -ne 'dups' })) { foreach ($p in $it.paths) { Remove-Any $p } }
# Doublons en dernier : si l'original vient d'être supprimé par un autre choix, la copie est gardée
foreach ($it in (Pick 'file' 'delete' | Where-Object { $_.cat -eq 'dups' })) { Remove-Duplicate $it }
foreach ($it in (Pick 'recycle' 'delete'))                  { Clear-RecycleBin -DriveLetter $it.extra -Force -ErrorAction SilentlyContinue; L "OK  corbeille du disque $($it.extra): vidée" }
# 3. Services, démarrage, tâches
foreach ($it in (Pick 'svc' 'manual', 'disable', 'delete')) { Set-Svc $it }
foreach ($it in (Pick 'startup' 'disable', 'delete'))       { Set-Startup $it }
foreach ($it in (Pick 'task' 'disable', 'delete'))          { Set-Task $it }
# 4. Réglages système rapides
$heavy = @('cleanmgr', 'dism', 'dismreset', 'compactos')
foreach ($it in (Pick 'sys' 'apply' | Where-Object { $heavy -notcontains $_.name })) { Do-Sys $it }
# 5. Déplacements
foreach ($it in (Pick 'file', 'files' 'move'))        { Move-Files $it }
foreach ($it in (Pick 'dir' 'move'))                  { Move-PlainDir $it }
foreach ($it in (Pick 'dirlink', 'dirlinkdel' 'move')) { Move-WithLink $it }
foreach ($it in (Pick 'known' 'move'))                { Move-KnownFolder $it }
# 6. Opérations longues
foreach ($n in $heavy) { foreach ($it in (Pick 'sys' 'apply' | Where-Object { $_.name -eq $n })) { Do-Sys $it } }

if ($script:restartExplorer) { Stop-Process -Name explorer -Force -ErrorAction SilentlyContinue; Start-Sleep 2; if (-not (Get-Process explorer -ErrorAction SilentlyContinue)) { Start-Process explorer.exe }; L 'OK  Explorateur redémarré' }

L '===== Terminé ====='
Get-PSDrive -PSProvider FileSystem | Where-Object { $freeBefore.ContainsKey($_.Name) } | ForEach-Object {
    $d = [math]::Round(($_.Free - $freeBefore[$_.Name]) / 1GB, 2)
    if ([math]::Abs($d) -ge 0.01) { L ("     Disque {0}: {1} Go {2}" -f $_.Name, [math]::Abs($d), $(if ($d -ge 0) { 'libérés' } else { 'utilisés (fichiers déplacés ici)' })) }
}
Write-Host ''
Write-Host "  Journal et sauvegardes : $Bk" -ForegroundColor Green
if ($script:restoreInit) { Write-Host "  Pour annuler les changements système : $Restore" -ForegroundColor Green }
Write-Host '  Un redémarrage est conseillé.'
Read-Host '  Appuie sur Entrée pour fermer'
