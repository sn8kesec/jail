<#
.SYNOPSIS
Reports what Jail needs to know about a project folder, WSL 2 and OpenSSH on Windows 11. Changes nothing.

.DESCRIPTION
Prints one JSON report: the installed WSL distributions (from the registry, so WSL isn't started), each folder on
the way to a project on a local drive and whether it is a link, and who owns and can change %USERPROFILE%\.ssh, its
config and a key you name. A network or WSL path is reported without looking at it.
containers/windows.py judges the report. The report holds folder names and account IDs; read it before sharing it.

.EXAMPLE
powershell -ExecutionPolicy Bypass -File jail.ps1 -Project C:\src\app -Distro Ubuntu-24.04 > report.json
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [string]$Project = '.',
    [string]$Distro = '',
    [string]$Key = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') {
    [Console]::Error.WriteLine('jail.ps1 runs on Windows only')
    exit 2
}

$base = (Get-Location -PSProvider FileSystem).ProviderPath

# The path to look at, or $null for one this script must not touch: looking at a network path contacts its server,
# looking at \\wsl.localhost starts WSL, and '..' would be collapsed before a link it skips was seen. Nothing here
# reads the disk; windows.py judges the spelling either way.
function Get-LocalPath([string]$Given) {
    $path = $Given
    if ($path -notmatch '^([\\/]|[A-Za-z]:)') { $path = "$base\$path" }
    if ($path -notmatch '^[A-Za-z]:[\\/]' -or ($path -split '[\\/]') -contains '..') { return $null }
    if ([IO.DriveInfo]::new($path.Substring(0, 1)).DriveType -eq [IO.DriveType]::Network) { return $null }
    try { $path = [IO.Path]::GetFullPath($path) } catch { return $null }  # a name Windows can't have
    if ($path -notmatch '^[A-Za-z]:\\') { return $null }  # a device name, such as C:\NUL
    if ($path.Length -gt 3) { $path = $path.TrimEnd('\') }
    return $path
}

function Get-Parents([string]$Path) {
    $parents = @()
    while ($Path = [IO.Path]::GetDirectoryName($Path)) { $parents = @($Path) + $parents }
    return , $parents
}

# The link's own attributes, never its target's, which may be on a network.
function Get-Step([string]$Path) {
    $found = $null
    try { $found = [IO.File]::GetAttributes($Path) }
    catch [IO.FileNotFoundException], [IO.DirectoryNotFoundException] { $found = $null }
    return [ordered]@{
        path    = $Path
        exists  = ($null -ne $found)
        folder  = ($null -ne $found) -and [bool]($found -band [IO.FileAttributes]::Directory)
        reparse = ($null -ne $found) -and [bool]($found -band [IO.FileAttributes]::ReparsePoint)
    }
}

# From the drive down, stopping at the first link or missing folder.
function Get-Chain([string]$Path) {
    $steps = @()
    foreach ($one in (Get-Parents $Path) + $Path) {
        $step = Get-Step $one
        $steps += $step
        if ($step.reparse -or -not $step.exists) { break }
    }
    return , $steps
}

function Add-Acl($Step, [string]$Kind) {
    $Step.kind = $Kind
    $Step.inspected = $true
    $Step.acl = $null
    if ($Step.exists -and -not $Step.reparse) {
        $sidType = [Security.Principal.SecurityIdentifier]
        $acl = Get-Acl -LiteralPath $Step.path
        $inheritOnly = [Security.AccessControl.PropagationFlags]::InheritOnly
        $rules = @($acl.GetAccessRules($true, $true, $sidType) | ForEach-Object {
                [ordered]@{
                    sid          = $_.IdentityReference.Value
                    rights       = [int]$_.FileSystemRights
                    allow        = ($_.AccessControlType -eq [Security.AccessControl.AccessControlType]::Allow)
                    inherit_only = [bool]($_.PropagationFlags -band $inheritOnly)
                }
            })
        $Step.acl = [ordered]@{ owner = $acl.GetOwner($sidType).Value; rules = $rules }
    }
    return $Step
}

function Get-Skipped([string]$Path, [string]$Kind) {
    return [ordered]@{ path = $Path; kind = $Kind; inspected = $false }
}

$distros = @()
$lxss = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Lxss'
if (Test-Path -LiteralPath $lxss) {
    foreach ($entry in @(Get-ChildItem -LiteralPath $lxss)) {
        $name = $entry.GetValue('DistributionName')
        if ($name) { $distros += [ordered]@{ name = [string]$name; version = [int]$entry.GetValue('Version', 0) } }
    }
}

$local = Get-LocalPath $Project
$chain = @()
if ($local) { $chain = Get-Chain $local }

$ssh = @()
$folder = Get-LocalPath (Join-Path $env:USERPROFILE '.ssh')
if ($folder) {
    $step = (Get-Chain $folder)[-1]
    if ($step.reparse -and $step.path -ne $folder) {
        $ssh += Add-Acl $step 'ancestor'  # a link above .ssh, which is as far as this looks
    } elseif ($step.exists) {
        $ssh += Add-Acl $step 'folder'
        if (-not $step.reparse) {
            $step = Get-Step (Join-Path $folder 'config')
            if ($step.exists) { $ssh += Add-Acl $step 'config' }
        }
    }
} else {
    $ssh += Get-Skipped (Join-Path $env:USERPROFILE '.ssh') 'folder'
}
if ($Key) {
    $path = Get-LocalPath $Key
    if ($path) {
        # Whoever can replace a folder on the way can replace the key.
        foreach ($step in (Get-Chain $path)) {
            $kind = if ($step.path -eq $path) { 'key' } else { 'ancestor' }
            $ssh += Add-Acl $step $kind
        }
    } else {
        $ssh += Get-Skipped $Key 'key'
    }
}

[ordered]@{
    schema     = 1
    windows    = [Environment]::OSVersion.Version.ToString()
    powershell = $PSVersionTable.PSVersion.ToString()
    user       = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    distro     = $Distro
    distros    = @($distros)
    project    = [ordered]@{ given = $Project; base = $base; inspected = [bool]$local; chain = @($chain) }
    ssh        = @($ssh)
} | ConvertTo-Json -Depth 8
