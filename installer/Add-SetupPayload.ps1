<#
  T249 (ADR-0015) - make DNetEngine-Setup-<version>.exe: the setup window (-Stub, built without a payload, the
  same program that is installed as dnet-uninstall.exe) with the NSIS installer (-Payload) inside it, as the
  resource DNETPAYLOAD it reads itself from.

  A release does this in the signing job, which holds the key and therefore compiles nothing. Do it before
  signing the result: adding a resource to a signed file breaks its signature, so a signed stub is refused.

  Nothing here runs either program.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Stub,
    [Parameter(Mandatory)][string]$Payload,
    [Parameter(Mandatory)][string]$Out
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;

public static class DNetResource
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr BeginUpdateResource(string file, bool deleteExisting);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern bool UpdateResource(IntPtr update, IntPtr type, string name, ushort language, byte[] data, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern bool EndUpdateResource(IntPtr update, bool discard);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr LoadLibraryEx(string file, IntPtr reserved, uint flags);
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    static extern IntPtr FindResource(IntPtr module, string name, IntPtr type);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern IntPtr LoadResource(IntPtr module, IntPtr found);
    [DllImport("kernel32.dll")]
    static extern IntPtr LockResource(IntPtr loaded);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint SizeofResource(IntPtr module, IntPtr found);
    [DllImport("kernel32.dll")]
    static extern bool FreeLibrary(IntPtr module);

    static readonly IntPtr RcData = (IntPtr)10;
    const uint AsDataFile = 0x00000002;

    public static void Add(string file, string name, byte[] data)
    {
        IntPtr update = BeginUpdateResource(file, false);
        if (update == IntPtr.Zero) throw new Win32Exception();
        if (!UpdateResource(update, RcData, name, 0, data, (uint)data.Length))
        {
            int error = Marshal.GetLastWin32Error();
            EndUpdateResource(update, true);
            throw new Win32Exception(error);
        }
        if (!EndUpdateResource(update, false)) throw new Win32Exception();
    }

    // Read as data: nothing in the file is run. Null when there is no such resource.
    public static byte[] Read(string file, string name)
    {
        IntPtr module = LoadLibraryEx(file, IntPtr.Zero, AsDataFile);
        if (module == IntPtr.Zero) throw new Win32Exception();
        try
        {
            IntPtr found = FindResource(module, name, RcData);
            if (found == IntPtr.Zero) return null;
            byte[] data = new byte[SizeofResource(module, found)];
            Marshal.Copy(LockResource(LoadResource(module, found)), data, 0, data.Length);
            return data;
        }
        finally { FreeLibrary(module); }
    }
}
'@

$name = 'DNETPAYLOAD'
$stubPath = (Resolve-Path -LiteralPath $Stub).ProviderPath
$payloadPath = (Resolve-Path -LiteralPath $Payload).ProviderPath
$outPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Out)

$bytes = [System.IO.File]::ReadAllBytes($payloadPath)
if ($bytes.Length -lt 2 -or $bytes[0] -ne 0x4D -or $bytes[1] -ne 0x5A) {
    throw "The payload is not a program: $payloadPath"
}
if ((Get-AuthenticodeSignature -LiteralPath $stubPath).Status -ne 'NotSigned') {
    throw "The stub is already signed; adding the payload would break its signature: $stubPath"
}
if ($null -ne [DNetResource]::Read($stubPath, $name)) {
    throw "The stub already carries a payload: $stubPath"
}

Copy-Item -LiteralPath $stubPath -Destination $outPath -Force
[DNetResource]::Add($outPath, $name, $bytes)

$back = [DNetResource]::Read($outPath, $name)
$sha = [System.Security.Cryptography.SHA256]::Create()
try {
    if ($null -eq $back -or $back.Length -ne $bytes.Length -or
        [Convert]::ToBase64String($sha.ComputeHash($back)) -ne [Convert]::ToBase64String($sha.ComputeHash($bytes))) {
        throw "The payload written into $outPath is not the one given."
    }
} finally {
    $sha.Dispose()
}
Write-Host "setup program: $outPath ($($bytes.Length) bytes of installer inside)"
