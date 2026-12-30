#Requires -Version 7.6
#Requires -PSEdition Core
# Shared machine SDK acquisition policy; each consumer separately authenticates its selected tool.
# Only the machine SDK registration (or its standard installed path) can select
# the tool for production. The root parameter below is for isolated tests.
function Get-AiwMachineSdkRoot {
    # A missing registration is normal, but a failed lookup must not silently
    # choose a different SDK location. Read only the machine's 64-bit view.
    $machine = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine,[Microsoft.Win32.RegistryView]::Registry64)
    try {
        $key = $machine.OpenSubKey('SOFTWARE\Microsoft\Windows Kits\Installed Roots',$false)
        if ($null -ne $key) {
            try {
                if ($key.GetValueNames() -contains 'KitsRoot10') {
                    if ($key.GetValueKind('KitsRoot10') -ne [Microsoft.Win32.RegistryValueKind]::String) {
                        throw 'The registered Windows Kits root must be a local directory string.'
                    }
                    $root = $key.GetValue('KitsRoot10',$null,[Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
                    if ($root -isnot [string] -or [string]::IsNullOrWhiteSpace($root)) {
                        throw 'The registered Windows Kits root is empty or invalid.'
                    }
                    return $root
                }
            } finally { $key.Dispose() }
        }
    } finally { $machine.Dispose() }
    Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10'
}
function Get-AiwMachineSdkTool(
    [Parameter(Mandatory)][ValidateSet('MakeAppx','SignTool')][string]$Name,
    [string]$SdkRoot = (Get-AiwMachineSdkRoot)
) {
    Assert-AiwBuildLocalDirectory $SdkRoot
    $SdkRoot = [IO.Path]::GetFullPath($SdkRoot)
    # Ordered, qualified GA installations only; never inspect PATH or arbitrary kit versions.
    $choices = @(
        @{version='10.0.28000.3231'; directory='10.0.28000.0'},
        @{version='10.0.26100.7705'; directory='10.0.26100.0'}
    )
    foreach ($choice in $choices) {
        $path = Join-Path $SdkRoot ("bin\"+$choice.directory+"\x64\"+$Name.ToLowerInvariant()+".exe")
        # Check ancestors before deciding that a missing executable merits fallback.
        Assert-AiwBuildLocalDirectory ([IO.Path]::GetDirectoryName($path))
        try { $attributes = [IO.File]::GetAttributes($path) }
        catch [IO.FileNotFoundException] { continue }
        catch [IO.DirectoryNotFoundException] { continue }
        if ($attributes -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) {
            throw "SDK $Name at '$path' cannot be a redirect or directory."
        }
        # A present but unreadable or locked preferred file is not absence.
        [IO.File]::OpenRead($path).Dispose()
        return [pscustomobject]@{path=$path;version=$choice.version}
    }
    throw "Pinned $Name is missing from '$SdkRoot'. Install the x64 Windows SDK 10.0.28000.3231 packaging tools; see https://learn.microsoft.com/windows/apps/windows-sdk/downloads."
}
