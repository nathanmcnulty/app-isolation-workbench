#Requires -Version 7.6
#Requires -PSEdition Core
# Shared ordinary local-directory validation. Walk from the drive root; never
# probe a descendant of an absent or redirected ancestor. Build caches may
# have missing suffixes; existing package folders resolve ordinary aliases.
function Assert-AiwLocalPathComponent([string]$Part) {
    if (-not $Part -or $Part.Length -gt 255 -or $Part -match '[\p{Cc}<>:"/\\|?*]|[. ]$|^(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|COM[1-9\u00b9\u00b2\u00b3]|LPT[1-9\u00b9\u00b2\u00b3])( *\.|$)') {
        throw 'Invalid or ambiguous local path component'
    }
}
function Get-AiwLocalDirectoryPath([string]$Path,[switch]$Existing) {
    if ($Path -cnotmatch '^[A-Za-z]:\\') { throw 'Requires an ordinary absolute local DOS directory' }
    $root = $Path.Substring(0,3)
    $suffix = $Path.Substring(3)
    if ($suffix.EndsWith('\')) { $suffix = $suffix.Substring(0,$suffix.Length-1) }
    $parts = if ($suffix) { $suffix.Split('\') } else { @() }
    foreach ($part in $parts) { Assert-AiwLocalPathComponent $part }
    if ([IO.DriveInfo]::new($root).DriveType -ne [IO.DriveType]::Fixed) { throw 'Requires a local fixed volume' }
    $current = $root
    foreach ($part in @('') + @($parts)) {
        if ($part) { $current = [IO.Path]::Combine($current,$part) }
        try { $attributes = [IO.File]::GetAttributes($current) }
        catch [IO.FileNotFoundException],[IO.DirectoryNotFoundException] {
            if ($Existing) { throw 'Choose an existing local directory' }
            return $Path
        }
        if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
            ($attributes -band [IO.FileAttributes]::Directory) -eq 0) {
            throw 'Local directory path or ancestor is a redirect or non-directory'
        }
        if ($part) {
            # DirectoryInfo.Name expands an existing NTFS short name. Only
            # after checking the component, use that name for the next probe.
            $current = [IO.Path]::Combine([IO.Path]::GetDirectoryName($current),[IO.DirectoryInfo]::new($current).Name)
        }
    }
    return $current
}

function Assert-AiwBuildLocalDirectory([string]$Path) {
    $null = Get-AiwLocalDirectoryPath $Path
}
