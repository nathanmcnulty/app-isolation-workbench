#Requires -Version 7.6
#Requires -PSEdition Core
# Shared ordinary local-directory validation for build and package operations.
function Assert-AiwBuildLocalDirectory([string]$Path) {
    if ($Path -cnotmatch '^[A-Za-z]:\\' -or $Path.Substring(2).Contains(':') -or $Path.Contains('/')) {
        throw 'Build cache requires an ordinary absolute local DOS directory'
    }
    if ([IO.DriveInfo]::new([IO.Path]::GetPathRoot($Path)).DriveType -ne [IO.DriveType]::Fixed) {
        throw 'Build cache requires a local fixed volume'
    }
    $current = [IO.Path]::GetFullPath($Path)
    while ($current) {
        try {
            $attributes = [IO.File]::GetAttributes($current)
            if (($attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 -or
                ($attributes -band [IO.FileAttributes]::Directory) -eq 0) {
                throw 'Build cache path or ancestor is a redirect or non-directory'
            }
        } catch [IO.FileNotFoundException] { } catch [IO.DirectoryNotFoundException] { }
        $current = [IO.Path]::GetDirectoryName($current.TrimEnd('\'))
    }
}
