#Requires -Version 7.6
#Requires -PSEdition Core
# Fixed first-party test fixture, unsigned assembly only. No signing or execution.
param([Parameter(Mandatory)][string]$Output)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
. (Join-Path $PSScriptRoot 'powershell-runtime.ps1')
$null=Assert-AiwPowerShellRuntime
. (Join-Path $PSScriptRoot 'portable-msix-manifest.ps1')
if($env:ACTIONS_ID_TOKEN_REQUEST_URL -or $env:ACTIONS_ID_TOKEN_REQUEST_TOKEN){throw 'Fixture build must have no signing authority.'}
$Output=(Get-Item -LiteralPath $Output -ErrorAction Stop).FullName
if(@(Get-ChildItem -LiteralPath $Output -Force).Count -ne 0){throw 'Fixture output must be empty.'}
$source=Join-Path $PSScriptRoot '..\fixtures\msix-lifecycle\x86-operator-control.c'
# Reproduce the prior canonical LF input including its final blank line.
# Git checkout EOL and the repository's no-blank-line convention must not
# silently change the exact source bytes fed to the compiler.
$sourceText=[IO.File]::ReadAllText($source).Replace("`r`n","`n").TrimEnd("`n")+"`n`n"
$sourceBytes=[Text.UTF8Encoding]::new($false).GetBytes($sourceText)
$sourceHash=[Convert]::ToHexString([Security.Cryptography.SHA256]::HashData($sourceBytes)).ToLowerInvariant()
if($sourceHash -cne 'b6d27c566a5a3d063b777bd1f4abd0de9147233f263894901c9b3ffbf661d668'){throw 'Fixed x86 fixture source differs.'}
$vswhere=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Microsoft Visual Studio\Installer\vswhere.exe'
$vsPaths=@(& $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath)
if($LASTEXITCODE -ne 0 -or $vsPaths.Count -ne 1 -or [string]::IsNullOrEmpty($vsPaths[0])){throw 'Existing installed MSVC x86 toolchain required.'}
$vs=$vsPaths[0]
$version=(Get-Content -LiteralPath (Join-Path $vs 'VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt') -Raw).Trim()
if($version -cnotmatch '^\d+\.\d+\.\d+$'){throw 'Unexpected MSVC version directory.'}
$msvc=Join-Path $vs ('VC\Tools\MSVC\'+$version)
$cl=Join-Path $msvc 'bin\Hostx64\x86\cl.exe';$link=Join-Path $msvc 'bin\Hostx64\x86\link.exe';$dump=Join-Path $msvc 'bin\Hostx64\x86\dumpbin.exe'
foreach($tool in @($cl,$link,$dump)){if(!(Test-Path -LiteralPath $tool -PathType Leaf)){throw 'Existing host-x64 x86 compiler/linker tools required.'}}
$kit=Join-Path ([Environment]::GetFolderPath('ProgramFilesX86')) 'Windows Kits\10'
$headers=Join-Path $kit 'Include\10.0.26100.0';$lib=Join-Path $kit 'Lib\10.0.26100.0\um\x86'
if(!(Test-Path -LiteralPath (Join-Path $headers 'um\windows.h')) -or !(Test-Path -LiteralPath (Join-Path $lib 'kernel32.lib')) -or !(Test-Path -LiteralPath (Join-Path $lib 'user32.lib'))){throw 'Existing Windows SDK 10.0.26100.0 x86 headers/import libraries required; no toolchain install.'}
$parent=[IO.Path]::GetFullPath((Split-Path -Parent $Output))
$root=Join-Path $parent ('aiw-one-shot-x86-msix-'+[guid]::NewGuid().ToString('N'))
if(Test-Path -LiteralPath $root){throw 'Fixture scratch must be fresh.'}
$null=New-Item -ItemType Directory -Path $root
try {
 $src=Join-Path $root 'source';$null=New-Item -ItemType Directory -Path $src
 $source=Join-Path $root 'control.c';[IO.File]::WriteAllBytes($source,$sourceBytes)
 $obj=Join-Path $root 'control.obj';$exe=Join-Path $src 'control.exe'
 & $cl /nologo /c /TC /O1 /Oi /GS- /Zl /W4 /WX /DUNICODE /D_UNICODE ("/I"+(Join-Path $msvc 'include')) ("/I"+(Join-Path $headers 'um')) ("/I"+(Join-Path $headers 'shared')) ("/I"+(Join-Path $headers 'ucrt')) ("/Fo"+$obj) $source
 if($LASTEXITCODE -ne 0){throw 'Fixed x86 fixture C compilation failed.'}
 & $link /nologo /MACHINE:X86 /SUBSYSTEM:WINDOWS /ENTRY:fixture_entry /NODEFAULTLIB /BREPRO /DEBUG:NONE /DYNAMICBASE /NXCOMPAT ("/OUT:"+$exe) $obj (Join-Path $lib 'kernel32.lib') (Join-Path $lib 'user32.lib')
 if($LASTEXITCODE -ne 0){throw 'Fixed x86 fixture link failed.'}
 $held=[IO.File]::OpenRead($exe)
 try {Assert-AiwMsixExecutableArchitecture $held $held.Length 'x86'; if($held.Length -gt 32KB){throw 'Unexpected fixed x86 fixture size.'}}finally{$held.Dispose()}
 $dependencies=& $dump /DEPENDENTS $exe
 if($LASTEXITCODE -ne 0){throw 'Fixture imports unavailable.'}
 $imports=@($dependencies|ForEach-Object {if($_ -match '^\s+([A-Za-z0-9_.-]+\.dll)\s*$'){$Matches[1].ToUpperInvariant()}}|Sort-Object -Unique)
 if(($imports -join ',') -cne 'KERNEL32.DLL,USER32.DLL'){throw 'Fixed x86 fixture must import only KERNEL32 and USER32.'}
 $controlHash=(Get-FileHash -LiteralPath $exe).Hash.ToLowerInvariant()
 $env:AIW_X86_FIXTURE_ROOT=$root;$env:AIW_X86_FIXTURE_OUTPUT=$Output
 try {
  cargo +stable test --locked -p aiw-admin-workflow --lib guided_assessment::one_shot_x86_signed_fixture::build_fixed_x86_signed_candidate -- --ignored --exact
  if($LASTEXITCODE -ne 0){throw 'Fixed native unsigned x86 assembly failed.'}
 }finally{Remove-Item Env:\AIW_X86_FIXTURE_ROOT,Env:\AIW_X86_FIXTURE_OUTPUT -ErrorAction SilentlyContinue}
 $reviewPath=Join-Path $Output 'review.json';$buildPath=Join-Path $Output 'build.json';$unsignedPath=Join-Path $Output 'approved.msix'
 $review=Get-Content -LiteralPath $reviewPath -Raw|ConvertFrom-Json;$built=Get-Content -LiteralPath $buildPath -Raw|ConvertFrom-Json
 if($review.plan.architecture -cne 'x86' -or $review.plan.fullTrust -isnot [bool] -or $review.plan.fullTrust -or $review.plan.payload.Count -ne 1 -or $review.plan.payload[0].sha256 -cne $controlHash -or $built.payloadFiles -ne 1 -or $built.signed -or $built.sha256 -ine (Get-FileHash -LiteralPath $unsignedPath).Hash){throw 'Exact unsigned x86 fixture handoff differs.'}
 if($env:GITHUB_OUTPUT){
  if($env:GITHUB_SHA -cnotmatch '^[a-f0-9]{40}$'){throw 'Expected exact workflow source revision.'}
  $record=[ordered]@{sourceRevision=$env:GITHUB_SHA;controlSourceSha256=$sourceHash;controlExeSha256=$controlHash;controlExeSizeBytes=(Get-Item -LiteralPath $exe).Length;priorFixtureByteMatch=$controlHash -ceq '42a0e8f0dc2e04dbe4504b2f6ec2bb58d6c55973de7664555e6ee968c1d731a8';compilerSha256=(Get-FileHash -LiteralPath $cl).Hash.ToLowerInvariant();linkerSha256=(Get-FileHash -LiteralPath $link).Hash.ToLowerInvariant();msvcVersion=$version;sdkVersion='10.0.26100.0';unsignedSha256=$built.sha256;reviewSha256=(Get-FileHash -LiteralPath $reviewPath).Hash.ToLowerInvariant();buildSha256=(Get-FileHash -LiteralPath $buildPath).Hash.ToLowerInvariant()}
  $transfer=Join-Path $Output 'transfer.json';$record|ConvertTo-Json -Compress|Set-Content -LiteralPath $transfer -Encoding utf8NoBOM
  "transfer_sha256=$((Get-FileHash -LiteralPath $transfer).Hash.ToLowerInvariant())"|Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
  "package_sha256=$($built.sha256)"|Out-File -FilePath $env:GITHUB_OUTPUT -Append -Encoding utf8
 }
}finally{
 if([IO.Directory]::Exists($root)){
  if([IO.Path]::GetFullPath((Split-Path -Parent $root)) -cne $parent -or [IO.Path]::GetFileName($root) -cnotmatch '^aiw-one-shot-x86-msix-[a-f0-9]{32}$'){throw 'Unexpected owned fixture scratch.'}
  Remove-Item -LiteralPath $root -Recurse -Force
 }
}
