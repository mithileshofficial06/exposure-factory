# Runs the practice checks inside Ubuntu. Example:
#   powershell -ExecutionPolicy Bypass -File check.ps1 -Stage 1 -Mode isolated
param([int]$Stage = 1, [ValidateSet('host','isolated')][string]$Mode = 'isolated', [string]$Track = 'toy',
      [string]$Repo = "$PSScriptRoot\..\practice\toy-result")
function ConvertTo-WslPath([string]$path) {
    $full = [IO.Path]::GetFullPath($path)
    '/mnt/' + $full.Substring(0,1).ToLower() + ($full.Substring(2) -replace '\\','/')
}
$out = "$PSScriptRoot\..\practice\checks\$Track-s$Stage-$Mode-" + (Get-Date -Format 'yyyyMMdd-HHmmss-fff')
wsl.exe -d Ubuntu-24.04 -u root -- bash (ConvertTo-WslPath "$PSScriptRoot\check.sh") $Track (ConvertTo-WslPath $Repo) $Stage $Mode (ConvertTo-WslPath $out)
exit $LASTEXITCODE