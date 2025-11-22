param(
  [string]$Distro,
  [int]$Port,
  [string]$TZ,
  [int]$FlagThreshold,
  [int]$BlockThreshold,
  [double]$Delay,
  [hashtable]$Env,
  [Parameter(ValueFromRemainingArguments = $true)]
  [string[]]$Rest
)

# Resolve script path
$scriptWinPath = Join-Path $PSScriptRoot 'ops\christopherROBIN'
if (-not (Test-Path $scriptWinPath)) {
  Write-Error "Not found: $scriptWinPath"
  exit 1
}

function Convert-ToWslPath([string]$winPath) {
  $full = [System.IO.Path]::GetFullPath($winPath)
  $full = $full -replace '\\','/'
  if ($full -match '^[A-Za-z]:') {
    $drive = $full.Substring(0,1).ToLower()
    $rest  = $full.Substring(2)
    return "/mnt/$drive$rest"
  }
  return $full
}

$wslPath = Convert-ToWslPath $scriptWinPath

# Build env var list for WSL (prefix with `env`)
$envVars = @()
if ($PSBoundParameters.ContainsKey('Port')) { $envVars += "COWRIE_HOST_PORT=$Port" }
if ($PSBoundParameters.ContainsKey('TZ')) { $envVars += "TZ=$TZ" }
if ($PSBoundParameters.ContainsKey('FlagThreshold')) { $envVars += "FLAG_THRESHOLD=$FlagThreshold" }
if ($PSBoundParameters.ContainsKey('BlockThreshold')) { $envVars += "BLOCK_THRESHOLD=$BlockThreshold" }
if ($PSBoundParameters.ContainsKey('Delay')) { $envVars += "DELAY=$Delay" }
if ($Env) {
  foreach ($k in $Env.Keys) { $envVars += "$k=$($Env[$k])" }
}

# Build command: run as root to avoid sudo prompt re-exec inside script
# Forward any remaining args directly to the bash script
$argv = @('env') + $envVars + @('sudo','-E','bash', $wslPath) + $Rest

if ($Distro) {
  & wsl.exe -d $Distro -e @argv
} else {
  & wsl.exe -e @argv
}

if ($LASTEXITCODE -ne 0) {
  exit $LASTEXITCODE
}
