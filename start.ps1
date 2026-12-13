$ErrorActionPreference = 'Stop'

$projectRoot = $PSScriptRoot
$backendPath = Join-Path $projectRoot 'backend'
$frontendPath = Join-Path $projectRoot 'frontend'
$venvPath = Join-Path $backendPath '.venv'
$pythonPath = Join-Path $venvPath 'Scripts\python.exe'
$powershellPath = Join-Path $PSHOME 'powershell.exe'

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
  throw 'Node.js is required. Install Node.js 20.19+ or 22.12+ and run this script again.'
}
if (-not (Get-Command npm -ErrorAction SilentlyContinue)) {
  throw 'npm was not found. Reinstall Node.js with npm and run this script again.'
}
$npmCommand = (Get-Command npm.cmd -ErrorAction SilentlyContinue).Source
if (-not $npmCommand) {
  throw 'npm.cmd was not found. Reinstall Node.js with npm and run this script again.'
}
if (-not (Get-Command python -ErrorAction SilentlyContinue)) {
  throw 'Python is required. Install Python 3.11+ and run this script again.'
}

Write-Host 'Preparing ZeroKey backend…' -ForegroundColor Cyan
if (-not (Test-Path $pythonPath)) {
  & python -m venv $venvPath
  if ($LASTEXITCODE -ne 0) { throw 'Could not create the backend virtual environment.' }
}
if (-not (Test-Path (Join-Path $venvPath 'Scripts\uvicorn.exe'))) {
  & $pythonPath -m pip install -r (Join-Path $backendPath 'requirements.txt')
  if ($LASTEXITCODE -ne 0) { throw 'Could not install backend dependencies.' }
}

Write-Host 'Preparing ZeroKey frontend…' -ForegroundColor Cyan
if (-not (Test-Path (Join-Path $frontendPath 'node_modules\vite'))) {
  Push-Location $frontendPath
  try {
    & npm install
    if ($LASTEXITCODE -ne 0) { throw 'Could not install frontend dependencies.' }
  }
  finally { Pop-Location }
}

$backendCommand = "Set-Location -LiteralPath '$backendPath'; Write-Host 'ZeroKey API: http://127.0.0.1:8000  |  API docs: http://127.0.0.1:8000/docs' -ForegroundColor Green; & '$pythonPath' -m uvicorn app.main:app --reload"
$frontendCommand = "Set-Location -LiteralPath '$frontendPath'; Write-Host 'ZeroKey frontend: http://localhost:5173' -ForegroundColor Green; & '$npmCommand' run dev -- --host 127.0.0.1"
$backendEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($backendCommand))
$frontendEncoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($frontendCommand))

Start-Process -FilePath $powershellPath -WorkingDirectory $backendPath -WindowStyle Normal -ArgumentList @('-NoExit', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $backendEncoded) | Out-Null
Start-Process -FilePath $powershellPath -WorkingDirectory $frontendPath -WindowStyle Normal -ArgumentList @('-NoExit', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', $frontendEncoded) | Out-Null

Write-Host ''
Write-Host 'ZeroKey is starting in two terminal windows.' -ForegroundColor Green
Write-Host 'Close either server terminal to stop that server.'
