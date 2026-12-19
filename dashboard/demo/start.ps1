param([ValidateSet('api','ui','check')] [string]$Mode='check')
$ErrorActionPreference='Stop'
Set-Location (Resolve-Path (Join-Path $PSScriptRoot '..'))
function Assert-FreeLabPort([int]$Port) {
    $listener=Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue
    if($listener){throw "Port $Port déjà occupé par le processus $($listener.OwningProcess)"}
}
if($Mode -eq 'ui'){
    Assert-FreeLabPort 15174
    $probe=Invoke-RestMethod -Uri 'http://127.0.0.1:18181/demo-health' -TimeoutSec 5
    if($probe.mode -ne 'cloudsentinel-ephemeral-v7'){throw 'Démarrer le serveur de démonstration en premier'}
    $env:Path="$PWD\.tools\node;$env:Path"
    $env:CS_API_PORT='18181'
    npm.cmd run dev -- --port 15174 --bypass-lock
}else{
    if($Mode -eq 'api'){Assert-FreeLabPort 18181}
    $labArgs=@('-d','Ubuntu-24.04','--exec','env','PYTHONPATH=../backend','CLOUDSENTINEL_PROFILE=development','CLOUDSENTINEL_DOCS=false','../backend/.venv/bin/python','-B','demo/lab.py')
    if($Mode -eq 'check'){$labArgs+='--check'}
    wsl.exe @labArgs
}
exit $LASTEXITCODE
