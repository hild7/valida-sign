# Derruba o valida-sign que estiver escutando na porta. Uso: .\baixar.ps1 [-Porta 18642]
param([int]$Porta = 18642)

$conexoes = Get-NetTCPConnection -LocalPort $Porta -State Listen -ErrorAction SilentlyContinue
if (-not $conexoes) {
    Write-Host "Nada escutando na porta $Porta."
    exit 0
}
$conexoes.OwningProcess | Sort-Object -Unique | ForEach-Object {
    $linha = (Get-CimInstance Win32_Process -Filter "ProcessId = $_").CommandLine
    if ($linha -notmatch 'uvicorn.*app\.main:app') {
        Write-Host "Processo $_ na porta $Porta não é o valida-sign; não foi encerrado." -ForegroundColor Yellow
        return
    }
    Stop-Process -Id $_ -Force
    Write-Host "Processo $_ encerrado (porta $Porta)." -ForegroundColor Green
}
