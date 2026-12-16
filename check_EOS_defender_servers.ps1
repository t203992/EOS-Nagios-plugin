#!/usr/bin/env pwsh
<#
.SYNOPSIS
    Nagios EOS Plugin - Verifica servidores no Microsoft Defender for Endpoint
.DESCRIPTION
    Conecta na API do Microsoft Defender e executa query KQL para listar
    inventário de software, vulnerabilidades e data de fim de suporte.
    Gera saída JSON e códigos de saída compatíveis com Nagios.
.PARAMETER OutputDir
    Diretório onde o JSON será salvo.
.PARAMETER TenantId
    Tenant ID do Azure AD.
.PARAMETER ClientId
    Application (Client) ID do App Registration.
.PARAMETER ClientSecret
    Client Secret do App Registration.
.PARAMETER Verbose
    Exibe mensagens detalhadas de debug.
.EXAMPLE
    .\check_EOS_defender_servers.ps1 -OutputDir C:\nagios\json -Verbose
.NOTES
    Compatível com Nagios / Icinga / CheckMK.
    Requer: PowerShell 7+, módulo MSAL.PS.
#>

param(
    [Parameter(Mandatory = $true)]
    [string]$OutputDir,
    [Parameter(Mandatory = $false)]
    [string]$TenantId = $env:DEFENDER_TENANT_ID,
    [Parameter(Mandatory = $false)]
    [string]$ClientId = $env:DEFENDER_CLIENT_ID,
    [Parameter(Mandatory = $false)]
    [string]$ClientSecret = $env:DEFENDER_CLIENT_SECRET,
    [Parameter(Mandatory = $false)]
    [switch]$Verbose
)

# ========== CONSTANTES NAGIOS ==========
$STATE_OK = 0
$STATE_WARNING = 1
$STATE_CRITICAL = 2
$STATE_UNKNOWN = 3

# ========== FUNÇÕES AUXILIARES ==========
function Write-NagiosOutput {
    param([int]$ExitCode, [string]$Message)
    Write-Host $Message
    exit $ExitCode
}

function Get-DefenderToken {
    try {
        $body = @{
            client_id     = $ClientId
            client_secret = $ClientSecret
            scope         = "https://api.security.microsoft.com/.default"
            grant_type    = "client_credentials"
        }
        $response = Invoke-RestMethod -Method Post `
            -Uri "https://login.microsoftonline.com/$TenantId/oauth2/v2.0/token" `
            -Body $body `
            -ContentType "application/x-www-form-urlencoded" `
            -ErrorAction Stop
        return $response.access_token
    }
    catch {
        Write-NagiosOutput -ExitCode $STATE_CRITICAL -Message "DEFENDER CRITICAL - Falha ao autenticar: $($_.Exception.Message)"
    }
}

function Invoke-DefenderQuery {
    param([string]$Token, [string]$Query)
    try {
        $headers = @{
            Authorization  = "Bearer $Token"
            "Content-Type" = "application/json"
        }
        $payload = @{ Query = $Query } | ConvertTo-Json
        $response = Invoke-RestMethod -Method Post `
            -Uri "https://api.security.microsoft.com/api/advancedhunting/run" `
            -Headers $headers `
            -Body $payload `
            -ContentType "application/json" `
            -ErrorAction Stop
        return $response.Results
    }
    catch {
        Write-NagiosOutput -ExitCode $STATE_CRITICAL -Message "DEFENDER CRITICAL - Falha na query: $($_.Exception.Message)"
    }
}

# ========== VALIDAÇÃO DE PARÂMETROS ==========
if (-not $TenantId -or -not $ClientId -or -not $ClientSecret) {
    Write-NagiosOutput -ExitCode $STATE_UNKNOWN -Message "DEFENDER UNKNOWN - Parâmetros ausentes. Configure TenantId, ClientId e ClientSecret."
}

if (-not (Test-Path $OutputDir)) {
    try {
        New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
    }
    catch {
        Write-NagiosOutput -ExitCode $STATE_CRITICAL -Message "DEFENDER CRITICAL - Não foi possível criar diretório $OutputDir"
    }
}

# ========== QUERY KQL ==========
$kqlQuery = @'
let Servidores =
    DeviceInfo
    | summarize arg_max(Timestamp, *) by DeviceId
    | where MachineGroup == "Servidores"
    | project DeviceId, Maquina = DeviceName;
let Vulnerabilidades =
    DeviceTvmSoftwareVulnerabilities
    | project
        DeviceId,
        SoftwareVendor,
        SoftwareName,
        SoftwareVersion,
        CveId,
        RecommendedSecurityUpdate;
DeviceTvmSoftwareInventory
| join kind=inner (Servidores) on DeviceId
| join kind=leftouter (Vulnerabilidades)
    on DeviceId, SoftwareVendor, SoftwareName, SoftwareVersion
| summarize
    ListaMaquinas = make_set(Maquina),
    ListaCVEs = make_set_if(CveId, isnotempty(CveId)),
    AtualizacoesRecomendadas = make_set_if(
        RecommendedSecurityUpdate,
        isnotempty(RecommendedSecurityUpdate)
    )
    by
        SoftwareVendor,
        SoftwareName,
        SoftwareVersion,
        EndOfSupportStatus,
        EndOfSupportDate
| extend
    SemDataEOS = iff(isnull(EndOfSupportDate), 1, 0),
    DiasAposEOS = iff(
        EndOfSupportDate < now(),
        datetime_diff("day", now(), EndOfSupportDate),
        long(null)
    )
| order by
    SemDataEOS asc,
    EndOfSupportDate asc,
    SoftwareVendor asc,
    SoftwareName asc
| project
    Fabricante = SoftwareVendor,
    Software = SoftwareName,
    Maquinas = strcat_array(array_sort_asc(ListaMaquinas), ", "),
    VersaoInstalada = SoftwareVersion,
    CVEsAssociados = strcat_array(array_sort_asc(ListaCVEs), ", "),
    AtualizacoesRecomendadas,
    EndOfSupportStatus,
    EndOfSupportDate,
    DiasAposEOS
'@

if ($Verbose) { Write-Host "[DEBUG] Autenticando no Microsoft Defender..." }

$token = Get-DefenderToken

if ($Verbose) { Write-Host "[DEBUG] Executando query KQL..." }

$results = Invoke-DefenderQuery -Token $token -Query $kqlQuery

if ($Verbose) { Write-Host "[DEBUG] Resultados obtidos: $($results.Count) linhas" }

# ========== PROCESSAMENTO E MÉTRICAS ==========
$now = Get-Date
$criticalCount = 0
$warningCount = 0
$okCount = 0
$criticalItems = @()
$warningItems = @()

# Adiciona metadados e classificação por severidade
$enrichedResults = foreach ($row in $results) {
    $item = @{
        Fabricante        = $row.Fabricante
        Software          = $row.Software
        VersaoInstalada   = $row.VersaoInstalada
        Maquinas          = $row.Maquinas
        CVEsAssociados    = $row.CVEsAssociados
        AtualizacoesRecomendadas = $row.AtualizacoesRecomendadas
        EndOfSupportStatus = $row.EndOfSupportStatus
        EndOfSupportDate  = $row.EndOfSupportDate
        DiasAposEOS       = $row.DiasAposEOS
        Severidade        = "OK"
    }

    # Critério: produto sem data de fim de suporte (desconhecido) ou vencido
    if ($null -ne $row.DiasAposEOS -and $row.DiasAposEOS -gt 0) {
        $item.Severidade = "CRITICAL"
        $criticalCount++
        $criticalItems += $item
    }
    elseif ($row.EndOfSupportStatus -ne "Supported" -and $null -ne $row.EndOfSupportStatus) {
        $item.Severidade = "WARNING"
        $warningCount++
        $warningItems += $item
    }
    elseif ($null -ne $row.CVEsAssociados -and $row.CVEsAssociados -ne "") {
        $item.Severidade = "WARNING"
        $warningCount++
        $warningItems += $item
    }
    else {
        $okCount++
    }

    $item
}

# ========== MONTAGEM DO JSON ==========
$output = @{
    metadata = @{
        plugin        = "check_EOS_defender_servers"
        version       = "1.0.0"
        timestamp     = $now.ToString("yyyy-MM-dd HH:mm:ss")
        timestamp_utc = $now.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        source        = "Microsoft Defender for Endpoint - Advanced Hunting"
        query         = "DeviceTvmSoftwareInventory + DeviceTvmSoftwareVulnerabilities (Servidores)"
    }
    summary = @{
        total_linhas           = $results.Count
        ok                     = $okCount
        warning                = $warningCount
        critical               = $criticalCount
        softwares_com_cve      = ($results | Where-Object { $null -ne $_.CVEsAssociados -and $_.CVEsAssociados -ne "" }).Count
        softwares_fora_de_suporte = ($results | Where-Object { $_.EndOfSupportStatus -ne "Supported" -and $null -ne $_.EndOfSupportStatus }).Count
    }
    critical = @{
        count = $criticalCount
        items = $criticalItems
    }
    warning = @{
        count = $warningCount
        items = $warningItems
    }
    data = $enrichedResults
} | ConvertTo-Json -Depth 10

# ========== SALVA JSON ==========
$jsonFile = Join-Path $OutputDir "defender_servidores.json"
$output | Out-File -FilePath $jsonFile -Encoding utf8 -Force

if ($Verbose) { Write-Host "[DEBUG] JSON salvo em: $jsonFile" }

# ========== DEFINE STATUS NAGIOS ==========
$nagiosMessage = ""

if ($criticalCount -gt 0) {
    $topCriticals = ($criticalItems | Select-Object -First 5).ForEach({ "$($_.Software) v$($_.VersaoInstalada) (+$($_.DiasAposEOS)d EOS)" })
    $nagiosMessage = "DEFENDER CRITICAL - $criticalCount softwares com suporte expirado (ex: $($topCriticals -join '; ')) | total=$($results.Count) critical=$criticalCount warning=$warningCount ok=$okCount"
    $exitCode = $STATE_CRITICAL
}
elseif ($warningCount -gt 0) {
    $topWarnings = ($warningItems | Select-Object -First 3).ForEach({ "$($_.Software)" })
    $nagiosMessage = "DEFENDER WARNING - $warningCount softwares em alerta (ex: $($topWarnings -join '; ')) | total=$($results.Count) critical=$criticalCount warning=$warningCount ok=$okCount"
    $exitCode = $STATE_WARNING
}
else {
    $nagiosMessage = "DEFENDER OK - $okCount softwares verificados, sem alertas | total=$($results.Count) critical=$criticalCount warning=$warningCount ok=$okCount"
    $exitCode = $STATE_OK
}

Write-NagiosOutput -ExitCode $exitCode -Message $nagiosMessage
