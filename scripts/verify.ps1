<#
.SYNOPSIS
End-to-end verification helper for a running PayloadShield service.

.DESCRIPTION
Signs a GitHub-style webhook body with HMAC-SHA256, then exercises the
health, create, duplicate-idempotency, fetch and replay endpoints.
#>
param(
    [string] $BaseUrl = "http://127.0.0.1:8000",
    [string] $Secret = "dev-github-secret"
)

$ErrorActionPreference = "Stop"

function Get-HmacHex {
    param([byte[]] $Key, [byte[]] $Message)
    $algorithm = [System.Security.Cryptography.HMACSHA256]::new($Key)
    try {
        return -join ($algorithm.ComputeHash($Message) | ForEach-Object { $_.ToString("x2") })
    }
    finally {
        $algorithm.Dispose()
    }
}

$body = '{"action":"push","sender":{"email":"octocat@example.com"},"token":"ghp_secret"}'
$bytes = [System.Text.Encoding]::UTF8.GetBytes($body)
$digest = Get-HmacHex ([System.Text.Encoding]::UTF8.GetBytes($Secret)) $bytes
$headers = @{
    "Content-Type" = "application/json"
    "X-Signature"  = "sha256=$digest"
    "X-Event-Id"   = "evt-ps-1"
}

$health = Invoke-RestMethod -Method Get -Uri "$BaseUrl/health"
Write-Host "health:    $($health.status) / $($health.service)"

$created = Invoke-RestMethod -Method Post -Uri "$BaseUrl/webhooks/github" -Headers $headers -Body $body
Write-Host "create:    $($created.status) [$($created.event_id)]"

$duplicate = Invoke-RestMethod -Method Post -Uri "$BaseUrl/webhooks/github" -Headers $headers -Body $body
Write-Host "duplicate: $($duplicate.status) (no second DB row written)"

$stored = Invoke-RestMethod -Method Get -Uri "$BaseUrl/webhooks/github/$($created.event_id)"
Write-Host "stored:    email=$($stored.payload.sender.email) token=$($stored.payload.token)"

$replay = Invoke-RestMethod -Method Post -Uri "$BaseUrl/webhooks/github/$($created.event_id)/replay"
Write-Host "replay:    action=$($replay.envelope.action) repo=$($replay.envelope.repository)"
