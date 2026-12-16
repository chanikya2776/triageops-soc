# Runs the lab techniques and records each test's time window in run_log.csv.
# Run on the lab host with PowerShell 7 (pwsh) and Invoke-AtomicRedTeam installed:
#   pwsh ./run_atomics.ps1 -Rounds 3
param(
    [int]$Rounds = 3,
    [string]$LogFile = "./run_log.csv",
    [int]$PauseSeconds = 45
)

Import-Module "$HOME/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1" -Force
$techniques = @("T1136.001", "T1053.003", "T1098.004", "T1543.002", "T1548.003",
                "T1087.001", "T1105", "T1070.003", "T1110.001")

if (-not (Test-Path $LogFile)) { "kind,technique,start_utc,end_utc" | Out-File $LogFile }

for ($round = 1; $round -le $Rounds; $round++) {
    foreach ($t in $techniques) {
        Invoke-AtomicTest $t -TestNumbers 1 -GetPrereqs | Out-Null
        $start = (Get-Date).ToUniversalTime().ToString("o")
        Invoke-AtomicTest $t -TestNumbers 1
        Start-Sleep -Seconds 5
        $end = (Get-Date).ToUniversalTime().ToString("o")
        "attack,$t,$start,$end" | Out-File $LogFile -Append
        Invoke-AtomicTest $t -TestNumbers 1 -Cleanup | Out-Null
        Start-Sleep -Seconds $PauseSeconds
    }
}
Write-Host "Done. Windows logged to $LogFile"
