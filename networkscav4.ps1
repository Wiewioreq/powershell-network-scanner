<#
    Network Inventory Scanner 4.0 (PowerShell 5.1 - stable)
    - Aggressive parallel ping sweep (RunspacePool + .NET Ping)
    - Live GUI update + progress
    - Cancel działa
#>

param(
    [string]$Subnet = "192.168.1",
    [int]   $StartHost = 1,
    [int]   $EndHost   = 254,
    [int]   $MaxThreads = 80,
    [switch]$NoGui
)

$OUI = @{}
$OUIFile        = Join-Path $PSScriptRoot "oui.txt"
$OUIUpdateStamp = Join-Path $PSScriptRoot "oui_last_update.txt"
$Global:VendorCache = @{}

function Load-OUI {
    if (-not (Test-Path $OUIFile)) { return }
    foreach ($line in Get-Content -Path $OUIFile) {
        if ($line -match '^([0-9A-F\-]{6,17})\s+\((?:hex|base\s*16)\)\s+(.+)$') {
            $raw = $matches[1].ToUpper() -replace '-', ''
            if ($raw.Length -ge 6) { $OUI[$raw.Substring(0,6)] = $matches[2].Trim(); continue }
        }
        if ($line -match '^([0-9A-Fa-f]{2}:[0-9A-Fa-f]{2}:[0-9A-Fa-f]{2})\s+(.+)$') {
            $raw = ($matches[1] -replace ':','').ToUpper()
            if ($raw.Length -ge 6) { $OUI[$raw.Substring(0,6)] = $matches[2].Trim(); continue }
        }
        if ($line -match '^([0-9A-Fa-f]{2}-[0-9A-Fa-f]{2}-[0-9A-Fa-f]{2})\s+(.+)$') {
            $raw = ($matches[1] -replace '-','').ToUpper()
            if ($raw.Length -ge 6) { $OUI[$raw.Substring(0,6)] = $matches[2].Trim(); continue }
        }
    }
}

function Update-OUI {
    try {
        Write-Host "Updating OUI database..."
        $headers = @{
            "User-Agent" = "Mozilla/5.0"
            "Accept"     = "*/*"
        }
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

        Invoke-WebRequest -Uri "https://standards-oui.ieee.org/oui/oui.txt" -Headers $headers -OutFile $OUIFile -TimeoutSec 30 -UseBasicParsing
        (Get-Date).ToString("yyyy-MM-dd") | Out-File $OUIUpdateStamp -Force
        $OUI.Clear(); Load-OUI
    }
    catch {
        try {
            Invoke-WebRequest -Uri "https://raw.githubusercontent.com/wireshark/wireshark/master/manuf" -OutFile $OUIFile -TimeoutSec 30 -UseBasicParsing
            (Get-Date).ToString("yyyy-MM-dd") | Out-File $OUIUpdateStamp -Force
            $OUI.Clear(); Load-OUI
        } catch {}
    }
}

function Check-OUIUpdate {
    if (-not (Test-Path $OUIFile))        { Update-OUI; return }
    if (-not (Test-Path $OUIUpdateStamp)) { Update-OUI; return }
    try {
        $last = (Get-Content $OUIUpdateStamp | Out-String).Trim()
        $lastDate = [datetime]::Parse($last)
        if ((Get-Date) -gt $lastDate.AddDays(30)) { Update-OUI }
    } catch { Update-OUI }
}

Load-OUI
Check-OUIUpdate

function Convert-MacFormat { param([string]$Mac) if ($Mac) { return ($Mac -replace '-',':') } ; return $Mac }

function Get-MacAddress {
    param([string]$Ip)
    try {
        $nn = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
              Where-Object { $_.IPAddress -eq $Ip -and $_.LinkLayerAddress -and $_.LinkLayerAddress -ne "00-00-00-00-00-00" }
        if ($nn) { return Convert-MacFormat $nn.LinkLayerAddress }
    } catch {}
    try {
        $arp = arp -a | Select-String " $Ip(\s|\Z)"
        if ($arp) {
            $line = $arp.ToString()
            if ($line -match '([0-9a-fA-F]{2}[-:]){5}[0-9a-fA-F]{2}') { return Convert-MacFormat $matches[0] }
        }
    } catch {}
    return $null
}

function Get-VendorFromMac {
    param([string]$Mac)
    if (-not $Mac) { return "Unknown" }
    if ($VendorCache.ContainsKey($Mac)) { return $VendorCache[$Mac] }

    $clean = $Mac -replace ':','' -replace '-',''
    if ($clean.Length -lt 6) { $VendorCache[$Mac] = "Unknown"; return "Unknown" }

    $prefix = $clean.Substring(0,6).ToUpper()
    if ($OUI.ContainsKey($prefix)) {
        $VendorCache[$Mac] = $OUI[$prefix]
        return $OUI[$prefix]
    }

    try {
        $vendor = Invoke-RestMethod -Uri "https://api.macvendors.com/$clean" -TimeoutSec 5 -ErrorAction Stop
        if ($vendor) { $VendorCache[$Mac] = $vendor; return $vendor }
    } catch {}

    $VendorCache[$Mac] = "Unknown"
    return "Unknown"
}

function Get-Hostname {
    param([string]$Ip)
    try { $entry = [System.Net.Dns]::GetHostEntry($Ip); if ($entry.HostName) { return $entry.HostName } } catch {}
    try { $r = Resolve-DnsName -Name $Ip -ErrorAction SilentlyContinue; if ($r.NameHost) { return $r.NameHost } } catch {}
    return "Unknown"
}

function ConvertTo-IPv4Bytes {
    param([string]$Ip)
    try { [System.Net.IPAddress]::Parse($Ip).GetAddressBytes() } catch { $null }
}

function Export-ScanResultsToCsv {
    param([array]$Results, [string]$Path)
    if (-not $Results -or $Results.Count -eq 0) { return }
    $Results | Export-Csv -Path $Path -NoTypeInformation -Encoding UTF8
}

function Test-HostAliveFast {
    param([string]$Ip)
    try {
        $p = New-Object System.Net.NetworkInformation.Ping
        $reply = $p.Send($Ip, 1000)
        return ($reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success)
    } catch { return $false }
}

function Invoke-PingSweepParallel {
    param(
        [string]$Subnet,
        [int]$StartHost,
        [int]$EndHost,
        [int]$MaxThreads = 80,
        [scriptblock]$OnProgress,
        [scriptblock]$IsCancelled
    )

    $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    $pool = [runspacefactory]::CreateRunspacePool(1, $MaxThreads, $iss, $Host)
    $pool.Open()

    $jobs = New-Object System.Collections.Generic.List[object]
    $total = $EndHost - $StartHost + 1

    try {
        foreach ($i in $StartHost..$EndHost) {
            if ($IsCancelled -and (& $IsCancelled)) { break }

            $ip = "$Subnet.$i"
            $ps = [powershell]::Create()
            $ps.RunspacePool = $pool

            [void]$ps.AddScript({
                param($TargetIp)
                try {
                    $p = New-Object System.Net.NetworkInformation.Ping
                    $reply = $p.Send($TargetIp, 900)
                    $alive = ($reply -and $reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success)
                    [PSCustomObject]@{ IP = $TargetIp; Alive = [bool]$alive }
                } catch {
                    [PSCustomObject]@{ IP = $TargetIp; Alive = $false }
                }
            }).AddArgument($ip)

            $handle = $ps.BeginInvoke()
            $jobs.Add([PSCustomObject]@{
                PowerShell = $ps
                Handle     = $handle
                IP         = $ip
            })
        }

        $aliveIps = New-Object System.Collections.Generic.List[string]
        $done = 0

        while ($jobs.Count -gt 0) {
            if ($IsCancelled -and (& $IsCancelled)) { break }

            for ($idx = $jobs.Count - 1; $idx -ge 0; $idx--) {
                $j = $jobs[$idx]
                if ($j.Handle.IsCompleted) {
                    try {
                        $res = $j.PowerShell.EndInvoke($j.Handle)
                        if ($res -and $res.Alive) { $aliveIps.Add($res.IP) }
                    } catch {}
                    finally {
                        $j.PowerShell.Dispose()
                        $jobs.RemoveAt($idx)
                        $done++

                        if ($OnProgress) {
                            $pct = [int](($done * 100) / [math]::Max(1, $total))
                            if ($pct -lt 0) { $pct = 0 }
                            if ($pct -gt 100) { $pct = 100 }
                            & $OnProgress $done $total $pct
                        }
                    }
                }
            }

            Start-Sleep -Milliseconds 20
            [System.Windows.Forms.Application]::DoEvents() | Out-Null
        }

        if ($IsCancelled -and (& $IsCancelled)) {
            foreach ($j in $jobs) {
                try { $j.PowerShell.Stop() } catch {}
                try { $j.PowerShell.Dispose() } catch {}
            }
        }

        return $aliveIps
    }
    finally {
        try { $pool.Close() } catch {}
        try { $pool.Dispose() } catch {}
    }
}

function Invoke-NetworkScan {
    param([string]$Subnet,[int]$StartHost,[int]$EndHost,[switch]$ShowProgress,[int]$MaxThreads=80)

    $results = @()

    $aliveIps = Invoke-PingSweepParallel -Subnet $Subnet -StartHost $StartHost -EndHost $EndHost -MaxThreads $MaxThreads `
        -OnProgress {
            param($done,$total,$pct)
            if ($ShowProgress) {
                Write-Progress -Activity "Ping sweep $Subnet.0/24" -Status "Checked $done / $total" -PercentComplete $pct
            }
        } `
        -IsCancelled { $false }

    if ($ShowProgress) {
        Write-Progress -Activity "Ping sweep $Subnet.0/24" -Completed
    }

    $totalAlive = $aliveIps.Count
    $current = 0
    foreach ($ip in $aliveIps) {
        $current++
        if ($ShowProgress) {
            $pct = [int](($current * 100) / [math]::Max(1,$totalAlive))
            Write-Progress -Activity "Collecting details" -Status "$current / $totalAlive : $ip" -PercentComplete $pct
        }

        $mac = Get-MacAddress -Ip $ip
        $vendor = Get-VendorFromMac -Mac $mac
        $hostname = Get-Hostname -Ip $ip
        $results += [PSCustomObject]@{ IP=$ip; MAC=$mac; Vendor=$vendor; Hostname=$hostname }
    }

    if ($ShowProgress) { Write-Progress -Activity "Collecting details" -Completed }
    return $results
}

if ($NoGui) {
    $scanResults = Invoke-NetworkScan -Subnet $Subnet -StartHost $StartHost -EndHost $EndHost -ShowProgress -MaxThreads $MaxThreads
    $scanResults | Sort-Object @{ Expression = { ConvertTo-IPv4Bytes $_.IP } } | Format-Table -AutoSize
    $csvPath = Join-Path $env:USERPROFILE "network_scan.csv"
    Export-ScanResultsToCsv -Results $scanResults -Path $csvPath
    return
}

Add-Type -AssemblyName System.Windows.Forms
Add-Type -AssemblyName System.Drawing
[System.Windows.Forms.Application]::EnableVisualStyles()

$form = New-Object System.Windows.Forms.Form
$form.Text = "Network Inventory Scanner 3.0 (Aggressive Parallel)"
$form.Size = New-Object System.Drawing.Size(900,620)
$form.StartPosition = "CenterScreen"

$labelSubnet = New-Object System.Windows.Forms.Label
$labelSubnet.Text = "Subnet (e.g. 192.168.1):"
$labelSubnet.Location = New-Object System.Drawing.Point(10,10)
$form.Controls.Add($labelSubnet)

$textSubnet = New-Object System.Windows.Forms.TextBox
$textSubnet.Location = New-Object System.Drawing.Point(150,8)
$textSubnet.Size = New-Object System.Drawing.Size(150,20)
$textSubnet.Text = $Subnet
$form.Controls.Add($textSubnet)

$labelRange = New-Object System.Windows.Forms.Label
$labelRange.Text = "Range:"
$labelRange.Location = New-Object System.Drawing.Point(320,10)
$form.Controls.Add($labelRange)

$numStart = New-Object System.Windows.Forms.NumericUpDown
$numStart.Location = New-Object System.Drawing.Point(370,8)
$numStart.Minimum = 1; $numStart.Maximum = 254; $numStart.Value = $StartHost
$numStart.Width = 60
$form.Controls.Add($numStart)

$labelDash = New-Object System.Windows.Forms.Label
$labelDash.Text = "-"
$labelDash.Location = New-Object System.Drawing.Point(435,10)
$form.Controls.Add($labelDash)

$numEnd = New-Object System.Windows.Forms.NumericUpDown
$numEnd.Location = New-Object System.Drawing.Point(450,8)
$numEnd.Minimum = 1; $numEnd.Maximum = 254; $numEnd.Value = $EndHost
$numEnd.Width = 60
$form.Controls.Add($numEnd)

$labelThreads = New-Object System.Windows.Forms.Label
$labelThreads.Text = "Threads:"
$labelThreads.Location = New-Object System.Drawing.Point(520,10)
$form.Controls.Add($labelThreads)

$numThreads = New-Object System.Windows.Forms.NumericUpDown
$numThreads.Location = New-Object System.Drawing.Point(575,8)
$numThreads.Minimum = 10; $numThreads.Maximum = 200; $numThreads.Value = $MaxThreads
$numThreads.Width = 60
$form.Controls.Add($numThreads)

$buttonScan = New-Object System.Windows.Forms.Button
$buttonScan.Text = "Scan"
$buttonScan.Location = New-Object System.Drawing.Point(640,6)
$buttonScan.Size = New-Object System.Drawing.Size(70,25)
$form.Controls.Add($buttonScan)

$buttonCancel = New-Object System.Windows.Forms.Button
$buttonCancel.Text = "Cancel"
$buttonCancel.Location = New-Object System.Drawing.Point(715,6)
$buttonCancel.Size = New-Object System.Drawing.Size(75,25)
$buttonCancel.Enabled = $false
$form.Controls.Add($buttonCancel)

$buttonExport = New-Object System.Windows.Forms.Button
$buttonExport.Text = "Export CSV"
$buttonExport.Location = New-Object System.Drawing.Point(795,6)
$buttonExport.Size = New-Object System.Drawing.Size(85,25)
$buttonExport.Enabled = $false
$form.Controls.Add($buttonExport)

$labelStatus = New-Object System.Windows.Forms.Label
$labelStatus.Text = "Ready."
$labelStatus.Location = New-Object System.Drawing.Point(10,35)
$form.Controls.Add($labelStatus)

$progress = New-Object System.Windows.Forms.ProgressBar
$progress.Location = New-Object System.Drawing.Point(10,55)
$progress.Size = New-Object System.Drawing.Size(870,16)
$progress.Minimum = 0; $progress.Maximum = 100; $progress.Value = 0
$form.Controls.Add($progress)

$dataGrid = New-Object System.Windows.Forms.DataGridView
$dataGrid.Location = New-Object System.Drawing.Point(10,80)
$dataGrid.Size = New-Object System.Drawing.Size(870,480)
$dataGrid.ReadOnly = $true
$dataGrid.AllowUserToAddRows = $false
$dataGrid.AllowUserToDeleteRows = $false
$dataGrid.AutoGenerateColumns = $false
$dataGrid.SelectionMode = "FullRowSelect"
$form.Controls.Add($dataGrid)

$dataGrid.Columns.Clear()
$colIP = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colIP.HeaderText = "IP"; $colIP.Width = 160
$colMAC = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colMAC.HeaderText = "MAC"; $colMAC.Width = 180
$colVendor = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colVendor.HeaderText = "Vendor"; $colVendor.Width = 270
$colHostname = New-Object System.Windows.Forms.DataGridViewTextBoxColumn
$colHostname.HeaderText = "Hostname"; $colHostname.Width = 240

[void]$dataGrid.Columns.Add($colIP)
[void]$dataGrid.Columns.Add($colMAC)
[void]$dataGrid.Columns.Add($colVendor)
[void]$dataGrid.Columns.Add($colHostname)

$script:GuiScanResults = New-Object System.Collections.Generic.List[object]
$script:CancelRequested = $false

$buttonScan.Add_Click({
    $s = $textSubnet.Text.Trim()
    $st = [int]$numStart.Value
    $en = [int]$numEnd.Value
    $threads = [int]$numThreads.Value

    if ([string]::IsNullOrWhiteSpace($s)) {
        [System.Windows.Forms.MessageBox]::Show("Please enter subnet, e.g. 192.168.1","Input required") | Out-Null
        return
    }
    if ($st -gt $en) {
        [System.Windows.Forms.MessageBox]::Show("Start host must be <= End host.","Input required") | Out-Null
        return
    }

    $script:CancelRequested = $false
    $script:GuiScanResults.Clear()
    $dataGrid.Rows.Clear()
    $progress.Value = 0
    $labelStatus.Text = "Scanning $s.$st-$en (threads: $threads) ..."

    $buttonScan.Enabled = $false
    $buttonCancel.Enabled = $true
    $buttonExport.Enabled = $false

    $aliveIps = Invoke-PingSweepParallel -Subnet $s -StartHost $st -EndHost $en -MaxThreads $threads `
        -OnProgress {
            param($done,$total,$pct)
            $labelStatus.Text = "Ping sweep: $done / $total"
            $progress.Value = $pct
            [System.Windows.Forms.Application]::DoEvents() | Out-Null
        } `
        -IsCancelled { $script:CancelRequested }

    if (-not $script:CancelRequested) {
        $cnt = 0
        $totalAlive = $aliveIps.Count
        foreach ($ip in $aliveIps) {
            if ($script:CancelRequested) { break }

            $cnt++
            $mac = Get-MacAddress -Ip $ip
            $vendor = Get-VendorFromMac -Mac $mac
            $hostname = Get-Hostname -Ip $ip

            [void]$dataGrid.Rows.Add($ip, $mac, $vendor, $hostname)
            $script:GuiScanResults.Add([PSCustomObject]@{
                IP=$ip; MAC=$mac; Vendor=$vendor; Hostname=$hostname
            })

            $labelStatus.Text = "Details: $cnt / $totalAlive (found: $($script:GuiScanResults.Count))"
            $progress.Value = [int](($cnt * 100) / [math]::Max(1,$totalAlive))
            [System.Windows.Forms.Application]::DoEvents() | Out-Null
        }
    }

    $buttonScan.Enabled = $true
    $buttonCancel.Enabled = $false
    $buttonExport.Enabled = $script:GuiScanResults.Count -gt 0

    if ($script:CancelRequested) {
        $labelStatus.Text = "Scan cancelled. Found $($script:GuiScanResults.Count) hosts."
    } else {
        $labelStatus.Text = "Scan complete. $($script:GuiScanResults.Count) hosts found."
        $progress.Value = 100
    }

    if ($script:GuiScanResults.Count -gt 1) {
        $sorted = $script:GuiScanResults | Sort-Object @{ Expression = { ConvertTo-IPv4Bytes $_.IP } }
        $dataGrid.Rows.Clear()
        foreach ($r in $sorted) { [void]$dataGrid.Rows.Add($r.IP,$r.MAC,$r.Vendor,$r.Hostname) }

        $script:GuiScanResults = New-Object System.Collections.Generic.List[object]
        foreach ($r in $sorted) { $script:GuiScanResults.Add($r) }
    }
})

$buttonCancel.Add_Click({
    $script:CancelRequested = $true
})

$buttonExport.Add_Click({
    if (-not $script:GuiScanResults -or $script:GuiScanResults.Count -eq 0) {
        [System.Windows.Forms.MessageBox]::Show("Nothing to export.") | Out-Null
        return
    }

    $saveDialog = New-Object System.Windows.Forms.SaveFileDialog
    $saveDialog.Filter = "CSV files (*.csv)|*.csv"
    $saveDialog.Title  = "Save scan results"
    $saveDialog.FileName = "network_scan.csv"

    if ($saveDialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {
        Export-ScanResultsToCsv -Results $script:GuiScanResults -Path $saveDialog.FileName
        $labelStatus.Text = "Saved: $($saveDialog.FileName)"
    }
})

[void]$form.ShowDialog()
Write-Host ""
Write-Host "-----------------------------------------------------------" -ForegroundColor DarkGray
Write-Host " Made by Pawel - THIS IS THE WAY" -ForegroundColor Cyan
Write-Host "-----------------------------------------------------------" -ForegroundColor DarkGray