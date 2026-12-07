<#
.SYNOPSIS
    从多个国内外常用 DNS 服务器检查一组主机的 DNS 解析情况，并生成 HTML 报告。

.DESCRIPTION
    默认使用阿里、腾讯、百度、114、Google、Cloudflare、Quad9、OpenDNS 等公共 DNS，
    对默认主机列表（可通过 -Hosts 或 -HostFile 覆盖）逐台查询 A 记录。
    结果包含：主机 × DNS 服务器矩阵、DNS 服务器成功率、主机成功率、逐条查询明细。

.PARAMETER Hosts
    要检查的主机名/域名数组。与 -HostFile 可同时使用，重复项会自动去重。

.PARAMETER HostFile
    主机列表文件，每行一个域名；空行、以 # 或 // 开头的行会被忽略，也支持行尾 # 注释。

.PARAMETER DnsServers
    自定义 DNS 服务器 IP 数组；不传时使用内置的国内外常用 DNS 列表。

.PARAMETER RecordType
    DNS 记录类型，默认 A。也可传 AAAA、CNAME 等。

.PARAMETER OutputHtml
    输出 HTML 报告路径。默认在当前目录生成 DNS_Resolution_Report_yyyyMMdd_HHmmss.html。

.PARAMETER NoQuickTimeout
    使用 Resolve-DnsName 的默认超时（可能较慢）。默认启用 -QuickTimeout 以加快批量检查。

.PARAMETER OpenReport
    生成完成后用默认浏览器打开报告。

.EXAMPLE
    .\Check-DnsResolution.ps1

.EXAMPLE
    .\Check-DnsResolution.ps1 -Hosts www.baidu.com,github.com -OutputHtml C:\temp\dns-report.html

.EXAMPLE
    .\Check-DnsResolution.ps1 -HostFile .\hosts.txt -DnsServers 223.5.5.5,8.8.8.8,1.1.1.1 -OpenReport
#>

[CmdletBinding()]
param(
    [string[]]$Hosts,
    [string]$HostFile,
    [string[]]$DnsServers,
    [string]$RecordType = 'A',
    [string]$OutputHtml = (Join-Path (Get-Location).Path ("DNS_Resolution_Report_{0}.html" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))),
    [switch]$NoQuickTimeout,
    [switch]$OpenReport
)

$ErrorActionPreference = 'Stop'

# ----------------------------- 内置配置 -----------------------------

$DefaultHosts = @(
    'www.baidu.com',
    'www.qq.com',
    'www.taobao.com',
    'www.jd.com',
    'github.com',
    'www.google.com',
    'www.cloudflare.com',
    'www.microsoft.com'
)

$DefaultDnsList = @(
    [pscustomobject]@{ IP = '223.5.5.5';       Name = '阿里公共DNS';   Region = '国内' }
    [pscustomobject]@{ IP = '223.6.6.6';       Name = '阿里公共DNS';   Region = '国内' }
    [pscustomobject]@{ IP = '119.29.29.29';    Name = '腾讯DNSPod';    Region = '国内' }
    [pscustomobject]@{ IP = '182.254.116.116'; Name = '腾讯DNSPod';    Region = '国内' }
    [pscustomobject]@{ IP = '114.114.114.114'; Name = '114DNS';        Region = '国内' }
    [pscustomobject]@{ IP = '114.114.115.115'; Name = '114DNS';        Region = '国内' }
    [pscustomobject]@{ IP = '180.76.76.76';    Name = '百度公共DNS';   Region = '国内' }
    [pscustomobject]@{ IP = '8.8.8.8';         Name = 'Google DNS';    Region = '国外' }
    [pscustomobject]@{ IP = '8.8.4.4';         Name = 'Google DNS';    Region = '国外' }
    [pscustomobject]@{ IP = '1.1.1.1';         Name = 'Cloudflare';    Region = '国外' }
    [pscustomobject]@{ IP = '1.0.0.1';         Name = 'Cloudflare';    Region = '国外' }
    [pscustomobject]@{ IP = '9.9.9.9';         Name = 'Quad9';         Region = '国外' }
    [pscustomobject]@{ IP = '208.67.222.222';  Name = 'OpenDNS';       Region = '国外' }
    [pscustomobject]@{ IP = '208.67.220.220';  Name = 'OpenDNS';       Region = '国外' }
)

# ----------------------------- 辅助函数 -----------------------------

function Encode-Html {
    param([object]$Value)

    if ($null -eq $Value) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Add-ReportLine {
    param(
        [System.Text.StringBuilder]$Builder,
        [string]$Line
    )

    [void]$Builder.AppendLine($Line)
}

function Get-HostList {
    $list = [System.Collections.Generic.List[string]]::new()

    if ($Hosts) {
        foreach ($item in $Hosts) {
            $value = [string]$item
            if ($value) { $list.Add($value.Trim()) }
        }
    }

    if ($HostFile) {
        if (-not (Test-Path -LiteralPath $HostFile -PathType Leaf)) {
            throw "找不到主机列表文件：$HostFile"
        }

        foreach ($line in (Get-Content -LiteralPath $HostFile)) {
            $value = [string]$line
            $value = $value.Trim()
            if (-not $value) { continue }
            if ($value.StartsWith('#') -or $value.StartsWith('//')) { continue }

            $value = ($value -split '#', 2)[0].Trim()
            if ($value) { $list.Add($value) }
        }
    }

    if ($list.Count -eq 0) {
        foreach ($item in $DefaultHosts) { $list.Add($item) }
    }

    return @($list | Where-Object { $_ } | Select-Object -Unique)
}

function Get-DnsServerList {
    $list = [System.Collections.Generic.List[object]]::new()

    if ($DnsServers) {
        $seen = @{}
        foreach ($item in $DnsServers) {
            $ip = [string]$item
            if ($ip) { $ip = $ip.Trim() }
            if (-not $ip) { continue }
            if ($seen.ContainsKey($ip)) { continue }

            $seen[$ip] = $true
            $list.Add([pscustomobject]@{
                IP     = $ip
                Name   = '自定义DNS'
                Region = '自定义'
            })
        }
    }
    else {
        foreach ($dns in $DefaultDnsList) { $list.Add($dns) }
    }

    return @($list)
}

function Invoke-DnsQuery {
    param(
        [string]$HostName,
        [string]$DnsServer,
        [string]$Type,
        [bool]$UseQuickTimeout
    )

    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $status = 'FAIL'
    $addresses = ''
    $errorText = ''

    try {
        $params = @{
            Name        = $HostName
            Server      = $DnsServer
            Type        = $Type
            DnsOnly     = $true
            NoHostsFile = $true
            ErrorAction = 'Stop'
        }
        if ($UseQuickTimeout) {
            $params['QuickTimeout'] = $true
        }

        $answer = @(Resolve-DnsName @params)

        $values = @(
            $answer | ForEach-Object {
                $record = $_
                if ($record.Type -eq $Type) {
                    if ($record.PSObject.Properties['IPAddress'] -and $record.IPAddress) {
                        [string]$record.IPAddress
                    }
                    elseif ($record.PSObject.Properties['NameHost'] -and $record.NameHost) {
                        [string]$record.NameHost
                    }
                    elseif ($record.PSObject.Properties['RecordData'] -and $record.RecordData) {
                        [string]$record.RecordData
                    }
                }
            }
        ) | Where-Object { $_ } | Sort-Object -Unique

        if ($values.Count -eq 0) {
            $errorText = "未返回 $Type 记录"
        }
        else {
            $status = 'OK'
            $addresses = $values -join '; '
        }
    }
    catch {
        $status = 'FAIL'
        $errorText = $_.Exception.Message
    }
    finally {
        $watch.Stop()
    }

    [pscustomobject]@{
        Host       = $HostName
        DnsServer  = $DnsServer
        Status     = $status
        Addresses  = $addresses
        Error      = $errorText
        DurationMs = $watch.ElapsedMilliseconds
    }
}

function New-HtmlReport {
    param(
        [object[]]$Results,
        [string[]]$HostList,
        [object[]]$DnsList,
        [object[]]$HostSummary,
        [object[]]$DnsSummary,
        [string]$Type,
        [string]$GeneratedAt,
        [int]$TotalCount,
        [int]$SuccessCount,
        [int]$FailCount,
        [double]$SuccessRate
    )

    $sb = [System.Text.StringBuilder]::new()

    Add-ReportLine $sb '<!DOCTYPE html>'
    Add-ReportLine $sb '<html lang="zh-CN">'
    Add-ReportLine $sb '<head>'
    Add-ReportLine $sb '<meta charset="utf-8">'
    Add-ReportLine $sb '<meta name="viewport" content="width=device-width, initial-scale=1">'
    Add-ReportLine $sb '<title>DNS 解析检查报告</title>'
    Add-ReportLine $sb '<style>'
    Add-ReportLine $sb ':root { color-scheme: light; }'
    Add-ReportLine $sb 'body { margin: 24px; background: #f8fafc; color: #1f2937; font-family: "Segoe UI", "Microsoft YaHei", Arial, sans-serif; }'
    Add-ReportLine $sb 'h1 { margin: 0 0 6px; font-size: 25px; }'
    Add-ReportLine $sb 'h2 { margin: 28px 0 10px; font-size: 18px; }'
    Add-ReportLine $sb '.meta { color: #64748b; font-size: 13px; margin-bottom: 18px; }'
    Add-ReportLine $sb '.cards { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 8px; }'
    Add-ReportLine $sb '.card { min-width: 150px; padding: 14px 18px; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; box-shadow: 0 1px 2px rgba(15,23,42,.04); }'
    Add-ReportLine $sb '.card .label { font-size: 13px; color: #64748b; }'
    Add-ReportLine $sb '.card .num { margin-top: 4px; font-size: 26px; font-weight: 700; }'
    Add-ReportLine $sb '.ok-text { color: #15803d; }'
    Add-ReportLine $sb '.bad-text { color: #b91c1c; }'
    Add-ReportLine $sb 'table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; }'
    Add-ReportLine $sb 'th, td { padding: 8px 10px; border: 1px solid #e2e8f0; font-size: 13px; text-align: left; vertical-align: top; }'
    Add-ReportLine $sb 'th { background: #f1f5f9; white-space: nowrap; }'
    Add-ReportLine $sb 'td.center, th.center { text-align: center; }'
    Add-ReportLine $sb '.small { font-size: 12px; color: #64748b; }'
    Add-ReportLine $sb '.clip { display: block; max-width: 300px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }'
    Add-ReportLine $sb '.pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-weight: 600; white-space: nowrap; }'
    Add-ReportLine $sb '.pill.ok { color: #065f46; background: #d1fae5; }'
    Add-ReportLine $sb '.pill.bad { color: #991b1b; background: #fee2e2; }'
    Add-ReportLine $sb '.ok-cell { background: #ecfdf5; color: #065f46; font-weight: 600; }'
    Add-ReportLine $sb '.bad-cell { background: #fef2f2; color: #991b1b; font-weight: 600; }'
    Add-ReportLine $sb '.matrix th:first-child, .matrix td:first-child { position: sticky; left: 0; background: #fff; z-index: 1; }'
    Add-ReportLine $sb '.matrix th:first-child { background: #f1f5f9; z-index: 2; }'
    Add-ReportLine $sb '.details { max-height: 560px; overflow: auto; border-radius: 8px; }'
    Add-ReportLine $sb '</style>'
    Add-ReportLine $sb '</head>'
    Add-ReportLine $sb '<body>'

    Add-ReportLine $sb '<h1>DNS 解析检查报告</h1>'
    Add-ReportLine $sb ('<div class="meta">生成时间：{0}　|　记录类型：{1}　|　主机数：{2}　|　DNS 服务器数：{3}</div>' -f `
        (Encode-Html $GeneratedAt), (Encode-Html $Type), $HostList.Count, $DnsList.Count)

    Add-ReportLine $sb '<div class="cards">'
    Add-ReportLine $sb ('<div class="card"><div class="label">总查询</div><div class="num">{0}</div></div>' -f $TotalCount)
    Add-ReportLine $sb ('<div class="card"><div class="label">成功</div><div class="num ok-text">{0}</div></div>' -f $SuccessCount)
    Add-ReportLine $sb ('<div class="card"><div class="label">失败</div><div class="num bad-text">{0}</div></div>' -f $FailCount)
    Add-ReportLine $sb ('<div class="card"><div class="label">成功率</div><div class="num">{0}%</div></div>' -f $SuccessRate)
    Add-ReportLine $sb '</div>'

    # ---------- 主机 × DNS 矩阵 ----------
    Add-ReportLine $sb '<h2>主机 × DNS 服务器结果矩阵</h2>'
    Add-ReportLine $sb '<table class="matrix">'
    $dnsHeader = @(
        foreach ($dns in $DnsList) {
            '<th class="center">{0}<br><span class="small">{1} · {2}</span></th>' -f `
                (Encode-Html $dns.IP), (Encode-Html $dns.Name), (Encode-Html $dns.Region)
        }
    )
    Add-ReportLine $sb ('<thead><tr><th>主机</th><th class="center">总体</th>{0}</tr></thead>' -f ($dnsHeader -join ''))

    Add-ReportLine $sb '<tbody>'
    foreach ($hostName in $HostList) {
        $hSummary = $HostSummary | Where-Object { $_.Host -eq $hostName } | Select-Object -First 1
        if ($null -eq $hSummary) { continue }

        $hClass = if ($hSummary.Fail -eq 0) { 'ok' } else { 'bad' }
        Add-ReportLine $sb ('<tr><td>{0}</td><td class="center"><span class="pill {1}">{2}/{3} ({4}%)</span></td>' -f `
            (Encode-Html $hostName), $hClass, $hSummary.OK, $hSummary.Fail, $hSummary.Rate)

        foreach ($dns in $DnsList) {
            $result = $Results | Where-Object { $_.Host -eq $hostName -and $_.DnsServer -eq $dns.IP } | Select-Object -First 1

            if ($null -eq $result) {
                Add-ReportLine $sb '<td class="center bad-cell">FAIL<br><span class="small">未执行</span></td>'
                continue
            }

            $errorHtml = Encode-Html $result.Error
            if (-not $errorHtml) { $errorHtml = '无说明' }

            if ($result.Status -eq 'OK') {
                $ipHtml = (Encode-Html $result.Addresses) -replace '; ', '<br>'
                Add-ReportLine $sb ('<td class="center ok-cell" title="{0}">OK<br><span class="small">{1}</span></td>' -f $errorHtml, $ipHtml)
            }
            else {
                Add-ReportLine $sb ('<td class="center bad-cell" title="{0}">FAIL<br><span class="small clip">{0}</span></td>' -f $errorHtml)
            }
        }
        Add-ReportLine $sb '</tr>'
    }
    Add-ReportLine $sb '</tbody>'
    Add-ReportLine $sb '</table>'

    # ---------- DNS 服务器汇总 ----------
    Add-ReportLine $sb '<h2>DNS 服务器汇总</h2>'
    Add-ReportLine $sb '<table>'
    Add-ReportLine $sb '<thead><tr><th>DNS 名称</th><th>IP</th><th>区域</th><th class="center">成功</th><th class="center">失败</th><th class="center">成功率</th></tr></thead>'
    Add-ReportLine $sb '<tbody>'
    foreach ($item in $DnsSummary) {
        $dnsClass = if ($item.Fail -eq 0) { 'ok' } else { 'bad' }
        Add-ReportLine $sb ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td class="center">{3}</td><td class="center">{4}</td><td class="center"><span class="pill {5}">{6}%</span></td></tr>' -f `
            (Encode-Html $item.Name), (Encode-Html $item.IP), (Encode-Html $item.Region), `
            $item.OK, $item.Fail, $dnsClass, $item.Rate)
    }
    Add-ReportLine $sb '</tbody>'
    Add-ReportLine $sb '</table>'

    # ---------- 主机汇总 ----------
    Add-ReportLine $sb '<h2>主机汇总</h2>'
    Add-ReportLine $sb '<table>'
    Add-ReportLine $sb '<thead><tr><th>主机</th><th class="center">成功</th><th class="center">失败</th><th class="center">成功率</th></tr></thead>'
    Add-ReportLine $sb '<tbody>'
    foreach ($item in $HostSummary) {
        $hostClass = if ($item.Fail -eq 0) { 'ok' } else { 'bad' }
        Add-ReportLine $sb ('<tr><td>{0}</td><td class="center">{1}</td><td class="center">{2}</td><td class="center"><span class="pill {3}">{4}%</span></td></tr>' -f `
            (Encode-Html $item.Host), $item.OK, $item.Fail, $hostClass, $item.Rate)
    }
    Add-ReportLine $sb '</tbody>'
    Add-ReportLine $sb '</table>'

    # ---------- 查询明细 ----------
    Add-ReportLine $sb '<h2>查询明细</h2>'
    Add-ReportLine $sb '<div class="details">'
    Add-ReportLine $sb '<table>'
    Add-ReportLine $sb '<thead><tr><th>主机</th><th>DNS 名称</th><th>DNS IP</th><th>区域</th><th class="center">结果</th><th>解析结果</th><th class="center">耗时(ms)</th><th>说明</th></tr></thead>'
    Add-ReportLine $sb '<tbody>'
    foreach ($result in $Results) {
        $statusHtml = if ($result.Status -eq 'OK') {
            '<span class="pill ok">OK</span>'
        }
        else {
            '<span class="pill bad">FAIL</span>'
        }

        $valueHtml = if ($result.Status -eq 'OK') {
            (Encode-Html $result.Addresses) -replace '; ', '<br>'
        }
        else {
            '-'
        }

        Add-ReportLine $sb ('<tr><td>{0}</td><td>{1}</td><td>{2}</td><td>{3}</td><td class="center">{4}</td><td>{5}</td><td class="center">{6}</td><td><span class="small clip" title="{7}">{7}</span></td></tr>' -f `
            (Encode-Html $result.Host), (Encode-Html $result.DnsName), `
            (Encode-Html $result.DnsServer), (Encode-Html $result.DnsRegion), `
            $statusHtml, $valueHtml, $result.DurationMs, (Encode-Html $result.Error))
    }
    Add-ReportLine $sb '</tbody>'
    Add-ReportLine $sb '</table>'
    Add-ReportLine $sb '</div>'

    Add-ReportLine $sb '</body>'
    Add-ReportLine $sb '</html>'

    return $sb.ToString()
}

# ----------------------------- 主流程 -----------------------------

if (-not (Get-Command -Name Resolve-DnsName -ErrorAction SilentlyContinue)) {
    throw '当前环境找不到 Resolve-DnsName，请使用 Windows PowerShell 5.1 或 PowerShell 7 的 Windows 环境。'
}

$hostList = @(Get-HostList)
$dnsList = @(Get-DnsServerList)

if ($hostList.Count -eq 0) {
    throw '未提供有效的主机列表。'
}
if ($dnsList.Count -eq 0) {
    throw '未提供有效的 DNS 服务器列表。'
}

$useQuickTimeout = -not $NoQuickTimeout
$results = @()
$total = $hostList.Count * $dnsList.Count
$current = 0

foreach ($hostName in $hostList) {
    foreach ($dns in $dnsList) {
        $current++
        Write-Progress -Activity 'DNS 解析检查' `
            -Status ("{0}/{1}  {2} @ {3}" -f $current, $total, $hostName, $dns.IP) `
            -PercentComplete ([int]($current * 100 / $total))

        $result = Invoke-DnsQuery -HostName $hostName -DnsServer $dns.IP -Type $RecordType -UseQuickTimeout $useQuickTimeout
        $result | Add-Member -NotePropertyName DnsName -NotePropertyValue $dns.Name -Force
        $result | Add-Member -NotePropertyName DnsRegion -NotePropertyValue $dns.Region -Force
        $results += $result
    }
}
Write-Progress -Activity 'DNS 解析检查' -Completed

$successResults = @($results | Where-Object { $_.Status -eq 'OK' })
$successCount = $successResults.Count
$failCount = $results.Count - $successCount
$successRate = if ($results.Count -gt 0) { [math]::Round(100.0 * $successCount / $results.Count, 2) } else { 0 }

$hostSummary = @(
    foreach ($hostName in $hostList) {
        $hostResults = @($results | Where-Object { $_.Host -eq $hostName })
        $ok = @($hostResults | Where-Object { $_.Status -eq 'OK' }).Count
        $failed = $hostResults.Count - $ok
        $rate = if ($hostResults.Count -gt 0) { [math]::Round(100.0 * $ok / $hostResults.Count, 2) } else { 0 }

        [pscustomobject]@{
            Host  = $hostName
            OK    = $ok
            Fail  = $failed
            Rate  = $rate
        }
    }
)

$dnsSummary = @(
    foreach ($dns in $dnsList) {
        $dnsResults = @($results | Where-Object { $_.DnsServer -eq $dns.IP })
        $ok = @($dnsResults | Where-Object { $_.Status -eq 'OK' }).Count
        $failed = $dnsResults.Count - $ok
        $rate = if ($dnsResults.Count -gt 0) { [math]::Round(100.0 * $ok / $dnsResults.Count, 2) } else { 0 }

        [pscustomobject]@{
            Name   = $dns.Name
            IP     = $dns.IP
            Region = $dns.Region
            OK     = $ok
            Fail   = $failed
            Rate   = $rate
        }
    }
)

$generatedAt = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
$html = New-HtmlReport -Results $results -HostList $hostList -DnsList $dnsList `
    -HostSummary $hostSummary -DnsSummary $dnsSummary -Type $RecordType `
    -GeneratedAt $generatedAt -TotalCount $results.Count -SuccessCount $successCount `
    -FailCount $failCount -SuccessRate $successRate

$outputFullPath = if ([System.IO.Path]::IsPathRooted($OutputHtml)) {
    $OutputHtml
}
else {
    Join-Path (Get-Location).Path $OutputHtml
}

$reportDir = Split-Path -Parent $outputFullPath
if ($reportDir -and -not (Test-Path -LiteralPath $reportDir)) {
    New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
}

$encoding = New-Object System.Text.UTF8Encoding($false)
[System.IO.File]::WriteAllText($outputFullPath, $html, $encoding)

Write-Host ''
Write-Host ('检查完成：{0}' -f $outputFullPath)
Write-Host ('成功 {0}/{1}，失败 {2}，成功率 {3}%' -f $successCount, $results.Count, $failCount, $successRate)

if ($OpenReport) {
    Start-Process -FilePath $outputFullPath
}
