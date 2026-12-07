<#
.SYNOPSIS
    整合版：批量检查 DNS 解析 + 校验 PAC（JavaScript）代理语法 + 通过 PAC 代理访问网站，
    并生成单个 HTML 报告。

.DESCRIPTION
    DNS 部分沿用 Check-DnsResolution.ps1：从多个国内外公共 DNS 查询主机记录。
    PAC 部分：
      1) 用 node --check 检查三个 PAC 文件语法；
      2) 对每个网站调用 PAC 的 FindProxyForURL 计算代理；
      3) 通过 PowerShell 代理访问网站，记录截图橙框内的 5 个字段：
         请求 URL、Request Method、Status Code、Remote Address、Referrer Policy。
    所有结果汇总到一个 HTML 文件。

.PARAMETER Hosts / HostFile / DnsServers / RecordType / NoQuickTimeout
    DNS 检查参数，含义同 Check-DnsResolution.ps1。

.PARAMETER PacFiles
    三个 PAC（JavaScript）文件路径。默认使用占位符 .\proxy1.pac / .\proxy2.pac / .\proxy3.pac。

.PARAMETER WebUrls
    要通过代理检查的网站列表。

.PARAMETER NodePath
    node.exe 路径或命令名，默认 node。

.PARAMETER HttpTimeoutSec
    网站访问超时秒数，默认 15。

.PARAMETER SkipDns / SkipProxy
    分别跳过 DNS 检查或代理检查。

.PARAMETER OutputHtml
    输出 HTML 路径。默认 DNS_Proxy_Report_yyyyMMdd_HHmmss.html。

.PARAMETER OpenReport
    生成后自动打开报告。

.EXAMPLE
    .\Check-DnsAndProxy.ps1

.EXAMPLE
    .\Check-DnsAndProxy.ps1 -PacFiles .\a.pac,.\b.pac,.\c.pac -WebUrls https://www.baidu.com,https://github.com -OpenReport

.EXAMPLE
    .\Check-DnsAndProxy.ps1 -SkipDns -PacFiles .\a.pac,.\b.pac,.\c.pac
#>

[CmdletBinding()]
param(
    [string[]]$Hosts,
    [string]$HostFile,
    [string[]]$DnsServers,
    [string]$RecordType = 'A',
    [string[]]$PacFiles = @('.\proxy1.pac', '.\proxy2.pac', '.\proxy3.pac'),
    [string[]]$WebUrls = @(
        'https://www.baidu.com',
        'https://www.qq.com',
        'https://www.taobao.com',
        'https://github.com',
        'https://www.google.com',
        'https://www.cloudflare.com'
    ),
    [string]$NodePath = 'node',
    [int]$HttpTimeoutSec = 15,
    [string]$OutputHtml = (Join-Path (Get-Location).Path ("DNS_Proxy_Report_{0}.html" -f (Get-Date -Format 'yyyyMMdd_HHmmss'))),
    [switch]$NoQuickTimeout,
    [switch]$SkipDns,
    [switch]$SkipProxy,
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

# PAC 求值包装脚本：为 Node.js 提供 PAC 常见辅助函数
$PacWrapperScript = @'
'use strict';
const fs = require('fs');
const os = require('os');
const cp = require('child_process');

const pacPath = process.argv[2];
const url = process.argv[3];

function firstIPv4() {
  const ifaces = os.networkInterfaces();
  for (const name of Object.keys(ifaces)) {
    for (const addr of ifaces[name] || []) {
      if (addr.family === 'IPv4' && !addr.internal) return addr.address;
    }
  }
  return '127.0.0.1';
}

global.myIpAddress = function () { return firstIPv4(); };
global.myIpAddressEx = function () { return firstIPv4(); };

global.dnsResolve = function (host) {
  try {
    const out = cp.execSync('nslookup ' + JSON.stringify(host), {
      encoding: 'utf8', timeout: 3000, stdio: ['ignore', 'pipe', 'ignore']
    });
    const m = out.match(/Address\s*[:：]\s*(\d{1,3}(?:\.\d{1,3}){3})/);
    return m ? m[1] : null;
  } catch (e) {
    return null;
  }
};

global.isResolvable = function (host) {
  return global.dnsResolve(host) !== null;
};

global.shExpMatch = function (str, shexp) {
  const escaped = shexp
    .replace(/[.+^${}()|[\]\\]/g, '\\$&')
    .replace(/\*/g, '.*')
    .replace(/\?/g, '.');
  return new RegExp('^' + escaped + '$', 'i').test(str);
};

global.isInNet = function (host, pattern, mask) {
  const ip = global.dnsResolve(host);
  if (!ip) return false;
  const toNum = function (s) {
    return s.split('.').reduce(function (a, o) { return (a << 8) + Number(o); }, 0) >>> 0;
  };
  const ipNum = toNum(ip);
  const patNum = toNum(pattern);
  const maskNum = toNum(mask);
  return (ipNum & maskNum) === (patNum & maskNum);
};

global.weekdayRange = function () { return true; };
global.dateRange = function () { return true; };
global.timeRange = function () { return true; };

try {
  const code = fs.readFileSync(pacPath, 'utf8');
  const host = new URL(url).hostname;
  const factory = new Function(
    'url', 'host',
    code + '\n; if (typeof FindProxyForURL !== "function") { throw new Error("PAC 中未找到 FindProxyForURL 函数"); } return FindProxyForURL(url, host);'
  );
  const result = factory(url, host);
  process.stdout.write(String(result == null ? 'DIRECT' : result));
} catch (e) {
  process.stderr.write(String(e && e.message ? e.message : e));
  process.exit(1);
}
'@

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

function Join-CommandOutput {
    param([object[]]$InputObjects)

    $lines = @(
        foreach ($item in $InputObjects) {
            if ($item -is [System.Management.Automation.ErrorRecord]) {
                if ($item.Exception -and $item.Exception.Message) {
                    [string]$item.Exception.Message
                }
                else {
                    [string]$item.TargetObject
                }
            }
            else {
                [string]$item
            }
        }
    )

    return ($lines -join [Environment]::NewLine)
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

function Test-PacSyntax {
    param(
        [string]$PacFile,
        [string]$NodeExe
    )

    $item = [pscustomobject]@{
        File  = $PacFile
        OK    = $false
        Error = ''
    }

    if (-not (Test-Path -LiteralPath $PacFile -PathType Leaf)) {
        $item.Error = '文件不存在（当前为占位符，请替换 -PacFiles）'
        return $item
    }

    # node --check 对 .pac 扩展名可能按 ESM 处理，复制到 .js 临时文件再检查
    $checkJs = Join-Path ([System.IO.Path]::GetTempPath()) ("pac_check_{0}.js" -f [guid]::NewGuid().ToString('N'))
    $encoding = New-Object System.Text.UTF8Encoding -ArgumentList $false

    try {
        $source = Get-Content -LiteralPath $PacFile -Raw -Encoding UTF8
        [System.IO.File]::WriteAllText($checkJs, [string]$source, $encoding)

        $previousEap = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $output = & $NodeExe --check $checkJs 2>&1
            $exitCode = $LASTEXITCODE
        }
        finally {
            $ErrorActionPreference = $previousEap
        }

        if ($exitCode -eq 0) {
            $item.OK = $true
        }
        else {
            $item.Error = Join-CommandOutput -InputObjects $output
        }
    }
    catch {
        $item.Error = $_.Exception.Message
    }
    finally {
        if (Test-Path -LiteralPath $checkJs) {
            Remove-Item -LiteralPath $checkJs -Force -ErrorAction SilentlyContinue
        }
    }

    return $item
}

function Get-PacProxyForUrl {
    param(
        [string]$PacFile,
        [string]$Url,
        [string]$NodeExe,
        [string]$WrapperPath
    )

    $previousEap = $ErrorActionPreference
    $ErrorActionPreference = 'Continue'
    try {
        $output = & $NodeExe $WrapperPath $PacFile $Url 2>&1
        $exitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $previousEap
    }

    $text = (Join-CommandOutput -InputObjects $output).Trim()

    if ($exitCode -ne 0) {
        throw $text
    }

    return $text
}

function Get-ProxyAddressFromPac {
    param([string]$PacResult)

    if (-not $PacResult) { return $null }

    $match = [regex]::Match($PacResult, '(?i)\b(?:PROXY|SOCKS)\s+([^\s;]+)')
    if ($match.Success) {
        return $match.Groups[1].Value
    }

    return $null
}

function Normalize-ProxyAddress {
    param([string]$ProxyAddress)

    if (-not $ProxyAddress) { return '' }
    if ($ProxyAddress.StartsWith('http://', [System.StringComparison]::OrdinalIgnoreCase) -or
        $ProxyAddress.StartsWith('https://', [System.StringComparison]::OrdinalIgnoreCase)) {
        return $ProxyAddress
    }

    return "http://$ProxyAddress"
}

function Get-RemoteAddress {
    param(
        [uri]$Uri,
        [string]$ProxyAddress
    )

    $family = [System.Net.Sockets.AddressFamily]::InterNetwork

    if ($ProxyAddress) {
        $clean = $ProxyAddress -replace '^https?://', ''
        $parts = $clean -split ':'
        $hostPart = $parts[0]
        $port = if ($parts.Count -gt 1) { $parts[1] } else { '80' }

        try {
            $ip = ([System.Net.Dns]::GetHostAddresses($hostPart) |
                Where-Object { $_.AddressFamily -eq $family } |
                Select-Object -First 1).IPAddressToString
        }
        catch {
            $ip = $hostPart
        }

        if (-not $ip) { $ip = $hostPart }
        return "$ip`:$port"
    }

    try {
        $ip = ([System.Net.Dns]::GetHostAddresses($Uri.Host) |
            Where-Object { $_.AddressFamily -eq $family } |
            Select-Object -First 1).IPAddressToString
    }
    catch {
        $ip = $Uri.Host
    }

    if (-not $ip) { $ip = $Uri.Host }
    return "$ip`:$($Uri.Port)"
}

function Invoke-WebsiteCheck {
    param(
        [string]$Url,
        [string]$ProxyAddress,
        [int]$TimeoutSec
    )

    $uri = [uri]$Url
    $proxyUsed = if ($ProxyAddress) { Normalize-ProxyAddress -ProxyAddress $ProxyAddress } else { 'DIRECT' }
    $remoteAddress = Get-RemoteAddress -Uri $uri -ProxyAddress $ProxyAddress

    $result = [pscustomobject]@{
        Url             = $Url
        RequestUrl      = $Url
        Method          = 'GET'
        StatusCode      = 'ERR'
        RemoteAddress   = $remoteAddress
        ReferrerPolicy  = ''
        ProxyUsed       = $proxyUsed
        Success         = $false
        Error           = ''
    }

    try {
        $params = @{
            Uri               = $Url
            Method            = 'Get'
            TimeoutSec        = $TimeoutSec
            MaximumRedirection = 5
        }

        if ($PSVersionTable.PSVersion.Major -lt 6) {
            $params['UseBasicParsing'] = $true
        }

        if ($ProxyAddress) {
            $params['Proxy'] = $proxyUsed
        }

        $response = Invoke-WebRequest @params

        $description = $response.StatusDescription
        if ($description) {
            $result.StatusCode = "$($response.StatusCode) $description"
        }
        else {
            $result.StatusCode = [string]$response.StatusCode
        }

        $result.RequestUrl = $response.BaseResponse.ResponseUri.AbsoluteUri

        $headers = $response.Headers
        if ($headers['Referrer-Policy']) {
            $result.ReferrerPolicy = [string]$headers['Referrer-Policy']
        }
        elseif ($headers['Referrer Policy']) {
            $result.ReferrerPolicy = [string]$headers['Referrer Policy']
        }

        $result.Success = $true
    }
    catch {
        $result.Error = $_.Exception.Message
    }

    return $result
}

function New-CombinedHtmlReport {
    param(
        [object[]]$DnsResults,
        [string[]]$HostList,
        [object[]]$DnsList,
        [object[]]$HostSummary,
        [object[]]$DnsSummary,
        [int]$DnsTotal,
        [int]$DnsOk,
        [int]$DnsFail,
        [double]$DnsRate,
        [object[]]$PacSyntax,
        [int]$PacTotal,
        [int]$PacOk,
        [int]$PacFail,
        [object[]]$WebResults,
        [object[]]$WebByPac,
        [object[]]$WebByUrl,
        [int]$WebTotal,
        [int]$WebOk,
        [int]$WebFail,
        [double]$WebRate,
        [string]$Type,
        [string]$GeneratedAt
    )

    $sb = [System.Text.StringBuilder]::new()

    Add-ReportLine $sb '<!DOCTYPE html>'
    Add-ReportLine $sb '<html lang="zh-CN">'
    Add-ReportLine $sb '<head>'
    Add-ReportLine $sb '<meta charset="utf-8">'
    Add-ReportLine $sb '<meta name="viewport" content="width=device-width, initial-scale=1">'
    Add-ReportLine $sb '<title>DNS 与 PAC 代理检查报告</title>'
    Add-ReportLine $sb '<style>'
    Add-ReportLine $sb ':root { color-scheme: light; }'
    Add-ReportLine $sb 'body { margin: 24px; background: #f8fafc; color: #1f2937; font-family: "Segoe UI", "Microsoft YaHei", Arial, sans-serif; }'
    Add-ReportLine $sb 'h1 { margin: 0 0 6px; font-size: 25px; }'
    Add-ReportLine $sb 'h2 { margin: 28px 0 10px; font-size: 18px; }'
    Add-ReportLine $sb 'h3 { margin: 18px 0 8px; font-size: 15px; color: #334155; }'
    Add-ReportLine $sb '.meta { color: #64748b; font-size: 13px; margin-bottom: 18px; }'
    Add-ReportLine $sb '.cards { display: flex; gap: 12px; flex-wrap: wrap; margin-bottom: 8px; }'
    Add-ReportLine $sb '.card { min-width: 140px; padding: 14px 18px; background: #fff; border: 1px solid #e2e8f0; border-radius: 10px; box-shadow: 0 1px 2px rgba(15,23,42,.04); }'
    Add-ReportLine $sb '.card .label { font-size: 13px; color: #64748b; }'
    Add-ReportLine $sb '.card .num { margin-top: 4px; font-size: 26px; font-weight: 700; }'
    Add-ReportLine $sb '.ok-text { color: #15803d; }'
    Add-ReportLine $sb '.bad-text { color: #b91c1c; }'
    Add-ReportLine $sb 'table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e2e8f0; border-radius: 8px; overflow: hidden; margin-bottom: 10px; }'
    Add-ReportLine $sb 'th, td { padding: 8px 10px; border: 1px solid #e2e8f0; font-size: 13px; text-align: left; vertical-align: top; }'
    Add-ReportLine $sb 'th { background: #f1f5f9; white-space: nowrap; }'
    Add-ReportLine $sb 'td.center, th.center { text-align: center; }'
    Add-ReportLine $sb '.small { font-size: 12px; color: #64748b; }'
    Add-ReportLine $sb '.clip { display: block; max-width: 320px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap; }'
    Add-ReportLine $sb '.pill { display: inline-block; padding: 3px 10px; border-radius: 999px; font-weight: 600; white-space: nowrap; }'
    Add-ReportLine $sb '.pill.ok { color: #065f46; background: #d1fae5; }'
    Add-ReportLine $sb '.pill.bad { color: #991b1b; background: #fee2e2; }'
    Add-ReportLine $sb '.ok-cell { background: #ecfdf5; color: #065f46; font-weight: 600; }'
    Add-ReportLine $sb '.bad-cell { background: #fef2f2; color: #991b1b; font-weight: 600; }'
    Add-ReportLine $sb '.matrix th:first-child, .matrix td:first-child { position: sticky; left: 0; background: #fff; z-index: 1; }'
    Add-ReportLine $sb '.matrix th:first-child { background: #f1f5f9; z-index: 2; }'
    Add-ReportLine $sb '.scroll { max-height: 560px; overflow: auto; border-radius: 8px; }'
    Add-ReportLine $sb '.note { color: #64748b; font-size: 12px; margin: 4px 0 12px; }'
    Add-ReportLine $sb '</style>'
    Add-ReportLine $sb '</head>'
    Add-ReportLine $sb '<body>'

    Add-ReportLine $sb '<h1>DNS 与 PAC 代理检查报告</h1>'
    Add-ReportLine $sb ('<div class="meta">生成时间：{0}　|　DNS 记录类型：{1}　|　主机数：{2}　|　DNS 服务器数：{3}　|　PAC 文件数：{4}　|　网站数：{5}</div>' -f `
        (Encode-Html $GeneratedAt), (Encode-Html $Type), $HostList.Count, $DnsList.Count, $PacTotal, $WebUrls.Count)

    Add-ReportLine $sb '<div class="cards">'
    Add-ReportLine $sb ('<div class="card"><div class="label">DNS 总查询</div><div class="num">{0}</div></div>' -f $DnsTotal)
    Add-ReportLine $sb ('<div class="card"><div class="label">DNS 成功率</div><div class="num ok-text">{0}%</div></div>' -f $DnsRate)
    Add-ReportLine $sb ('<div class="card"><div class="label">PAC 语法通过</div><div class="num ok-text">{0}/{1}</div></div>' -f $PacOk, $PacTotal)
    Add-ReportLine $sb ('<div class="card"><div class="label">网站访问成功</div><div class="num ok-text">{0}/{1}</div></div>' -f $WebOk, $WebTotal)
    Add-ReportLine $sb '</div>'

    # ---------- DNS 部分 ----------
    Add-ReportLine $sb '<h2>一、DNS 解析检查</h2>'

    if ($DnsResults.Count -eq 0) {
        Add-ReportLine $sb '<p class="note">DNS 检查已跳过或没有可执行结果。</p>'
    }
    else {
        Add-ReportLine $sb '<h3>主机 × DNS 服务器结果矩阵</h3>'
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
                $result = $DnsResults | Where-Object { $_.Host -eq $hostName -and $_.DnsServer -eq $dns.IP } | Select-Object -First 1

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

        Add-ReportLine $sb '<h3>DNS 服务器汇总</h3>'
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

        Add-ReportLine $sb '<h3>主机汇总</h3>'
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

        Add-ReportLine $sb '<h3>DNS 查询明细</h3>'
        Add-ReportLine $sb '<div class="scroll">'
        Add-ReportLine $sb '<table>'
        Add-ReportLine $sb '<thead><tr><th>主机</th><th>DNS 名称</th><th>DNS IP</th><th>区域</th><th class="center">结果</th><th>解析结果</th><th class="center">耗时(ms)</th><th>说明</th></tr></thead>'
        Add-ReportLine $sb '<tbody>'
        foreach ($result in $DnsResults) {
            $statusHtml = if ($result.Status -eq 'OK') { '<span class="pill ok">OK</span>' } else { '<span class="pill bad">FAIL</span>' }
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
    }

    # ---------- PAC 语法检查 ----------
    Add-ReportLine $sb '<h2>二、PAC（JavaScript）语法检查</h2>'
    if ($PacSyntax.Count -eq 0) {
        Add-ReportLine $sb '<p class="note">代理检查已跳过。</p>'
    }
    else {
        Add-ReportLine $sb '<table>'
        Add-ReportLine $sb '<thead><tr><th>PAC 文件</th><th class="center">语法</th><th>错误/说明</th></tr></thead>'
        Add-ReportLine $sb '<tbody>'
        foreach ($item in $PacSyntax) {
            $pill = if ($item.OK) { '<span class="pill ok">通过</span>' } else { '<span class="pill bad">失败</span>' }
            Add-ReportLine $sb ('<tr><td>{0}</td><td class="center">{1}</td><td><span class="small clip" title="{2}">{2}</span></td></tr>' -f `
                (Encode-Html $item.File), $pill, (Encode-Html $item.Error))
        }
        Add-ReportLine $sb '</tbody>'
        Add-ReportLine $sb '</table>'
    }

    # ---------- 网站访问检查 ----------
    Add-ReportLine $sb '<h2>三、通过 PAC 代理访问网站</h2>'
    Add-ReportLine $sb '<p class="note">记录截图中橙框内 5 个字段：请求 URL、Request Method、Status Code、Remote Address、Referrer Policy。Remote Address 在使用代理时记录代理地址，未使用代理时记录目标站点的 DNS 解析 IP。</p>'

    if ($WebResults.Count -eq 0) {
        Add-ReportLine $sb '<p class="note">没有可展示的网站访问结果。</p>'
    }
    else {
        Add-ReportLine $sb '<h3>网站访问汇总（按 PAC）</h3>'
        Add-ReportLine $sb '<table>'
        Add-ReportLine $sb '<thead><tr><th>PAC 文件</th><th class="center">检查数</th><th class="center">成功</th><th class="center">失败</th><th class="center">成功率</th></tr></thead>'
        Add-ReportLine $sb '<tbody>'
        foreach ($item in $WebByPac) {
            $rateClass = if ($item.Fail -eq 0) { 'ok' } else { 'bad' }
            Add-ReportLine $sb ('<tr><td>{0}</td><td class="center">{1}</td><td class="center">{2}</td><td class="center">{3}</td><td class="center"><span class="pill {4}">{5}%</span></td></tr>' -f `
                (Encode-Html $item.PacFile), $item.Total, $item.OK, $item.Fail, $rateClass, $item.Rate)
        }
        Add-ReportLine $sb '</tbody>'
        Add-ReportLine $sb '</table>'

        Add-ReportLine $sb '<h3>网站访问汇总（按网站）</h3>'
        Add-ReportLine $sb '<table>'
        Add-ReportLine $sb '<thead><tr><th>网站</th><th class="center">检查数</th><th class="center">成功</th><th class="center">失败</th><th class="center">成功率</th></tr></thead>'
        Add-ReportLine $sb '<tbody>'
        foreach ($item in $WebByUrl) {
            $rateClass = if ($item.Fail -eq 0) { 'ok' } else { 'bad' }
            Add-ReportLine $sb ('<tr><td>{0}</td><td class="center">{1}</td><td class="center">{2}</td><td class="center">{3}</td><td class="center"><span class="pill {4}">{5}%</span></td></tr>' -f `
                (Encode-Html $item.Url), $item.Total, $item.OK, $item.Fail, $rateClass, $item.Rate)
        }
        Add-ReportLine $sb '</tbody>'
        Add-ReportLine $sb '</table>'

        Add-ReportLine $sb '<h3>网站访问明细</h3>'
        Add-ReportLine $sb '<div class="scroll">'
        Add-ReportLine $sb '<table>'
        Add-ReportLine $sb '<thead><tr><th>PAC 文件</th><th>PAC 代理结果</th><th>实际代理</th><th>请求 URL</th><th>Request Method</th><th>Status Code</th><th>Remote Address</th><th>Referrer Policy</th><th>说明</th></tr></thead>'
        Add-ReportLine $sb '<tbody>'
        foreach ($item in $WebResults) {
            $statusClass = if ($item.Success) { 'ok-cell' } else { 'bad-cell' }
            $referrerHtml = Encode-Html $item.ReferrerPolicy
            if (-not $referrerHtml) { $referrerHtml = '-' }

            Add-ReportLine $sb ('<tr><td>{0}</td><td><span class="small clip" title="{1}">{1}</span></td><td>{2}</td><td><span class="small clip" title="{3}">{3}</span></td><td class="center">{4}</td><td class="center {5}">{6}</td><td>{7}</td><td>{8}</td><td><span class="small clip" title="{9}">{9}</span></td></tr>' -f `
                (Encode-Html $item.PacFile), (Encode-Html $item.PacResult), `
                (Encode-Html $item.ProxyUsed), (Encode-Html $item.RequestUrl), `
                (Encode-Html $item.Method), $statusClass, (Encode-Html $item.StatusCode), `
                (Encode-Html $item.RemoteAddress), $referrerHtml, (Encode-Html $item.Error))
        }
        Add-ReportLine $sb '</tbody>'
        Add-ReportLine $sb '</table>'
        Add-ReportLine $sb '</div>'
    }

    Add-ReportLine $sb '</body>'
    Add-ReportLine $sb '</html>'

    return $sb.ToString()
}

# ----------------------------- 主流程 -----------------------------

if (-not $SkipDns) {
    if (-not (Get-Command -Name Resolve-DnsName -ErrorAction SilentlyContinue)) {
        throw '当前环境找不到 Resolve-DnsName，请使用 Windows PowerShell 5.1 或 PowerShell 7 的 Windows 环境。'
    }
}

if (-not $SkipProxy) {
    $nodeCommand = Get-Command -Name $NodePath -ErrorAction SilentlyContinue
    if (-not $nodeCommand) {
        throw "找不到 Node.js（$NodePath）。PAC 是 JavaScript，需要 node --check 做语法检查。"
    }
    $nodeExe = $nodeCommand.Source
}

$hostList = @()
$dnsList = @()
$results = @()
$hostSummary = @()
$dnsSummary = @()
$dnsTotal = 0
$dnsOk = 0
$dnsFail = 0
$dnsRate = 0

if (-not $SkipDns) {
    $hostList = @(Get-HostList)
    $dnsList = @(Get-DnsServerList)

    if ($hostList.Count -eq 0) { throw '未提供有效的主机列表。' }
    if ($dnsList.Count -eq 0) { throw '未提供有效的 DNS 服务器列表。' }

    $useQuickTimeout = -not $NoQuickTimeout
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

    $dnsOk = @($results | Where-Object { $_.Status -eq 'OK' }).Count
    $dnsFail = $results.Count - $dnsOk
    $dnsTotal = $results.Count
    $dnsRate = if ($dnsTotal -gt 0) { [math]::Round(100.0 * $dnsOk / $dnsTotal, 2) } else { 0 }

    $hostSummary = @(
        foreach ($hostName in $hostList) {
            $hostResults = @($results | Where-Object { $_.Host -eq $hostName })
            $ok = @($hostResults | Where-Object { $_.Status -eq 'OK' }).Count
            $failed = $hostResults.Count - $ok
            $rate = if ($hostResults.Count -gt 0) { [math]::Round(100.0 * $ok / $hostResults.Count, 2) } else { 0 }

            [pscustomobject]@{ Host = $hostName; OK = $ok; Fail = $failed; Rate = $rate }
        }
    )

    $dnsSummary = @(
        foreach ($dns in $dnsList) {
            $dnsResults = @($results | Where-Object { $_.DnsServer -eq $dns.IP })
            $ok = @($dnsResults | Where-Object { $_.Status -eq 'OK' }).Count
            $failed = $dnsResults.Count - $ok
            $rate = if ($dnsResults.Count -gt 0) { [math]::Round(100.0 * $ok / $dnsResults.Count, 2) } else { 0 }

            [pscustomobject]@{ Name = $dns.Name; IP = $dns.IP; Region = $dns.Region; OK = $ok; Fail = $failed; Rate = $rate }
        }
    )
}

$pacSyntax = @()
$webResults = @()
$webByPac = @()
$webByUrl = @()
$webTotal = 0
$webOk = 0
$webFail = 0
$webRate = 0

if (-not $SkipProxy) {
    foreach ($pacFile in $PacFiles) {
        Write-Progress -Activity 'PAC 语法检查' -Status $pacFile -PercentComplete 50
        $pacSyntax += Test-PacSyntax -PacFile $pacFile -NodeExe $nodeExe
    }
    Write-Progress -Activity 'PAC 语法检查' -Completed

    $wrapperPath = Join-Path ([System.IO.Path]::GetTempPath()) ("pac_eval_{0}.js" -f [guid]::NewGuid().ToString('N'))
    [System.IO.File]::WriteAllText($wrapperPath, $PacWrapperScript, (New-Object System.Text.UTF8Encoding -ArgumentList $false))

    try {
        $webTotalExpected = $WebUrls.Count * $PacFiles.Count
        $webCurrent = 0

        foreach ($url in $WebUrls) {
            foreach ($pacFile in $PacFiles) {
                $webCurrent++
                Write-Progress -Activity '代理网站访问检查' `
                    -Status ("{0}/{1}  {2} via {3}" -f $webCurrent, $webTotalExpected, $url, $pacFile) `
                    -PercentComplete ([int]($webCurrent * 100 / $webTotalExpected))

                $pacState = $pacSyntax | Where-Object { $_.File -eq $pacFile } | Select-Object -First 1
                $pacResultText = ''
                $proxyAddress = $null
                $pacError = ''

                if ($null -eq $pacState -or -not $pacState.OK) {
                    $pacError = 'PAC 语法检查未通过，跳过求值'
                }
                else {
                    try {
                        $pacResultText = Get-PacProxyForUrl -PacFile $pacFile -Url $url -NodeExe $nodeExe -WrapperPath $wrapperPath
                        $proxyAddress = Get-ProxyAddressFromPac -PacResult $pacResultText
                    }
                    catch {
                        $pacError = $_.Exception.Message
                    }
                }

                if ($pacError) {
                    # PAC 无效时不实际访问，避免误判为“直连成功”
                    $uri = [uri]$url
                    $web = [pscustomobject]@{
                        Url            = $url
                        RequestUrl     = $url
                        Method         = 'GET'
                        StatusCode     = 'SKIP'
                        RemoteAddress  = Get-RemoteAddress -Uri $uri -ProxyAddress $null
                        ReferrerPolicy = ''
                        ProxyUsed      = '-'
                        Success        = $false
                        Error          = "PAC: $pacError"
                    }
                }
                else {
                    $web = Invoke-WebsiteCheck -Url $url -ProxyAddress $proxyAddress -TimeoutSec $HttpTimeoutSec
                }

                $web | Add-Member -NotePropertyName PacFile -NotePropertyValue $pacFile -Force
                $web | Add-Member -NotePropertyName PacResult -NotePropertyValue $pacResultText -Force
                $web | Add-Member -NotePropertyName PacError -NotePropertyValue $pacError -Force

                $webResults += $web
            }
        }
        Write-Progress -Activity '代理网站访问检查' -Completed
    }
    finally {
        if (Test-Path -LiteralPath $wrapperPath) {
            Remove-Item -LiteralPath $wrapperPath -Force -ErrorAction SilentlyContinue
        }
    }

    $pacTotal = $pacSyntax.Count
    $pacOk = @($pacSyntax | Where-Object { $_.OK }).Count
    $pacFail = $pacTotal - $pacOk

    $webTotal = $webResults.Count
    $webOk = @($webResults | Where-Object { $_.Success }).Count
    $webFail = $webTotal - $webOk
    $webRate = if ($webTotal -gt 0) { [math]::Round(100.0 * $webOk / $webTotal, 2) } else { 0 }

    $webByPac = @(
        foreach ($pacFile in $PacFiles) {
            $items = @($webResults | Where-Object { $_.PacFile -eq $pacFile })
            $ok = @($items | Where-Object { $_.Success }).Count
            $failed = $items.Count - $ok
            $rate = if ($items.Count -gt 0) { [math]::Round(100.0 * $ok / $items.Count, 2) } else { 0 }

            [pscustomobject]@{ PacFile = $pacFile; Total = $items.Count; OK = $ok; Fail = $failed; Rate = $rate }
        }
    )

    $webByUrl = @(
        foreach ($url in $WebUrls) {
            $items = @($webResults | Where-Object { $_.Url -eq $url })
            $ok = @($items | Where-Object { $_.Success }).Count
            $failed = $items.Count - $ok
            $rate = if ($items.Count -gt 0) { [math]::Round(100.0 * $ok / $items.Count, 2) } else { 0 }

            [pscustomobject]@{ Url = $url; Total = $items.Count; OK = $ok; Fail = $failed; Rate = $rate }
        }
    )
}
else {
    $pacTotal = 0
    $pacOk = 0
    $pacFail = 0
}

$generatedAt = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

$html = New-CombinedHtmlReport `
    -DnsResults $results -HostList $hostList -DnsList $dnsList `
    -HostSummary $hostSummary -DnsSummary $dnsSummary `
    -DnsTotal $dnsTotal -DnsOk $dnsOk -DnsFail $dnsFail -DnsRate $dnsRate `
    -PacSyntax $pacSyntax -PacTotal $pacTotal -PacOk $pacOk -PacFail $pacFail `
    -WebResults $webResults -WebByPac $webByPac -WebByUrl $webByUrl `
    -WebTotal $webTotal -WebOk $webOk -WebFail $webFail -WebRate $webRate `
    -Type $RecordType -GeneratedAt $generatedAt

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

$encoding = New-Object System.Text.UTF8Encoding -ArgumentList $false
[System.IO.File]::WriteAllText($outputFullPath, $html, $encoding)

Write-Host ''
Write-Host ('报告已生成：{0}' -f $outputFullPath)
Write-Host ('DNS：{0}/{1} 成功（{2}%）' -f $dnsOk, $dnsTotal, $dnsRate)
Write-Host ('PAC：{0}/{1} 语法通过' -f $pacOk, $pacTotal)
Write-Host ('网站：{0}/{1} 访问成功（{2}%）' -f $webOk, $webTotal, $webRate)

if ($OpenReport) {
    Start-Process -FilePath $outputFullPath
}
