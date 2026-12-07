#requires -Version 5.1
[CmdletBinding()]
param(
    [string]$ReportPath
)

$externalDnsServers = @('1.1.1.1', '8.8.8.8')
$externalDnsDomains = @('cnn.com', 'bbc.com', 'ip111.cn')
$localDnsDomains    = @('www.baidu.com', 'cnn.com')
$pacUrls            = @(
    'https://pac.newfuture.cc/all/localhost/1080.pac',
    'https://pac.newfuture.cc/all/192.168.1.1/1080.pac',
    'https://pac.newfuture.cc/all/192.168.1.2/8008.pac'
)
$proxyTargetUrls    = @(
    'https://ip111.cn/',
    'https://sina.com.cn/',
    'https://www.baidu.com/',
    'https://cnn.com/'
)

$scriptDir = if ($PSScriptRoot) {
    $PSScriptRoot
} elseif ($MyInvocation.MyCommand.Path) {
    Split-Path -Parent $MyInvocation.MyCommand.Path
} else {
    (Get-Location).Path
}

$defaultReportPath = Join-Path -Path $scriptDir -ChildPath 'integrated_check_report.html'
if ([string]::IsNullOrWhiteSpace($ReportPath)) { $ReportPath = $defaultReportPath }

$reportPath = $ReportPath
$reportDir = Split-Path -Parent $reportPath
if ([string]::IsNullOrWhiteSpace($reportDir)) {
    $reportDir = (Get-Location).Path
    $reportPath = Join-Path -Path $reportDir -ChildPath (Split-Path -Leaf $reportPath)
}

if (-not (Test-Path -LiteralPath $reportDir -PathType Container)) {
    New-Item -ItemType Directory -Path $reportDir -Force | Out-Null
}

try {
    $probe = Join-Path -Path $reportDir -ChildPath ('.write_probe_' + [guid]::NewGuid().ToString('N'))
    [IO.File]::WriteAllText($probe, 'ok')
    Remove-Item -LiteralPath $probe -Force
} catch {
    $fallbackDir = [Environment]::GetFolderPath('Desktop')
    if (-not $fallbackDir) { $fallbackDir = (Get-Location).Path }
    Write-Host "报告目录不可写，改用桌面目录：$fallbackDir"
    $reportDir = $fallbackDir
    $reportPath = Join-Path -Path $fallbackDir -ChildPath 'integrated_check_report.html'
}

$logPath = Join-Path -Path $reportDir -ChildPath 'integrated_check_run.log'
try {
    [IO.File]::WriteAllText($logPath, ('检查开始：{0}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')), [Text.Encoding]::UTF8)
} catch {
}

function Write-Step {
    param([Parameter(Mandatory = $true)][string]$Message)

    $line = '[{0}] {1}' -f (Get-Date -Format 'HH:mm:ss'), $Message
    Write-Host $line
    try {
        Add-Content -LiteralPath $logPath -Value $line -Encoding UTF8
    } catch {
    }
}

Write-Step "脚本目录：$scriptDir"
Write-Step "报告路径：$reportPath"
Write-Step "日志路径：$logPath"

try {
    [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
} catch {
    Write-Step "设置 TLS 1.2 失败：$($_.Exception.Message)"
}

$jscriptAvailable = $true
$jscriptError = ''
try {
    Add-Type -AssemblyName Microsoft.JScript -ErrorAction Stop
    Write-Step 'Microsoft.JScript 已加载，PAC 语法检查可用。'
} catch {
    $jscriptAvailable = $false
    $jscriptError = $_.Exception.Message
    Write-Step "Microsoft.JScript 不可用，PAC 语法检查将标记为不可用：$jscriptError"
}

function ConvertTo-HtmlText {
    param([AllowNull()][string]$Text)
    if ($null -eq $Text) { return '' }
    return [System.Net.WebUtility]::HtmlEncode([string]$Text)
}

function ConvertTo-StringFromBytes {
    param([AllowNull()][byte[]]$Bytes)

    if ($null -eq $Bytes) { return '' }
    $stream = New-Object System.IO.MemoryStream -ArgumentList @(, $Bytes)
    try {
        $reader = New-Object System.IO.StreamReader -ArgumentList $stream, ([Text.Encoding]::UTF8), $true
        try {
            return $reader.ReadToEnd()
        } finally {
            $reader.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

function Get-PacContent {
    param([Parameter(Mandatory = $true)][string]$Url)

    $errorMessage = ''
    $content = ''
    try {
        $response = Invoke-WebRequest -UseBasicParsing -Uri $Url -TimeoutSec 20 -ErrorAction Stop
        if ($response.Content -is [byte[]]) {
            $content = ConvertTo-StringFromBytes -Bytes $response.Content
        } else {
            $content = [string]$response.Content
        }
    } catch {
        $errorMessage = $_.Exception.Message
    }

    [pscustomobject]@{
        Content = $content
        Error   = $errorMessage
    }
}

function Get-LocalDnsServers {
    $servers = @()

    try {
        $items = @(Get-DnsClientServerAddress -ErrorAction Stop | Where-Object {
            $_.ServerAddresses -and $_.ServerAddresses.Count -gt 0
        })

        foreach ($item in $items) {
            $family = if ($item.AddressFamily -eq 23) { 'IPv6' } else { 'IPv4' }
            foreach ($address in $item.ServerAddresses) {
                $server = [string]$address
                if ([string]::IsNullOrWhiteSpace($server)) { continue }
                $servers += [pscustomobject]@{
                    Server    = $server
                    Interface = [string]$item.InterfaceAlias
                    Family    = $family
                }
            }
        }
    } catch {
        $items = @(Get-WmiObject Win32_NetworkAdapterConfiguration -ErrorAction SilentlyContinue | Where-Object {
            $_.DNSServerSearchOrder -and $_.DNSServerSearchOrder.Count -gt 0
        })

        foreach ($item in $items) {
            foreach ($address in $item.DNSServerSearchOrder) {
                $server = [string]$address
                if ([string]::IsNullOrWhiteSpace($server)) { continue }
                $family = if ($server -match ':') { 'IPv6' } else { 'IPv4' }
                $servers += [pscustomobject]@{
                    Server    = $server
                    Interface = [string]$item.Description
                    Family    = $family
                }
            }
        }
    }

    $usable = @($servers | Where-Object {
        $_.Server -ne '::' -and
        $_.Server -notmatch '^fe80:' -and
        $_.Server -notmatch '^fec0:'
    })

    if ($usable.Count -eq 0) { $usable = $servers }

    @($usable | Group-Object Server | ForEach-Object {
        [pscustomobject]@{
            Server    = $_.Name
            Interface = (($_.Group.Interface | Where-Object { $_ } | Select-Object -Unique) -join ', ')
            Family    = (($_.Group.Family | Where-Object { $_ } | Select-Object -Unique) -join ', ')
        }
    } | Sort-Object Server)
}

function Resolve-DomainViaServer {
    param(
        [Parameter(Mandatory = $true)][string]$Domain,
        [Parameter(Mandatory = $true)][string]$Server
    )

    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $ipAddresses = New-Object System.Collections.Generic.List[string]
    $aliases = New-Object System.Collections.Generic.List[string]
    $errors = New-Object System.Collections.Generic.List[string]

    try {
        $answer = @(Resolve-DnsName -Name $Domain -Server $Server -Type A -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
        foreach ($record in $answer) {
            if ($record.Type -eq 'A' -and $record.IPAddress) {
                [void]$ipAddresses.Add([string]$record.IPAddress)
            } elseif ($record.Type -eq 'CNAME' -and $record.NameHost) {
                [void]$aliases.Add([string]$record.NameHost)
            }
        }
    } catch {
        [void]$errors.Add('A 记录查询：' + $_.Exception.Message)
    }

    if ($ipAddresses.Count -eq 0) {
        try {
            $answer6 = @(Resolve-DnsName -Name $Domain -Server $Server -Type AAAA -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
            foreach ($record in $answer6) {
                if ($record.Type -eq 'AAAA' -and $record.IPAddress) {
                    [void]$ipAddresses.Add([string]$record.IPAddress)
                } elseif ($record.Type -eq 'CNAME' -and $record.NameHost) {
                    [void]$aliases.Add([string]$record.NameHost)
                }
            }
        } catch {
            [void]$errors.Add('AAAA 记录查询：' + $_.Exception.Message)
        }
    }

    $stopwatch.Stop()
    $success = $ipAddresses.Count -gt 0
    $ips = @($ipAddresses | Select-Object -Unique)
    $names = @($aliases | Select-Object -Unique)

    if ($success) {
        $detail = "解析成功，获得 $($ips.Count) 个 IP 地址。"
    } else {
        $detail = '解析失败。' + (($errors | Select-Object -Unique) -join '；')
    }

    [pscustomobject]@{
        Domain      = $Domain
        Server      = $Server
        Success     = $success
        Status      = if ($success) { '成功' } else { '失败' }
        IPAddresses = $ips
        Aliases     = $names
        Detail      = $detail
        ElapsedMs   = $stopwatch.ElapsedMilliseconds
    }
}

function Test-PacSyntax {
    param([Parameter(Mandatory = $true)][string]$Source)

    $syntaxErrors = New-Object System.Collections.Generic.List[string]
    $pacGlobals = @'
var isPlainHostName, dnsDomainIs, localHostOrDomainIs, isResolvable, isInNet;
var dnsResolve, myIpAddress, dnsDomainLevels, shExpMatch;
var weekdayRange, dateRange, timeRange, alert;
'@

    try {
        $provider = New-Object Microsoft.JScript.JScriptCodeProvider
        $parameters = New-Object System.CodeDom.Compiler.CompilerParameters
        $parameters.GenerateExecutable = $true
        $parameters.GenerateInMemory = $true
        $parameters.TreatWarningsAsErrors = $false
        $parameters.WarningLevel = 0

        $compileSource = $Source + [Environment]::NewLine + $pacGlobals
        $compileResult = $provider.CompileAssemblyFromSource($parameters, $compileSource)
        $compilerOutputErrors = @(
            @($compileResult.Output -split "`r?`n") | Where-Object { $_ -match '\berror\s+[A-Z]+\d+' } | ForEach-Object { $_.Trim() }
        )

        if ($compilerOutputErrors.Count -gt 0) {
            foreach ($compilerOutputError in $compilerOutputErrors) {
                [void]$syntaxErrors.Add($compilerOutputError)
            }
        } else {
            foreach ($compileError in $compileResult.Errors) {
                if ($compileError.IsWarning) { continue }
                [void]$syntaxErrors.Add("第 $($compileError.Line) 行第 $($compileError.Column) 列：$($compileError.Text)")
            }
        }
    } catch {
        [void]$syntaxErrors.Add('JScript 编译器调用失败：' + $_.Exception.Message)
    }

    $hasEntryPoint = [regex]::IsMatch($Source, '(?m)\bfunction\s+FindProxyForURL\s*\(')

    [pscustomobject]@{
        IsValid       = ($syntaxErrors.Count -eq 0)
        HasEntryPoint = $hasEntryPoint
        Errors        = @($syntaxErrors | Select-Object -Unique)
    }
}

function Test-PrivateIpAddress {
    param([Parameter(Mandatory = $true)][string]$HostName)

    if ($HostName -notmatch '^(\d{1,3}\.){3}\d{1,3}$') { return $false }
    $parts = @($HostName.Split('.') | ForEach-Object { [int]$_ })
    if ($parts.Count -ne 4) { return $false }

    return ($parts[0] -eq 10) -or
           ($parts[0] -eq 127) -or
           ($parts[0] -eq 192 -and $parts[1] -eq 168) -or
           ($parts[0] -eq 172 -and $parts[1] -ge 16 -and $parts[1] -le 31)
}

function Get-ProxyFromPacContent {
    param(
        [Parameter(Mandatory = $true)][string]$PacContent,
        [Parameter(Mandatory = $true)][string]$Url
    )

    $uri = [Uri]$Url
    $hostName = $uri.Host.ToLowerInvariant()

    $match = [regex]::Match($PacContent, 'return\s+"((?:SOCKS5|PROXY|SOCKS)\s+[^"]+)"')
    if (-not $match.Success) { return 'DIRECT' }
    $proxyString = $match.Groups[1].Value

    $whiteList = @()
    $whiteListMatch = [regex]::Match($PacContent, 'var\s+WhiteListHost\s*=\s*\{([^}]*)\}')
    if ($whiteListMatch.Success) {
        $whiteList = @([regex]::Matches($whiteListMatch.Groups[1].Value, '["'']?([A-Za-z0-9.-]+)["'']?\s*:') |
            ForEach-Object { $_.Groups[1].Value.ToLowerInvariant() })
    }

    if (-not $hostName.Contains('.')) { return 'DIRECT' }
    if ($whiteList -contains $hostName) { return 'DIRECT' }
    if ($hostName.EndsWith('localhost') -or
        $hostName.EndsWith('.local') -or
        $hostName.EndsWith('.home') -or
        $hostName.EndsWith('.wifi')) { return 'DIRECT' }
    if (Test-PrivateIpAddress -HostName $hostName) { return 'DIRECT' }

    return $proxyString
}

function Select-ProxyEndpoint {
    param([AllowNull()][string]$PacResult)

    if ([string]::IsNullOrWhiteSpace($PacResult)) { return $null }

    $candidates = @($PacResult -split ';' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
    foreach ($type in @('PROXY', 'SOCKS5', 'SOCKS')) {
        foreach ($candidate in $candidates) {
            if ($candidate -match ('^' + $type + '\s+([^:\s]+):(\d+)$')) {
                return [pscustomobject]@{
                    Type = $type
                    Host = $matches[1]
                    Port = [int]$matches[2]
                }
            }
        }
    }
    return $null
}

function Resolve-EndpointAddress {
    param(
        [Parameter(Mandatory = $true)][string]$HostName,
        [Parameter(Mandatory = $true)][int]$Port
    )

    try {
        $addresses = [Net.Dns]::GetHostAddresses($HostName)
        $ipv4 = $addresses | Where-Object { $_.AddressFamily -eq [Net.Sockets.AddressFamily]::InterNetwork } | Select-Object -First 1
        if ($ipv4) { return ('{0}:{1}' -f $ipv4.IPAddressToString, $Port) }
        $first = $addresses | Select-Object -First 1
        if ($first) { return ('{0}:{1}' -f $first.IPAddressToString, $Port) }
    } catch {
    }
    return ('{0}:{1}' -f $HostName, $Port)
}

function Invoke-WebsiteRequest {
    param(
        [Parameter(Mandatory = $true)][string]$Url,
        [AllowNull()][object]$ProxyEndpoint
    )

    $method = 'GET'
    $statusCode = '-'
    $referrerPolicy = '-'
    $finalUrl = $Url
    $errorMessage = ''
    $response = $null

    try {
        $request = [Net.HttpWebRequest]::Create($Url)
        $request.Method = $method
        $request.Timeout = 15000
        $request.ReadWriteTimeout = 15000
        $request.AllowAutoRedirect = $true
        $request.KeepAlive = $false
        $request.UserAgent = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) PowerShell Integrated Check'
        $request.Accept = 'text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8'

        if ($ProxyEndpoint) {
            $proxyUri = 'http://{0}:{1}' -f $ProxyEndpoint.Host, $ProxyEndpoint.Port
            $request.Proxy = New-Object Net.WebProxy($proxyUri, $true)
            $request.Proxy.BypassProxyOnLocal = $false
        } else {
            $request.Proxy = $null
        }

        try {
            $response = $request.GetResponse()
        } catch [Net.WebException] {
            if ($_.Exception.Response) {
                $response = $_.Exception.Response
            } else {
                $errorMessage = $_.Exception.Message
            }
        } catch {
            $errorMessage = $_.Exception.Message
        }

        if ($response) {
            if ($response -is [Net.HttpWebResponse]) {
                $statusCode = '{0} {1}' -f [int]$response.StatusCode, $response.StatusDescription
                if ($response.ResponseUri) { $finalUrl = $response.ResponseUri.AbsoluteUri }
            } else {
                $statusCode = [string][int]$response.StatusCode
            }

            $rp = $response.Headers['Referrer-Policy']
            if ($rp) { $referrerPolicy = $rp } else { $referrerPolicy = '-' }
            $response.Close()
        }
    } catch {
        $errorMessage = $_.Exception.Message
    }

    [pscustomobject]@{
        Method         = $method
        StatusCode     = $statusCode
        ReferrerPolicy = $referrerPolicy
        FinalUrl       = $finalUrl
        Error          = $errorMessage
    }
}

$checkedAt = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'

$localDnsServers = @()
$localDnsResults = @()
$localDnsSectionError = ''
Write-Step '开始：读取本机 DNS 并进行解析。'
try {
    $localDnsServers = @(Get-LocalDnsServers)
    Write-Step ("发现本机 DNS：{0}" -f (($localDnsServers.Server) -join ', '))
    foreach ($dns in $localDnsServers) {
        foreach ($domain in $localDnsDomains) {
            $result = Resolve-DomainViaServer -Domain $domain -Server $dns.Server
            $localDnsResults += $result
            Write-Step ("本机 DNS 解析：{0} -> {1} [{2}]" -f $domain, ($result.IPAddresses -join ', '), $result.Status)
        }
    }
} catch {
    $localDnsSectionError = $_.Exception.Message
    Write-Step "本机 DNS 检查失败：$localDnsSectionError"
}
Write-Step ("完成：本机 DNS 解析 {0}/{1} 成功。" -f @($localDnsResults | Where-Object { $_.Success }).Count, @($localDnsResults).Count)

$externalDnsResults = @()
$externalDnsSectionError = ''
Write-Step '开始：公共 DNS 解析检查。'
try {
    foreach ($server in $externalDnsServers) {
        foreach ($domain in $externalDnsDomains) {
            $result = Resolve-DomainViaServer -Domain $domain -Server $server
            $externalDnsResults += $result
            Write-Step ("公共 DNS 解析：{0} @ {1} -> {2} [{3}]" -f $domain, $server, ($result.IPAddresses -join ', '), $result.Status)
        }
    }
} catch {
    $externalDnsSectionError = $_.Exception.Message
    Write-Step "公共 DNS 检查失败：$externalDnsSectionError"
}
Write-Step ("完成：公共 DNS 解析 {0}/{1} 成功。" -f @($externalDnsResults | Where-Object { $_.Success }).Count, @($externalDnsResults).Count)

$pacSyntaxResults = @()
$pacProxyResults = @()
$pacSectionError = ''
Write-Step '开始：PAC 文件下载、语法检查与代理访问检查。'
try {
    foreach ($pacUrl in $pacUrls) {
        Write-Step ("下载 PAC：$pacUrl")
        $pac = Get-PacContent -Url $pacUrl

        if ($pac.Error) {
            Write-Step "PAC 下载失败：$($pac.Error)"
            $pacSyntaxResults += [pscustomobject]@{
                Url    = $pacUrl
                Status = '下载失败'
                Note   = $pac.Error
            }
            foreach ($targetUrl in $proxyTargetUrls) {
                $pacProxyResults += [pscustomobject]@{
                    PacUrl         = $pacUrl
                    RequestUrl     = $targetUrl
                    RequestMethod  = 'GET'
                    StatusCode     = '-'
                    RemoteAddress  = '-'
                    ReferrerPolicy = '-'
                    PacResult      = '-'
                    Note           = $pac.Error
                }
            }
            continue
        }

        if ($jscriptAvailable) {
            $syntax = Test-PacSyntax -Source $pac.Content
            if (-not $syntax.IsValid) {
                $syntaxStatus = '语法异常'
                $syntaxNote = ($syntax.Errors -join '；')
            } elseif (-not $syntax.HasEntryPoint) {
                $syntaxStatus = '缺少入口函数'
                $syntaxNote = '未找到 function FindProxyForURL(url, host) 定义。'
            } else {
                $syntaxStatus = '语法正常'
                $syntaxNote = 'JavaScript/PAC 语法检查通过，且包含 FindProxyForURL 入口函数。'
            }
        } else {
            $syntaxStatus = '检查不可用'
            $syntaxNote = 'Microsoft.JScript 不可用：' + $jscriptError
        }

        $pacSyntaxResults += [pscustomobject]@{
            Url    = $pacUrl
            Status = $syntaxStatus
            Note   = $syntaxNote
        }
        Write-Step ("PAC 语法：{0} [{1}]" -f $pacUrl, $syntaxStatus)

        foreach ($targetUrl in $proxyTargetUrls) {
            $uri = [Uri]$targetUrl
            $proxyResult = '-'
            $proxyEndpoint = $null
            $remoteAddress = '-'
            $requestResult = $null

            try {
                $proxyResult = Get-ProxyFromPacContent -PacContent $pac.Content -Url $targetUrl
                $proxyEndpoint = Select-ProxyEndpoint -PacResult $proxyResult

                if ($proxyEndpoint) {
                    $remoteAddress = Resolve-EndpointAddress -HostName $proxyEndpoint.Host -Port $proxyEndpoint.Port
                } else {
                    $remoteAddress = Resolve-EndpointAddress -HostName $uri.Host -Port $uri.Port
                }

                $requestResult = Invoke-WebsiteRequest -Url $targetUrl -ProxyEndpoint $proxyEndpoint
                $statusCode = $requestResult.StatusCode
                $referrerPolicy = $requestResult.ReferrerPolicy
                $note = $requestResult.Error
                if ($requestResult.FinalUrl -and $requestResult.FinalUrl -ne $targetUrl) {
                    if ($note) { $note += '；' }
                    $note += '最终 URL：' + $requestResult.FinalUrl
                }
            } catch {
                $statusCode = '-'
                $referrerPolicy = '-'
                $note = $_.Exception.Message
            }

            $pacProxyResults += [pscustomobject]@{
                PacUrl         = $pacUrl
                RequestUrl     = $targetUrl
                RequestMethod  = if ($requestResult) { $requestResult.Method } else { 'GET' }
                StatusCode     = $statusCode
                RemoteAddress  = $remoteAddress
                ReferrerPolicy = $referrerPolicy
                PacResult      = $proxyResult
                Note           = $note
            }
            Write-Step ("代理访问：{0} -> {1} [{2}]" -f $targetUrl, $remoteAddress, $statusCode)
        }
    }
} catch {
    $pacSectionError = $_.Exception.Message
    Write-Step "PAC 检查失败：$pacSectionError"
}
Write-Step ("完成：PAC 语法正常 {0}/{1}，代理访问成功 {2}/{3}。" -f @($pacSyntaxResults | Where-Object { $_.Status -eq '语法正常' }).Count, @($pacSyntaxResults).Count, @($pacProxyResults | Where-Object { $_.StatusCode -match '^[23]\d\d' }).Count, @($pacProxyResults).Count)

$localDnsSuccess = @($localDnsResults | Where-Object { $_.Success }).Count
$localDnsTotal = @($localDnsResults).Count
$externalDnsSuccess = @($externalDnsResults | Where-Object { $_.Success }).Count
$externalDnsTotal = @($externalDnsResults).Count
$pacSyntaxNormal = @($pacSyntaxResults | Where-Object { $_.Status -eq '语法正常' }).Count
$pacSyntaxTotal = @($pacSyntaxResults).Count
$pacProxySuccess = @($pacProxyResults | Where-Object { $_.StatusCode -match '^[23]\d\d' }).Count
$pacProxyTotal = @($pacProxyResults).Count

$grandTotal = $localDnsTotal + $externalDnsTotal + $pacSyntaxTotal + $pacProxyTotal
$grandSuccess = $localDnsSuccess + $externalDnsSuccess + $pacSyntaxNormal + $pacProxySuccess
$grandFailure = $grandTotal - $grandSuccess

$localDnsServerRows = foreach ($dns in $localDnsServers) {
    @"
        <tr>
            <td>$(ConvertTo-HtmlText $dns.Server)</td>
            <td>$(ConvertTo-HtmlText $dns.Family)</td>
            <td class="detail">$(ConvertTo-HtmlText $dns.Interface)</td>
        </tr>
"@
}
if (-not $localDnsServerRows) {
    $localDnsServerRows = '<tr><td colspan="3" class="detail">未发现可用本机 DNS 服务器。</td></tr>'
}

$localDnsResultRows = foreach ($result in $localDnsResults) {
    $rowClass = if ($result.Success) { 'ok' } else { 'bad' }
    $ipText = if ($result.IPAddresses.Count -gt 0) {
        (($result.IPAddresses | ForEach-Object { ConvertTo-HtmlText $_ }) -join '<br />')
    } else { '-' }
    $aliasText = if ($result.Aliases.Count -gt 0) {
        (($result.Aliases | ForEach-Object { ConvertTo-HtmlText $_ }) -join '<br />')
    } else { '-' }
    @"
        <tr>
            <td>$(ConvertTo-HtmlText $result.Domain)</td>
            <td>$(ConvertTo-HtmlText $result.Server)</td>
            <td><span class="badge $rowClass">$(ConvertTo-HtmlText $result.Status)</span></td>
            <td>$ipText</td>
            <td>$aliasText</td>
            <td class="detail">$(ConvertTo-HtmlText $result.Detail)</td>
            <td>$($result.ElapsedMs) ms</td>
        </tr>
"@
}
if ($localDnsSectionError) {
    $localDnsResultRows += '<tr><td colspan="7" class="detail">' + (ConvertTo-HtmlText $localDnsSectionError) + '</td></tr>'
}

$externalDnsResultRows = foreach ($result in $externalDnsResults) {
    $rowClass = if ($result.Success) { 'ok' } else { 'bad' }
    $ipText = if ($result.IPAddresses.Count -gt 0) {
        (($result.IPAddresses | ForEach-Object { ConvertTo-HtmlText $_ }) -join '<br />')
    } else { '-' }
    $aliasText = if ($result.Aliases.Count -gt 0) {
        (($result.Aliases | ForEach-Object { ConvertTo-HtmlText $_ }) -join '<br />')
    } else { '-' }
    @"
        <tr>
            <td>$(ConvertTo-HtmlText $result.Domain)</td>
            <td>$(ConvertTo-HtmlText $result.Server)</td>
            <td><span class="badge $rowClass">$(ConvertTo-HtmlText $result.Status)</span></td>
            <td>$ipText</td>
            <td>$aliasText</td>
            <td class="detail">$(ConvertTo-HtmlText $result.Detail)</td>
            <td>$($result.ElapsedMs) ms</td>
        </tr>
"@
}
if ($externalDnsSectionError) {
    $externalDnsResultRows += '<tr><td colspan="7" class="detail">' + (ConvertTo-HtmlText $externalDnsSectionError) + '</td></tr>'
}

$pacSyntaxRows = foreach ($result in $pacSyntaxResults) {
    $rowClass = if ($result.Status -eq '语法正常') { 'ok' } else { 'bad' }
    @"
        <tr>
            <td class="pac">$(ConvertTo-HtmlText $result.Url)</td>
            <td><span class="badge $rowClass">$(ConvertTo-HtmlText $result.Status)</span></td>
            <td class="detail">$(ConvertTo-HtmlText $result.Note)</td>
        </tr>
"@
}
if ($pacSectionError) {
    $pacSyntaxRows += '<tr><td colspan="3" class="detail">' + (ConvertTo-HtmlText $pacSectionError) + '</td></tr>'
}

$pacProxyRows = foreach ($result in $pacProxyResults) {
    $rowClass = if ($result.StatusCode -match '^[23]\d\d') { 'ok' } else { 'bad' }
    @"
        <tr>
            <td class="pac">$(ConvertTo-HtmlText $result.PacUrl)</td>
            <td>$(ConvertTo-HtmlText $result.RequestUrl)</td>
            <td>$(ConvertTo-HtmlText $result.RequestMethod)</td>
            <td><span class="badge $rowClass">$(ConvertTo-HtmlText $result.StatusCode)</span></td>
            <td>$(ConvertTo-HtmlText $result.RemoteAddress)</td>
            <td>$(ConvertTo-HtmlText $result.ReferrerPolicy)</td>
            <td class="pac">$(ConvertTo-HtmlText $result.PacResult)</td>
            <td class="detail">$(ConvertTo-HtmlText $result.Note)</td>
        </tr>
"@
}

$html = @()
$html += '<!DOCTYPE html>'
$html += '<html lang="zh-CN">'
$html += '<head>'
$html += '<meta charset="utf-8">'
$html += '<meta name="viewport" content="width=device-width, initial-scale=1">'
$html += '<title>综合检查测试报告</title>'
$html += '<style>'
$html += @'
    body { font-family: "Segoe UI", "Microsoft YaHei", Arial, sans-serif; margin: 32px; background: #f6f8fb; color: #1f2937; }
    h1 { margin: 0 0 8px; font-size: 28px; }
    h2 { margin: 30px 0 12px; font-size: 20px; }
    .subtitle { color: #6b7280; margin-bottom: 24px; }
    .summary { display: flex; gap: 16px; flex-wrap: wrap; margin-bottom: 24px; }
    .card { background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; padding: 16px 20px; min-width: 150px; box-shadow: 0 1px 3px rgba(0,0,0,.04); }
    .card .label { font-size: 12px; color: #6b7280; }
    .card .value { font-size: 22px; font-weight: 700; margin-top: 4px; }
    table { width: 100%; border-collapse: collapse; background: #fff; border: 1px solid #e5e7eb; border-radius: 10px; overflow: hidden; }
    th, td { padding: 12px 14px; border-bottom: 1px solid #e5e7eb; text-align: left; vertical-align: top; font-size: 14px; }
    th { background: #f3f4f6; font-weight: 700; }
    tr:last-child td { border-bottom: none; }
    .badge { display: inline-block; padding: 3px 10px; border-radius: 999px; font-size: 12px; font-weight: 700; white-space: nowrap; }
    .badge.ok { background: #dcfce7; color: #166534; }
    .badge.bad { background: #fee2e2; color: #991b1b; }
    .detail { color: #4b5563; max-width: 420px; word-break: break-word; }
    .pac { color: #4b5563; max-width: 320px; word-break: break-all; font-size: 12px; }
    .footer { margin-top: 28px; color: #9ca3af; font-size: 12px; }
'@
$html += '</style>'
$html += '</head>'
$html += '<body>'
$html += '<h1>综合检查测试报告</h1>'
$html += "<div class=`"subtitle`">生成时间：$checkedAt　脚本：Run-AllChecks.ps1　检查模块：本机 DNS 解析、公共 DNS 解析、PAC 语法、PAC 代理访问</div>"
$html += '<div class="summary">'
$html += "<div class=`"card`"><div class=`"label`">检查总数</div><div class=`"value`">$grandTotal</div></div>"
$html += "<div class=`"card`"><div class=`"label`">成功</div><div class=`"value`" style=`"color:#166534`">$grandSuccess</div></div>"
$html += "<div class=`"card`"><div class=`"label`">失败/未通过</div><div class=`"value`" style=`"color:#991b1b`">$grandFailure</div></div>"
$html += "<div class=`"card`"><div class=`"label`">本机 DNS 解析</div><div class=`"value`">$localDnsSuccess/$localDnsTotal</div></div>"
$html += "<div class=`"card`"><div class=`"label`">公共 DNS 解析</div><div class=`"value`">$externalDnsSuccess/$externalDnsTotal</div></div>"
$html += "<div class=`"card`"><div class=`"label`">PAC 语法正常</div><div class=`"value`">$pacSyntaxNormal/$pacSyntaxTotal</div></div>"
$html += "<div class=`"card`"><div class=`"label`">PAC 代理访问</div><div class=`"value`">$pacProxySuccess/$pacProxyTotal</div></div>"
$html += '</div>'

$html += '<h2>一、本机 DNS 服务器</h2>'
$html += '<table><thead><tr><th>DNS 服务器</th><th>类型</th><th>网卡</th></tr></thead><tbody>'
$html += ($localDnsServerRows -join [Environment]::NewLine)
$html += '</tbody></table>'

$html += '<h2>二、使用本机 DNS 解析域名</h2>'
$html += '<table><thead><tr><th>域名</th><th>DNS 服务器</th><th>状态</th><th>解析结果</th><th>CNAME</th><th>说明</th><th>耗时</th></tr></thead><tbody>'
$html += ($localDnsResultRows -join [Environment]::NewLine)
$html += '</tbody></table>'

$html += '<h2>三、使用公共 DNS（1.1.1.1 / 8.8.8.8）解析域名</h2>'
$html += '<table><thead><tr><th>域名</th><th>DNS 服务器</th><th>状态</th><th>解析结果</th><th>CNAME</th><th>说明</th><th>耗时</th></tr></thead><tbody>'
$html += ($externalDnsResultRows -join [Environment]::NewLine)
$html += '</tbody></table>'

$html += '<h2>四、PAC 文件语法检查</h2>'
$html += '<table><thead><tr><th>PAC 地址</th><th>状态</th><th>说明/错误</th></tr></thead><tbody>'
$html += ($pacSyntaxRows -join [Environment]::NewLine)
$html += '</tbody></table>'

$html += '<h2>五、通过 PAC 代理访问网站（DevTools 常规字段）</h2>'
$html += '<table><thead><tr><th>PAC 文件</th><th>请求 URL</th><th>请求方法</th><th>状态码</th><th>Remote Address</th><th>Referrer Policy</th><th>PAC 返回</th><th>备注</th></tr></thead><tbody>'
$html += ($pacProxyRows -join [Environment]::NewLine)
$html += '</tbody></table>'

$html += '<div class="footer">说明：本机 DNS 取自操作系统网络配置，已过滤 fe80/fec0 地址；DNS 解析优先 A 记录，无 A 记录时查询 AAAA。PAC 语法检查使用 Microsoft.JScript 编译检查，不执行 PAC；PAC 代理访问通过解析 PAC 文件中的代理规则实现，Remote Address 为代理端点解析后的 IP:端口，DIRECT 时为目标的 IP:端口。代理不可达时状态码显示为 - 并在备注中给出错误。</div>'
$html += '</body>'
$html += '</html>'

Write-Step '正在写入 HTML 报告...'
try {
    Set-Content -LiteralPath $reportPath -Value ($html -join [Environment]::NewLine) -Encoding UTF8
    Write-Step "报告已生成：$reportPath"
} catch {
    Write-Step "写入报告失败：$($_.Exception.Message)"
    throw
}

Write-Host "综合检查完成：$reportPath"
Write-Host "运行日志：$logPath"
Write-Host ("本机 DNS 解析：{0}/{1} 成功" -f $localDnsSuccess, $localDnsTotal)
Write-Host ("公共 DNS 解析：{0}/{1} 成功" -f $externalDnsSuccess, $externalDnsTotal)
Write-Host ("PAC 语法正常：{0}/{1}" -f $pacSyntaxNormal, $pacSyntaxTotal)
Write-Host ("PAC 代理访问：{0}/{1} 成功" -f $pacProxySuccess, $pacProxyTotal)
Write-Host "总计：$grandSuccess/$grandTotal 通过，$grandFailure 未通过"
