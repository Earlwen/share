<#
.SYNOPSIS
Integrated network diagnostics: DNS, proxy access, PAC file, website access, and loaded URL anomaly checks.
Produces a table-form HTML report and a CSV report.

.EXAMPLE
.\NetworkDiagnostics.ps1

.EXAMPLE
.\NetworkDiagnostics.ps1 -Modules DNS,Web -OutputHtml .\report.html

.EXAMPLE
.\NetworkDiagnostics.ps1 -HarPath .\network.har -FlagRedirects
#>
[CmdletBinding()]
param(
    [ValidateSet('DNS', 'Proxy', 'PAC', 'Web', 'LoadedUrls')]
    [string[]]$Modules = @('DNS', 'Proxy', 'PAC', 'Web', 'LoadedUrls'),

    [string]$DnsHostName = 'www.example.com',
    [string[]]$DnsServers = @('8.8.8.8', '1.1.1.1'),
    [ValidateSet('A', 'AAAA', 'CNAME', 'MX', 'NS', 'TXT', 'ANY')]
    [string]$DnsRecordType = 'A',
    [ValidateRange(1, 30)][int]$DnsTimeoutSeconds = 5,

    [string]$Proxy = 'http://www.dockerus.com',
    [string[]]$ProxyUrls = @(
        'https://www.google.com', 'https://www.youtube.com', 'https://www.microsoft.com',
        'https://github.com', 'https://www.baidu.com', 'https://www.qq.com',
        'https://www.taobao.com', 'https://www.cloudflare.com'
    ),
    [ValidateRange(1, 60)][int]$ProxyTimeoutSeconds = 5,

    [string]$PacUrl = 'https://xxx/proxy.pac',
    [string]$NodePath = 'node',
    [ValidateRange(1, 60)][int]$PacTimeoutSeconds = 15,
    [string[]]$PacTestUrls = @(
        'https://www.google.com/', 'https://www.youtube.com/', 'https://www.microsoft.com/',
        'https://www.baidu.com/', 'https://www.qq.com/', 'http://internal.example.com/',
        'https://github.com/', 'https://www.dockerus.com/abc.pac'
    ),

    [string[]]$WebUrls = @(
        'https://browser.events.data.msn.cn/OneCollector/1.0?cors=true&content-type=application/x-json-stream',
        'https://www.baidu.com', 'https://www.microsoft.com', 'https://github.com', 'https://www.qq.com'
    ),
    [ValidateSet('GET', 'POST', 'HEAD')][string]$WebMethod = 'POST',
    [string]$WebBody = '{}',
    [ValidateRange(1, 60)][int]$WebTimeoutSeconds = 5,

    [string]$HarPath,
    [string[]]$LoadedUrls = @(
        'https://sina.com.cn/',
        'https://www.888.com/regulation/redirect/275',
        'https://www.888.com/regulation/redirect/61',
        'https://www.888.com/regulation/redirect/62',
        'https://www.888.com/regulation/redirect/33',
        'https://www.888.com/regulation/redirect/28',
        'https://www.888.com/regulation/redirect/40',
        'https://www.888.com/regulation/redirect/42',
        'https://www.888.com/regulation/redirect/456',
        'https://www.sinajs.cn/',
        'https://oia.dk.com.cn/index'
    ),
    [ValidateRange(1, 60000)][int]$SlowThresholdMs = 1000,
    [ValidateRange(1, 100000)][int]$LargeThresholdKB = 500,
    [switch]$FlagRedirects,
    [string[]]$ConsoleErrors = @(
        'Uncaught (in promise) TypeError: Failed to read the ''contentDocument'' property from ''HTMLIFrameElement'': Blocked a frame with origin "https://oia.dk.com.cn" from accessing a cross-origin frame.'
    ),

    [string]$OutputHtml = 'C:\Users\evanhu\WorkBuddy\2026-12-04-16-04-07\NetworkDiagnosticsReport.html',
    [string]$OutputCsv = 'C:\Users\evanhu\WorkBuddy\2026-12-04-16-04-07\NetworkDiagnosticsReport.csv'
)

$ErrorActionPreference = 'Stop'

function New-Row {
    param(
        [string]$Module,
        [string]$Item,
        [string]$Status,
        [string]$Url,
        [string]$Detail,
        [object]$ElapsedMs,
        [string]$Error
    )
    [pscustomobject]@{
        Module    = $Module
        Item      = $Item
        Status    = $Status
        Url       = $Url
        Detail    = $Detail
        ElapsedMs = $ElapsedMs
        Error     = $Error
    }
}

function Get-ShortText {
    param([string]$Text, [int]$MaxLength = 90)
    if ([string]::IsNullOrWhiteSpace($Text)) { return '' }
    $clean = ($Text -replace '\s+', ' ').Trim()
    if ($clean.Length -gt $MaxLength) { return $clean.Substring(0, $MaxLength - 3) + '...' }
    return $clean
}

function HtmlEncode {
    param([string]$Text)
    return [Net.WebUtility]::HtmlEncode([string]$Text)
}

function ConvertTo-HtmlTable {
    param([object[]]$Rows)

    if (-not $Rows -or $Rows.Count -eq 0) {
        return '<p>No records.</p>'
    }

    $columns = @('Module', 'Item', 'Status', 'Url', 'Detail', 'ElapsedMs', 'Error')
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('<table><thead><tr>')
    foreach ($c in $columns) { [void]$sb.AppendLine("<th>$c</th>") }
    [void]$sb.AppendLine('</tr></thead><tbody>')

    foreach ($r in $Rows) {
        [void]$sb.AppendLine('<tr>')
        foreach ($c in $columns) {
            $v = [string]$r.$c
            $cls = ''
            if ($c -eq 'Status') {
                if ($v -match '^(OK|VALID|200|REDIRECT_3xx)$') { $cls = ' class="ok"' }
                elseif ($v -match 'FAIL|ERROR|INVALID|TIMEOUT|FAILED|NO_RESPONSE|SYNTAX_ERROR|MISSING_FUNCTION|RUNTIME_ERROR|HTTP_4|HTTP_5|CONSOLE_ERROR') { $cls = ' class="bad"' }
                else { $cls = ' class="warn"' }
            }
            [void]$sb.AppendLine("<td$cls>$(HtmlEncode $v)</td>")
        }
        [void]$sb.AppendLine('</tr>')
    }
    [void]$sb.AppendLine('</tbody></table>')
    return $sb.ToString()
}

function Invoke-DnsChecks {
    $rows = @()
    foreach ($dns in $DnsServers) {
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        $job = Start-Job -ScriptBlock {
            param($n, $s, $t)
            $ErrorActionPreference = 'Stop'
            $r = Resolve-DnsName -Name $n -Server $s -Type $t -DnsOnly -NoHostsFile -ErrorAction Stop
            $ips = @($r | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress } | Select-Object -Unique)
            [pscustomobject]@{ Ok = $true; IPs = $ips }
        } -ArgumentList $DnsHostName, $dns, $DnsRecordType
        $done = Wait-Job -Job $job -Timeout $DnsTimeoutSeconds
        if ($done) {
            $out = Receive-Job -Job $job -ErrorAction SilentlyContinue
            $errs = @($job.ChildJobs[0].Error | ForEach-Object { $_.Exception.Message })
            Remove-Job -Job $job -Force
            $sw.Stop()
            if ($out -and $out.Ok) {
                $rows += New-Row -Module 'DNS' -Item $dns -Status 'OK' -Url $DnsHostName -Detail ($out.IPs -join ', ') -ElapsedMs $sw.ElapsedMilliseconds -Error ''
            }
            else {
                $rows += New-Row -Module 'DNS' -Item $dns -Status 'FAIL' -Url $DnsHostName -Detail '' -ElapsedMs $sw.ElapsedMilliseconds -Error (($errs | Select-Object -Unique) -join '; ')
            }
        }
        else {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
            $sw.Stop()
            $rows += New-Row -Module 'DNS' -Item $dns -Status 'TIMEOUT' -Url $DnsHostName -Detail '' -ElapsedMs $sw.ElapsedMilliseconds -Error "Timeout after $DnsTimeoutSeconds seconds."
        }
    }
    return $rows
}

function Invoke-ProxyChecks {
    $rows = @()
    $proxyUri = [Uri]$Proxy
    if ($proxyUri.Scheme -notin @('http', 'https')) { throw "Unsupported proxy scheme: $($proxyUri.Scheme)" }
    $proxyPort = if ($proxyUri.IsDefaultPort) { if ($proxyUri.Scheme -eq 'https') { 443 } else { 80 } } else { $proxyUri.Port }

    $probe = [System.Net.Sockets.TcpClient]::new()
    $probeSw = [System.Diagnostics.Stopwatch]::StartNew()
    $probeOk = $false
    try {
        $iar = $probe.BeginConnect($proxyUri.Host, $proxyPort, $null, $null)
        if ($iar.AsyncWaitHandle.WaitOne(2000, $false)) { $probe.EndConnect($iar); $probeOk = $true }
    }
    catch { }
    finally { $probe.Close(); $probeSw.Stop() }
    $rows += New-Row -Module 'Proxy' -Item 'ProxyProbe' -Status $(if ($probeOk) { 'OK' } else { 'FAIL' }) -Url $proxyUri.AbsoluteUri -Detail "$($proxyUri.Host):$proxyPort" -ElapsedMs $probeSw.ElapsedMilliseconds -Error $(if ($probeOk) { '' } else { 'Proxy port not reachable.' })

    $worker = {
        param($url, $server, $timeout)
        $ErrorActionPreference = 'Stop'
        $p = @{
            Uri = $url; Proxy = $server; TimeoutSec = $timeout; MaximumRedirection = 5
        }
        if ($PSVersionTable.PSVersion.Major -lt 7) { $p['UseBasicParsing'] = $true }
        $sw = [System.Diagnostics.Stopwatch]::StartNew()
        try {
            $r = Invoke-WebRequest @p -ErrorAction Stop
            $ips = @($r | Where-Object { $_.IPAddress } | ForEach-Object { $_.IPAddress })
            $sw.Stop()
            [pscustomobject]@{ Status = 'OK'; Detail = "HTTP $([int]$r.StatusCode) $($ips -join ', ')"; Elapsed = $sw.ElapsedMilliseconds; Error = '' }
        }
        catch {
            $sw.Stop()
            [pscustomobject]@{ Status = 'FAIL'; Detail = ''; Elapsed = $sw.ElapsedMilliseconds; Error = $_.Exception.Message }
        }
    }

    foreach ($url in $ProxyUrls) {
        $job = Start-Job -ScriptBlock $worker -ArgumentList $url, $proxyUri.AbsoluteUri, $ProxyTimeoutSeconds
        $done = Wait-Job -Job $job -Timeout ($ProxyTimeoutSeconds + 5)
        if ($done) {
            $out = Receive-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force
            $rows += New-Row -Module 'Proxy' -Item 'WebAccess' -Status $out.Status -Url $url -Detail $out.Detail -ElapsedMs $out.Elapsed -Error $out.Error
        }
        else {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
            $rows += New-Row -Module 'Proxy' -Item 'WebAccess' -Status 'TIMEOUT' -Url $url -Detail '' -ElapsedMs (($ProxyTimeoutSeconds + 5) * 1000) -Error 'Proxy request timed out.'
        }
    }
    return $rows
}

function Invoke-PacCheck {
    $rows = @()
    $nodeCmd = Get-Command $NodePath -ErrorAction SilentlyContinue
    if (-not $nodeCmd) { throw 'Node.js not found. Pass -NodePath.' }
    $nodeExe = $nodeCmd.Source

    try {
        $iwr = @{ Uri = $PacUrl; TimeoutSec = $PacTimeoutSeconds }
        if ($PSVersionTable.PSVersion.Major -lt 7) { $iwr['UseBasicParsing'] = $true }
        $resp = Invoke-WebRequest @iwr -ErrorAction Stop
        $content = $resp.Content
        if ($content -is [byte[]]) {
            $content = [Text.Encoding]::UTF8.GetString($content)
        }
        $rows += New-Row -Module 'PAC' -Item 'Download' -Status 'OK' -Url $PacUrl -Detail "HTTP $([int]$resp.StatusCode), $($content.Length) chars" -ElapsedMs '' -Error ''
    }
    catch {
        $rows += New-Row -Module 'PAC' -Item 'Download' -Status 'FAIL' -Url $PacUrl -Detail '' -ElapsedMs '' -Error $_.Exception.Message
        return $rows
    }

    if ($content -match '^\s*\d+(?:\s+\d+)*\s*$') {
        try {
            $content = ($content.Trim() -split '\s+' | ForEach-Object { [char][int]$_ }) -join ''
            $rows += New-Row -Module 'PAC' -Item 'Decode' -Status 'OK' -Url $PacUrl -Detail 'ASCII code sequence decoded.' -ElapsedMs '' -Error ''
        }
        catch { }
    }

    $checkerJs = @'
'use strict';
const fs=require('fs'), vm=require('vm');
const pacPath=process.argv[2], testUrls=process.argv.slice(3);
const result={syntaxOk:false,functionOk:false,errors:[],warnings:[],calls:[]};
function emit(){console.log(JSON.stringify(result));}
let code='';
try{code=fs.readFileSync(pacPath,'utf8');}catch(e){result.errors.push('READ_FAILED: '+e.message);emit();process.exit(0);}
if(code.charCodeAt(0)===0xFEFF)code=code.slice(1);
try{new vm.Script(code,{filename:pacPath});result.syntaxOk=true;}catch(e){result.errors.push('SYNTAX_ERROR: '+e.message);emit();process.exit(0);}
if(/\beval\s*\(/.test(code))result.warnings.push('Uses eval().');
if(/\breturn\s*;/.test(code))result.warnings.push('Contains empty return statement(s).');
if(/\bwhile\s*\(\s*true\s*\)/.test(code))result.warnings.push('Contains while(true) loop.');
const logs=[];
function shExpMatch(str,pattern){let p=String(pattern);p=p.replace(/[.+^${}()|[\]\\]/g,'\\$&');p=p.replace(/\*/g,'.*').replace(/\?/g,'.');return new RegExp('^'+p+'$','i').test(String(str));}
function ipToInt(ip){const parts=String(ip).split('.');if(parts.length!==4)return null;let n=0;for(const p of parts){const v=Number(p);if(!Number.isInteger(v)||v<0||v>255)return null;n=(n<<8)|v;}return n>>>0;}
function isInNetFn(ip,pattern,mask){const a=ipToInt(ip),p=ipToInt(pattern),m=ipToInt(mask);if(a===null||p===null||m===null)return false;return ((a&m)>>>0)===((p&m)>>>0);}
function dnsResolve(host){const h=String(host).toLowerCase();if(h==='localhost'||h==='127.0.0.1')return '127.0.0.1';return '203.0.113.10';}
function dnsDomainIs(host,domain){const h=String(host).toLowerCase(),d=String(domain).toLowerCase();if(d.charAt(0)==='.')return h===d.slice(1)||h.endsWith(d);return h===d||h.endsWith('.'+d);}
function isPlainHostName(host){return String(host).indexOf('.')===-1;}
const sandbox={alert:m=>logs.push('ALERT: '+m),dnsResolve:dnsResolve,myIpAddress:()=>'10.0.0.10',dnsDomainIs:dnsDomainIs,dnsDomainLevels:h=>String(h).split('.').length-1,isInNet:isInNetFn,isPlainHostName:isPlainHostName,isResolvable:()=>true,shExpMatch:shExpMatch,weekdayRange:()=>true,dateRange:()=>true,timeRange:()=>true,console:{log:(...a)=>logs.push(a.join(' ')),warn:(...a)=>logs.push('WARN: '+a.join(' '))}};
sandbox.window=sandbox;sandbox.global=sandbox;
try{vm.runInNewContext(code,sandbox,{filename:pacPath,timeout:5000});result.functionOk=typeof sandbox.FindProxyForURL==='function';if(!result.functionOk)result.errors.push('MISSING_FUNCTION: FindProxyForURL(url, host) was not found.');}catch(e){result.errors.push('RUNTIME_ERROR: '+e.message);emit();process.exit(0);}
const re=/^(DIRECT|FAIL|((PROXY|SOCKS|SOCKS5|HTTP|HTTPS)\s+([A-Za-z0-9._-]+|\[[0-9A-Fa-f:]+\]):\d{1,5}))$/i;
for(const url of testUrls){let host='';try{host=new URL(url).hostname;}catch(e){host=String(url);}const call={url,host,result:'',valid:false,error:''};try{const out=sandbox.FindProxyForURL(url,host);call.result=(out===undefined||out===null)?'':String(out);if(!call.result)call.error='Returned empty value.';else{const parts=call.result.split(';').map(s=>s.trim()).filter(Boolean);if(parts.length===0)call.error='No proxy directive returned.';else{const bad=parts.filter(p=>!re.test(p));call.valid=bad.length===0;if(!call.valid)call.error='Invalid directive(s): '+bad.join(' | ');}}}catch(e){call.error='THREW: '+e.message;}result.calls.push(call);}
if(logs.length)result.warnings.push('PAC console/alert output: '+logs.slice(0,5).join(' | '));
emit();
'@

    $tempDir = Join-Path $env:TEMP ("pac-check-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tempDir -Force | Out-Null
    $pacFile = Join-Path $tempDir 'proxy.pac'
    $checkerFile = Join-Path $tempDir 'checker.js'
    try {
        [IO.File]::WriteAllText($pacFile, $content, (New-Object Text.UTF8Encoding($false)))
        [IO.File]::WriteAllText($checkerFile, $checkerJs, (New-Object Text.UTF8Encoding($false)))
        $raw = (& $nodeExe $checkerFile $pacFile @PacTestUrls 2>$null | Out-String).Trim()
        $report = $raw | ConvertFrom-Json
    }
    catch {
        $rows += New-Row -Module 'PAC' -Item 'Engine' -Status 'FAIL' -Url $PacUrl -Detail '' -ElapsedMs '' -Error $_.Exception.Message
        return $rows
    }
    finally {
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }

    $rows += New-Row -Module 'PAC' -Item 'JavaScriptSyntax' -Status $(if ($report.syntaxOk) { 'OK' } else { 'SYNTAX_ERROR' }) -Url $PacUrl -Detail '' -ElapsedMs '' -Error ''
    $rows += New-Row -Module 'PAC' -Item 'FindProxyForURL' -Status $(if ($report.functionOk) { 'OK' } else { 'MISSING_FUNCTION' }) -Url $PacUrl -Detail '' -ElapsedMs '' -Error ''
    foreach ($e in @($report.errors)) {
        $rows += New-Row -Module 'PAC' -Item 'Error' -Status 'ERROR' -Url $PacUrl -Detail '' -ElapsedMs '' -Error $e
    }
    foreach ($w in @($report.warnings)) {
        $rows += New-Row -Module 'PAC' -Item 'Warning' -Status 'WARN' -Url $PacUrl -Detail '' -ElapsedMs '' -Error $w
    }
    foreach ($c in @($report.calls)) {
        $rows += New-Row -Module 'PAC' -Item 'Call' -Status $(if ($c.valid) { 'VALID' } else { 'INVALID' }) -Url $c.url -Detail ([string]$c.result) -ElapsedMs '' -Error ([string]$c.error)
    }
    return $rows
}

function Invoke-CurlChecks {
    param(
        [string[]]$UrlsToCheck,
        [string]$ModuleName,
        [string]$CurlMethod,
        [string]$CurlBody,
        [int]$Timeout
    )

    $curlExe = (Get-Command curl.exe -ErrorAction Stop).Source
    $worker = {
        param($order, $url, $method, $body, $timeout, $exe)
        $bodyFile = Join-Path $env:TEMP ("curl-" + [guid]::NewGuid().ToString('N') + '.tmp')
        try {
            $curlArgs = @('-sS','-L','--connect-timeout',"$timeout",'--max-time',"$timeout",'-o',$bodyFile,'-w','HTTP=%{http_code} TIME=%{time_total} SIZE=%{size_download} REDIRS=%{num_redirects} EFFECTIVE=%{url_effective}\n','--noproxy','*',$url)
            if ($body -and $method -in @('POST','PUT','PATCH')) { $curlArgs += @('-d', $body) }
            $raw = & $exe @curlArgs 2>$null
            $exit = $LASTEXITCODE
            $line = ($raw | Where-Object { $_ -match '^HTTP=' } | Select-Object -Last 1)
            if ($line -and $line -match '^HTTP=(\d+) TIME=([0-9.]+) SIZE=(\d+) REDIRS=(\d+) EFFECTIVE=(.*)$') {
                $code = [int]$matches[1]
                $map = @{200='OK';201='Created';204='No Content';301='Moved Permanently';302='Found';304='Not Modified';307='Temporary Redirect';400='Bad Request';401='Unauthorized';403='Forbidden';404='Not Found';405='Method Not Allowed';408='Request Timeout';411='Length Required';429='Too Many Requests';500='Internal Server Error';501='Not Implemented';502='Bad Gateway';503='Service Unavailable';504='Gateway Timeout'}
                $status = if ($map.ContainsKey($code)) { "$code $($map[$code])" } else { "$code" }
                [pscustomobject]@{ Order=$order; Url=$url; Method=$method; Status=$status; Code=$code; TimeMs=[int][math]::Round([double]$matches[2]*1000); SizeBytes=[int]$matches[3]; Effective=$matches[5]; Error='' }
            }
            else {
                [pscustomobject]@{ Order=$order; Url=$url; Method=$method; Status='NO_RESPONSE'; Code=0; TimeMs=0; SizeBytes=0; Effective=$url; Error=($raw -join ' ') + " curlExit=$exit" }
            }
        }
        catch {
            [pscustomobject]@{ Order=$order; Url=$url; Method=$method; Status='ERROR'; Code=0; TimeMs=0; SizeBytes=0; Effective=$url; Error=$_.Exception.Message }
        }
        finally { Remove-Item -LiteralPath $bodyFile -Force -ErrorAction SilentlyContinue }
    }

    $results = @()
    $jobs = for ($i = 0; $i -lt $UrlsToCheck.Count; $i++) {
        Start-Job -ScriptBlock $worker -ArgumentList $i, $UrlsToCheck[$i], $CurlMethod, $CurlBody, $Timeout, $curlExe
    }
    $overall = $Timeout + 10
    $null = Wait-Job -Job $jobs -Timeout $overall
    foreach ($job in $jobs) {
        if ($job.State -eq 'Running') {
            Stop-Job -Job $job -ErrorAction SilentlyContinue
            $results += [pscustomobject]@{ Order=0; Url=''; Method=$CurlMethod; Status='TIMEOUT'; Code=0; TimeMs=$overall*1000; SizeBytes=0; Effective=''; Error='Job timeout.' }
        }
        else {
            $o = Receive-Job -Job $job -ErrorAction SilentlyContinue
            if ($o) { $results += $o }
        }
        Remove-Job -Job $job -Force -ErrorAction SilentlyContinue
    }
    return @($results | Sort-Object Order)
}

function Get-StatusText {
    param([int]$Code)
    $map = @{
        200='OK';201='Created';204='No Content';301='Moved Permanently';302='Found';304='Not Modified';307='Temporary Redirect'
        400='Bad Request';401='Unauthorized';403='Forbidden';404='Not Found';405='Method Not Allowed';408='Request Timeout';411='Length Required';429='Too Many Requests'
        500='Internal Server Error';501='Not Implemented';502='Bad Gateway';503='Service Unavailable';504='Gateway Timeout'
    }
    if ($map.ContainsKey($Code)) { return "$Code $($map[$Code])" }
    return "$Code"
}

function Invoke-WebChecks {
    $results = Invoke-CurlChecks -UrlsToCheck $WebUrls -ModuleName 'Web' -CurlMethod $WebMethod -CurlBody $WebBody -Timeout $WebTimeoutSeconds
    $rows = @()
    foreach ($r in $results) {
        $rows += New-Row -Module 'Web' -Item 'WebAccess' -Status $r.Status -Url $r.Url -Detail "Remote=$($r.Effective)" -ElapsedMs $r.TimeMs -Error $r.Error
    }
    return $rows
}

function Invoke-LoadedUrlChecks {
    $allRows = @()
    $anomalyRows = @()

    if ($HarPath) {
        if (-not (Test-Path -LiteralPath $HarPath)) { throw "HAR file not found: $HarPath" }
        $har = Get-Content -LiteralPath $HarPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $records = foreach ($e in $har.log.entries) {
            $code = if ($e.response -and $e.response.status) { [int]$e.response.status } else { 0 }
            $time = if ($e.time) { [int][math]::Round([double]$e.time) } else { 0 }
            $size = if ($e.response -and $e.response.bodySize) { [int]$e.response.bodySize } else { 0 }
            $err = if ($e._error) { [string]$e._error } else { '' }
            [pscustomobject]@{ Url=[string]$e.request.url; Code=$code; Status=(Get-StatusText $code); TimeMs=$time; SizeBytes=$size; Error=$err }
        }
    }
    else {
        $records = Invoke-CurlChecks -UrlsToCheck $LoadedUrls -ModuleName 'LoadedUrls' -CurlMethod 'GET' -CurlBody '' -Timeout $WebTimeoutSeconds
    }

    foreach ($r in $records) {
        $allRows += New-Row -Module 'LoadedUrls' -Item 'LoadedURL' -Status $r.Status -Url $r.Url -Detail "SizeKB=$([math]::Round($r.SizeBytes/1KB,1))" -ElapsedMs $r.TimeMs -Error $r.Error

        $anomalies = @()
        if ($r.Code -eq 0 -or -not [string]::IsNullOrWhiteSpace([string]$r.Error)) { $anomalies += 'FAILED' }
        elseif ($r.Code -ge 400) { $anomalies += "HTTP_$($r.Code)" }
        elseif ($FlagRedirects -and $r.Code -ge 300 -and $r.Code -lt 400) { $anomalies += "REDIRECT_$($r.Code)" }
        if ($r.TimeMs -gt $SlowThresholdMs) { $anomalies += "SLOW_$($r.TimeMs)ms" }
        if ($r.SizeBytes -gt ($LargeThresholdKB * 1024)) { $anomalies += "LARGE_$([math]::Round($r.SizeBytes/1KB))KB" }

        foreach ($a in $anomalies) {
            $anomalyRows += New-Row -Module 'LoadedUrlsAnomalies' -Item 'Anomaly' -Status $a -Url $r.Url -Detail $r.Status -ElapsedMs $r.TimeMs -Error $r.Error
        }
    }

    foreach ($ce in @($ConsoleErrors | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })) {
        $anomalyRows += New-Row -Module 'LoadedUrlsAnomalies' -Item 'ConsoleError' -Status 'CONSOLE_ERROR' -Url '' -Detail '' -ElapsedMs '' -Error $ce
    }

    return [pscustomobject]@{ All = $allRows; Anomalies = $anomalyRows }
}

$sections = [ordered]@{}
foreach ($m in $Modules) {
    switch ($m) {
        'DNS'        { $sections['DNS'] = @(Invoke-DnsChecks) }
        'Proxy'      { $sections['Proxy'] = @(Invoke-ProxyChecks) }
        'PAC'        { $sections['PAC'] = @(Invoke-PacCheck) }
        'Web'        { $sections['Web'] = @(Invoke-WebChecks) }
        'LoadedUrls' {
            $lr = Invoke-LoadedUrlChecks
            $sections['LoadedUrls'] = @($lr.All)
            $sections['LoadedUrlsAnomalies'] = @($lr.Anomalies)
        }
    }
}

$allRows = @()
foreach ($key in $sections.Keys) { $allRows += $sections[$key] }

if ($OutputCsv) {
    $allRows | Export-Csv -LiteralPath $OutputCsv -NoTypeInformation -Encoding UTF8
}

$summaryRows = @()
foreach ($key in $sections.Keys) {
    $rows = @($sections[$key])
    $issues = @($rows | Where-Object {
        $_.Status -match 'FAIL|ERROR|INVALID|TIMEOUT|FAILED|NO_RESPONSE|SYNTAX_ERROR|MISSING_FUNCTION|RUNTIME_ERROR|HTTP_4|HTTP_5|CONSOLE_ERROR|SLOW|LARGE|REDIRECT'
    }).Count
    $summaryRows += [pscustomobject]@{
        Module = $key
        Item = 'Summary'
        Status = if ($issues -eq 0) { 'OK' } else { 'ATTENTION' }
        Url = ''
        Detail = "Items=$($rows.Count); Issues=$issues"
        ElapsedMs = ''
        Error = ''
    }
}

$generated = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
$html = @()
$html += '<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>Network Diagnostics Report</title>'
$html += '<style>body{font-family:Segoe UI,Arial,sans-serif;color:#222;background:#fff;margin:24px}h1{font-size:22px}h2{font-size:17px;margin-top:28px}table{border-collapse:collapse;width:100%;font-size:12px}th,td{border:1px solid #ddd;padding:6px 8px;text-align:left;vertical-align:top;word-break:break-word}th{background:#f2f2f2}.ok{color:#0a7d32;font-weight:600}.bad{color:#c62828;font-weight:600}.warn{color:#b26a00;font-weight:600}.meta{color:#666}</style>'
$html += '</head><body>'
$html += '<h1>Network Diagnostics Report</h1>'
$html += "<p class=`"meta`">Generated: $(HtmlEncode $generated) | Modules: $(HtmlEncode ($Modules -join ', ')) | Screenshot reference fields: Status Code = 200 OK, Remote Address = 4.150.223.109:443</p>"
$html += '<h2>Summary</h2>'
$html += (ConvertTo-HtmlTable -Rows $summaryRows)
foreach ($key in $sections.Keys) {
    $html += "<h2>$(HtmlEncode $key)</h2>"
    $html += (ConvertTo-HtmlTable -Rows $sections[$key])
}
$html += '</body></html>'

if ($OutputHtml) {
    $htmlDir = Split-Path -Parent $OutputHtml
    if ($htmlDir -and -not (Test-Path -LiteralPath $htmlDir)) { New-Item -ItemType Directory -Path $htmlDir -Force | Out-Null }
    [IO.File]::WriteAllText($OutputHtml, ($html -join "`n"), (New-Object Text.UTF8Encoding($false)))
}

Write-Host ''
Write-Host 'Summary:'
$summaryRows | Select-Object Module, Item, Status, Detail | Format-Table -AutoSize
Write-Host ''
Write-Host "HTML report: $OutputHtml"
Write-Host "CSV report : $OutputCsv"
