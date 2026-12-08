#requires -Version 5.1
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true, Position = 0)]
  [Alias('Urls')]
  [string[]] $Url,

  [string[]] $HarPath,

  [string[]] $NetLogPath,

  [string] $BrowserPath,

  [ValidateRange(8, 300)]
  [int] $CaptureSeconds = 25,

  [int] $DebugPort = 9222,

  [string] $WorkDir = '',

  [string] $ResultStamp = '',

  [switch] $AllowProfileDir,

  [switch] $SkipPacketCapture
)

$ErrorActionPreference = 'Stop'
$script:epoch = [datetime]::SpecifyKind([datetime]'1970-01-01T00:00:00', [DateTimeKind]::Utc)
$script:findings = New-Object System.Collections.ArrayList
$script:netLogEventsForReport = @()

$script:NetErrorNumericMap = @{
  '-100' = '连接被关闭（ERR_CONNECTION_CLOSED）'
  '-101' = '连接被重置（ERR_CONNECTION_RESET）'
  '-102' = '连接被拒绝（ERR_CONNECTION_REFUSED）'
  '-104' = '连接失败（ERR_CONNECTION_FAILED）'
  '-105' = 'DNS 解析失败（ERR_NAME_NOT_RESOLVED）'
  '-107' = 'SSL/TLS 协议错误（ERR_SSL_PROTOCOL_ERROR）'
  '-109' = '地址不可达/无路由（ERR_ADDRESS_UNREACHABLE）'
  '-111' = '代理隧道连接失败（ERR_TUNNEL_CONNECTION_FAILED）'
}

function Add-Finding {
  param(
    [ValidateSet('Packet', 'HAR', 'NetLog', 'Active', 'Summary')]
    [string] $Source,

    [ValidateSet('OK', 'Info', 'Warn', 'Error')]
    [string] $Level,

    [string] $Message
  )

  $color = 'Gray'
  if     ($Level -eq 'Error') { $color = 'Red' }
  elseif ($Level -eq 'Warn')  { $color = 'Yellow' }
  elseif ($Level -eq 'OK')    { $color = 'Green' }

  [void]$script:findings.Add([pscustomobject]@{
    Source  = $Source
    Level   = $Level
    Message = $Message
    Time    = Get-Date
  })

  Write-Host ("[{0,-7}] [{1,-4}] {2}" -f $Source, $Level, $Message) -ForegroundColor $color
}

function Write-Process {
  param([string] $Message)

  Write-Host ("[Proc {0}] {1}" -f (Get-Date -Format 'HH:mm:ss.fff'), $Message) -ForegroundColor DarkCyan
}

function Normalize-Url {
  param([string] $u)

  if ($u -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') {
    $u = 'https://' + $u
  }

  $uri = [Uri]$u
  if ($uri.Scheme -notin @('http', 'https')) {
    throw "仅支持 http/https URL：$u"
  }

  return $uri.AbsoluteUri
}

function Test-IsAdmin {
  $id = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($id)
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-ErrorCause {
  param([string] $ErrorText)

  if (-not $ErrorText) { return '未知错误' }

  $s = [string]$ErrorText

  if ($s -match '^-?\d+$' -and $script:NetErrorNumericMap.ContainsKey($s)) {
    return $script:NetErrorNumericMap[$s]
  }

  switch -Regex ($s) {
    'ERR_NAME_NOT_RESOLVED|NAME_NOT_RESOLVED|无法解析|could not resolve|DNS' {
      return 'DNS 解析失败'
    }
    'ERR_CONNECTION_REFUSED|CONNECTION_REFUSED|连接被拒绝|refused' {
      return '连接被拒绝：目标端口未监听，或防火墙 REJECT'
    }
    'ERR_CONNECTION_TIMED_OUT|CONNECTION_TIMED_OUT|TIMED_OUT|timed out|timeout|超时' {
      return '连接/响应超时：防火墙丢包、路由不通或服务无响应'
    }
    'ERR_ADDRESS_UNREACHABLE|ADDRESS_UNREACHABLE|unreachable|不可达|No route|无路由' {
      return '地址不可达/无路由'
    }
    'ERR_CONNECTION_RESET|CONNECTION_RESET|连接被重置|reset' {
      return '连接被重置'
    }
    'ERR_CERT|SSL|TLS|certificate|证书' {
      return 'TLS/证书问题'
    }
    'ERR_PROXY|PROXY|tunnel|代理' {
      return '代理配置或代理连接失败'
    }
    'ERR_BLOCKED_BY_CLIENT|blocked|拦截' {
      return '被浏览器扩展/策略拦截'
    }
    'ERR_NETWORK_CHANGED|网络切换' {
      return '网络切换'
    }
    'ERR_ABORTED|aborted|取消' {
      return '请求被取消'
    }
    default {
      return "其他错误：$s"
    }
  }
}

function Resolve-TargetIps {
  param([string] $HostName)

  try {
    $records = Resolve-DnsName -Name $HostName -ErrorAction Stop
    $ips = @($records | Where-Object { $_.IPAddress } | Select-Object -ExpandProperty IPAddress -Unique)

    if ($ips.Count -eq 0) {
      Add-Finding 'Active' 'Error' "DNS 未解析到 $HostName 的 A/AAAA 记录"
      return @()
    }

    Add-Finding 'Active' 'Info' "DNS 解析结果：$($ips -join ', ')"
    return $ips
  }
  catch {
    Add-Finding 'Active' 'Error' "DNS 解析失败：$($_.Exception.Message)"
    return @()
  }
}

function Invoke-ActiveProbe {
  param([string] $TargetUrl)

  try {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $resp = Invoke-WebRequest `
      -Uri $TargetUrl `
      -UseBasicParsing `
      -TimeoutSec 15 `
      -MaximumRedirection 5 `
      -ErrorAction Stop
    $sw.Stop()

    $code = [int]$resp.StatusCode
    if ($code -ge 200 -and $code -lt 400) {
      Add-Finding 'Active' 'OK' "PowerShell 直连成功：HTTP $code，耗时 $($sw.ElapsedMilliseconds) ms"
      return $true
    }

    Add-Finding 'Active' 'Error' "PowerShell 直连返回异常状态：HTTP $code"
    return $false
  }
  catch {
    $msg = $_.Exception.Message
    $code = $null

    if ($_.Exception.Response -and $_.Exception.Response.StatusCode) {
      $code = [int]$_.Exception.Response.StatusCode
    }

    if ($code -and $code -ge 400) {
      Add-Finding 'Active' 'Error' "PowerShell 直连返回 HTTP $code：$msg"
    }
    else {
      Add-Finding 'Active' 'Error' ("PowerShell 直连失败：{0}；原因：{1}" -f $msg, (Get-ErrorCause $msg))
    }

    return $false
  }
}

function Start-PacketCapture {
  param([string] $EtlPath)

  if ($SkipPacketCapture) {
    Add-Finding 'Packet' 'Info' '已按要求跳过抓包'
    return $false
  }

  if (-not (Get-Command pktmon -ErrorAction SilentlyContinue)) {
    Add-Finding 'Packet' 'Warn' '未找到 pktmon，跳过抓包。Windows 10 1809+/Server 2019+ 自带。'
    return $false
  }

  if (-not (Test-IsAdmin)) {
    Add-Finding 'Packet' 'Warn' 'pktmon 需要管理员权限，跳过抓包。请以管理员身份运行 PowerShell。'
    return $false
  }

  if (Test-Path $EtlPath) {
    Remove-Item $EtlPath -Force -ErrorAction SilentlyContinue
  }

  & pktmon start --etw -c -f $EtlPath 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Add-Finding 'Packet' 'Warn' "pktmon start 失败，退出码 $LASTEXITCODE"
    return $false
  }

  Add-Finding 'Packet' 'Info' "已开始抓包：$EtlPath"
  return $true
}

function Stop-PacketCapture {
  param(
    [string] $EtlPath,
    [string] $TxtPath
  )

  & pktmon stop 2>$null | Out-Null
  if ($LASTEXITCODE -ne 0) {
    Add-Finding 'Packet' 'Warn' "pktmon stop 返回非零退出码 $LASTEXITCODE"
  }

  & pktmon format $EtlPath -o $TxtPath 2>$null | Out-Null

  if (Test-Path $TxtPath) {
    Add-Finding 'Packet' 'Info' "抓包文本已生成：$TxtPath"
    return $TxtPath
  }

  Add-Finding 'Packet' 'Warn' 'pktmon format 未生成文本文件'
  return $null
}

function Find-Browser {
  param([string] $Custom)

  if ($Custom) {
    if (Test-Path $Custom) { return $Custom }
    Add-Finding 'NetLog' 'Warn' "指定的浏览器不存在：$Custom"
  }

  $candidates = @(
    "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
    "${env:ProgramFiles}\Microsoft\Edge\Application\msedge.exe",
    "${env:LOCALAPPDATA}\Microsoft\Edge\Application\msedge.exe",
    "${env:ProgramFiles}\Google\Chrome\Application\chrome.exe",
    "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
    "${env:LOCALAPPDATA}\Google\Chrome\Application\chrome.exe"
  )

  foreach ($c in $candidates) {
    if ($c -and (Test-Path $c)) { return $c }
  }

  return $null
}

function Send-Cdp {
  param(
    [System.Net.WebSockets.ClientWebSocket] $Ws,
    [int] $Id,
    [string] $Method,
    [object] $Params
  )

  $json = @{
    id     = $Id
    method = $Method
    params = $Params
  } | ConvertTo-Json -Depth 30 -Compress

  $bytes = [System.Text.Encoding]::UTF8.GetBytes($json)
  $segment = [System.ArraySegment[byte]]::new($bytes)

  $Ws.SendAsync(
    $segment,
    [System.Net.WebSockets.WebSocketMessageType]::Text,
    $true,
    [System.Threading.CancellationToken]::None
  ).GetAwaiter().GetResult() | Out-Null
}

function Receive-Cdp {
  param(
    [System.Net.WebSockets.ClientWebSocket] $Ws,
    [double] $TimeoutSeconds
  )

  $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
  $buffer = [byte[]]::new(1048576)
  $sb = New-Object System.Text.StringBuilder

  while ((Get-Date) -lt $deadline) {
    $remain = [int](($deadline - (Get-Date)).TotalMilliseconds)
    if ($remain -le 0) { break }

    $cts = [System.Threading.CancellationTokenSource]::new($remain)

    try {
      $res = $Ws.ReceiveAsync(
        [System.ArraySegment[byte]]::new($buffer),
        $cts.Token
      ).GetAwaiter().GetResult()
    }
    catch {
      break
    }
    finally {
      $cts.Dispose()
    }

    if ($res.MessageType -eq [System.Net.WebSockets.WebSocketMessageType]::Close) {
      break
    }

    if ($res.MessageType -ne [System.Net.WebSockets.WebSocketMessageType]::Text) {
      continue
    }

    [void]$sb.Append([System.Text.Encoding]::UTF8.GetString($buffer, 0, $res.Count))

    if ($res.EndOfMessage) {
      $text = $sb.ToString()
      [void]$sb.Clear()

      if (-not $text) { continue }

      try {
        $obj = $text | ConvertFrom-Json
      }
      catch {
        continue
      }

      $obj
    }
  }
}

function ConvertTo-HarHeaders {
  param($Headers)

  $out = @()
  if ($null -eq $Headers) { return $out }

  foreach ($p in $Headers.PSObject.Properties) {
    $out += [pscustomobject]@{
      name  = $p.Name
      value = [string]$p.Value
    }
  }

  return $out
}

function Get-HeaderValue {
  param(
    $Headers,
    [string] $Name
  )

  if (-not $Headers) { return '' }

  foreach ($p in $Headers.PSObject.Properties) {
    if ($p.Name -ieq $Name) {
      return [string]$p.Value
    }
  }

  return ''
}

function Get-DurationMs {
  param($Start, $End)

  if ($null -eq $Start -or $null -eq $End) { return -1 }

  $v = ([double]$End - [double]$Start) * 1000
  if ($v -lt 0) { return -1 }

  return [math]::Round($v, 3)
}

function New-HarFromCdpEvents {
  param(
    [object[]] $Events,
    [string] $TargetUrl,
    [string] $OutPath
  )

  $requests = @{}
  $minStartSec = $null

  foreach ($m in $Events) {
    $p = $m.params
    if (-not $p) { continue }

    switch ($m.method) {
      'Network.requestWillBeSent' {
        $id = [string]$p.requestId
        if (-not $requests.ContainsKey($id)) {
          $requests[$id] = [pscustomobject]@{
            requestId         = $id
            type              = [string]$p.type
            startTime         = [double]$p.timestamp
            request           = $p.request
            response          = $null
            finishTime        = $null
            failTime          = $null
            errorText         = ''
            blockedReason     = ''
            canceled          = $false
            encodedDataLength = 0
          }
        }
      }

      'Network.responseReceived' {
        $id = [string]$p.requestId
        if (-not $requests.ContainsKey($id)) {
          $requests[$id] = [pscustomobject]@{
            requestId         = $id
            type              = [string]$p.type
            startTime         = [double]$p.timestamp
            request           = $null
            response          = $p.response
            finishTime        = $null
            failTime          = $null
            errorText         = ''
            blockedReason     = ''
            canceled          = $false
            encodedDataLength = 0
          }
        }
        else {
          $requests[$id].response = $p.response
        }
      }

      'Network.loadingFinished' {
        $id = [string]$p.requestId
        if ($requests.ContainsKey($id)) {
          $requests[$id].finishTime = [double]$p.timestamp
          if ($p.encodedDataLength) {
            $requests[$id].encodedDataLength = [int]$p.encodedDataLength
          }
        }
      }

      'Network.loadingFailed' {
        $id = [string]$p.requestId
        if ($requests.ContainsKey($id)) {
          $requests[$id].failTime = [double]$p.timestamp
          $requests[$id].errorText = [string]$p.errorText
          $requests[$id].blockedReason = [string]$p.blockedReason
          $requests[$id].canceled = [bool]$p.canceled
        }
      }
    }
  }

  $entries = @()

  foreach ($id in $requests.Keys) {
    $r = $requests[$id]
    $req = $r.request
    $resp = $r.response

    $start = [double]$r.startTime
    if ($null -eq $minStartSec -or $start -lt $minStartSec) {
      $minStartSec = $start
    }

    $end = if ($r.finishTime) { [double]$r.finishTime } elseif ($r.failTime) { [double]$r.failTime } else { $start }
    $totalMs = [math]::Max(0, [math]::Round(($end - $start) * 1000, 3))

    $requestHeaders = @()
    $requestUrl = ''
    $method = 'GET'
    $postBytes = 0

    if ($req) {
      $requestUrl = [string]$req.url
      $method = if ($req.method) { [string]$req.method } else { 'GET' }
      $requestHeaders = ConvertTo-HarHeaders $req.headers

      if ($req.postData) {
        $postBytes = [System.Text.Encoding]::UTF8.GetByteCount([string]$req.postData)
      }
    }

    $requestObj = [ordered]@{
      method      = $method
      url         = $requestUrl
      httpVersion = 'HTTP/1.1'
      headers     = $requestHeaders
      queryString = @()
      cookies     = @()
      headersSize = -1
      bodySize    = $postBytes
    }

    if ($req -and $req.postData) {
      $requestObj.postData = [ordered]@{
        mimeType = if ($req.postDataMimeType) { [string]$req.postDataMimeType } else { 'text/plain' }
        text     = [string]$req.postData
      }
    }

    $status = 0
    $statusText = ''
    $responseHeaders = @()
    $mimeType = ''
    $redirectUrl = ''
    $remoteIp = ''
    $remotePort = 0
    $fromDiskCache = $false

    if ($resp) {
      if ($resp.status) { $status = [int]$resp.status }
      if ($resp.statusText) { $statusText = [string]$resp.statusText }
      if ($resp.headers) { $responseHeaders = ConvertTo-HarHeaders $resp.headers }
      if ($resp.mimeType) { $mimeType = [string]$resp.mimeType }
      if ($resp.remoteIPAddress) { $remoteIp = [string]$resp.remoteIPAddress }
      if ($resp.remotePort) { $remotePort = [int]$resp.remotePort }
      $fromDiskCache = [bool]$resp.fromDiskCache
      $redirectUrl = Get-HeaderValue $resp.headers 'Location'
    }

    if (-not $statusText -and $r.errorText) {
      $statusText = $r.errorText
    }

    $responseObj = [ordered]@{
      status           = $status
      statusText       = $statusText
      httpVersion      = 'HTTP/1.1'
      headers          = $responseHeaders
      cookies          = @()
      content          = [ordered]@{
        size     = [int]$r.encodedDataLength
        mimeType = $mimeType
      }
      redirectURL      = $redirectUrl
      headersSize      = -1
      bodySize         = [int]$r.encodedDataLength
      _fromDiskCache   = $fromDiskCache
      _remoteIPAddress = $remoteIp
      _remotePort      = $remotePort
    }

    $timings = [ordered]@{
      blocked = 0
      dns     = -1
      connect = -1
      ssl     = -1
      send    = -1
      wait    = -1
      receive = -1
    }

    if ($resp -and $resp.timing) {
      $t = $resp.timing

      $timings.dns     = Get-DurationMs $t.dnsStart     $t.dnsEnd
      $timings.connect = Get-DurationMs $t.connectStart $t.connectEnd
      $timings.ssl     = Get-DurationMs $t.sslStart     $t.sslEnd
      $timings.send    = Get-DurationMs $t.sendStart    $t.sendEnd
      $timings.wait    = Get-DurationMs $t.sendStart    $t.receiveHeadersEnd

      if ($null -ne $t.requestTime -and $null -ne $t.receiveHeadersEnd) {
        $headerMs = [math]::Max(0, ([double]$t.receiveHeadersEnd - [double]$t.requestTime) * 1000)
        $timings.receive = [math]::Max(0, [math]::Round($totalMs - $headerMs, 3))
      }
    }

    $entry = [ordered]@{
      startedDateTime = $script:epoch.AddSeconds($start).ToString('o')
      time            = $totalMs
      request         = $requestObj
      response        = $responseObj
      cache           = [ordered]@{}
      timings         = $timings
      serverIPAddress = $remoteIp
      connection      = [string]$remotePort
      pageref         = 'page_1'
      _resourceType   = [string]$r.type
      _error          = [string]$r.errorText
      _blockedReason  = [string]$r.blockedReason
      _canceled       = [bool]$r.canceled
    }

    $entries += $entry
  }

  if ($null -eq $minStartSec) {
    $startTs = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() / 1000
  }
  else {
    $startTs = $minStartSec
  }

  $har = [ordered]@{
    log = [ordered]@{
      version = '1.2'
      creator = [ordered]@{
        name    = 'PowerShell-SiteDiag'
        version = '1.0'
      }
      pages = @([ordered]@{
        startedDateTime = $script:epoch.AddSeconds([double]$startTs).ToString('o')
        id              = 'page_1'
        title           = $TargetUrl
        pageTimings     = [ordered]@{
          onContentLoad = -1
          onLoad        = -1
        }
      })
      entries = @($entries)
    }
  }

  $har | ConvertTo-Json -Depth 40 | Set-Content -Path $OutPath -Encoding UTF8
}

function New-BrowserArtifacts {
  param(
    [string] $Browser,
    [string] $TargetUrl,
    [string] $NetLog,
    [string] $Har,
    [int] $Port,
    [int] $Seconds,
    [switch] $AllowProfileDir
  )

  $ws = $null
  $proc = $null

  try {
    $profileArg = $null
    if ($AllowProfileDir) {
      $profile = Join-Path (Split-Path $NetLog) ('profile_' + (Get-Random))
      New-Item -ItemType Directory -Path $profile -Force | Out-Null
      $profileArg = "--user-data-dir=$profile"
      Write-Process "浏览器 profile 目录：显式允许（$profile）"
    }
    else {
      Write-Process "浏览器 profile 目录：禁止（默认）"
    }

    $args = @(
      '--headless=new'
      '--disable-gpu'
      '--no-first-run'
      '--no-default-browser-check'
      '--disable-extensions'
    )

    if ($profileArg) {
      $args += $profileArg
    }

    $args += @(
      "--remote-debugging-port=$Port"
      "--remote-allow-origins=*"
      "--log-net-log=$NetLog"
      '--net-log-capture-mode=Default'
      'about:blank'
    )

    $quotedArgs = $args | ForEach-Object {
      if ($_ -match '\s') { '"' + $_ + '"' } else { $_ }
    }

    $proc = Start-Process -FilePath $Browser -ArgumentList $quotedArgs -WindowStyle Hidden -PassThru
    Write-Process "浏览器进程已启动，PID=$($proc.Id)"

    $tabs = $null
    for ($i = 0; $i -lt 40; $i++) {
      try {
        $tabs = Invoke-RestMethod "http://127.0.0.1:$Port/json/list" -TimeoutSec 1
        if ($tabs) { break }
      }
      catch {
        Start-Sleep -Milliseconds 250
      }
    }
    Write-Process "DevTools 调试端口探测完成"

    if (-not $tabs) {
      Add-Finding 'HAR' 'Warn' '无法连接浏览器 DevTools 调试端口，HAR 生成失败'
      return
    }

    $tab = $tabs | Where-Object { $_.type -eq 'page' } | Select-Object -First 1

    if (-not $tab) {
      try {
        $tab = Invoke-RestMethod -Method Put "http://127.0.0.1:$Port/json/new?about:blank" -TimeoutSec 5
      }
      catch {
        try {
          $tab = Invoke-RestMethod "http://127.0.0.1:$Port/json/new?about:blank" -TimeoutSec 5
        }
        catch {}
      }
    }

    if (-not $tab -or -not $tab.webSocketDebuggerUrl) {
      Add-Finding 'HAR' 'Warn' '未获取到可用 DevTools WebSocket 地址，HAR 生成失败'
      return
    }

    Write-Process "连接 DevTools WebSocket"
    $ws = [System.Net.WebSockets.ClientWebSocket]::new()
    $ws.ConnectAsync(
      [Uri]$tab.webSocketDebuggerUrl,
      [System.Threading.CancellationToken]::None
    ).GetAwaiter().GetResult()

    Write-Process "发送 CDP 命令：Network.enable / Page.navigate"
    Send-Cdp $ws 1 'Network.enable' @{}
    Send-Cdp $ws 2 'Network.setCacheDisabled' @{ cacheDisabled = $true }
    Send-Cdp $ws 3 'Page.enable' @{}
    Send-Cdp $ws 4 'Page.navigate' @{ url = $TargetUrl }

    $events = @()
    $loadAt = $null

    foreach ($m in (Receive-Cdp -Ws $ws -TimeoutSeconds $Seconds)) {
      $events += $m

      if ($m.method -eq 'Page.loadEventFired') {
        $loadAt = Get-Date
      }

      if ($loadAt -and ((Get-Date) - $loadAt).TotalSeconds -ge 3) {
        break
      }
    }

    Write-Process "DevTools 事件采集完成，共 $($events.Count) 条"

    if ($events.Count -eq 0) {
      Add-Finding 'HAR' 'Warn' 'DevTools 未采集到网络事件'
      return
    }

    Write-Process "写入 HAR：$Har"
    New-HarFromCdpEvents -Events $events -TargetUrl $TargetUrl -OutPath $Har
    Add-Finding 'HAR' 'Info' "已生成 HAR：$Har"

    if (Test-Path $NetLog) {
      Add-Finding 'NetLog' 'Info' "已生成 Browser netlog：$NetLog"
    }
  }
  catch {
    Add-Finding 'HAR' 'Warn' "浏览器/HAR 采集失败：$($_.Exception.Message)"
  }
  finally {
    if ($ws) {
      try {
        $ws.CloseAsync(
          [System.Net.WebSockets.WebSocketCloseStatus]::NormalClosure,
          'done',
          [System.Threading.CancellationToken]::None
        ).GetAwaiter().GetResult()
      }
      catch {}

      $ws.Dispose()
    }

    if ($proc -and -not $proc.HasExited) {
      Start-Sleep -Seconds 2
      try { Stop-Process -Id $proc.Id -Force } catch {}
    }
  }
}

function Test-UrlHost {
  param(
    [string] $EntryUrl,
    [string] $HostName
  )

  if (-not $EntryUrl -or -not $HostName) { return $false }

  try {
    $u = [Uri]$EntryUrl
    return ($u.Host -ieq $HostName -or $u.Host.EndsWith('.' + $HostName, [StringComparison]::OrdinalIgnoreCase))
  }
  catch {
    return $false
  }
}

function Analyze-Har {
  param(
    [string] $Path,
    [string] $HostName
  )

  if (-not $Path -or -not (Test-Path $Path)) {
    Add-Finding 'HAR' 'Warn' "HAR 文件不存在：$Path"
    return
  }

  try {
    $har = Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json
  }
  catch {
    Add-Finding 'HAR' 'Warn' "HAR 解析失败：$($_.Exception.Message)"
    return
  }

  if ($har.log -and $har.log.entries) {
    $entries = @($har.log.entries)
  }
  else {
    $entries = @()
  }

  if ($entries.Count -eq 0) {
    Add-Finding 'HAR' 'Warn' 'HAR 中没有 entries'
    return
  }

  $allHosts = @($HostName)
  foreach ($e in $entries) {
    $redir = [string]$e.response.redirectURL
    if ($redir -and (Test-UrlHost $redir $HostName)) {
      try { $allHosts += ([Uri]$redir).Host } catch {}
    }
  }
  $allHosts = @($allHosts | Select-Object -Unique)

  $matched = @($entries | Where-Object {
    $hit = $false
    foreach ($h in $allHosts) {
      if (Test-UrlHost $_.request.url $h) {
        $hit = $true
        break
      }
    }
    $hit
  })

  if ($matched.Count -eq 0) {
    Add-Finding 'HAR' 'Error' "HAR 中没有指向 $HostName 的请求"
    return
  }

  Add-Finding 'HAR' 'Info' "HAR 中匹配到 $($matched.Count) 条相关请求"

  foreach ($e in $matched) {
    $u = [string]$e.request.url

    $err = ''
    if ($e._error) { $err = [string]$e._error }
    elseif ($e.response -and $e.response._error) { $err = [string]$e.response._error }
    elseif ($e._blockedReason) { $err = 'Blocked: ' + [string]$e._blockedReason }

    if ($err) {
      Add-Finding 'HAR' 'Error' ("{0} -> {1}；原始错误：{2}" -f $u, (Get-ErrorCause $err), $err)
      continue
    }

    $status = 0
    if ($e.response -and $e.response.status) {
      $status = [int]$e.response.status
    }

    if ($status -eq 0) {
      Add-Finding 'HAR' 'Error' "$u -> 状态码 0，请求未完成"
      continue
    }

    if ($status -ge 400) {
      $statusText = ''
      if ($e.response.statusText) { $statusText = [string]$e.response.statusText }
      Add-Finding 'HAR' 'Error' "$u -> HTTP $status $statusText"
      continue
    }

    $ms = 0
    if ($e.time) { $ms = [math]::Round([double]$e.time, 0) }

    Add-Finding 'HAR' 'OK' "$u -> HTTP $status，耗时 $ms ms"
  }

  $redirects = @($matched | Where-Object {
    $_.response -and [int]$_.response.status -ge 300 -and [int]$_.response.status -lt 400
  })

  if ($redirects.Count -gt 5) {
    Add-Finding 'HAR' 'Warn' "检测到 $($redirects.Count) 次重定向，疑似重定向循环"
  }

  foreach ($e in $matched) {
    if (-not $e.timings) { continue }

    $t = $e.timings
    $totalMs = 0
    if ($e.time) { $totalMs = [double]$e.time }
    if ($totalMs -le 0) { $totalMs = 5000 }

    $上限 = $totalMs + 5000

    if ($t.dns -gt 2000 -and $t.dns -lt $上限) {
      Add-Finding 'HAR' 'Warn' "$($e.request.url) DNS 耗时 $($t.dns) ms"
    }
    if ($t.connect -gt 3000 -and $t.connect -lt $上限) {
      Add-Finding 'HAR' 'Warn' "$($e.request.url) TCP 连接耗时 $($t.connect) ms"
    }
    if ($t.ssl -gt 3000 -and $t.ssl -lt $上限) {
      Add-Finding 'HAR' 'Warn' "$($e.request.url) TLS 握手耗时 $($t.ssl) ms"
    }
    if ($t.wait -gt 10000 -and $t.wait -lt $上限) {
      Add-Finding 'HAR' 'Warn' "$($e.request.url) 等待首包 $($t.wait) ms，服务端响应慢"
    }
  }
}

function Analyze-NetLog {
  param(
    [string] $Path,
    [string] $HostName
  )

  if (-not $Path -or -not (Test-Path $Path)) {
    $script:netLogEventsForReport = @()
    Add-Finding 'NetLog' 'Warn' "Browser netlog 文件不存在：$Path"
    return
  }

  $hostKey = $HostName
  if ($HostName -match '^[^\.]+\.([^\.]+)\.') {
    $hostKey = $Matches[1]
  }
  $hostPattern = [regex]::Escape($hostKey)

  $events = New-Object System.Collections.ArrayList
  $rawText = Get-Content $Path -Raw -Encoding UTF8
  $whole = $null

  try {
    $whole = $rawText | ConvertFrom-Json -ErrorAction Stop
  }
  catch {}

  if ($whole -and $whole.events) {
    foreach ($e in $whole.events) {
      $rawEvent = $e | ConvertTo-Json -Compress -Depth 8
      if ($rawEvent -match $hostPattern) {
        [void]$events.Add($e)
      }
    }
  }
  else {
    $reader = New-Object System.IO.StreamReader($Path)

    try {
      while (($line = $reader.ReadLine()) -ne $null) {
        if ($line -match $hostPattern) {
          $clean = $line.Trim().TrimEnd(',')
          if (-not $clean.StartsWith('{')) { continue }
          try {
            $o = $clean | ConvertFrom-Json
            [void]$events.Add($o)
          }
          catch {}
        }
      }
    }
    finally {
      $reader.Dispose()
    }
  }

  $script:netLogEventsForReport = @($events)

  if ($events.Count -eq 0) {
    Add-Finding 'NetLog' 'Warn' 'Browser netlog 中没有匹配目标站点的事件'
    return
  }

  Add-Finding 'NetLog' 'Info' "Browser netlog 匹配到 $($events.Count) 条相关事件"

  $foundErrors = $false

  foreach ($e in $events) {
    $p = $e.params
    if (-not $p) { continue }

    $err = $null

    if ($p.PSObject.Properties.Name -contains 'net_error') {
      $err = $p.net_error
    }
    elseif ($p.PSObject.Properties.Name -contains 'error') {
      $err = $p.error
    }
    elseif ($p.PSObject.Properties.Name -contains 'error_code') {
      $err = $p.error_code
    }

    if ($err -and ([string]$err -ne '0') -and ([string]$err -notmatch 'OK')) {
      $foundErrors = $true

      $who = ''
      if ($p.url) { $who = [string]$p.url }
      elseif ($p.host) { $who = [string]$p.host }
      elseif ($p.hostname) { $who = [string]$p.hostname }

      $type = [string]$e.type
      Add-Finding 'NetLog' 'Error' ("{0} {1} -> {2}；原始错误：{3}" -f $type, $who, (Get-ErrorCause ([string]$err)), $err)
    }
  }

  if (-not $foundErrors) {
    Add-Finding 'NetLog' 'OK' 'Browser netlog 中未发现目标站点的 net_error'
  }

  $proxyHits = 0
  foreach ($e in $events) {
    $raw = $e | ConvertTo-Json -Compress -Depth 8
    if ($raw -match 'proxy|PROXY|tunnel') {
      $proxyHits++
    }
  }

  if ($proxyHits -gt 0) {
    Add-Finding 'NetLog' 'Warn' "Browser netlog 中出现 $proxyHits 条代理/隧道相关事件，请检查系统代理或浏览器代理配置"
  }
}

function Analyze-PacketText {
  param(
    [string] $Path,
    [object[]] $Ips
  )

  if (-not $Path -or -not (Test-Path $Path)) {
    Add-Finding 'Packet' 'Warn' "抓包文本不存在：$Path"
    return
  }

  $lines = @(Get-Content $Path -ErrorAction SilentlyContinue)
  if ($lines.Count -eq 0) {
    Add-Finding 'Packet' 'Warn' '抓包文本为空'
    return
  }

  $v4 = @($Ips | Where-Object { $_ -match '^\d{1,3}(\.\d{1,3}){3}$' })

  $targetLines = New-Object System.Collections.ArrayList

  if ($v4.Count -gt 0) {
    foreach ($line in $lines) {
      foreach ($ip in $v4) {
        if ($line.Contains([string]$ip)) {
          [void]$targetLines.Add($line)
          break
        }
      }
    }
  }
  else {
    Add-Finding 'Packet' 'Warn' '未获得目标 IPv4 地址；pktmon 文本分析按 IPv4 匹配，结果可能不完整'
  }

  $dnsLines = @($lines | Where-Object { $_ -match 'UDP:\s*\d+\s*->\s*53|DNS' })

  Add-Finding 'Packet' 'Info' "抓包文本 $($lines.Count) 行，目标 IP 相关 $($targetLines.Count) 行，DNS 相关 $($dnsLines.Count) 行"

  if ($targetLines.Count -eq 0) {
    if ($dnsLines.Count -gt 0) {
      Add-Finding 'Packet' 'Warn' '有 DNS 查询但未见目标 IP 数据流：可能 DNS 结果被拦截、流量走代理、请求未真正发出或抓包未覆盖'
    }

    $genericSyn = @($lines | Where-Object { $_ -match 'SYN' -and $_ -notmatch 'ACK' })
    if ($genericSyn.Count -gt 0) {
      Add-Finding 'Packet' 'Warn' "抓包中可见 SYN，但无法关联到目标 IP，请检查 DNS 结果是否变化或是否经代理"
    }

    Add-Finding 'Packet' 'Error' "抓包中未发现目标 IP ($($v4 -join ', ')) 的任何流量"
    return
  }

  $syn    = @($targetLines | Where-Object { $_ -match 'SYN' -and $_ -notmatch 'ACK' })
  $synack = @($targetLines | Where-Object { $_ -match 'SYN' -and $_ -match 'ACK' })
  $rst    = @($targetLines | Where-Object { $_ -match 'RST|Reset' })
  $drop   = @($targetLines | Where-Object { $_ -match 'Drop|DROP|dropped' })

  if ($syn.Count -gt 0 -and $synack.Count -eq 0) {
    Add-Finding 'Packet' 'Error' '看到 SYN 但未见 SYN-ACK：目标端口不可达、防火墙丢包或服务未监听'
  }
  elseif ($synack.Count -gt 0) {
    Add-Finding 'Packet' 'OK' '看到 SYN-ACK：目标 TCP 端口有响应'
  }

  if ($rst.Count -gt 0) {
    Add-Finding 'Packet' 'Error' '看到 RST：连接被对端或中间设备重置'
  }

  if ($drop.Count -gt 0) {
    Add-Finding 'Packet' 'Error' '看到丢包记录：可能存在防火墙/NAT/驱动丢弃'
  }

  if ($syn.Count -eq 0 -and $synack.Count -eq 0) {
    Add-Finding 'Packet' 'Info' '目标 IP 有流量但未见 TCP 握手特征，可能使用已有连接、UDP 或抓包截断'
  }
}

function Get-HtmlEncoded {
  param([object] $Value)

  if ($null -eq $Value) { return '' }
  return [System.Net.WebUtility]::HtmlEncode([string]$Value)
}

function Get-HttpStatusText {
  param(
    [int] $Code,
    [string] $Text
  )

  if ($Text) { return $Text }

  switch ($Code) {
    200 { return 'OK' }
    201 { return 'Created' }
    204 { return 'No Content' }
    206 { return 'Partial Content' }
    301 { return 'Moved Permanently' }
    302 { return 'Found' }
    304 { return 'Not Modified' }
    307 { return 'Temporary Redirect' }
    308 { return 'Permanent Redirect' }
    400 { return 'Bad Request' }
    401 { return 'Unauthorized' }
    403 { return 'Forbidden' }
    404 { return 'Not Found' }
    405 { return 'Method Not Allowed' }
    408 { return 'Request Timeout' }
    429 { return 'Too Many Requests' }
    500 { return 'Internal Server Error' }
    502 { return 'Bad Gateway' }
    503 { return 'Service Unavailable' }
    504 { return 'Gateway Timeout' }
    default { return '' }
  }
}

function Get-HarEntriesForReport {
  param([string] $Path)

  if (-not $Path -or -not (Test-Path $Path)) { return @() }

  try {
    $har = Get-Content $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    if ($har.log -and $har.log.entries) {
      return @($har.log.entries)
    }
  }
  catch {}

  return @()
}

function Get-HarHeaderTableHtml {
  param($Headers)

  $sb = New-Object System.Text.StringBuilder
  [void]$sb.AppendLine('<table class="kv">')

  if ($Headers) {
    foreach ($h in $Headers) {
      [void]$sb.AppendLine(('<tr><th>{0}</th><td>{1}</td></tr>' -f (Get-HtmlEncoded $h.name), (Get-HtmlEncoded $h.value)))
    }
  }

  [void]$sb.AppendLine('</table>')
  return $sb.ToString()
}

function Get-HarRemoteAddress {
  param($Entry)

  $ip = ''
  $port = ''

  if ($Entry.serverIPAddress) {
    $ip = [string]$Entry.serverIPAddress
  }
  elseif ($Entry.response -and $Entry.response._remoteIPAddress) {
    $ip = [string]$Entry.response._remoteIPAddress
  }

  if ($Entry.connection) {
    $port = [string]$Entry.connection
  }
  elseif ($Entry.response -and $Entry.response._remotePort) {
    $port = [string]$Entry.response._remotePort
  }

  if ($ip -and $port) { return ("{0}:{1}" -f $ip, $port) }
  return $ip
}

function Get-HarReferrerPolicy {
  param($Entry)

  if ($Entry.response -and $Entry.response.headers) {
    foreach ($h in $Entry.response.headers) {
      if ($h.name -ieq 'Referrer-Policy') {
        return [string]$h.value
      }
    }
  }

  return ''
}

function New-HtmlReport {
  param(
    [string] $OutPath,
    [string] $TargetUrl,
    [string] $TargetHost,
    [string] $WorkDir,
    [string] $HarPath,
    [string] $NetLogPath,
    [object[]] $HarEntries,
    [object[]] $NetLogEvents,
    [string] $ConclusionText,
    [bool] $Accessible
  )

  Write-Process "开始生成 HTML 报告：$OutPath"
  $sb = New-Object System.Text.StringBuilder

  [void]$sb.AppendLine('<!DOCTYPE html>')
  [void]$sb.AppendLine('<html lang="zh-CN">')
  [void]$sb.AppendLine('<head>')
  [void]$sb.AppendLine('<meta charset="utf-8">')
  [void]$sb.AppendLine('<title>SiteDiag 报告</title>')
  [void]$sb.AppendLine('<style>')
  [void]$sb.AppendLine('body{font-family:Segoe UI,Microsoft YaHei,Arial,sans-serif;margin:24px;color:#222;background:#f7f8fa}')
  [void]$sb.AppendLine('h1{font-size:24px;margin-bottom:8px}')
  [void]$sb.AppendLine('h2{font-size:18px;margin-top:28px;border-left:4px solid #1677ff;padding-left:8px}')
  [void]$sb.AppendLine('h3{font-size:14px;margin:14px 0 6px;color:#444}')
  [void]$sb.AppendLine('.card{background:#fff;border:1px solid #e5e6eb;border-radius:8px;padding:16px;margin-bottom:16px}')
  [void]$sb.AppendLine('table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}')
  [void]$sb.AppendLine('th,td{border:1px solid #e5e6eb;padding:6px 10px;text-align:left;vertical-align:top}')
  [void]$sb.AppendLine('th{background:#fafafa;width:180px}')
  [void]$sb.AppendLine('table.findings th{width:auto;background:#f0f2f5}')
  [void]$sb.AppendLine('.mono{font-family:Consolas,monospace;word-break:break-all;font-size:12px}')
  [void]$sb.AppendLine('.OK{color:#067d17}.Info{color:#1677ff}.Warn{color:#ad6800}.Error{color:#a8071a;font-weight:bold}')
  [void]$sb.AppendLine('details{background:#fff;border:1px solid #e5e6eb;border-radius:6px;margin:8px 0;padding:8px 12px}')
  [void]$sb.AppendLine('summary{cursor:pointer;font-weight:600;color:#1677ff;word-break:break-all}')
  [void]$sb.AppendLine('.conclusion-ok{color:#067d17;font-weight:bold;font-size:16px}')
  [void]$sb.AppendLine('.conclusion-bad{color:#a8071a;font-weight:bold;font-size:16px}')
  [void]$sb.AppendLine('</style>')
  [void]$sb.AppendLine('</head>')
  [void]$sb.AppendLine('<body>')

  [void]$sb.AppendLine('<h1>SiteDiag 网站访问诊断报告</h1>')
  [void]$sb.AppendLine('<div class="card">')
  [void]$sb.AppendLine('<table class="kv">')
  $harSizeText = '-'
  if ($HarPath -and (Test-Path $HarPath)) {
    $harSizeText = '{0:N0} bytes' -f (Get-Item $HarPath).Length
  }
  $netSizeText = '-'
  if ($NetLogPath -and (Test-Path $NetLogPath)) {
    $netSizeText = '{0:N0} bytes' -f (Get-Item $NetLogPath).Length
  }

  [void]$sb.AppendLine(('<tr><th>目标 URL</th><td>{0}</td></tr>' -f (Get-HtmlEncoded $TargetUrl)))
  [void]$sb.AppendLine(('<tr><th>目标主机</th><td>{0}</td></tr>' -f (Get-HtmlEncoded $TargetHost)))
  [void]$sb.AppendLine(('<tr><th>检查时间</th><td>{0}</td></tr>' -f (Get-HtmlEncoded (Get-Date))))
  [void]$sb.AppendLine(('<tr><th>工作目录</th><td>{0}</td></tr>' -f (Get-HtmlEncoded $WorkDir)))
  [void]$sb.AppendLine(('<tr><th>HAR 文件</th><td class="mono">{0}（{1}）</td></tr>' -f (Get-HtmlEncoded $HarPath), (Get-HtmlEncoded $harSizeText)))
  [void]$sb.AppendLine(('<tr><th>Browser netlog 文件</th><td class="mono">{0}（{1}）</td></tr>' -f (Get-HtmlEncoded $NetLogPath), (Get-HtmlEncoded $netSizeText)))
  $conclusionClass = if ($Accessible) { 'conclusion-ok' } else { 'conclusion-bad' }
  [void]$sb.AppendLine(('<tr><th>最终结论</th><td class="{0}">{1}</td></tr>' -f $conclusionClass, (Get-HtmlEncoded $ConclusionText)))
  [void]$sb.AppendLine('</table>')
  [void]$sb.AppendLine('</div>')

  [void]$sb.AppendLine('<h2>分析发现</h2>')
  [void]$sb.AppendLine('<table class="findings">')
  [void]$sb.AppendLine('<thead><tr><th>时间</th><th>来源</th><th>级别</th><th>说明</th></tr></thead>')
  [void]$sb.AppendLine('<tbody>')
  foreach ($f in $script:findings) {
    [void]$sb.AppendLine(('<tr><td>{0}</td><td>{1}</td><td class="{2}">{2}</td><td>{3}</td></tr>' -f `
      (Get-HtmlEncoded $f.Time.ToString('HH:mm:ss')),
      (Get-HtmlEncoded $f.Source),
      (Get-HtmlEncoded $f.Level),
      (Get-HtmlEncoded $f.Message)))
  }
  [void]$sb.AppendLine('</tbody>')
  [void]$sb.AppendLine('</table>')

  [void]$sb.AppendLine('<h2>HAR 请求明细（DevTools 风格）</h2>')
  [void]$sb.AppendLine('<div class="card">')
  [void]$sb.AppendLine(('<p>共 {0} 条请求。点击展开查看“常规 / 响应标头 / 请求标头”。</p>' -f $HarEntries.Count))

  foreach ($e in $HarEntries) {
    $method = ''
    $url = ''
    $status = 0
    $statusText = ''

    if ($e.request) {
      if ($e.request.method) { $method = [string]$e.request.method }
      if ($e.request.url) { $url = [string]$e.request.url }
    }

    if ($e.response) {
      if ($e.response.status) { $status = [int]$e.response.status }
      $rawStatusText = ''
      if ($e.response.statusText) { $rawStatusText = [string]$e.response.statusText }
      $statusText = Get-HttpStatusText -Code $status -Text $rawStatusText
    }

    $summary = "{0} {1} - {2} {3}" -f $method, $status, $statusText, $url
    [void]$sb.AppendLine('<details>')
    [void]$sb.AppendLine(('<summary>{0}</summary>' -f (Get-HtmlEncoded $summary)))

    [void]$sb.AppendLine('<h3>常规</h3>')
    [void]$sb.AppendLine('<table class="kv">')
    [void]$sb.AppendLine(('<tr><th>请求 URL</th><td>{0}</td></tr>' -f (Get-HtmlEncoded $url)))
    [void]$sb.AppendLine(('<tr><th>Request Method</th><td>{0}</td></tr>' -f (Get-HtmlEncoded $method)))
    [void]$sb.AppendLine(('<tr><th>Status Code</th><td>{0} {1}</td></tr>' -f $status, (Get-HtmlEncoded $statusText)))
    [void]$sb.AppendLine(('<tr><th>Remote Address</th><td>{0}</td></tr>' -f (Get-HtmlEncoded (Get-HarRemoteAddress $e))))
    [void]$sb.AppendLine(('<tr><th>Referrer Policy</th><td>{0}</td></tr>' -f (Get-HtmlEncoded (Get-HarReferrerPolicy $e))))

    $timeText = ''
    if ($e.time) { $timeText = [string]$e.time }
    $timingText = ''
    if ($e.timings) {
      $timingText = $e.timings | ConvertTo-Json -Compress -Depth 5
    }
    [void]$sb.AppendLine(('<tr><th>Time / Timings</th><td>{0} ms<br>{1}</td></tr>' -f (Get-HtmlEncoded $timeText), (Get-HtmlEncoded $timingText)))
    [void]$sb.AppendLine('</table>')

    [void]$sb.AppendLine('<h3>响应标头</h3>')
    [void]$sb.AppendLine((Get-HarHeaderTableHtml $e.response.headers))

    [void]$sb.AppendLine('<h3>请求标头</h3>')
    [void]$sb.AppendLine((Get-HarHeaderTableHtml $e.request.headers))

    [void]$sb.AppendLine('</details>')
  }

  [void]$sb.AppendLine('</div>')

  [void]$sb.AppendLine('<h2>Browser network log 事件明细</h2>')
  [void]$sb.AppendLine('<div class="card">')
  [void]$sb.AppendLine(('<p>文件：<span class="mono">{0}</span>；共匹配 {1} 条事件。</p>' -f (Get-HtmlEncoded $NetLogPath), $NetLogEvents.Count))
  [void]$sb.AppendLine('<table class="findings">')
  [void]$sb.AppendLine('<thead><tr><th>时间</th><th>类型</th><th>来源</th><th>参数摘要</th></tr></thead>')
  [void]$sb.AppendLine('<tbody>')

  foreach ($ev in $NetLogEvents) {
    $evTime = ''
    $evType = ''
    $evSource = ''
    $evParams = ''

    if ($ev.time) { $evTime = [string]$ev.time }
    if ($ev.type) { $evType = [string]$ev.type }
    if ($ev.source) { $evSource = $ev.source | ConvertTo-Json -Compress -Depth 4 }
    if ($ev.params) { $evParams = $ev.params | ConvertTo-Json -Compress -Depth 6 }

    if ($evParams.Length -gt 800) {
      $evParams = $evParams.Substring(0, 800) + '...'
    }

    [void]$sb.AppendLine(('<tr><td class="mono">{0}</td><td>{1}</td><td class="mono">{2}</td><td class="mono">{3}</td></tr>' -f `
      (Get-HtmlEncoded $evTime),
      (Get-HtmlEncoded $evType),
      (Get-HtmlEncoded $evSource),
      (Get-HtmlEncoded $evParams)))
  }

  [void]$sb.AppendLine('</tbody>')
  [void]$sb.AppendLine('</table>')
  [void]$sb.AppendLine('</div>')

  [void]$sb.AppendLine('<p style="color:#888;font-size:12px">由 PowerShell SiteDiag 生成。</p>')
  [void]$sb.AppendLine('</body>')
  [void]$sb.AppendLine('</html>')

  $sb.ToString() | Set-Content -Path $OutPath -Encoding UTF8
  Write-Process "HTML 报告已写入：$OutPath"
}

function Get-SafeFolderName {
  param([string] $Name)

  $safe = $Name -replace '[^A-Za-z0-9]+', '_'
  return $safe.Trim('_')
}

function New-MultiSiteHtmlReport {
  param(
    [string] $OutPath,
    [string] $RootDir,
    [string] $Stamp,
    [object[]] $Results
  )

  Write-Process "生成多站点汇总 HTML：$OutPath"
  $sb = New-Object System.Text.StringBuilder

  [void]$sb.AppendLine('<!DOCTYPE html>')
  [void]$sb.AppendLine('<html lang="zh-CN">')
  [void]$sb.AppendLine('<head>')
  [void]$sb.AppendLine('<meta charset="utf-8">')
  [void]$sb.AppendLine('<title>SiteDiag 多站点报告</title>')
  [void]$sb.AppendLine('<style>')
  [void]$sb.AppendLine('body{font-family:Segoe UI,Microsoft YaHei,Arial,sans-serif;margin:24px;color:#222;background:#f7f8fa}')
  [void]$sb.AppendLine('h1{font-size:24px}')
  [void]$sb.AppendLine('h2{font-size:18px;margin-top:28px;border-left:4px solid #1677ff;padding-left:8px}')
  [void]$sb.AppendLine('table{border-collapse:collapse;width:100%;background:#fff;font-size:13px}')
  [void]$sb.AppendLine('th,td{border:1px solid #e5e6eb;padding:6px 10px;text-align:left;vertical-align:top}')
  [void]$sb.AppendLine('th{background:#fafafa}')
  [void]$sb.AppendLine('.OK{color:#067d17}.Info{color:#1677ff}.Warn{color:#ad6800}.Error{color:#a8071a;font-weight:bold}')
  [void]$sb.AppendLine('.mono{font-family:Consolas,monospace;word-break:break-all;font-size:12px}')
  [void]$sb.AppendLine('</style>')
  [void]$sb.AppendLine('</head>')
  [void]$sb.AppendLine('<body>')

  [void]$sb.AppendLine('<h1>SiteDiag 多站点诊断汇总报告</h1>')
  [void]$sb.AppendLine(('<p>运行时间：{0}；站点数：{1}；根目录：<span class="mono">{2}</span></p>' -f (Get-Date), $Results.Count, (Get-HtmlEncoded $RootDir)))

  [void]$sb.AppendLine('<h2>站点汇总</h2>')
  [void]$sb.AppendLine('<table>')
  [void]$sb.AppendLine('<thead><tr><th>#</th><th>URL</th><th>主机</th><th>结论</th><th>单站报告</th></tr></thead>')
  [void]$sb.AppendLine('<tbody>')

  for ($i = 0; $i -lt $Results.Count; $i++) {
    $r = $Results[$i]
    $rel = ''
    if ($r.HtmlReport) {
      $rel = [string]$r.HtmlReport
      if ($rel.StartsWith($RootDir)) {
        $rel = $rel.Substring($RootDir.Length).TrimStart('\', '/')
      }
      $rel = $rel.Replace('\', '/')
    }

    $class = if ($r.Accessible) { 'OK' } else { 'Error' }

    [void]$sb.AppendLine(('<tr><td>{0}</td><td class="mono">{1}</td><td>{2}</td><td class="{3}">{4}</td><td><a href="{5}">打开</a></td></tr>' -f `
      ($i + 1),
      (Get-HtmlEncoded $r.Url),
      (Get-HtmlEncoded $r.Host),
      $class,
      (Get-HtmlEncoded $r.Conclusion),
      (Get-HtmlEncoded $rel)))
  }

  [void]$sb.AppendLine('</tbody>')
  [void]$sb.AppendLine('</table>')

  [void]$sb.AppendLine('<h2>全部发现</h2>')
  [void]$sb.AppendLine('<table>')
  [void]$sb.AppendLine('<thead><tr><th>站点</th><th>时间</th><th>来源</th><th>级别</th><th>说明</th></tr></thead>')
  [void]$sb.AppendLine('<tbody>')

  foreach ($r in $Results) {
    foreach ($f in @($r.Findings)) {
      [void]$sb.AppendLine(('<tr><td class="mono">{0}</td><td>{1}</td><td>{2}</td><td class="{3}">{3}</td><td>{4}</td></tr>' -f `
        (Get-HtmlEncoded $r.Url),
        (Get-HtmlEncoded $f.Time),
        (Get-HtmlEncoded $f.Source),
        (Get-HtmlEncoded $f.Level),
        (Get-HtmlEncoded $f.Message)))
    }
  }

  [void]$sb.AppendLine('</tbody>')
  [void]$sb.AppendLine('</table>')
  [void]$sb.AppendLine('<p style="color:#888;font-size:12px">由 PowerShell SiteDiag 生成。</p>')
  [void]$sb.AppendLine('</body>')
  [void]$sb.AppendLine('</html>')

  $sb.ToString() | Set-Content -Path $OutPath -Encoding UTF8
  Write-Process "多站点汇总 HTML 已写入：$OutPath"
}

function Invoke-MultiSiteDiagnosis {
  $scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
  $runStamp = if ($ResultStamp) { $ResultStamp } else { Get-Date -Format 'yyyyMMdd_HHmmss' }
  $rootDir = if ($WorkDir) { $WorkDir } else { Join-Path $scriptDir ("SiteDiagMulti_" + $runStamp) }

  if (-not (Test-Path $rootDir)) {
    New-Item -ItemType Directory -Path $rootDir -Force | Out-Null
  }
  $rootDir = (Resolve-Path $rootDir).Path

  Write-Process "多站点检测开始，站点数：$($Url.Count)"
  Write-Process "汇总根目录：$rootDir"

  $results = @()

  for ($i = 0; $i -lt $Url.Count; $i++) {
    $u = [string]$Url[$i]

    $siteUri = $null
    try {
      $probe = $u
      if ($probe -notmatch '^[a-zA-Z][a-zA-Z0-9+.-]*://') { $probe = 'https://' + $probe }
      $siteUri = [Uri]$probe
    }
    catch {}

    $hostPart = if ($siteUri) { $siteUri.Host } else { ('site' + ($i + 1)) }
    $siteFolder = Get-SafeFolderName $hostPart
    if (-not $siteFolder) { $siteFolder = ('site' + ($i + 1)) }
    $siteDir = Join-Path $rootDir ("Site_{0:d2}_{1}" -f ($i + 1), $siteFolder)

    if (-not (Test-Path $siteDir)) {
      New-Item -ItemType Directory -Path $siteDir -Force | Out-Null
    }

    Write-Process ("[{0}/{1}] 开始检测：{2}" -f ($i + 1), $Url.Count, $u)

    $childArgs = @(
      '-NoProfile'
      '-ExecutionPolicy'
      'Bypass'
      '-File'
      $PSCommandPath
      '-Url'
      $u
      '-WorkDir'
      $siteDir
      '-CaptureSeconds'
      [string]$CaptureSeconds
      '-DebugPort'
      [string]($DebugPort + $i)
      '-ResultStamp'
      $runStamp
    )

    if ($HarPath -and $i -lt $HarPath.Count) {
      $childArgs += @('-HarPath', [string]$HarPath[$i])
    }
    if ($NetLogPath -and $i -lt $NetLogPath.Count) {
      $childArgs += @('-NetLogPath', [string]$NetLogPath[$i])
    }
    if ($BrowserPath) {
      $childArgs += @('-BrowserPath', $BrowserPath)
    }
    if ($SkipPacketCapture) {
      $childArgs += '-SkipPacketCapture'
    }
    if ($AllowProfileDir) {
      $childArgs += '-AllowProfileDir'
    }

    & powershell @childArgs

    Write-Process ("[{0}/{1}] 检测结束：{2}" -f ($i + 1), $Url.Count, $u)

    $summaryFile = @(Get-ChildItem -Path $siteDir -Filter 'summary_*.json' -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 1)
    if ($summaryFile.Count -gt 0) {
      try {
        $results += Get-Content $summaryFile[0].FullName -Raw -Encoding UTF8 | ConvertFrom-Json
      }
      catch {
        Write-Process "解析单站汇总失败：$($summaryFile[0].FullName)"
      }
    }
  }

  $multiHtml = Join-Path $rootDir ("report_{0}_all.html" -f $runStamp)
  $multiTxt = Join-Path $rootDir ("report_{0}_all.txt" -f $runStamp)

  New-MultiSiteHtmlReport -OutPath $multiHtml -RootDir $rootDir -Stamp $runStamp -Results $results

  $txtLines = @("多站点诊断汇总：$runStamp", "根目录：$rootDir", "")
  foreach ($r in $results) {
    $txtLines += ("[{0}] {1} -> {2}" -f ($r.Accessible), $r.Url, $r.Conclusion)
    foreach ($f in @($r.Findings)) {
      $txtLines += ("  [{0}] [{1}] {2}" -f $f.Source, $f.Level, $f.Message)
    }
  }
  $txtLines | Set-Content -Path $multiTxt -Encoding UTF8

  Write-Process "多站点检测结束"
  Write-Host ""
  Write-Host "多站点 HTML 报告：$multiHtml" -ForegroundColor Cyan
  Write-Host "多站点 TXT 报告 ：$multiTxt" -ForegroundColor Cyan
}

# ---------------- 主流程 ----------------

$expandedUrls = New-Object System.Collections.Generic.List[string]
foreach ($u in $Url) {
  foreach ($part in ([string]$u -split ',')) {
    $t = $part.Trim()
    if ($t) { [void]$expandedUrls.Add($t) }
  }
}
$Url = @($expandedUrls)

if ($HarPath) {
  $expandedHar = New-Object System.Collections.Generic.List[string]
  foreach ($p in $HarPath) {
    foreach ($part in ([string]$p -split ',')) {
      $t = $part.Trim()
      if ($t) { [void]$expandedHar.Add($t) }
    }
  }
  $HarPath = @($expandedHar)
}

if ($NetLogPath) {
  $expandedNet = New-Object System.Collections.Generic.List[string]
  foreach ($p in $NetLogPath) {
    foreach ($part in ([string]$p -split ',')) {
      $t = $part.Trim()
      if ($t) { [void]$expandedNet.Add($t) }
    }
  }
  $NetLogPath = @($expandedNet)
}

if ($Url.Count -gt 1) {
  Invoke-MultiSiteDiagnosis
  exit
}

$Url = [string]$Url
if ($HarPath) { $HarPath = [string]$HarPath[0] }
if ($NetLogPath) { $NetLogPath = [string]$NetLogPath[0] }

try {
  $TargetUrl = Normalize-Url $Url
  $TargetUri = [Uri]$TargetUrl
  $TargetHost = $TargetUri.Host
}
catch {
  Write-Error $_.Exception.Message
  exit 1
}

$scriptDir = if ($PSScriptRoot) { $PSScriptRoot } else { Split-Path -Parent $MyInvocation.MyCommand.Definition }
$resultStamp = if ($ResultStamp) { $ResultStamp } else { Get-Date -Format 'yyyyMMdd_HHmmss' }

if (-not $WorkDir) {
  $WorkDir = Join-Path $scriptDir ("SiteDiag_" + $resultStamp)
}

if (-not (Test-Path $WorkDir)) {
  New-Item -ItemType Directory -Path $WorkDir -Force | Out-Null
}
$WorkDir = (Resolve-Path $WorkDir).Path

if ($HarPath -and -not (Test-Path $HarPath)) { throw "HAR 文件不存在：$HarPath" }
if ($NetLogPath -and -not (Test-Path $NetLogPath)) { throw "Browser netlog 文件不存在：$NetLogPath" }

$harAnalyze = if ($HarPath) { (Resolve-Path $HarPath).Path } else { Join-Path $WorkDir ("har_$resultStamp.json") }
$harGenerate = if ($HarPath) { Join-Path $WorkDir ("har.generated_$resultStamp.json") } else { $harAnalyze }

$netAnalyze = if ($NetLogPath) { (Resolve-Path $NetLogPath).Path } else { Join-Path $WorkDir ("netlog_$resultStamp.json") }
$netGenerate = if ($NetLogPath) { Join-Path $WorkDir ("netlog.generated_$resultStamp.json") } else { $netAnalyze }

$etlPath = Join-Path $WorkDir ("pktmon_$resultStamp.etl")
$txtPath = Join-Path $WorkDir ("pktmon_$resultStamp.txt")
$reportPath = Join-Path $WorkDir ("report_$resultStamp.txt")
$htmlReportPath = Join-Path $WorkDir ("report_$resultStamp.html")

Write-Process "诊断开始"
Write-Process "脚本目录：$scriptDir"
Write-Process "URL 规范化完成：$TargetUrl"
Write-Process "结果目录就绪：$WorkDir"
Write-Process "结果文件时间戳：$resultStamp"

Write-Host "目标 URL : $TargetUrl" -ForegroundColor Cyan
Write-Host "目标主机 : $TargetHost" -ForegroundColor Cyan
Write-Host "工作目录 : $WorkDir" -ForegroundColor Cyan
Write-Host ""

$ips = @()
$activeOk = $false
$packetText = $null
$captureStarted = $false

try {
  Write-Process "准备启动网络包捕获"
  $captureStarted = Start-PacketCapture -EtlPath $etlPath
  Write-Process "网络包捕获状态：$captureStarted"

  Write-Process "开始 DNS 解析：$TargetHost"
  $ips = @(Resolve-TargetIps -HostName $TargetHost)
  Write-Process "DNS 解析完成，共 $($ips.Count) 条记录"

  Write-Process "开始 PowerShell 直连探测"
  $activeOk = Invoke-ActiveProbe -TargetUrl $TargetUrl
  Write-Process "直连探测完成：$activeOk"

  if ((-not $HarPath) -or (-not $NetLogPath)) {
    Write-Process "开始查找 Edge/Chrome"
    $browser = Find-Browser -Custom $BrowserPath
    Write-Process "浏览器路径：$browser"

    if ($browser) {
      Write-Process "启动无头浏览器并采集 HAR / Browser netlog"
      New-BrowserArtifacts `
        -Browser $browser `
        -TargetUrl $TargetUrl `
        -NetLog $netGenerate `
        -Har $harGenerate `
        -Port $DebugPort `
        -Seconds ([math]::Max(10, $CaptureSeconds - 4)) `
        -AllowProfileDir:$AllowProfileDir
      Write-Process "浏览器采集结束"
    }
    else {
      Add-Finding 'HAR' 'Warn' '未找到 Edge/Chrome，跳过浏览器 HAR 生成'
      Add-Finding 'NetLog' 'Warn' '未找到 Edge/Chrome，跳过 Browser netlog 生成'
    }
  }
  else {
    Add-Finding 'HAR' 'Info' "使用已有 HAR：$harAnalyze"
    Add-Finding 'NetLog' 'Info' "使用已有 Browser netlog：$netAnalyze"
    Write-Process "复用外部提供的 HAR 与 Browser netlog"
  }
}
finally {
  if ($captureStarted) {
    Write-Process "停止网络包捕获并格式化文本"
    $packetText = Stop-PacketCapture -EtlPath $etlPath -TxtPath $txtPath
    Write-Process "抓包文本：$packetText"
  }
}

Write-Process "开始分析网络包"
Analyze-PacketText -Path $packetText -Ips $ips
Write-Process "网络包分析完成"

Write-Process "开始分析 HAR"
Analyze-Har -Path $harAnalyze -HostName $TargetHost
Write-Process "HAR 分析完成"

Write-Process "开始分析 Browser netlog"
Analyze-NetLog -Path $netAnalyze -HostName $TargetHost
Write-Process "Browser netlog 分析完成"

Write-Process "开始汇总结论"
$allErrors = @($script:findings | Where-Object { $_.Level -eq 'Error' -and $_.Source -ne 'Summary' })
$harOk = @($script:findings | Where-Object { $_.Source -eq 'HAR' -and $_.Level -eq 'OK' }).Count -gt 0
$netOk = @($script:findings | Where-Object { $_.Source -eq 'NetLog' -and $_.Level -eq 'OK' }).Count -gt 0
$browserErrors = @($allErrors | Where-Object { $_.Source -in @('HAR', 'NetLog') })

$accessible = $activeOk -or $harOk -or $netOk

if ($accessible) {
  Add-Finding 'Summary' 'OK' "结论：可以确认访问到 $TargetUrl"

  if ($browserErrors.Count -gt 0) {
    Add-Finding 'Summary' 'Warn' '但浏览器视角存在异常，请重点关注上方 [HAR]/[NetLog] 的错误项'
  }
}
else {
  Add-Finding 'Summary' 'Error' "结论：未能确认可访问 $TargetUrl"

  if ($allErrors.Count -eq 0) {
    Add-Finding 'Summary' 'Warn' '未捕获到明确错误；可能是抓包权限不足、日志不足或 URL 不匹配，请以管理员运行并增大 CaptureSeconds'
  }
  else {
    foreach ($e in $allErrors) {
      Add-Finding 'Summary' 'Warn' ("原因[{0}]：{1}" -f $e.Source, $e.Message)
    }
  }
}

$summaryFinding = @($script:findings | Where-Object { $_.Source -eq 'Summary' } | Select-Object -Last 1)
$conclusionText = if ($summaryFinding) { $summaryFinding.Message } else { "可访问性：$accessible" }

Write-Process "开始生成 TXT 报告"
$reportLines = @(
  "目标 URL : $TargetUrl"
  "目标主机 : $TargetHost"
  "检查时间 : $(Get-Date)"
  "工作目录 : $WorkDir"
  ""
)

$reportLines += @($script:findings | ForEach-Object {
  "[{0}] [{1}] [{2}] {3}" -f $_.Time.ToString('HH:mm:ss'), $_.Source, $_.Level, $_.Message
})

$reportLines | Set-Content -Path $reportPath -Encoding UTF8
Write-Process "TXT 报告已写入：$reportPath"

Write-Process "读取 HAR 明细用于 HTML 报告"
$harEntriesForReport = @(Get-HarEntriesForReport -Path $harAnalyze)
Write-Process "HAR 明细条数：$($harEntriesForReport.Count)"

New-HtmlReport `
  -OutPath $htmlReportPath `
  -TargetUrl $TargetUrl `
  -TargetHost $TargetHost `
  -WorkDir $WorkDir `
  -HarPath $harAnalyze `
  -NetLogPath $netAnalyze `
  -HarEntries $harEntriesForReport `
  -NetLogEvents @($script:netLogEventsForReport) `
  -ConclusionText $conclusionText `
  -Accessible $accessible

$summaryObj = [ordered]@{
  Url        = $TargetUrl
  Host       = $TargetHost
  Accessible = [bool]$accessible
  Conclusion = $conclusionText
  HarPath    = $harAnalyze
  NetLogPath = $netAnalyze
  HtmlReport = $htmlReportPath
  TxtReport  = $reportPath
  Findings   = @($script:findings | ForEach-Object {
    [ordered]@{
      Time    = $_.Time.ToString('yyyy-MM-dd HH:mm:ss')
      Source  = $_.Source
      Level   = $_.Level
      Message = $_.Message
    }
  })
}

$summaryPath = Join-Path $WorkDir ("summary_$resultStamp.json")
$summaryObj | ConvertTo-Json -Depth 12 | Set-Content -Path $summaryPath -Encoding UTF8
Write-Process "单站汇总 JSON 已写入：$summaryPath"

Write-Process "诊断结束"
Write-Host ""
Write-Host "HAR 文件        ：$harAnalyze" -ForegroundColor Cyan
Write-Host "Browser netlog  ：$netAnalyze" -ForegroundColor Cyan
Write-Host "HTML 报告       ：$htmlReportPath" -ForegroundColor Cyan
Write-Host "TXT 报告        ：$reportPath" -ForegroundColor Cyan
$script:findings | Select-Object Source, Level, Message | Format-Table -AutoSize -Wrap | Out-Host
