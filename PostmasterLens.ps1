<#
  APP-PostmasterLens — расследование почтовых инцидентов и Threat Hunting в MS Exchange (on-prem).

  GUI (WinForms) поверх удалённого PowerShell Exchange. Включает весь функционал OIB-Mail.ps1
  (проверка прав RBAC, поиск ящика, период и фильтры, журнал доставки, оценка поиска,
  выгрузка PST + SHA256, состояние и очистка выгрузок) и добавляет:
    - маршрут письма по MessageId и «охват» (кому доставлено);
    - охоту по журналу доставки: кампании, похожие (lookalike) домены, новые домены,
      всплески исходящих (скомпрометированные учётки), свои домены с внешних IP, ошибки доставки;
    - поиск IOC (адреса, домены, IP, MessageId, темы; понимает «обезвреженные» hxxp / [.]);
    - разбор заголовков и .eml: SPF/DKIM/DMARC, подмена From/Reply-To, маршрут Received,
      ссылки, вложения (SHA256, тип по содержимому, макросы, двойные расширения, HTML-smuggling);
    - проверку ящиков на признаки компрометации (пересылка, правила, делегирование);
    - поиск по нескольким ящикам, копирование найденного в ящик-доказательство,
      удаление фишинга с обязательной копией;
    - журналы аудита администраторов и доступа к ящикам.
  Версия 2.0 добавляет: аудит закрепления (правила транспорта, коннекторы, журналирование, роли,
  пересылка, правила входящих всей организации), снимки конфигурации и сравнение, готовые правила по
  журналу аудита админов, постоянный список IOC, глубокий разбор вложений (архив в архиве, ISO, OneNote,
  HTML-smuggling, QR-письма, пароль в тексте, YARA), отчёт по инциденту, охоту по расписанию для SIEM,
  проверку версии Exchange и защиты (Extended Protection, AMSI, сертификаты), хэш-цепочку протокола.

  Запуск:          PostmasterLens.cmd
                   или: powershell -ExecutionPolicy Bypass -STA -File .\PostmasterLens.ps1
  Самопроверка:    powershell -ExecutionPolicy Bypass -File .\PostmasterLens.ps1 -SelfTest
                   (без Exchange и без окна: проверяет логику анализа на тестовых данных)
  Демо-снимки:     powershell -ExecutionPolicy Bypass -STA -File .\PostmasterLens.ps1 -Screenshots .\shots
                   (без Exchange: окно заполняется вымышленными данными, каждая вкладка сохраняется в PNG)
  Анализ письма:   powershell -ExecutionPolicy Bypass -File .\PostmasterLens.ps1 -AnalyzeEml .\письмо.eml -Internal contoso.kz
                   (без окна; код выхода: 0 OK, 2 ВНИМАНИЕ, 3 РИСК, 1 ошибка)
  Охота по расписанию: powershell -ExecutionPolicy Bypass -File .\PostmasterLens.ps1 -Hunt -Server mail01.contoso.kz -Days 1
                   (без окна, под текущей учёткой Windows / gMSA; CSV, HTML, JSONL и CEF для SIEM; коды выхода те же)

  Пароль нигде не сохраняется. Все действия пишутся в протокол Документы\PostmasterLens\log_ггггММдд.txt,
  все результаты автоматически сохраняются в CSV там же. Файл хранить в UTF-8 с BOM.
#>
param(
    [switch]$SelfTest,
    [string]$Screenshots,
    [string]$AnalyzeEml,
    [string]$Internal = '',
    [string]$Partners = '',
    [switch]$Hunt,
    [string]$Server = '',
    [int]$Days = 1,
    [switch]$Https,
    [string]$Trusted = '',
    [switch]$InboxRules,
    [int]$RulesLimit = 500,
    [string]$ResultDir = '',
    [string]$WatchList = '',
    [string]$YaraExe = '',
    [string]$YaraRules = ''
)

$ErrorActionPreference = 'Stop'
$script:Version = '2.0'
$script:Inv = [System.Globalization.CultureInfo]::InvariantCulture
try { [System.Text.Encoding]::RegisterProvider([System.Text.CodePagesEncodingProvider]::Instance) } catch { }
$script:Latin1 = [System.Text.Encoding]::GetEncoding(28591)

$script:ShotDir = $Screenshots
$script:OutDir = if ($SelfTest -or $Screenshots) { Join-Path ([IO.Path]::GetTempPath()) 'PostmasterLens-selftest' }
                 else { Join-Path ([Environment]::GetFolderPath('MyDocuments')) 'PostmasterLens' }
if ($ResultDir -and -not $SelfTest -and -not $Screenshots) { $script:OutDir = $ResultDir }
New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null
$script:LogFile = Join-Path $script:OutDir ('log_{0}.txt' -f (Get-Date).ToString('yyyyMMdd'))
$script:SettingsFile = Join-Path $script:OutDir 'settings.json'
$script:WatchFile = if ($WatchList) { $WatchList } else { Join-Path $script:OutDir 'ioc_watchlist.csv' }
$script:SnapDir = Join-Path $script:OutDir 'snapshots'
$script:LogPrev = $null
$script:UI = @{}
$script:Busy = $null

$script:St = @{
    Server = ''; Domain = $env:USERDOMAIN; Login = ''; Https = $false; User = ''
    Session = $null; ExMod = $null; Servers = @(); Accepted = @()
    Mailbox = ''; MailboxName = ''; Share = ''
    Internal = ''; Partners = ''; Evidence = ''
    Cache = @(); CacheStart = $null; CacheEnd = $null
    ExportName = ''; ExportFile = ''
    MailRaw = ''; MailFromFile = $false; MailIocs = @()
    Trusted = ''; YaraExe = $YaraExe; YaraRules = $YaraRules; RulesLimit = $RulesLimit; ConfigState = $null
}

# Опасные расширения вложений
$script:ExecExt = @('exe','scr','com','pif','bat','cmd','js','jse','vbs','vbe','wsf','wsh','hta','ps1','psm1','lnk','msi','msix',
    'appx','jar','cpl','reg','chm','iso','img','vhd','vhdx','docm','xlsm','pptm','dotm','xltm','xlam','ppam','one','application','url','scf','dll')
$script:WarnExt = @('zip','rar','7z','cab','gz','tgz','ace','arj','tar','xz','html','htm','shtml','xhtml','svg','doc','xls','ppt','rtf','xll','iqy','slk')
$script:KqlExt  = @('exe','scr','js','vbs','hta','lnk','iso','img','bat','cmd','ps1','jar','msi','docm','xlsm','one','html','htm','zip','rar','7z')
$script:Shorteners = @('bit.ly','tinyurl.com','goo.gl','t.co','cutt.ly','is.gd','clck.ru','vk.cc','u.to','ow.ly','rebrand.ly','tiny.cc','shorturl.at','rb.gy','qps.ru')

# ================================================================
#  ВСПОМОГАТЕЛЬНОЕ
# ================================================================
function Stamp { (Get-Date).ToString('yyyyMMdd_HHmmss') }
function Has-Cmd([string]$n) { [bool](Get-Command $n -ErrorAction SilentlyContinue) }
function Esc([string]$v) { $v -replace "'", "''" }

function Pump { if ($script:UI.Form) { [System.Windows.Forms.Application]::DoEvents() } }

function Set-Status([string]$t) {
    if ($script:UI.Status) { $script:UI.Status.Text = $t; Pump }
}

# Протокол защищён хэш-цепочкой: каждая строка заканчивается меткой «  #<16 hex>» = SHA256(метка предыдущей строки | строка).
# Изменение, удаление или вставка строки в середине протокола обнаруживается кнопкой «Проверить целостность протокола».
function Get-ChainHash([string]$prev, [string]$line) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try {
        $b = $h.ComputeHash([System.Text.Encoding]::UTF8.GetBytes($prev + '|' + $line))
        return ([BitConverter]::ToString($b, 0, 8)).Replace('-', '').ToLowerInvariant()
    } finally { $h.Dispose() }
}

function Get-LogLastHash([string]$file) {
    if (-not (Test-Path -LiteralPath $file)) { return '' }
    $last = ''
    foreach ($l in [IO.File]::ReadAllLines($file, [System.Text.Encoding]::UTF8)) {
        if ($l -match '  #([0-9a-f]{16})$') { $last = $Matches[1] }
    }
    return $last
}

function Write-AppLog([string]$msg) {
    $who = if ($script:St.User) { $script:St.User } else { '-' }
    $msg = $msg -replace "\r?\n", ' ¶ '
    $line = '{0:dd.MM.yyyy HH:mm:ss}  {1}  {2}' -f (Get-Date), $who, $msg
    try {
        if ($null -eq $script:LogPrev) { $script:LogPrev = Get-LogLastHash $script:LogFile }
        $hash = Get-ChainHash $script:LogPrev $line
        Add-Content -Path $script:LogFile -Value ($line + '  #' + $hash) -Encoding UTF8
        $script:LogPrev = $hash
    } catch { }
    if ($script:UI.Log) { $script:UI.Log.AppendText($line + [Environment]::NewLine) }
}

function Test-LogChain([string]$file) {
    $r = [ordered]@{ Оценка = ''; Файл = $file; Записей = 0; 'С меткой' = 0; 'Без метки' = 0; Нарушение = ''; 'Последняя метка' = '' }
    if (-not (Test-Path -LiteralPath $file)) { $r.Оценка = 'нет доступа'; $r.Нарушение = 'файл не найден'; return [pscustomobject]$r }
    $prev = ''; $n = 0
    foreach ($l in [IO.File]::ReadAllLines($file, [System.Text.Encoding]::UTF8)) {
        $n++
        if (-not $l) { continue }
        $r.Записей++
        if ($l -match '^(.*)  #([0-9a-f]{16})$') {
            $body = $Matches[1]; $mark = $Matches[2]
            if ((Get-ChainHash $prev $body) -ne $mark -and -not $r.Нарушение) { $r.Нарушение = "строка ${n}: запись изменена, удалена или вставлена" }
            $prev = $mark; $r.'С меткой'++; $r.'Последняя метка' = $mark
        } else { $r.'Без метки'++ }
    }
    $r.Оценка = if ($r.Нарушение) { 'РИСК' } elseif ($r.'Без метки') { 'ВНИМАНИЕ' } else { 'OK' }
    return [pscustomobject]$r
}

function Get-RiskRank([string]$v) { if ($v -like 'РИСК*') { 2 } elseif ($v -like 'ВНИМАНИЕ*') { 1 } else { 0 } }

# доверенные учётки (ОИБ, служебные): сравнение по полному имени или по последней части (DOMAIN\login, domain/Users/login)
function Test-Trusted([string]$who, $trusted) {
    if (-not $who) { return $false }
    $w = $who.ToLowerInvariant(); $leaf = ($w -split '[\\/]')[-1]
    foreach ($t in @($trusted)) {
        if (-not $t) { continue }
        $tl = ([string]$t).ToLowerInvariant(); $tleaf = ($tl -split '[\\/]')[-1]
        if ($w -eq $tl -or $leaf -eq $tleaf) { return $true }
    }
    return $false
}

function Get-MailDomain([string]$a) {
    if (-not $a) { return '' }
    $a = $a.Trim().Trim('<', '>')
    $i = $a.LastIndexOf('@')
    if ($i -lt 0) { return '' }
    return $a.Substring($i + 1).ToLowerInvariant()
}

# список доменов/значений: разделители запятая, точка с запятой, пробелы, переводы строк
function Split-List([string]$s) {
    @($s -split '[,;\s]+' | Where-Object { $_ } | ForEach-Object { $_.Trim().ToLowerInvariant() } | Sort-Object -Unique)
}
# список без разбиения по пробелам (для имён командлетов, учёток)
function Split-Items([string]$s) {
    @($s -split '[,;\r\n]+' | ForEach-Object { $_.Trim() } | Where-Object { $_ })
}

function Test-Internal([string]$domain, $internal) {
    if (-not $domain) { return $false }
    foreach ($d in $internal) { if ($domain -eq $d -or $domain.EndsWith('.' + $d)) { return $true } }
    return $false
}

function Test-PrivateIp([string]$ip) {
    if (-not $ip) { return $true }
    $a = [System.Net.IPAddress]::None
    if (-not [System.Net.IPAddress]::TryParse($ip, [ref]$a)) { return $true }
    if ([string]$a.AddressFamily -eq 'InterNetworkV6') { return ($ip.ToLowerInvariant() -match '^(::1$|fe80:|fc|fd)') }
    $b = $a.GetAddressBytes()
    return ($b[0] -eq 10 -or $b[0] -eq 127 -or $b[0] -eq 0 -or
        ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or
        ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254) -or
        ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127))
}

function Get-MaxRisk([string]$a, [string]$b) {
    $o = @{ 'РИСК' = 2; 'ВНИМАНИЕ' = 1 }
    $va = if ($o.ContainsKey($a)) { $o[$a] } else { 0 }
    $vb = if ($o.ContainsKey($b)) { $o[$b] } else { 0 }
    if ($vb -gt $va) { return $b } else { return $a }
}

function Get-UniqueOrdered($items) {
    $h = New-Object 'System.Collections.Generic.HashSet[string]'
    foreach ($i in $items) { if ($i -and $h.Add([string]$i)) { [string]$i } }
}

function Format-Params([hashtable]$p) {
    (@($p.GetEnumerator() | Sort-Object Key | ForEach-Object {
        $v = $_.Value; if ($v -is [datetime]) { $v = $v.ToString('dd.MM.yyyy HH:mm') }
        '{0}={1}' -f $_.Key, $v }) -join '; ')
}

# ================================================================
#  ПОХОЖИЕ ДОМЕНЫ (lookalike)
# ================================================================
function Get-Lev([string]$a, [string]$b) {
    $n = $a.Length; $m = $b.Length
    if ($n -eq 0) { return $m }
    if ($m -eq 0) { return $n }
    $prev = New-Object 'int[]' ($m + 1)
    $cur = New-Object 'int[]' ($m + 1)
    for ($j = 0; $j -le $m; $j++) { $prev[$j] = $j }
    for ($i = 1; $i -le $n; $i++) {
        $cur[0] = $i
        for ($j = 1; $j -le $m; $j++) {
            $cost = if ($a[$i - 1] -ceq $b[$j - 1]) { 0 } else { 1 }
            $cur[$j] = [Math]::Min([Math]::Min($prev[$j] + 1, $cur[$j - 1] + 1), $prev[$j - 1] + $cost)
        }
        $t = $prev; $prev = $cur; $cur = $t
    }
    return $prev[$m]
}

# «скелет» строки: похожие символы (в т.ч. кириллица) приводятся к одному виду
$script:Homo = New-Object System.Collections.Specialized.OrderedDictionary ([StringComparer]::Ordinal)
foreach ($pair in @(
        @('rn', 'm'), @('vv', 'w'), @('cl', 'd'), @('0', 'o'), @('1', 'l'), @('i', 'l'), @('|', 'l'), @('3', 'e'), @('4', 'a'),
        @('5', 's'), @('7', 't'), @('8', 'b'), @('а', 'a'), @('е', 'e'), @('ё', 'e'), @('о', 'o'), @('р', 'p'), @('с', 'c'),
        @('у', 'y'), @('х', 'x'), @('к', 'k'), @('м', 'm'), @('т', 't'), @('н', 'h'), @('в', 'b'), @('і', 'l'), @('ѕ', 's'),
        @('ј', 'j'), @('-', ''), @('_', ''))) { $script:Homo[$pair[0]] = $pair[1] }

function Get-Skeleton([string]$s) {
    $s = $s.ToLowerInvariant()
    foreach ($k in $script:Homo.Keys) { $s = $s.Replace([string]$k, [string]$script:Homo[$k]) }
    return $s
}

# «имя» домена без зоны: contoso.kz -> contoso, mail.contoso.co.uk -> contoso
function Get-Sld([string]$d) {
    $p = $d.Split('.')
    if ($p.Count -ge 3 -and $p[-2].Length -le 3 -and $p[-1].Length -eq 2) { return $p[-3] }
    if ($p.Count -ge 2) { return $p[-2] }
    return $d
}

function Test-Lookalike([string]$d, $protectedList) {
    $d = $d.ToLowerInvariant().Trim('.')
    if (-not $d) { return @() }
    foreach ($p in $protectedList) { if ($d -eq $p -or $d.EndsWith('.' + $p)) { return @() } }
    $res = @()
    foreach ($p in $protectedList) {
        $reason = $null
        $ds = Get-Sld $d; $ps = Get-Sld $p
        $lev = Get-Lev $d $p
        if ($d.Length -ge 6 -and $lev -le 2) { $reason = "опечатка в домене (отличие: $lev)" }
        elseif ((Get-Skeleton $d) -eq (Get-Skeleton $p)) { $reason = 'подмена похожих символов' }
        elseif ($ds -eq $ps) { $reason = 'то же имя в другой зоне' }
        elseif ($ps.Length -ge 5 -and (Get-Skeleton $ds) -eq (Get-Skeleton $ps)) { $reason = 'подмена символов в имени' }
        elseif ($ps.Length -ge 5 -and (Get-Lev $ds $ps) -le 1) { $reason = 'опечатка в имени' }
        elseif ($ps.Length -ge 4 -and $d.Contains($ps)) { $reason = "содержит имя «$ps»" }
        if ($reason) { $res += [pscustomobject]@{ Protected = $p; Reason = $reason } }
    }
    if ($d -match '(^|\.)xn--') { $res += [pscustomobject]@{ Protected = '-'; Reason = 'IDN/punycode-домен' } }
    return $res
}

function Get-NormSubject([string]$s) {
    if (-not $s) { return '(без темы)' }
    $s = $s.ToLowerInvariant().Trim()
    do {
        $o = $s
        $s = $s -replace '^\s*(re|fw|fwd|aw|wg|sv|vs|ответ|отв|пер|переслать)\s*(\[\d+\])?\s*:\s*', ''
    } while ($s -ne $o)
    $s = ($s -replace '\d+', '#') -replace '\s+', ' '
    return $s.Trim()
}

# ================================================================
#  ЖУРНАЛ ДОСТАВКИ
# ================================================================
function Convert-TrackRow($r) {
    $rcpt = @(@($r.Recipients) | Where-Object { $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $snd = ([string]$r.Sender).ToLowerInvariant()
    [pscustomobject]@{
        Timestamp    = [datetime]$r.Timestamp
        EventId      = [string]$r.EventId
        Source       = [string]$r.Source
        Sender       = $snd
        SenderDomain = Get-MailDomain $snd
        Recipients   = ($rcpt -join '; ')
        RcptCount    = $rcpt.Count
        Subject      = [string]$r.MessageSubject
        Bytes        = [long]$r.TotalBytes
        ClientIp     = [string]$r.ClientIp
        ClientHost   = [string]$r.ClientHostname
        OrigClientIp = [string]$r.OriginalClientIp
        Server       = [string]$r.ServerHostname
        Connector    = [string]$r.ConnectorId
        Direction    = [string]$r.Directionality
        Status       = (@($r.RecipientStatus) -join '; ')
        ReturnPath   = [string]$r.ReturnPath
        MessageId    = [string]$r.MessageId
    }
}

function Get-TransportServers {
    if (@($script:St.Servers).Count) { return $script:St.Servers }
    $s = @()
    if (Has-Cmd 'Get-TransportService') {
        try { $s = @(Get-TransportService | ForEach-Object { [string]$_.Name }) } catch { Write-AppLog "Get-TransportService: $($_.Exception.Message)" }
    }
    if (-not $s.Count -and (Has-Cmd 'Get-ExchangeServer')) {
        try { $s = @(Get-ExchangeServer | Where-Object { [string]$_.ServerRole -match 'Mailbox|Hub' } | ForEach-Object { [string]$_.Name }) } catch { }
    }
    if (-not $s.Count) { $s = @($script:St.Server.Split('.')[0]) }
    $script:St.Servers = $s
    Write-AppLog ('Транспортные серверы: ' + ($s -join ', '))
    return $s
}

# Запрос журнала со всех транспортных серверов. $events: список EventId ('' = все события)
function Get-Track([hashtable]$p, [string[]]$events = @('')) {
    if (-not (Has-Cmd 'Get-MessageTrackingLog')) { throw 'Нет роли Message Tracking (Get-MessageTrackingLog недоступен).' }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($srv in (Get-TransportServers)) {
        foreach ($ev in $events) {
            $pp = @{} + $p
            if ($ev) { $pp.EventId = $ev }
            Set-Status "Журнал доставки: $srv $ev ..."
            try {
                Get-MessageTrackingLog -Server $srv -ResultSize Unlimited @pp | ForEach-Object {
                    $out.Add((Convert-TrackRow $_))
                    if (($out.Count % 2000) -eq 0) { Set-Status ("Журнал доставки: {0} {1} — {2} записей..." -f $srv, $ev, $out.Count) }
                }
            } catch { Write-AppLog "Журнал на ${srv} ${ev}: $($_.Exception.Message)" }
        }
    }
    return $out.ToArray()
}

function Get-Route([string]$id) {
    $id = $id.Trim()
    if (-not $id) { throw 'Укажите MessageId.' }
    $rows = @(Get-Track @{ MessageId = $id })
    if (-not $rows.Count) {
        $alt = if ($id.StartsWith('<')) { $id.Trim('<', '>') } else { "<$id>" }
        $rows = @(Get-Track @{ MessageId = $alt })
    }
    return @($rows | Sort-Object Timestamp)
}

function Get-RouteSummary($rows) {
    $rows = @($rows)
    if (-not $rows.Count) { return 'Записей нет. Журнал доставки хранится ~30 дней; проверьте MessageId (с угловыми скобками или без).' }
    $first = $rows[0]; $last = $rows[-1]
    $L = New-Object System.Collections.Generic.List[string]
    $L.Add(('Тема:         {0}' -f $first.Subject))
    $L.Add(('Отправитель:  {0}    Return-Path: {1}' -f $first.Sender, $first.ReturnPath))
    $recv = @($rows | Where-Object { $_.EventId -eq 'RECEIVE' -and $_.Source -eq 'SMTP' }) | Select-Object -First 1
    if ($recv) {
        $ip = if ($recv.OrigClientIp) { $recv.OrigClientIp } else { $recv.ClientIp }
        $mark = if (-not (Test-PrivateIp $ip)) { '   <- ВНЕШНИЙ IP' } else { '' }
        $L.Add(('Вход:         {0:dd.MM.yyyy HH:mm:ss}  от {1} [{2}]  на {3}{4}' -f $recv.Timestamp, $recv.ClientHost, $ip, $recv.Server, $mark))
    }
    $L.Add('Серверы:      ' + (@(Get-UniqueOrdered ($rows | ForEach-Object { $_.Server })) -join ' -> '))
    $dl = @(Get-UniqueOrdered (@($rows | Where-Object { $_.EventId -eq 'DELIVER' }) | ForEach-Object { $_.Recipients -split '; ' }))
    $more = if ($dl.Count -gt 25) { " ... и ещё $($dl.Count - 25)" } else { '' }
    $L.Add(('Доставлено ({0}): {1}{2}' -f $dl.Count, (($dl | Select-Object -First 25) -join ', '), $more))
    $fails = @($rows | Where-Object { $_.EventId -in 'FAIL', 'DSN' })
    if ($fails.Count) { $L.Add('Ошибки:       ' + (@(Get-UniqueOrdered ($fails | ForEach-Object { "$($_.Recipients): $($_.Status)" })) -join ' | ')) }
    $L.Add(('Время в пути: {0:N0} с   (событий: {1}, с {2:dd.MM.yyyy HH:mm:ss} по {3:dd.MM.yyyy HH:mm:ss})' -f ($last.Timestamp - $first.Timestamp).TotalSeconds, $rows.Count, $first.Timestamp, $last.Timestamp))
    return ($L -join "`r`n")
}

# Охват: кому фактически доставлено письмо (по MessageId или по отправителю + теме)
function Get-BlastRadius([string]$msgId, [string]$sender, [string]$subject, [datetime]$start, [datetime]$end) {
    if ($msgId) { $p = @{ MessageId = $msgId } }
    elseif ($sender) {
        $p = @{ Sender = $sender; Start = $start; End = $end }
        if ($subject) { $p.MessageSubject = $subject }
    } else { throw 'Нужен MessageId или отправитель.' }
    $rows = @(Get-Track $p @('DELIVER') | Sort-Object Timestamp)
    $seen = @{}
    $out = foreach ($r in $rows) {
        foreach ($x in ($r.Recipients -split '; ')) {
            if ($x -and -not $seen.ContainsKey($x)) {
                $seen[$x] = 1
                [pscustomobject]@{ Получатель = $x; Доставлено = $r.Timestamp; Отправитель = $r.Sender; Тема = $r.Subject; MessageId = $r.MessageId }
            }
        }
    }
    return @($out)
}

# ================================================================
#  ОХОТА ПО КЭШУ ЖУРНАЛА
# ================================================================
function New-Agg {
    @{
        Msgs = New-Object 'System.Collections.Generic.HashSet[string]'
        Rcpt = New-Object 'System.Collections.Generic.HashSet[string]'
        Snd = @{}; First = [datetime]::MaxValue; Last = [datetime]::MinValue; Subj = ''; Count = 0
    }
}
function Add-Agg($a, $r) {
    if ($r.MessageId) { [void]$a.Msgs.Add($r.MessageId) }
    foreach ($x in ($r.Recipients -split '; ')) { if ($x) { [void]$a.Rcpt.Add($x) } }
    if ($r.Sender) { if ($a.Snd.ContainsKey($r.Sender)) { $a.Snd[$r.Sender]++ } else { $a.Snd[$r.Sender] = 1 } }
    if ($r.Timestamp -lt $a.First) { $a.First = $r.Timestamp }
    if ($r.Timestamp -gt $a.Last) { $a.Last = $r.Timestamp }
    if (-not $a.Subj -and $r.Subject) { $a.Subj = $r.Subject }
    $a.Count++
}
function Get-TopKeys($h, [int]$n = 3) {
    (@($h.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First $n | ForEach-Object { $_.Key }) -join ', ')
}

function Get-ExternalAgg($rows, $internal, [string]$eventFilter) {
    $agg = @{}
    foreach ($r in $rows) {
        if ($eventFilter -and $r.EventId -ne $eventFilter) { continue }
        if (-not $r.SenderDomain -or (Test-Internal $r.SenderDomain $internal)) { continue }
        if (-not $agg.ContainsKey($r.SenderDomain)) { $agg[$r.SenderDomain] = New-Agg }
        Add-Agg $agg[$r.SenderDomain] $r
    }
    return $agg
}

function Find-TopSenders($rows, $internal) {
    $agg = Get-ExternalAgg $rows $internal 'DELIVER'
    $out = foreach ($k in $agg.Keys) {
        $a = $agg[$k]
        [pscustomobject]@{
            Домен = $k; Писем = $a.Msgs.Count; Получателей = $a.Rcpt.Count; Отправители = (Get-TopKeys $a.Snd 3)
            Первое = $a.First; Последнее = $a.Last; 'Пример темы' = $a.Subj
        }
    }
    return @($out | Sort-Object -Property 'Писем' -Descending)
}

function Find-Campaigns($rows, $internal, [int]$minRcpt) {
    $agg = @{}
    foreach ($r in $rows) {
        if ($r.EventId -ne 'DELIVER' -or (Test-Internal $r.SenderDomain $internal)) { continue }
        $k = Get-NormSubject $r.Subject
        if (-not $agg.ContainsKey($k)) { $agg[$k] = New-Agg }
        Add-Agg $agg[$k] $r
    }
    $out = foreach ($k in $agg.Keys) {
        $a = $agg[$k]
        if ($a.Rcpt.Count -lt $minRcpt) { continue }
        $doms = @(Get-UniqueOrdered ($a.Snd.Keys | ForEach-Object { Get-MailDomain $_ }))
        [pscustomobject]@{
            Тема = $k; 'Пример темы' = $a.Subj; Получателей = $a.Rcpt.Count; Писем = $a.Msgs.Count
            Отправителей = $a.Snd.Count; Доменов = $doms.Count; Отправитель = (Get-TopKeys $a.Snd 1); Отправители = (Get-TopKeys $a.Snd 5)
            Первое = $a.First; Последнее = $a.Last
        }
    }
    return @($out | Sort-Object -Property 'Получателей' -Descending)
}

function Find-Lookalikes($rows, $internal, $protected) {
    $agg = Get-ExternalAgg $rows $internal ''
    $out = foreach ($k in $agg.Keys) {
        foreach ($m in (Test-Lookalike $k $protected)) {
            $a = $agg[$k]
            [pscustomobject]@{
                Оценка = 'РИСК'; Домен = $k; 'Похож на' = $m.Protected; Причина = $m.Reason; Писем = $a.Msgs.Count; Получателей = $a.Rcpt.Count
                Отправители = (Get-TopKeys $a.Snd 3); Первое = $a.First; Последнее = $a.Last; 'Пример темы' = $a.Subj
            }
        }
    }
    return @($out | Sort-Object -Property 'Получателей' -Descending)
}

function Find-NewDomains($rows, $internal, $protected, [int]$hours, [datetime]$cacheStart, [datetime]$cacheEnd) {
    $agg = Get-ExternalAgg $rows $internal ''
    $end = if ($cacheEnd -gt (Get-Date)) { Get-Date } else { $cacheEnd }
    $cut = $end.AddHours(-$hours)
    if ($cut -le $cacheStart) { throw "Период кэша короче, чем «новые за $hours ч». Загрузите журнал за более длинный период (например, 7-30 дней)." }
    $out = foreach ($k in $agg.Keys) {
        $a = $agg[$k]
        if ($a.First -lt $cut) { continue }
        $la = @(Test-Lookalike $k $protected)
        $flag = if ($la.Count) { 'РИСК' } elseif ($a.Rcpt.Count -ge 5) { 'ВНИМАНИЕ' } else { '' }
        [pscustomobject]@{
            Оценка = $flag; Домен = $k; 'Впервые' = $a.First; Писем = $a.Msgs.Count; Получателей = $a.Rcpt.Count
            Отправители = (Get-TopKeys $a.Snd 3); 'Похож на' = (@($la | ForEach-Object { "$($_.Protected): $($_.Reason)" }) -join '; '); 'Пример темы' = $a.Subj
        }
    }
    return @($out | Sort-Object -Property 'Получателей' -Descending)
}

# Всплески исходящих: возможная компрометация учётки (рассылка наружу)
function Find-Outbound($rows, $internal, [int]$threshold) {
    $bySnd = @{}
    $fails = @{}
    foreach ($r in $rows) {
        if (-not (Test-Internal $r.SenderDomain $internal)) { continue }
        if ($r.EventId -eq 'FAIL') { if ($fails.ContainsKey($r.Sender)) { $fails[$r.Sender]++ } else { $fails[$r.Sender] = 1 }; continue }
        if ($r.EventId -ne 'SEND' -or $r.Source -ne 'SMTP') { continue }
        if (-not $bySnd.ContainsKey($r.Sender)) {
            $bySnd[$r.Sender] = @{
                Pairs = New-Object 'System.Collections.Generic.HashSet[string]'
                Rcpt = New-Object 'System.Collections.Generic.HashSet[string]'
                Doms = New-Object 'System.Collections.Generic.HashSet[string]'
                Msgs = New-Object 'System.Collections.Generic.HashSet[string]'
                Hours = @{}
            }
        }
        $st = $bySnd[$r.Sender]
        foreach ($x in ($r.Recipients -split '; ')) {
            if (-not $x) { continue }
            $d = Get-MailDomain $x
            if (Test-Internal $d $internal) { continue }
            if ($st.Pairs.Add("$($r.MessageId)|$x")) {
                [void]$st.Rcpt.Add($x); [void]$st.Doms.Add($d); [void]$st.Msgs.Add($r.MessageId)
                $h = $r.Timestamp.ToString("dd.MM.yyyy HH':00'")
                if ($st.Hours.ContainsKey($h)) { $st.Hours[$h]++ } else { $st.Hours[$h] = 1 }
            }
        }
    }
    $out = foreach ($k in $bySnd.Keys) {
        $st = $bySnd[$k]
        if (-not $st.Pairs.Count) { continue }
        $peak = @($st.Hours.GetEnumerator() | Sort-Object Value -Descending | Select-Object -First 1)
        $maxH = if ($peak.Count) { [int]$peak[0].Value } else { 0 }
        $flag = if ($st.Rcpt.Count -ge $threshold) { 'РИСК: ПРЕВЫШЕН ПОРОГ' } elseif ($maxH -ge [Math]::Max(10, [int]($threshold / 2))) { 'ВНИМАНИЕ: всплеск' } else { '' }
        [pscustomobject]@{
            Оценка = $flag; Отправитель = $k; 'Внешних получателей' = $st.Rcpt.Count; 'Писем наружу' = $st.Msgs.Count
            'Доменов получателей' = $st.Doms.Count; 'Макс. в час' = $maxH; 'Час пика' = $(if ($peak.Count) { $peak[0].Key } else { '' })
            FAIL = $(if ($fails.ContainsKey($k)) { $fails[$k] } else { 0 })
        }
    }
    return @($out | Sort-Object -Property 'Внешних получателей' -Descending)
}

# Письма «от своего домена», принятые с внешнего IP: подмена своего домена или SMTP AUTH из интернета
function Find-ExternalIp($rows, $internal) {
    $agg = @{}
    foreach ($r in $rows) {
        if ($r.EventId -ne 'RECEIVE' -or $r.Source -ne 'SMTP') { continue }
        if (-not (Test-Internal $r.SenderDomain $internal)) { continue }
        $ip = if ($r.OrigClientIp) { $r.OrigClientIp } else { $r.ClientIp }
        if (Test-PrivateIp $ip) { continue }
        $k = "$($r.Sender)|$ip"
        if (-not $agg.ContainsKey($k)) { $agg[$k] = @{ A = (New-Agg); Host = $r.ClientHost; Ip = $ip; Snd = $r.Sender } }
        Add-Agg $agg[$k].A $r
    }
    $out = foreach ($k in $agg.Keys) {
        $g = $agg[$k]
        [pscustomobject]@{
            Оценка = 'РИСК'; Отправитель = $g.Snd; IP = $g.Ip; Хост = $g.Host; Писем = $g.A.Msgs.Count; Получателей = $g.A.Rcpt.Count
            Первое = $g.A.First; Последнее = $g.A.Last; 'Пример темы' = $g.A.Subj
            Пояснение = 'свой домен с внешнего IP: подмена отправителя или вход по SMTP AUTH из интернета'
        }
    }
    return @($out | Sort-Object -Property 'Писем' -Descending)
}

function Find-Failures($rows, $internal) {
    $agg = @{}
    foreach ($r in $rows) {
        if ($r.EventId -notin 'FAIL', 'DSN') { continue }
        $k = if ($r.Sender) { $r.Sender } else { '(пусто)' }
        if (-not $agg.ContainsKey($k)) { $agg[$k] = @{ Fail = 0; Dsn = 0; Rcpt = (New-Object 'System.Collections.Generic.HashSet[string]'); Status = '' } }
        $g = $agg[$k]
        if ($r.EventId -eq 'FAIL') { $g.Fail++ } else { $g.Dsn++ }
        foreach ($x in ($r.Recipients -split '; ')) { if ($x) { [void]$g.Rcpt.Add($x) } }
        if (-not $g.Status -and $r.Status) { $g.Status = $r.Status }
    }
    $out = foreach ($k in $agg.Keys) {
        $g = $agg[$k]
        [pscustomobject]@{
            Отправитель = $k; Свой = $(if (Test-Internal (Get-MailDomain $k) $internal) { 'да' } else { '' })
            FAIL = $g.Fail; DSN = $g.Dsn; Получателей = $g.Rcpt.Count; 'Пример ошибки' = $g.Status
        }
    }
    return @($out | Sort-Object -Property 'FAIL' -Descending)
}

# ================================================================
#  IOC
# ================================================================
function Get-IocType([string]$v) {
    if ($v -match '^[0-9a-f]{64}$') { return 'SHA256' }
    if ($v -match '^<[^<>\s]+>$') { return 'MessageId' }
    if ($v -match '^[^@\s]+@[^@\s]+\.[^@\s]+$') { return 'Email' }
    if ($v -match '^\d{1,3}(\.\d{1,3}){3}$') { return 'IP' }
    if ($v -match '^[0-9a-f]{0,4}(:[0-9a-f]{0,4}){2,7}$') { return 'IP' }
    if ($v -match '^([a-z0-9\-_]+\.)+([a-z]{2,63}|xn--[a-z0-9\-]+)$') { return 'Domain' }
    return 'Тема'
}

function ConvertFrom-IocText([string]$text) {
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($line in ($text -split "[\r\n]+")) {
        $v = $line.Trim().Trim('"', "'", ' ', "`t")
        if (-not $v -or $v.StartsWith('#')) { continue }
        $v = $v -replace '\[\.\]|\(\.\)|\{\.\}|\[dot\]', '.' -replace '\[@\]|\(@\)|\[at\]', '@' -replace '^hxxp', 'http' -replace '\[:\]', ':'
        if ($v -match '^(https?|ftp)://([^/:?#\s]+)') { $v = $Matches[2] }
        $type = Get-IocType $v.ToLowerInvariant()
        if ($type -ne 'Тема' -and $type -ne 'MessageId') { $v = $v.ToLowerInvariant() }
        $out.Add([pscustomobject]@{ Value = $v; Type = $type })
    }
    return $out.ToArray()
}

function Find-Ioc($rows, $iocs) {
    $em = @{}; $dm = @{}; $ip = @{}; $mi = @{}; $subj = @()
    foreach ($i in $iocs) {
        switch ($i.Type) {
            'Email' { $em[$i.Value] = 1 }
            'Domain' { $dm[$i.Value] = 1 }
            'IP' { $ip[$i.Value] = 1 }
            'MessageId' { $mi[$i.Value.Trim('<', '>').ToLowerInvariant()] = 1 }
            'SHA256' { }
            default { $subj += $i.Value }
        }
    }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($r in $rows) {
        $hits = @()
        if ($r.Sender -and $em.ContainsKey($r.Sender)) { $hits += "отправитель $($r.Sender)" }
        $d = $r.SenderDomain
        while ($d) {
            if ($dm.ContainsKey($d)) { $hits += "домен отправителя $d"; break }
            $k = $d.IndexOf('.'); if ($k -lt 0) { break }; $d = $d.Substring($k + 1)
        }
        foreach ($x in ($r.Recipients -split '; ')) {
            if (-not $x) { continue }
            if ($em.ContainsKey($x)) { $hits += "получатель $x" }
            $xd = Get-MailDomain $x
            if ($xd -and $dm.ContainsKey($xd)) { $hits += "домен получателя $xd" }
        }
        foreach ($a in @($r.ClientIp, $r.OrigClientIp)) { if ($a -and $ip.ContainsKey($a)) { $hits += "IP $a" } }
        if ($r.MessageId -and $mi.ContainsKey($r.MessageId.Trim('<', '>').ToLowerInvariant())) { $hits += 'MessageId' }
        foreach ($s in $subj) { if ($r.Subject -and $r.Subject.IndexOf($s, [StringComparison]::OrdinalIgnoreCase) -ge 0) { $hits += "тема «$s»" } }
        if ($hits.Count) {
            $out.Add([pscustomobject]@{
                    Совпадение = (@($hits | Sort-Object -Unique) -join '; '); Timestamp = $r.Timestamp; EventId = $r.EventId; Sender = $r.Sender
                    Recipients = $r.Recipients; Subject = $r.Subject; ClientIp = $r.ClientIp; OrigClientIp = $r.OrigClientIp; MessageId = $r.MessageId
                })
        }
    }
    return $out.ToArray()
}


# ---------- постоянный список IOC (ioc_watchlist.csv) ----------
function Get-Watchlist([string]$file = $script:WatchFile) {
    if (-not (Test-Path -LiteralPath $file)) { return @() }
    return @(Import-Csv -LiteralPath $file -Delimiter ';' -Encoding UTF8 | Where-Object { $_.Значение })
}

# все IOC списка в виде @{Value; Type}; -NoHash — без SHA256 (для журнала доставки)
function Get-WatchIocs([switch]$NoHash, [string]$file = $script:WatchFile) {
    @(Get-Watchlist $file | Where-Object { -not ($NoHash -and $_.Тип -eq 'SHA256') } | ForEach-Object { [pscustomobject]@{ Value = [string]$_.Значение; Type = [string]$_.Тип } })
}

function Add-ToWatchlist($iocs, [string]$source, [string]$comment = '', [string]$file = $script:WatchFile) {
    $cur = @(Get-Watchlist $file)
    $seen = @{}
    foreach ($w in $cur) { $seen[([string]$w.Значение).ToLowerInvariant()] = 1 }
    $new = New-Object System.Collections.Generic.List[object]
    foreach ($i in @($iocs)) {
        if (-not $i -or -not $i.Value) { continue }
        $k = ([string]$i.Value).ToLowerInvariant()
        if ($seen.ContainsKey($k)) { continue }
        $seen[$k] = 1
        $new.Add([pscustomobject]@{ Значение = [string]$i.Value; Тип = [string]$i.Type; Источник = $source; Добавлено = (Get-Date).ToString('dd.MM.yyyy HH:mm'); Комментарий = $comment })
    }
    if ($new.Count) {
        @(@($cur) + $new.ToArray()) | Export-Csv -LiteralPath $file -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        Write-AppLog ("Список IOC: добавлено {0} ({1}): {2}" -f $new.Count, $source, (@($new | ForEach-Object { $_.Значение }) -join ', '))
    }
    return $new.Count
}

# текст файла IOC: строки «значение» или CSV (берётся первый столбец, заголовок пропускается)
function ConvertFrom-IocFile([string]$text) {
    $lines = foreach ($l in ($text -split "[\r\n]+")) {
        $v = $l.Trim()
        if (-not $v) { continue }
        if ($v -match '^[^;,\t]+[;,\t]') { $v = ($v -split '[;,\t]')[0].Trim().Trim('"') }
        if ($v -match '^(значение|value|ioc|indicator)$') { continue }
        $v
    }
    return (ConvertFrom-IocText ($lines -join "`n"))
}

# совпадение значения со списком: точное или по родительскому домену (для адресов и хостов)
function Find-WatchMatch([string]$v, [hashtable]$wl) {
    if (-not $v) { return '' }
    $k = $v.ToLowerInvariant()
    if ($wl.ContainsKey($k)) { return $k }
    $d = if ($k.Contains('@')) { Get-MailDomain $k } elseif ($k -match '^[a-z0-9\-\.]+\.[a-z\-]{2,}$') { $k } else { '' }
    while ($d) {
        if ($wl.ContainsKey($d)) { return $d }
        $i = $d.IndexOf('.'); if ($i -lt 0) { break }; $d = $d.Substring($i + 1)
        if (-not $d.Contains('.')) { break }
    }
    return ''
}

# ================================================================
#  РАЗБОР ЗАГОЛОВКОВ / .EML / ВЛОЖЕНИЙ (работает без Exchange)
# ================================================================
function Get-EncText([string]$cs, [byte[]]$bytes) {
    if (-not $cs) { $cs = 'utf-8' }
    try { return [System.Text.Encoding]::GetEncoding($cs.Trim('"').Trim()).GetString($bytes) }
    catch { return [System.Text.Encoding]::UTF8.GetString($bytes) }
}

function ConvertFrom-QP([string]$t, [switch]$Header) {
    if ($Header) { $t = $t.Replace('_', ' ') } else { $t = $t -replace "=\r?\n", '' }
    $l = New-Object System.Collections.Generic.List[byte]
    for ($i = 0; $i -lt $t.Length; $i++) {
        $ch = $t[$i]
        if ($ch -eq '=' -and ($i + 2) -lt $t.Length -and $t.Substring($i + 1, 2) -match '^[0-9A-Fa-f]{2}$') {
            $l.Add([Convert]::ToByte($t.Substring($i + 1, 2), 16)); $i += 2
        } else {
            $code = [int]$ch
            if ($code -lt 256) { $l.Add([byte]$code) } else { $l.AddRange([System.Text.Encoding]::UTF8.GetBytes([string]$ch)) }
        }
    }
    return , $l.ToArray()
}

function ConvertFrom-B64([string]$s) {
    $b = $s -replace '[^A-Za-z0-9+/=]', ''
    $b = $b.TrimEnd('=')
    while ($b.Length % 4) { $b += '=' }
    try { return , [Convert]::FromBase64String($b) } catch { return , [byte[]]@() }
}

# =?charset?B|Q?...?= -> текст; соседние слова одной кодировки склеиваются до декодирования
function Decode-MimeWords([string]$s) {
    if (-not $s -or $s -notmatch '=\?') { return $s }
    $rx = [regex]'=\?([^?\s]+)\?([BbQq])\?([^?]*)\?='
    $sb = New-Object System.Text.StringBuilder
    $pos = 0; $bytes = $null; $cs = $null
    foreach ($m in $rx.Matches($s)) {
        $gap = $s.Substring($pos, $m.Index - $pos)
        $mcs = $m.Groups[1].Value.Split('*')[0]
        $join = ($null -ne $bytes) -and ($gap.Trim() -eq '') -and ($mcs -eq $cs)
        if (-not $join) {
            if ($null -ne $bytes) { [void]$sb.Append((Get-EncText $cs $bytes.ToArray())); $bytes = $null }
            [void]$sb.Append($gap)
            $bytes = New-Object System.Collections.Generic.List[byte]
            $cs = $mcs
        }
        if ($m.Groups[2].Value -match 'b') { $wb = ConvertFrom-B64 $m.Groups[3].Value } else { $wb = ConvertFrom-QP $m.Groups[3].Value -Header }
        if ($wb.Length) { $bytes.AddRange([byte[]]$wb) }
        $pos = $m.Index + $m.Length
    }
    if ($null -ne $bytes) { [void]$sb.Append((Get-EncText $cs $bytes.ToArray())) }
    [void]$sb.Append($s.Substring($pos))
    return $sb.ToString()
}

function ConvertFrom-HeaderBlock([string]$text) {
    $hl = New-Object System.Collections.Generic.List[object]
    foreach ($line in ($text -split "`n")) {
        if ($line -match '^[ \t]' -and $hl.Count) { $hl[$hl.Count - 1].Value += ' ' + $line.Trim() }
        elseif ($line -match '^([!-9;-~]+):[ \t]?(.*)$') { $hl.Add([pscustomobject]@{ Name = $Matches[1]; Value = $Matches[2].TrimEnd() }) }
    }
    return , $hl
}

function Get-H($hl, [string]$name) {
    foreach ($h in $hl) { if ($h.Name -ieq $name) { return [string]$h.Value } }
    return ''
}
function Get-HAll($hl, [string]$name) { @($hl | Where-Object { $_.Name -ieq $name } | ForEach-Object { [string]$_.Value }) }

function Get-MimeParts([string]$raw) {
    $raw = $raw -replace "`r`n", "`n"
    $bnds = @([regex]::Matches($raw, '(?i)boundary\s*=\s*"?([^";\n]+)"?') | ForEach-Object { $_.Groups[1].Value.Trim() } | Sort-Object -Unique)
    if ($bnds.Count) {
        $pat = '(?m)^--(?:' + ((@($bnds | ForEach-Object { [regex]::Escape($_) })) -join '|') + ')(?:--)?[ \t]*$'
        $chunks = [regex]::Split($raw, $pat)
    } else { $chunks = @($raw) }
    $first = $true
    foreach ($ch in $chunks) {
        if (-not $first -and $ch.StartsWith("`n")) { $ch = $ch.Substring(1) }
        $first = $false
        $i = $ch.IndexOf("`n`n")
        if ($i -lt 0) { continue }
        [pscustomobject]@{ Headers = (ConvertFrom-HeaderBlock $ch.Substring(0, $i)); Body = $ch.Substring($i + 2) }
    }
}

function Get-PartCte($part) { (Get-H $part.Headers 'Content-Transfer-Encoding').Trim().ToLowerInvariant() }

function Get-PartBytes($part) {
    switch (Get-PartCte $part) {
        'base64' { return , (ConvertFrom-B64 $part.Body) }
        'quoted-printable' { return , (ConvertFrom-QP $part.Body) }
        default { return , $script:Latin1.GetBytes($part.Body) }
    }
}

function Get-PartText($part) {
    $ct = Get-H $part.Headers 'Content-Type'
    $cs = if ($ct -match '(?i)charset\s*=\s*"?([^";\s]+)') { $Matches[1] } else { 'utf-8' }
    $cte = Get-PartCte $part
    if ($cte -eq 'base64' -or $cte -eq 'quoted-printable') { return (Get-EncText $cs (Get-PartBytes $part)) }
    return $part.Body
}

function Get-PartFileName($part) {
    foreach ($s in @((Get-H $part.Headers 'Content-Disposition'), (Get-H $part.Headers 'Content-Type'))) {
        if (-not $s) { continue }
        if ($s -match "(?i)(?:file)?name\*\s*=\s*(?:[^']*'[^']*')?([^;]+)") { try { return [Uri]::UnescapeDataString($Matches[1].Trim().Trim('"')) } catch { } }
        if ($s -match '(?i)(?:file)?name\s*=\s*"([^"]*)"') { return (Decode-MimeWords $Matches[1]) }
        if ($s -match '(?i)(?:file)?name\s*=\s*([^;\s]+)') { return (Decode-MimeWords $Matches[1]) }
    }
    return ''
}

function Get-Sha256Bytes([byte[]]$b) {
    $h = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($h.ComputeHash($b))).Replace('-', '') } finally { $h.Dispose() }
}

function Get-Magic([byte[]]$b) {
    if ($b.Length -lt 4) { return 'пусто' }
    $hex = ([BitConverter]::ToString($b, 0, [Math]::Min(8, $b.Length))).Replace('-', '')
    if ($hex.StartsWith('4D5A')) { return 'EXE/DLL (MZ)' }
    if ($hex.StartsWith('504B0304')) { return 'ZIP / Office' }
    if ($hex.StartsWith('D0CF11E0')) { return 'OLE (старый Office / MSI)' }
    if ($hex.StartsWith('25504446')) { return 'PDF' }
    if ($hex.StartsWith('52617221')) { return 'RAR' }
    if ($hex.StartsWith('377ABCAF')) { return '7z' }
    if ($hex.StartsWith('1F8B')) { return 'GZIP' }
    if ($hex.StartsWith('4C000000')) { return 'LNK (ярлык)' }
    if ($hex.StartsWith('7B5C727466')) { return 'RTF' }
    if ($hex.StartsWith('FFD8FF')) { return 'JPEG' }
    if ($hex.StartsWith('89504E47')) { return 'PNG' }
    if ($hex.StartsWith('47494638')) { return 'GIF' }
    if ($hex.StartsWith('4D534346')) { return 'CAB' }
    if ($b.Length -ge 16 -and ([BitConverter]::ToString($b, 0, 16)).Replace('-', '') -eq 'E4525C7B8CD8A74DAEB15378D02996D3') { return 'OneNote' }
    if ($b.Length -gt 0x8006 -and $script:Latin1.GetString($b, 0x8001, 5) -eq 'CD001') { return 'ISO-образ' }
    $head = $script:Latin1.GetString($b, 0, [Math]::Min(1024, $b.Length)).ToLowerInvariant()
    if ($head -match '<svg') { return 'SVG' }
    if ($head -match '<html|<!doctype html|<script|<body') { return 'HTML' }
    return 'другое'
}

function Get-ZipEntries([byte[]]$b) {
    $out = New-Object System.Collections.Generic.List[object]
    $s = $script:Latin1.GetString($b)
    $sig = 'PK' + [char]3 + [char]4
    $i = $s.IndexOf($sig, [StringComparison]::Ordinal)
    while ($i -ge 0 -and ($i + 30) -le $b.Length -and $out.Count -lt 1000) {
        $flags = [BitConverter]::ToUInt16($b, $i + 6)
        $csize = [BitConverter]::ToUInt32($b, $i + 18)
        $nl = [BitConverter]::ToUInt16($b, $i + 26)
        $xl = [BitConverter]::ToUInt16($b, $i + 28)
        if (($i + 30 + $nl) -gt $b.Length) { break }
        $out.Add([pscustomobject]@{
                Name = [System.Text.Encoding]::UTF8.GetString($b, $i + 30, $nl); Encrypted = [bool]($flags -band 1)
                Method = [int][BitConverter]::ToUInt16($b, $i + 8); CSize = [long]$csize; USize = [long][BitConverter]::ToUInt32($b, $i + 22)
                Offset = [long]($i + 30 + $nl + $xl); Sized = (($flags -band 8) -eq 0)
            })
        $next = $i + 30 + $nl + $xl
        if (($flags -band 8) -eq 0) { $next += $csize }
        if ($next -le $i) { $next = $i + 4 }
        if ($next -ge $s.Length) { break }
        $i = $s.IndexOf($sig, [int]$next, [StringComparison]::Ordinal)
    }
    return , $out
}

# содержимое файла из zip (без пароля; stored или deflate), не больше $max байт — защита от zip-бомб
function Expand-ZipEntry([byte[]]$b, $e, [long]$max = 20MB) {
    if ($e.Encrypted -or -not $e.Sized -or $e.USize -gt $max -or ($e.Offset + $e.CSize) -gt $b.Length -or $e.Name.EndsWith('/')) { return $null }
    if ($e.Method -eq 0) {
        $r = New-Object byte[] ([int]$e.CSize)
        [Array]::Copy($b, [int]$e.Offset, $r, 0, [int]$e.CSize)
        return , $r
    }
    if ($e.Method -ne 8) { return $null }
    $ms = New-Object System.IO.MemoryStream($b, [int]$e.Offset, [int]$e.CSize)
    $ds = New-Object System.IO.Compression.DeflateStream($ms, [System.IO.Compression.CompressionMode]::Decompress)
    $os = New-Object System.IO.MemoryStream
    try {
        $buf = New-Object byte[] 65536
        while (($k = $ds.Read($buf, 0, $buf.Length)) -gt 0) {
            $os.Write($buf, 0, $k)
            if ($os.Length -gt $max) { return $null }
        }
        return , $os.ToArray()
    } catch { return $null }
    finally { $ds.Dispose(); $ms.Dispose(); $os.Dispose() }
}

# файлы ISO-образа (ISO9660, с Joliet — длинные имена), до 3 уровней папок
function Get-IsoEntries([byte[]]$b) {
    $out = New-Object System.Collections.Generic.List[object]
    $ss = 2048; $root = -1; $joliet = $false
    for ($sec = 16; $sec -lt 64; $sec++) {
        $o = $sec * $ss
        if (($o + $ss) -gt $b.Length) { break }
        if ($script:Latin1.GetString($b, $o + 1, 5) -ne 'CD001') { break }
        $t = $b[$o]
        if ($t -eq 255) { break }
        if ($t -eq 1 -and $root -lt 0) { $root = $o + 156 }
        if ($t -eq 2 -and $script:Latin1.GetString($b, $o + 88, 3) -match '^%/[@CE]$') { $root = $o + 156; $joliet = $true }
    }
    if ($root -lt 0) { return , $out }
    $queue = New-Object 'System.Collections.Generic.Queue[object]'
    $queue.Enqueue(@([long][BitConverter]::ToUInt32($b, $root + 2), [long][BitConverter]::ToUInt32($b, $root + 10), '', 0))
    $guard = 0
    while ($queue.Count -and $out.Count -lt 300 -and $guard -lt 100) {
        $guard++
        $q = $queue.Dequeue()
        $p = [long]$q[0] * $ss
        $stop = [Math]::Min($p + [long]$q[1], [long]$b.Length)
        while ($p -lt $stop) {
            $rl = [int]$b[[int]$p]
            if ($rl -eq 0) { $p = ([long][Math]::Floor($p / $ss) + 1) * $ss; continue }
            if (($p + 33) -gt $b.Length) { break }
            $nl = [int]$b[[int]($p + 32)]
            if (($p + 33 + $nl) -gt $b.Length) { break }
            if (-not ($nl -eq 1 -and $b[[int]($p + 33)] -le 1)) {
                $name = if ($joliet) { [System.Text.Encoding]::BigEndianUnicode.GetString($b, [int]($p + 33), $nl) } else { $script:Latin1.GetString($b, [int]($p + 33), $nl) }
                $name = ($name -replace ';\d+$', '').TrimEnd('.')
                $full = if ($q[2]) { $q[2] + '/' + $name } else { $name }
                $lba = [long][BitConverter]::ToUInt32($b, [int]($p + 2)); $len = [long][BitConverter]::ToUInt32($b, [int]($p + 10))
                if ($b[[int]($p + 25)] -band 2) { if ($q[3] -lt 3) { $queue.Enqueue(@($lba, $len, $full, ($q[3] + 1))) } }
                else { $out.Add([pscustomobject]@{ Name = $full; Offset = $lba * $ss; Size = $len }) }
            }
            $p += $rl
        }
    }
    return , $out
}

function Get-Slice([byte[]]$b, [long]$off, [long]$len, [long]$max = 20MB) {
    if ($off -lt 0 -or $len -le 0 -or $len -gt $max -or ($off + $len) -gt $b.Length) { return $null }
    $r = New-Object byte[] ([int]$len)
    [Array]::Copy($b, [int]$off, $r, 0, [int]$len)
    return , $r
}

# встроенные файлы OneNote (FileDataStoreObject {BDE316E7-2665-4511-A4C4-8D4D0B7A9EAC})
function Get-OneNoteFiles([byte[]]$b) {
    $out = New-Object System.Collections.Generic.List[object]
    $sig = $script:Latin1.GetString([byte[]](0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC))
    $s = $script:Latin1.GetString($b)
    $i = $s.IndexOf($sig, [StringComparison]::Ordinal)
    while ($i -ge 0 -and $out.Count -lt 20) {
        if (($i + 36) -le $b.Length) {
            $len = [long][BitConverter]::ToUInt64($b, $i + 16)
            $data = Get-Slice $b ($i + 36) $len
            if ($null -ne $data) { $out.Add($data) }
        }
        if (($i + 16) -ge $s.Length) { break }
        $i = $s.IndexOf($sig, $i + 16, [StringComparison]::Ordinal)
    }
    return , $out
}

# необязательная проверка YARA: yara.exe и правила задаются в настройках; файл пишется во временную папку и сразу удаляется
function Invoke-Yara([byte[]]$b) {
    $exe = $script:St.YaraExe; $rules = $script:St.YaraRules
    if (-not $exe -or -not $rules -or -not (Test-Path -LiteralPath $exe) -or -not (Test-Path -LiteralPath $rules)) { return @() }
    $rf = if (Test-Path -LiteralPath $rules -PathType Container) {
        @(Get-ChildItem -LiteralPath $rules -File | Where-Object { $_.Extension -in '.yar', '.yara' } | Select-Object -First 200 | ForEach-Object { $_.FullName })
    } else { @($rules) }
    if (-not $rf.Count) { return @() }
    $ErrorActionPreference = 'Continue'
    $dir = Join-Path ([IO.Path]::GetTempPath()) ('PML_yara_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $f = Join-Path $dir 'sample.bin'
    try {
        [IO.File]::WriteAllBytes($f, $b)
        $res = @(& $exe -w @rf $f 2>$null)
        return @($res | ForEach-Object { if ([string]$_ -match '^(\S+)\s') { $Matches[1] } } | Where-Object { $_ } | Sort-Object -Unique)
    } catch { Write-AppLog "YARA: $($_.Exception.Message)"; return @() }
    finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

function Test-Attachment([string]$name, [byte[]]$b, [int]$depth = 0) {
    $risk = 'OK'; $notes = New-Object System.Collections.Generic.List[string]
    $ext = if ($name -match '\.([^.\\/\s]+)\s*$') { $Matches[1].ToLowerInvariant() } else { '' }
    $magic = Get-Magic $b
    $archExt = @('zip', 'rar', '7z', 'cab', 'gz', 'tgz', 'tar', 'xz', 'iso', 'img', 'vhd', 'vhdx', 'ace', 'arj')
    # содержимое вложенного файла: оценка поднимается, в примечания попадает путь внутри
    $inner = {
        param([string]$label, [byte[]]$data)
        $ia = Test-Attachment $label $data ($depth + 1)
        if ($ia.Оценка -ne 'OK') { $notes.Add("внутри «$label»: $($ia.Примечания)"); return $ia.Оценка }
        return 'OK'
    }
    if ($ext -in $script:ExecExt) { $risk = 'РИСК'; $notes.Add("опасное расширение .$ext") }
    elseif ($ext -in $script:WarnExt) { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $notes.Add("расширение .$ext требует проверки") }
    if ($name -match '\.(pdf|docx?|xlsx?|pptx?|jpe?g|png|txt|rtf|zip)\s*\.([a-z0-9]{2,5})\s*$' -and $Matches[2].ToLowerInvariant() -in $script:ExecExt) {
        $risk = 'РИСК'; $notes.Add('двойное расширение')
    }
    if ($name -match '[\u202A-\u202E\u2066-\u2069]') { $risk = 'РИСК'; $notes.Add('скрытые символы направления текста (RLO) в имени') }
    if ($name -match '\s{5,}') { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $notes.Add('много пробелов в имени (скрытие расширения)') }
    if ($magic -eq 'EXE/DLL (MZ)' -and $ext -notin @('exe', 'dll', 'scr', 'com', 'sys', 'cpl')) { $risk = 'РИСК'; $notes.Add($(if ($ext) { "исполняемый файл под видом .$ext" } else { 'исполняемый файл' })) }
    if ($magic -eq 'LNK (ярлык)' -or $magic -eq 'ISO-образ') { $risk = 'РИСК'; $notes.Add("содержимое: $magic") }
    if ($magic -eq 'ZIP / Office') {
        $ents = Get-ZipEntries $b
        $isOffice = [bool]@($ents | Where-Object { $_.Name -match '^\[Content_Types\]\.xml$' }).Count
        if (@($ents | Where-Object { $_.Name -match 'vbaProject\.bin$' }).Count) { $risk = 'РИСК'; $notes.Add('Office-документ с макросами (vbaProject.bin)') }
        if (@($ents | Where-Object { $_.Name -match 'oleObject\d*\.bin$|activeX' }).Count) { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $notes.Add('внедрённые OLE/ActiveX-объекты') }
        $exe = @($ents | Where-Object { $_.Name -match '\.([a-z0-9]+)$' -and $Matches[1].ToLowerInvariant() -in $script:ExecExt -and $_.Name -notmatch 'vbaProject\.bin$' } | ForEach-Object { $_.Name })
        if ($exe.Count) { $risk = 'РИСК'; $notes.Add('внутри архива: ' + (($exe | Select-Object -First 5) -join ', ')) }
        if (@($ents | Where-Object { $_.Encrypted }).Count) { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $notes.Add('архив с паролем (антивирус не проверит)') }
        if ($ents.Count -and $ext -in @('docx', 'xlsx', 'pptx') -and -not $isOffice) { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $notes.Add('расширение Office, но это обычный архив') }
        if (-not $isOffice) {
            $nested = @($ents | Where-Object { $_.Name -match '\.([a-z0-9]+)$' -and $Matches[1].ToLowerInvariant() -in $archExt } | ForEach-Object { $_.Name })
            if ($nested.Count) { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $notes.Add('архив в архиве: ' + (($nested | Select-Object -First 3) -join ', ')) }
            if ($depth -lt 2) {
                foreach ($e in @($ents | Where-Object { -not $_.Encrypted -and -not $_.Name.EndsWith('/') } | Select-Object -First 30)) {
                    $data = Expand-ZipEntry $b $e
                    if ($null -ne $data -and $data.Length) { $risk = Get-MaxRisk $risk (& $inner $e.Name $data) }
                }
            }
        }
    }
    if ($magic -eq 'ISO-образ') {
        $files = Get-IsoEntries $b
        if ($files.Count) {
            $notes.Add('в образе: ' + ((@($files | Select-Object -First 8 | ForEach-Object { $_.Name })) -join ', ') + $(if ($files.Count -gt 8) { " и ещё $($files.Count - 8)" } else { '' }))
            if ($depth -lt 2) {
                foreach ($fi in @($files | Select-Object -First 30)) {
                    $data = Get-Slice $b $fi.Offset $fi.Size
                    if ($null -ne $data) { [void](& $inner $fi.Name $data) }
                }
            }
        }
    }
    if ($magic -eq 'OneNote') {
        $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $notes.Add('документ OneNote (часто используется для доставки вредоносного кода)')
        $emb = Get-OneNoteFiles $b
        if ($emb.Count) {
            $notes.Add("встроенных файлов: $($emb.Count)")
            if ($depth -lt 2) { $k = 0; foreach ($x in $emb) { $k++; $risk = Get-MaxRisk $risk (& $inner "встроенный файл $k" $x) } }
        }
        $u = [System.Text.Encoding]::Unicode.GetString($b)
        $refs = @([regex]::Matches($u, '(?i)[\w\-]+\.(hta|bat|cmd|vbs|js|wsf|exe|lnk|ps1|scr)(?![a-z0-9])') | ForEach-Object { $_.Value } | Sort-Object -Unique | Select-Object -First 5)
        if ($refs.Count) { $risk = 'РИСК'; $notes.Add('внутри упоминаются файлы: ' + ($refs -join ', ')) }
    }
    if ($magic -like 'OLE*') {
        $u = [System.Text.Encoding]::Unicode.GetString($b)
        if ($u -match '_VBA_PROJECT|Macros') { $risk = 'РИСК'; $notes.Add('старый Office с макросами (VBA)') }
    }
    $txt = $null
    if ($magic -in @('PDF', 'HTML', 'SVG', 'RTF') -or $ext -in @('htm', 'html', 'svg', 'shtml', 'rtf')) { $txt = $script:Latin1.GetString($b) }
    if ($magic -eq 'PDF' -and $txt -match '/JavaScript|/JS\b|/Launch|/OpenAction|/EmbeddedFile|/URI') { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $notes.Add('PDF с активным содержимым/ссылками (/JavaScript, /OpenAction, /URI...)') }
    if ($null -ne $txt -and $magic -ne 'PDF') {
        if ($txt -match '(?i)<script|window\.location|atob\(|document\.write|\.submit\(\)|<form') { $risk = 'РИСК'; $notes.Add('HTML/SVG со скриптом или формой (HTML-smuggling / фишинговая форма)') }
        if ($txt -match '[A-Za-z0-9+/]{4000,}') {
            $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $notes.Add('большой блок base64 внутри')
            if ($txt -match '(?i)new\s+Blob|createObjectURL|msSaveOrOpenBlob|download\s*=') { $risk = 'РИСК'; $notes.Add('файл собирается в браузере из base64 (HTML-smuggling)') }
        }
    }
    if ($null -ne $txt -and ($magic -eq 'RTF' -or $ext -eq 'rtf') -and $txt -match '\\objdata|\\objupdate|\\objocx') { $risk = 'РИСК'; $notes.Add('RTF со встроенным объектом (эксплойт)') }
    if ($depth -le 1 -and $script:St.YaraExe) {
        $hits = @(Invoke-Yara $b)
        if ($hits.Count) { $risk = 'РИСК'; $notes.Add('YARA: ' + ($hits -join ', ')) }
    }
    if (-not $notes.Count) { $notes.Add('признаков не найдено') }
    [pscustomobject]@{ Имя = $name; Размер = $b.Length; SHA256 = (Get-Sha256Bytes $b); Тип = $magic; Оценка = $risk; Примечания = ($notes -join '; ') }
}

function Get-AddrFromHeader([string]$v) {
    $mm = [regex]::Matches($v, '<([^<>\s]+@[^<>\s]+)>')
    if ($mm.Count) { return $mm[$mm.Count - 1].Groups[1].Value.ToLowerInvariant() }
    if ($v -match '([^\s<>"'',;:]+@[^\s<>"'',;:]+)') { return $Matches[1].ToLowerInvariant() }
    return ''
}

function ConvertTo-Dto([string]$s) {
    $s = ($s -replace '\([^)]*\)', '').Trim()
    $s = $s -replace '\s+', ' '
    $s = $s -replace '([+-])(\d{2})(\d{2})$', '$1$2:$3'
    $s = $s -replace '\s(GMT|UT|UTC)$', ' +00:00'
    $d = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($s, $script:Inv, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$d)) { return $d }
    return $null
}

function Get-MailAnalysis([string]$raw, $internal, $partners, $watch = @()) {
    $rows = New-Object System.Collections.Generic.List[object]
    $iocs = New-Object 'System.Collections.Generic.HashSet[string]'
    $protected = @(@($internal) + @($partners) | Where-Object { $_ } | Sort-Object -Unique)
    $add = { param($sec, $k, $v, $r) $rows.Add([pscustomobject]@{ Раздел = $sec; Параметр = $k; Значение = [string]$v; Оценка = [string]$r }) }

    $raw = ($raw -replace "`r`n", "`n").TrimStart()
    if (-not $raw) { throw 'Вставьте заголовки письма или откройте .eml.' }
    $parts = @(Get-MimeParts $raw)
    if (-not $parts.Count) { $parts = @([pscustomobject]@{ Headers = (ConvertFrom-HeaderBlock $raw); Body = '' }) }
    $hdr = $parts[0].Headers

    # --- отправитель
    $from = Decode-MimeWords (Get-H $hdr 'From')
    $fromAddr = Get-AddrFromHeader $from
    $fromDom = Get-MailDomain $fromAddr
    $lt = $from.LastIndexOf('<')
    $disp = if ($lt -gt 0) { $from.Substring(0, $lt).Trim().Trim('"').Trim() } else { '' }
    & $add 'Отправитель' 'From' $from ''
    & $add 'Отправитель' 'Subject' (Decode-MimeWords (Get-H $hdr 'Subject')) ''
    & $add 'Отправитель' 'Date' (Get-H $hdr 'Date') ''
    & $add 'Отправитель' 'Message-ID' (Get-H $hdr 'Message-ID') ''
    if ($fromAddr) { [void]$iocs.Add($fromAddr) }
    $isInternal = Test-Internal $fromDom $internal

    if ($disp -match '([^\s<>"]+@[^\s<>"]+)' -and $Matches[1].ToLowerInvariant() -ne $fromAddr) {
        & $add 'Проверки' 'Имя отправителя' "в отображаемом имени другой адрес: $($Matches[1])" 'РИСК'
    }
    if ($fromDom) {
        foreach ($m in (Test-Lookalike $fromDom $protected)) { & $add 'Проверки' 'Домен From' "$fromDom похож на $($m.Protected): $($m.Reason)" 'РИСК' }
    }
    $rt = Decode-MimeWords (Get-H $hdr 'Reply-To')
    if ($rt) {
        $rtA = Get-AddrFromHeader $rt; $rtD = Get-MailDomain $rtA
        if ($rtA) { [void]$iocs.Add($rtA) }
        if ($rtD -and $rtD -ne $fromDom) {
            $r = if (Test-Internal $fromDom $internal) { 'РИСК' } else { 'ВНИМАНИЕ' }
            & $add 'Проверки' 'Reply-To' "ответ уйдёт на другой домен: $rtA (From: $fromDom)" $r
        } else { & $add 'Проверки' 'Reply-To' $rt 'OK' }
    }
    $rp = Get-AddrFromHeader (Get-H $hdr 'Return-Path')
    if ($rp) {
        $rpD = Get-MailDomain $rp
        if ($rpD -and $fromDom -and $rpD -ne $fromDom -and -not $rpD.EndsWith('.' + $fromDom)) { & $add 'Проверки' 'Return-Path' "конверт от другого домена: $rp (бывает у рассыльщиков)" 'ВНИМАНИЕ' }
        else { & $add 'Проверки' 'Return-Path' $rp 'OK' }
    }

    # --- аутентификация
    $ar = (Get-HAll $hdr 'Authentication-Results') + (Get-HAll $hdr 'ARC-Authentication-Results') -join ' '
    foreach ($mech in 'spf', 'dkim', 'dmarc', 'compauth') {
        if ($ar -match "(?i)\b$mech=([a-z]+)") {
            $v = $Matches[1].ToLowerInvariant()
            $r = if ($v -eq 'pass') { 'OK' } elseif ($v -in 'fail', 'permerror', 'hardfail') { 'РИСК' } else { 'ВНИМАНИЕ' }
            & $add 'Аутентификация' $mech.ToUpperInvariant() $v $r
            if ($isInternal -and $v -in 'fail', 'softfail' -and $mech -in 'spf', 'dmarc') { & $add 'Проверки' 'Подделка своего домена' "From в своём домене, но $mech=$v" 'РИСК' }
        }
    }
    $rspf = Get-H $hdr 'Received-SPF'
    if ($rspf) { $v = ($rspf -split '\s')[0].ToLowerInvariant(); & $add 'Аутентификация' 'Received-SPF' $rspf $(if ($v -eq 'pass') { 'OK' } elseif ($v -eq 'fail') { 'РИСК' } else { 'ВНИМАНИЕ' }) }
    if (-not $ar -and -not $rspf) { & $add 'Аутентификация' 'SPF/DKIM/DMARC' 'нет заголовков Authentication-Results (письмо внутреннее или проверки не настроены)' '' }

    $authAs = Get-H $hdr 'X-MS-Exchange-Organization-AuthAs'
    if ($authAs) {
        $r = if ($isInternal -and $authAs -eq 'Anonymous') { 'РИСК' } else { '' }
        & $add 'Exchange' 'AuthAs' $(if ($r) { "Anonymous при From в своём домене — письмо пришло извне: подмена" } else { $authAs }) $r
    }
    foreach ($hn in 'X-MS-Exchange-Organization-SCL', 'X-MS-Exchange-Organization-PCL', 'X-MS-Exchange-Organization-AuthSource', 'X-Originating-IP', 'X-Mailer', 'User-Agent', 'X-MS-Has-Attach', 'X-Forefront-Antispam-Report') {
        $v = Get-H $hdr $hn
        if (-not $v) { continue }
        $r = ''
        if ($hn -like '*-SCL' -and $v -match '^-?\d+$' -and [int]$v -ge 5) { $r = 'ВНИМАНИЕ' }
        & $add 'Exchange' $hn $v $r
        if ($hn -eq 'X-Originating-IP' -and $v -match '(\d{1,3}(?:\.\d{1,3}){3})') { [void]$iocs.Add($Matches[1]) }
    }

    # --- маршрут Received (снизу вверх = по времени)
    $recv = @(Get-HAll $hdr 'Received'); [array]::Reverse($recv)
    $prev = $null; $n = 0; $origin = $null
    foreach ($v in $recv) {
        $n++
        $fromH = if ($v -match '(?i)\bfrom\s+(.+?)\s+by\s') { $Matches[1] } else { '' }
        $byH = if ($v -match '(?i)\bby\s+(\S+)') { $Matches[1] } else { '' }
        $ip = if ($fromH -match '\[(\d{1,3}(?:\.\d{1,3}){3})\]') { $Matches[1] } elseif ($fromH -match '(\d{1,3}(?:\.\d{1,3}){3})') { $Matches[1] } else { '' }
        $dto = if ($v.LastIndexOf(';') -ge 0) { ConvertTo-Dto $v.Substring($v.LastIndexOf(';') + 1) } else { $null }
        $delay = ''; $r = ''
        if ($null -ne $dto -and $null -ne $prev) {
            $sec = [int]($dto - $prev).TotalSeconds; $delay = "  (+$sec с)"
            if ($sec -gt 3600) { $r = 'ВНИМАНИЕ' }
        }
        if ($null -ne $dto) { $prev = $dto }
        $pub = $ip -and -not (Test-PrivateIp $ip)
        if ($pub) { [void]$iocs.Add($ip); if (-not $origin) { $origin = "$ip ($fromH)" } }
        $t = if ($null -ne $dto) { $dto.ToLocalTime().ToString('dd.MM.yyyy HH:mm:ss') } else { '?' }
        $fh = if ($fromH.Length -gt 120) { $fromH.Substring(0, 120) + '…' } else { $fromH }
        & $add 'Маршрут' ("хоп {0}" -f $n) ("{0}  from {1} -> by {2}{3}" -f $t, $fh, $byH, $delay) $r
    }
    if ($origin) { & $add 'Маршрут' 'Первый внешний IP' "$origin  (нижние Received могут быть подделаны отправителем)" '' }

    # --- тела и ссылки
    $texts = New-Object System.Collections.Generic.List[string]
    $atts = New-Object System.Collections.Generic.List[object]
    $imgs = 0
    for ($i = 0; $i -lt $parts.Count; $i++) {
        $p = $parts[$i]
        $ct = Get-H $p.Headers 'Content-Type'
        if ($ct -match '(?i)^\s*image/') { $imgs++ }
        $fn = Get-PartFileName $p
        if ($fn -or (Get-H $p.Headers 'Content-Disposition') -match '(?i)^\s*attachment') {
            if (-not $fn) { $fn = "(без имени, часть $i)" }
            $atts.Add((Test-Attachment $fn (Get-PartBytes $p)))
        } elseif ($ct -match '(?i)^\s*multipart/') { continue }
        elseif ($i -gt 0 -or $ct -eq '' -or $ct -match '(?i)^\s*text/') { if ($p.Body) { $texts.Add((Get-PartText $p)) } }
    }
    $allText = $texts -join "`n"
    $urls = @(Get-UniqueOrdered ([regex]::Matches($allText, '(?i)\b(?:https?|hxxps?)://[^\s"''<>\)\]\}]+') | ForEach-Object { $_.Value.TrimEnd('.', ',', ';') }))
    $nu = 0
    foreach ($u in $urls) {
        if ($nu -ge 150) { & $add 'Ссылки' '...' "ещё $($urls.Count - 150) ссылок не показано" ''; break }
        $nu++
        $hostName = if ($u -match '(?i)^[a-z]+://(?:[^/@?#]*@)?([^/:?#]+)') { $Matches[1].ToLowerInvariant() } else { '' }
        $r = 'OK'; $why = @()
        if ($u -match '(?i)^[a-z]+://[^/?#]*@') { $r = 'РИСК'; $why += 'логин@ в адресе (маскировка хоста)' }
        if ($hostName -match '^\d{1,3}(\.\d{1,3}){3}$') { $r = 'РИСК'; $why += 'IP вместо домена' }
        if ($hostName -match '(^|\.)xn--') { $r = 'РИСК'; $why += 'punycode' }
        if ($hostName -in $script:Shorteners) { $r = Get-MaxRisk $r 'ВНИМАНИЕ'; $why += 'сокращатель ссылок' }
        foreach ($m in (Test-Lookalike $hostName $protected)) { $r = 'РИСК'; $why += "похож на $($m.Protected): $($m.Reason)" }
        if ($u -match '(?i)\.(exe|scr|js|vbs|hta|lnk|iso|img|zip|rar|7z|msi|ps1|bat|cmd|one)(\?|$)') { $r = 'РИСК'; $why += 'ссылка на файл опасного типа' }
        if ($hostName -and -not (Test-Internal $hostName $internal)) { [void]$iocs.Add($hostName) }
        & $add 'Ссылки' $hostName ($u + $(if ($why.Count) { '   [' + ($why -join '; ') + ']' } else { '' })) $r
    }
    foreach ($m in [regex]::Matches($allText, '(?is)<a\s[^>]*href\s*=\s*["'']?([^"''\s>]+)[^>]*>(.*?)</a>')) {
        $href = $m.Groups[1].Value
        $label = ($m.Groups[2].Value -replace '<[^>]+>', '' -replace '&nbsp;', ' ').Trim()
        if ($label -match '(?i)((?:https?://)?(?:[a-z0-9\-]+\.)+[a-z]{2,})' ) {
            $ld = ($Matches[1] -replace '(?i)^https?://', '').ToLowerInvariant()
            $hd = if ($href -match '(?i)^[a-z]+://(?:[^/@?#]*@)?([^/:?#]+)') { $Matches[1].ToLowerInvariant() } else { '' }
            if ($hd -and $ld -ne $hd -and -not $hd.EndsWith('.' + $ld) -and -not $ld.EndsWith('.' + $hd)) {
                & $add 'Ссылки' 'Текст ≠ адрес' "показано «$label», ведёт на $hd" 'РИСК'
            }
        }
    }
    if (-not $urls.Count -and $texts.Count) { & $add 'Ссылки' '-' 'ссылок не найдено' 'OK' }

    # --- вложения
    foreach ($a in $atts) { & $add 'Вложения' $a.Имя ("{3}  |  {2}  |  {1:N0} байт  |  SHA256 {0}" -f $a.SHA256, $a.Размер, $a.Тип, $a.Примечания) $a.Оценка }
    if (-not $atts.Count) {
        $ha = Get-H $hdr 'X-MS-Has-Attach'
        $note = if ($parts.Count -le 1 -and $ha -match 'yes') { 'есть вложения, но вставлены только заголовки: откройте полный .eml (Outlook: Файл - Сохранить как)' } else { 'вложений нет' }
        & $add 'Вложения' '-' $note ''
    }

    foreach ($a in $atts) { [void]$iocs.Add(([string]$a.SHA256).ToLowerInvariant()) }

    # --- письмо-картинка (QR-фишинг) и пароль к архиву в тексте
    $plain = (($allText -replace '(?is)<(style|script)[^>]*>.*?</\1>', ' ' -replace '<[^>]+>', ' ' -replace '&nbsp;', ' ') -replace '\s+', ' ').Trim()
    if ($imgs -ge 1 -and $parts.Count -gt 1 -and $plain.Length -lt 60) {
        & $add 'Проверки' 'Письмо-картинка' "текста почти нет ($($plain.Length) симв.), изображений: $imgs. Так прячут QR-код со ссылкой (QR-фишинг): ссылку из QR-кода проверьте отдельно, не с телефона пользователя" 'ВНИМАНИЕ'
    }
    $encArc = @($atts | Where-Object { $_.Примечания -match 'архив с паролем' })
    if ($encArc.Count -and $plain -match '(?i)(парол|password|passwd|pwd\b|пасс?ворд|код\s+(к|для|от)\s+архив)') {
        & $add 'Проверки' 'Пароль в тексте' "архив с паролем ($($encArc[0].Имя)), а пароль прислан в этом же письме: так обходят антивирус" 'РИСК'
    }

    # --- постоянный список IOC
    if (@($watch).Count) {
        $wl = @{}
        foreach ($w in @($watch)) { if ($w.Value -and $w.Type -ne 'Тема') { $wl[([string]$w.Value).ToLowerInvariant()] = 1 } }
        $seen = @{}
        foreach ($v in @(@($iocs) + @($fromDom))) {
            $m = Find-WatchMatch $v $wl
            if ($m -and -not $seen.ContainsKey($m)) { $seen[$m] = 1; & $add 'Список IOC' $v "совпадает с IOC из списка: $m" 'РИСК' }
        }
        $subjText = Decode-MimeWords (Get-H $hdr 'Subject')
        foreach ($w in @($watch | Where-Object { $_.Type -eq 'Тема' -and $_.Value })) {
            if ($subjText.IndexOf([string]$w.Value, [StringComparison]::OrdinalIgnoreCase) -ge 0) { & $add 'Список IOC' 'Subject' "тема содержит IOC из списка: $($w.Value)" 'РИСК' }
        }
    }

    # --- итог
    $nr = @($rows | Where-Object { $_.Оценка -eq 'РИСК' }).Count
    $nw = @($rows | Where-Object { $_.Оценка -eq 'ВНИМАНИЕ' }).Count
    $verdict = if ($nr) { 'РИСК' } elseif ($nw) { 'ВНИМАНИЕ' } else { 'OK' }
    $rows.Insert(0, [pscustomobject]@{ Раздел = 'ИТОГ'; Параметр = 'Оценка письма'; Значение = "признаков риска: $nr, требуют внимания: $nw, вложений: $($atts.Count), ссылок: $($urls.Count)"; Оценка = $verdict })
    return @{ Rows = $rows.ToArray(); Iocs = @($iocs); Attachments = $atts.ToArray() }
}

# ================================================================
#  ПОИСК В ЯЩИКАХ / ВЫГРУЗКА
# ================================================================
function Build-Kql([hashtable]$c, [bool]$hasAttach = $false, [bool]$danger = $false, [string]$attName = '') {
    $end = if ($c.End.TimeOfDay.Ticks -eq 0) { $c.End } else { $c.End.Date.AddDays(1) }
    $parts = @(('received>={0}' -f $c.Start.ToString('yyyy-MM-dd', $script:Inv)), ('received<{0}' -f $end.ToString('yyyy-MM-dd', $script:Inv)))
    if ($c.Sender) { $parts += ('from:"{0}"' -f $c.Sender) }
    if ($c.Recipient) { $parts += ('to:"{0}"' -f $c.Recipient) }
    if ($c.Subject) { $parts += ('subject:"{0}"' -f $c.Subject) }
    if ($c.Keywords) { $parts += ('"{0}"' -f $c.Keywords) }
    if ($hasAttach) { $parts += 'hasattachment:true' }
    if ($attName) { $parts += ('attachment:"{0}"' -f $attName) }
    if ($danger) { $parts += ('(' + ((@($script:KqlExt | ForEach-Object { "attachment:$_" })) -join ' OR ') + ')') }
    return ($parts -join ' AND ')
}

# ContentFilter выгрузки: даты только MM/dd/yyyy (InvariantCulture); каждый -f в скобках
function Build-ContentFilter([hashtable]$c) {
    $f = @(("(Received -ge '{0}')" -f $c.Start.ToString('MM/dd/yyyy HH:mm', $script:Inv)),
        ("(Received -lt '{0}')" -f $c.End.ToString('MM/dd/yyyy HH:mm', $script:Inv)))
    if ($c.Sender) { $f += ("(Sender -like '*{0}*')" -f (Esc $c.Sender)) }
    if ($c.Recipient) { $f += ("(Participants -like '*{0}*')" -f (Esc $c.Recipient)) }
    if ($c.Subject) { $f += ("(Subject -like '*{0}*')" -f (Esc $c.Subject)) }
    if ($c.Keywords) { $f += ("(Body -like '*{0}*')" -f (Esc $c.Keywords)) }
    return ($f -join ' -and ')
}

function Invoke-MailboxSearch([string[]]$mbx, [string]$kql, [string]$mode, [string]$target, [string]$folder) {
    if (-not (Has-Cmd 'Search-Mailbox')) { throw 'Нет роли Mailbox Search (Search-Mailbox недоступен).' }
    $out = New-Object System.Collections.Generic.List[object]
    $n = 0
    foreach ($m in $mbx) {
        $n++
        Set-Status ("Search-Mailbox ({0}): {1} из {2} — {3}" -f $mode, $n, $mbx.Count, $m)
        $p = @{ Identity = $m; SearchQuery = $kql }
        switch ($mode) {
            'estimate' { $p.EstimateResultOnly = $true }
            'copy' { $p.TargetMailbox = $target; $p.TargetFolder = $folder; $p.LogLevel = 'Full' }
            'delete' { $p.TargetMailbox = $target; $p.TargetFolder = $folder; $p.LogLevel = 'Full'; $p.DeleteContent = $true; $p.Force = $true }
        }
        try {
            $r = Search-Mailbox @p -Confirm:$false
            $out.Add([pscustomobject]@{ Ящик = $m; Режим = $mode; Найдено = [long]$r.ResultItemsCount; Объём = [string]$r.ResultItemsSize; Успех = [string]$r.Success; 'Папка-доказательство' = [string]$r.TargetFolder; Ошибка = '' })
        } catch {
            $out.Add([pscustomobject]@{ Ящик = $m; Режим = $mode; Найдено = [long]0; Объём = ''; Успех = 'False'; 'Папка-доказательство' = ''; Ошибка = $_.Exception.Message })
        }
        Write-AppLog ("Search-Mailbox {0} {1}: {2}" -f $mode, $m, $(if ($out[-1].Ошибка) { $out[-1].Ошибка } else { "найдено $($out[-1].Найдено)" }))
    }
    return $out.ToArray()
}

# ================================================================
#  ЯЩИКИ: ПОИСК, КОМПРОМЕТАЦИЯ
# ================================================================
function Find-Mailboxes([string]$q) {
    if (-not (Has-Cmd 'Get-Mailbox')) { throw 'Нет доступа к Get-Mailbox (роль View-Only Recipients).' }
    $f = @(Get-Mailbox -Anr $q -ResultSize 100 -ErrorAction SilentlyContinue)
    if (-not $f.Count) { $f = @(Get-Mailbox -Filter "PrimarySmtpAddress -like '*$(Esc $q)*'" -ResultSize 100 -ErrorAction SilentlyContinue) }
    return @($f | ForEach-Object { ConvertTo-MbxRow $_ })
}

function ConvertTo-MbxRow($m) {
    [pscustomobject]@{
        Имя = [string]$m.DisplayName; Адрес = [string]$m.PrimarySmtpAddress; Логин = [string]$m.SamAccountName
        Тип = [string]$m.RecipientTypeDetails; База = [string]$m.Database
        Пересылка = ((([string]$m.ForwardingSmtpAddress) -replace '^smtp:', '') + ' ' + [string]$m.ForwardingAddress).Trim()
        'Хранить и пересылать' = [string]$m.DeliverToMailboxAndForward
    }
}

function Find-ForwardingMailboxes($internal) {
    if (-not (Has-Cmd 'Get-Mailbox')) { throw 'Нет доступа к Get-Mailbox.' }
    $f = @(Get-Mailbox -ResultSize Unlimited -Filter '(ForwardingSmtpAddress -ne $null) -or (ForwardingAddress -ne $null)')
    return @($f | ForEach-Object {
            $row = ConvertTo-MbxRow $_
            $fs = ([string]$_.ForwardingSmtpAddress) -replace '^smtp:', ''
            $risk = if ($fs -and -not (Test-Internal (Get-MailDomain $fs) $internal)) { 'РИСК' } else { 'ВНИМАНИЕ' }
            $row | Add-Member -NotePropertyName 'Оценка' -NotePropertyValue $risk -PassThru
        } | Sort-Object -Property 'Оценка' -Descending)
}

# Правило входящих -> данные для оценки (общие для проверки ящика, охвата всей организации и снимков)
function ConvertTo-RuleData($r) {
    @{
        Name = [string]$r.Name; Enabled = [string]$r.Enabled
        Forward = @(@($r.ForwardTo) + @($r.ForwardAsAttachmentTo) + @($r.RedirectTo) | Where-Object { $_ } | ForEach-Object { [string]$_ })
        DeleteMessage = [string]$r.DeleteMessage; MoveToFolder = [string]$r.MoveToFolder; MarkAsRead = [string]$r.MarkAsRead
        _Description = (([string]$r.Description) -replace '\s+', ' ').Trim()
    }
}

function Get-InboxRuleRisk([hashtable]$d) {
    $risk = 'OK'; $why = @()
    $fwd = @($d.Forward | Where-Object { $_ })
    if ($fwd.Count) { $risk = 'РИСК'; $why += 'пересылка: ' + ($fwd -join ', ') }
    if ($d.DeleteMessage -eq 'True') { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $why += 'удаляет письма' }
    if ($d.MoveToFolder -match 'RSS|Архив|Archive|Удал|Deleted|Conversation History|Журнал|Junk|Нежелат') { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $why += "перемещает в $($d.MoveToFolder)" }
    if ($d.MarkAsRead -eq 'True' -and $why.Count) { $why += 'помечает прочитанным' }
    if ($d.Name -match '^[\W_]{0,3}$') { $risk = Get-MaxRisk $risk 'ВНИМАНИЕ'; $why += 'подозрительное имя правила' }
    return @{ Risk = $risk; Why = $why }
}

function Test-MailboxCompromise([string]$id, $internal) {
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($chk, $obj, $det, $risk) $out.Add([pscustomobject]@{ Ящик = $id; Проверка = $chk; Объект = [string]$obj; Детали = [string]$det; Оценка = $risk }) }
    try {
        $mb = Get-Mailbox -Identity $id
        $fs = ([string]$mb.ForwardingSmtpAddress) -replace '^smtp:', ''
        if ($fs) {
            $ext = -not (Test-Internal (Get-MailDomain $fs) $internal)
            & $add 'Пересылка (ящик)' $fs ("внешняя: $ext; хранить копию: " + $mb.DeliverToMailboxAndForward) $(if ($ext) { 'РИСК' } else { 'ВНИМАНИЕ' })
        }
        if ($mb.ForwardingAddress) { & $add 'Пересылка (ящик)' $mb.ForwardingAddress 'пересылка на объект AD (контакт/ящик)' 'ВНИМАНИЕ' }
        if (-not $fs -and -not $mb.ForwardingAddress) { & $add 'Пересылка (ящик)' '-' 'не настроена' 'OK' }
    } catch { & $add 'Пересылка (ящик)' '-' $_.Exception.Message 'нет доступа' }

    if (Has-Cmd 'Get-InboxRule') {
        try {
            $rules = @(Get-InboxRule -Mailbox $id)
            if (-not $rules.Count) { & $add 'Правила входящих' '-' 'правил нет' 'OK' }
            foreach ($r in $rules) {
                $d = ConvertTo-RuleData $r
                $rr = Get-InboxRuleRisk $d
                $why = @($rr.Why) + ('включено: ' + $r.Enabled)
                & $add 'Правило входящих' $r.Name (($why + $d._Description) -join ' | ') $rr.Risk
            }
        } catch { & $add 'Правила входящих' '-' $_.Exception.Message 'нет доступа' }
    } else { & $add 'Правила входящих' '-' 'нет командлета Get-InboxRule' 'нет доступа' }

    if (Has-Cmd 'Get-MailboxPermission') {
        try {
            $perms = @(Get-MailboxPermission -Identity $id | Where-Object { -not $_.IsInherited -and -not $_.Deny -and [string]$_.User -notmatch 'NT AUTHORITY\\SELF|^S-1-5-' })
            if (-not $perms.Count) { & $add 'Делегирование' '-' 'явных прав других учёток нет' 'OK' }
            foreach ($pm in $perms) { & $add 'Делегирование' $pm.User (@($pm.AccessRights) -join ', ') $(if ((@($pm.AccessRights) -join ',') -match 'FullAccess') { 'ВНИМАНИЕ' } else { '' }) }
        } catch { & $add 'Делегирование' '-' $_.Exception.Message 'нет доступа' }
    }
    if (Has-Cmd 'Get-RecipientPermission') {
        try {
            foreach ($pm in @(Get-RecipientPermission -Identity $id | Where-Object { [string]$_.Trustee -notmatch 'NT AUTHORITY\\SELF' })) {
                & $add 'Отправка от имени' $pm.Trustee (@($pm.AccessRights) -join ', ') 'ВНИМАНИЕ'
            }
        } catch { }
    }
    return $out.ToArray()
}

# ================================================================
#  АУДИТ
# ================================================================
function Get-AdminAuditEntries([datetime]$start, [datetime]$end, [string]$cmdlets, [string]$users) {
    if (-not (Has-Cmd 'Search-AdminAuditLog')) { throw 'Нет роли Audit Logs (Search-AdminAuditLog недоступен).' }
    $p = @{ StartDate = $start; EndDate = $end; ResultSize = 5000 }
    if ($cmdlets) { $p.Cmdlets = @(Split-Items $cmdlets) }
    if ($users) { $p.UserIds = @(Split-Items $users) }
    Write-AppLog ('Search-AdminAuditLog ' + (Format-Params $p))
    return @(Search-AdminAuditLog @p | ForEach-Object {
            $pr = [ordered]@{}
            foreach ($cp in @($_.CmdletParameters)) { if ($cp -and $cp.Name) { $pr[[string]$cp.Name] = [string]$cp.Value } }
            [pscustomobject]@{
                Time = $(if ($_.RunDate) { [datetime]$_.RunDate } else { $null }); Caller = [string]$_.Caller; Cmdlet = [string]$_.CmdletName
                Object = [string]$_.ObjectModified; Params = $pr; Succeeded = [string]$_.Succeeded; Error = [string]$_.Error
            } })
}

function Format-AuditParams($p) { (@($p.Keys | ForEach-Object { '{0}={1}' -f $_, $p[$_] }) -join '; ') }

function ConvertTo-AuditRow($e) {
    [pscustomobject]@{ Время = $e.Time; Кто = $e.Caller; Командлет = $e.Cmdlet; Объект = $e.Object; Параметры = (Format-AuditParams $e.Params); Успех = $e.Succeeded; Ошибка = $e.Error }
}

function Find-AdminAudit([datetime]$start, [datetime]$end, [string]$cmdlets, [string]$users) {
    @(Get-AdminAuditEntries $start $end $cmdlets $users | ForEach-Object { ConvertTo-AuditRow $_ })
}

# Готовые правила по журналу аудита администраторов: утечка (выгрузки), закрепление (пересылка, правила, роли),
# сокрытие следов (отключение аудита, AMSI). Доверенные учётки (ОИБ) не поднимают оценку выгрузок и поиска.
function Find-SuspiciousAdmin($entries, $internal, $trusted, [int]$workFrom = 8, [int]$workTo = 19) {
    $out = New-Object System.Collections.Generic.List[object]
    $powerRoles = 'ApplicationImpersonation|Mailbox Import Export|Organization Management|Discovery Management|Mailbox Search|Role Management|Security Administrator|Recipient Management'
    foreach ($e in @($entries)) {
        $c = [string]$e.Cmdlet; $p = $e.Params
        $all = Format-AuditParams $p
        $tr = Test-Trusted $e.Caller $trusted
        $st = @{ Risk = $null; Why = New-Object System.Collections.Generic.List[string] }
        $up = { param($r, $w) if ($null -eq $st.Risk) { $st.Risk = $r } else { $st.Risk = Get-MaxRisk $st.Risk $r }; $st.Why.Add($w) }
        $pv = { param($n) if ($p.Contains($n)) { [string]$p[$n] } else { '' } }
        $extAddr = { param($v) @(($v -split '[,;]') | ForEach-Object { ($_ -replace '(?i)^\s*smtp:', '').Trim().Trim('"') } | Where-Object { $_ -match '@' -and -not (Test-Internal (Get-MailDomain $_) $internal) }) }

        if ($c -eq 'New-MailboxExportRequest') {
            if ($tr) { & $up 'OK' 'выгрузка в PST доверенной учёткой' } else { & $up 'РИСК' ('выгрузка ящика в PST не доверенной учёткой — возможна утечка; файл: ' + (& $pv 'FilePath')) }
        } elseif ($c -eq 'New-MailboxImportRequest') {
            & $up $(if ($tr) { 'OK' } else { 'ВНИМАНИЕ' }) 'импорт PST в ящик'
        } elseif ($c -eq 'Search-Mailbox') {
            if ($p.Contains('DeleteContent')) { & $up $(if ($tr) { 'OK' } else { 'РИСК' }) 'удаление писем из ящиков (Search-Mailbox -DeleteContent)' }
            elseif ($p.Contains('TargetMailbox')) { & $up $(if ($tr) { 'OK' } else { 'ВНИМАНИЕ' }) ('копирование писем из ящиков в ' + (& $pv 'TargetMailbox')) }
        } elseif ($c -in 'New-MailboxSearch', 'Start-MailboxSearch', 'New-ComplianceSearch') {
            if (-not $tr) { & $up 'ВНИМАНИЕ' 'поиск по содержимому ящиков (eDiscovery) не доверенной учёткой' }
        } elseif ($c -eq 'Add-MailboxPermission') {
            if ((& $pv 'AccessRights') -match 'FullAccess') { & $up 'ВНИМАНИЕ' ('полный доступ к ящику для ' + (& $pv 'User')) }
        } elseif ($c -eq 'Add-ADPermission') {
            if ((& $pv 'ExtendedRights') -match 'Send-As|Receive-As') { & $up 'ВНИМАНИЕ' ('право ' + (& $pv 'ExtendedRights') + ' для ' + (& $pv 'User')) }
        } elseif ($c -eq 'Add-RecipientPermission') {
            & $up 'ВНИМАНИЕ' ('право «Отправить как» для ' + (& $pv 'Trustee'))
        } elseif ($c -eq 'Add-MailboxFolderPermission') {
            & $up 'ВНИМАНИЕ' ('доступ к папке чужого ящика для ' + (& $pv 'User'))
        } elseif ($c -eq 'Set-Mailbox') {
            $fs = & $pv 'ForwardingSmtpAddress'
            if ($fs) { $x = @(& $extAddr $fs); & $up $(if ($x.Count) { 'РИСК' } else { 'ВНИМАНИЕ' }) ("пересылка ящика на $fs" + $(if ($x.Count) { ' (внешний адрес)' } else { '' })) }
            if (& $pv 'ForwardingAddress') { & $up 'ВНИМАНИЕ' ('пересылка ящика на объект ' + (& $pv 'ForwardingAddress')) }
            if ((& $pv 'AuditEnabled') -match '^(False|\$false|0)$') { & $up 'РИСК' 'отключён аудит ящика' }
        } elseif ($c -in 'New-InboxRule', 'Set-InboxRule') {
            $fw = ((& $pv 'ForwardTo') + ' ' + (& $pv 'RedirectTo') + ' ' + (& $pv 'ForwardAsAttachmentTo')).Trim()
            if ($fw) { & $up 'РИСК' "правило входящих с пересылкой создано через администратора: $fw" }
            elseif ((& $pv 'DeleteMessage') -match 'True') { & $up 'ВНИМАНИЕ' 'правило входящих удаляет письма (создано через администратора)' }
            else { & $up 'ВНИМАНИЕ' 'правило входящих в чужом ящике (создано через администратора)' }
        } elseif ($c -in 'New-TransportRule', 'Set-TransportRule') {
            $rc = ((& $pv 'BlindCopyTo') + ';' + (& $pv 'RedirectMessageTo') + ';' + (& $pv 'CopyTo') + ';' + (& $pv 'AddToRecipients')).Trim(';')
            if ($rc) { $x = @(& $extAddr $rc); & $up $(if ($x.Count) { 'РИСК' } else { 'ВНИМАНИЕ' }) ("правило транспорта копирует/перенаправляет письма: $rc") }
            if ((& $pv 'SetSCL') -eq '-1') { & $up 'ВНИМАНИЕ' 'правило транспорта отключает антиспам (SCL -1)' }
            if ((& $pv 'DeleteMessage') -match 'True') { & $up 'ВНИМАНИЕ' 'правило транспорта удаляет письма' }
            if ($null -eq $st.Risk) { & $up 'ВНИМАНИЕ' 'изменение правил транспорта' }
        } elseif ($c -in 'Disable-TransportRule', 'Remove-TransportRule') {
            & $up 'ВНИМАНИЕ' 'отключение или удаление правила транспорта (защита могла быть снята)'
        } elseif ($c -in 'New-JournalRule', 'Set-JournalRule', 'Enable-JournalRule') {
            $ja = & $pv 'JournalEmailAddress'
            $x = @(& $extAddr $ja)
            if (-not $ja) { & $up 'ВНИМАНИЕ' 'изменение правила журналирования' }
            else { & $up $(if ($x.Count) { 'РИСК' } else { 'ВНИМАНИЕ' }) ("журналирование: копии писем на $ja") }
        } elseif ($c -eq 'Set-TransportConfig') {
            if ($p.Contains('JournalingReportNdrTo')) { & $up 'ВНИМАНИЕ' ('JournalingReportNdrTo = ' + (& $pv 'JournalingReportNdrTo')) }
        } elseif ($c -in 'New-SendConnector', 'Set-SendConnector') {
            if (& $pv 'SmartHosts') { & $up 'РИСК' ('исходящая почта через smart host ' + (& $pv 'SmartHosts')) } else { & $up 'ВНИМАНИЕ' 'изменение маршрута исходящей почты' }
        } elseif ($c -in 'New-ReceiveConnector', 'Set-ReceiveConnector') {
            if ($all -match 'ExternalAuthoritative') { & $up 'РИСК' 'коннектор приёма с ExternalAuthoritative: письма извне считаются внутренними' }
            elseif ($all -match 'AnonymousUsers') { & $up 'ВНИМАНИЕ' 'коннектор приёма для анонимных отправителей' }
        } elseif ($c -eq 'Set-RemoteDomain') {
            if ((& $pv 'AutoForwardEnabled') -match 'True') { & $up 'ВНИМАНИЕ' ('разрешена автопересылка наружу для ' + $e.Object) }
        } elseif ($c -in 'New-ManagementRoleAssignment', 'Set-ManagementRoleAssignment', 'Add-RoleGroupMember', 'Update-RoleGroupMember', 'New-RoleGroup') {
            if (($all + ' ' + $e.Object) -match $powerRoles) { & $up 'РИСК' 'выдача мощной роли RBAC' } else { & $up 'ВНИМАНИЕ' 'изменение прав RBAC' }
        } elseif ($c -in 'New-ManagementRole', 'Add-ManagementRoleEntry') {
            & $up 'ВНИМАНИЕ' 'создание или расширение роли RBAC'
        } elseif ($c -eq 'Set-AdminAuditLogConfig') {
            if ((& $pv 'AdminAuditLogEnabled') -match 'False') { & $up 'РИСК' 'отключён журнал аудита администраторов' } else { & $up 'ВНИМАНИЕ' 'изменение настроек аудита администраторов' }
        } elseif ($c -eq 'Set-MailboxAuditBypassAssociation') {
            if ((& $pv 'AuditBypassEnabled') -match 'True') { & $up 'РИСК' 'учётке разрешено работать с ящиками без аудита' }
        } elseif ($c -eq 'Set-OrganizationConfig') {
            if ((& $pv 'AuditDisabled') -match 'True') { & $up 'РИСК' 'аудит ящиков отключён для всей организации' }
        } elseif ($c -in 'New-SettingOverride', 'Set-SettingOverride') {
            if ($all -match '(?i)amsi|HttpRequestFiltering|Enabled\s*=\s*False') { & $up 'РИСК' 'переопределение настроек: возможно отключение AMSI' } else { & $up 'ВНИМАНИЕ' 'переопределение настроек Exchange' }
        }
        if ($null -eq $st.Risk) { continue }

        if ($null -ne $e.Time) {
            $t = [datetime]$e.Time
            if ($t.Hour -lt $workFrom -or $t.Hour -ge $workTo -or $t.DayOfWeek -eq 'Saturday' -or $t.DayOfWeek -eq 'Sunday') {
                $st.Why.Add('нерабочее время')
                if ($st.Risk -eq 'OK') { $st.Risk = 'ВНИМАНИЕ' }
            }
        }
        if ($e.Succeeded -eq 'False') { $st.Why.Add('команда завершилась ошибкой') }
        $out.Add([pscustomobject]@{
                Оценка = $st.Risk; Время = $e.Time; Кто = $e.Caller; Командлет = $c; Объект = $e.Object
                Причина = ($st.Why -join '; '); Параметры = $all
            })
    }
    return @($out | Sort-Object @{ Expression = { Get-RiskRank $_.Оценка }; Descending = $true }, @{ Expression = { $_.Время }; Descending = $true })
}

function Find-MailboxAudit([datetime]$start, [datetime]$end, [string]$mbx, [bool]$foreignOnly) {
    if (-not (Has-Cmd 'Search-MailboxAuditLog')) { throw 'Нет роли Audit Logs (Search-MailboxAuditLog недоступен).' }
    $p = @{ Identity = $mbx; StartDate = $start; EndDate = $end; ShowDetails = $true; ResultSize = 5000 }
    $p.LogonTypes = if ($foreignOnly) { @('Admin', 'Delegate') } else { @('Admin', 'Delegate', 'Owner') }
    Write-AppLog ('Search-MailboxAuditLog ' + (Format-Params $p))
    return @(Search-MailboxAuditLog @p | ForEach-Object {
            [pscustomobject]@{
                Время = $(if ($_.LastAccessed) { [datetime]$_.LastAccessed } else { $null }); Операция = [string]$_.Operation; Результат = [string]$_.OperationResult
                'Тип входа' = [string]$_.LogonType; Кто = [string]$_.LogonUserDisplayName; IP = [string]$_.ClientIPAddress; Клиент = [string]$_.ClientInfoString
                Папка = [string]$_.FolderPathName; Тема = (([string]$_.ItemSubject) + ' ' + (@($_.SourceItemSubjectsList) -join '; ')).Trim(); Куда = [string]$_.DestFolderPathName
            } })
}

# ================================================================
#  ЗАКРЕПЛЕНИЕ И КОНФИГУРАЦИЯ EXCHANGE, СНИМКИ СОСТОЯНИЯ
# ================================================================
# Объект состояния: Категория, Ключ, Значение (строка для сравнения снимков), Data (поля для оценки).
# Поля Data, начинающиеся с «_», в Значение не входят (дата изменения, описание).
$script:DefaultRoleAssignees = @('Hygiene Management', 'Discovery Management', 'Organization Management')
$script:HotCats = @('Правило транспорта', 'Правило журналирования', 'Коннектор отправки', 'Назначение роли', 'Пересылка ящика', 'Правило входящих', 'Переопределение настроек')

function Format-StateValue([hashtable]$d) {
    (@($d.Keys | Where-Object { -not ([string]$_).StartsWith('_') } | Sort-Object | ForEach-Object {
                $v = $d[$_]
                if ($v -is [datetime]) { $v = $v.ToString('yyyy-MM-dd HH:mm') }
                elseif (($v -is [System.Collections.IEnumerable]) -and -not ($v -is [string])) { $v = (@($v | ForEach-Object { [string]$_ } | Sort-Object)) -join ',' }
                '{0}={1}' -f $_, $v
            }) -join '; ')
}

function New-StateItem([string]$cat, [string]$key, [hashtable]$data) {
    [pscustomobject]@{ Категория = $cat; Ключ = $key; Значение = (Format-StateValue $data); Data = $data }
}

function Get-AddrList($v) { @(@($v) | Where-Object { $_ } | ForEach-Object { (([string]$_) -replace '(?i)^smtp:', '').Trim() } | Where-Object { $_ }) }

function Get-ConfigState([bool]$withRules = $false, [int]$rulesLimit = 500) {
    $items = New-Object System.Collections.Generic.List[object]
    $cats = New-Object System.Collections.Generic.List[string]
    $errs = New-Object System.Collections.Generic.List[object]
    $run = {
        param([string]$cat, [string]$cmd, [scriptblock]$body)
        if (-not (Has-Cmd $cmd)) { $errs.Add([pscustomobject]@{ Категория = $cat; Ошибка = "нет командлета $cmd (нужна роль, см. docs/rbac.md)" }); return }
        Set-Status "Конфигурация: $cat ..."
        try { & $body; $cats.Add($cat) } catch { $errs.Add([pscustomobject]@{ Категория = $cat; Ошибка = $_.Exception.Message }); Write-AppLog "Конфигурация [$cat]: $($_.Exception.Message)" }
    }
    & $run 'Правило транспорта' 'Get-TransportRule' {
        foreach ($r in @(Get-TransportRule -ErrorAction Stop)) {
            $items.Add((New-StateItem 'Правило транспорта' ([string]$r.Name) @{
                        State = [string]$r.State; Mode = [string]$r.Mode; Priority = [string]$r.Priority
                        BlindCopyTo = @(Get-AddrList $r.BlindCopyTo); RedirectMessageTo = @(Get-AddrList $r.RedirectMessageTo)
                        CopyTo = @(Get-AddrList $r.CopyTo); AddToRecipients = @(Get-AddrList $r.AddToRecipients)
                        DeleteMessage = [string]$r.DeleteMessage; SetSCL = [string]$r.SetSCL; RouteMessageOutboundConnector = [string]$r.RouteMessageOutboundConnector
                        _WhenChanged = $r.WhenChanged; _Description = (([string]$r.Description) -replace '\s+', ' ').Trim()
                    }))
        }
    }
    & $run 'Правило журналирования' 'Get-JournalRule' {
        foreach ($r in @(Get-JournalRule -ErrorAction Stop)) {
            $items.Add((New-StateItem 'Правило журналирования' ([string]$r.Name) @{
                        JournalEmailAddress = (([string]$r.JournalEmailAddress) -replace '(?i)^smtp:', ''); Enabled = [string]$r.Enabled; Scope = [string]$r.Scope; Recipient = [string]$r.Recipient
                    }))
        }
    }
    & $run 'Коннектор отправки' 'Get-SendConnector' {
        foreach ($r in @(Get-SendConnector -ErrorAction Stop)) {
            $items.Add((New-StateItem 'Коннектор отправки' ([string]$r.Name) @{
                        AddressSpaces = @(@($r.AddressSpaces) | ForEach-Object { [string]$_ }); SmartHosts = @(@($r.SmartHosts) | Where-Object { $_ } | ForEach-Object { [string]$_ })
                        DNSRoutingEnabled = [string]$r.DNSRoutingEnabled; Enabled = [string]$r.Enabled; _WhenChanged = $r.WhenChanged
                    }))
        }
    }
    & $run 'Удалённый домен' 'Get-RemoteDomain' {
        foreach ($r in @(Get-RemoteDomain -ErrorAction Stop)) {
            $items.Add((New-StateItem 'Удалённый домен' ([string]$r.Name) @{ DomainName = [string]$r.DomainName; AutoForwardEnabled = [string]$r.AutoForwardEnabled }))
        }
    }
    & $run 'Назначение роли' 'Get-ManagementRoleAssignment' {
        foreach ($role in 'ApplicationImpersonation', 'Mailbox Import Export', 'Mailbox Search') {
            foreach ($a in @(Get-ManagementRoleAssignment -Role $role -ErrorAction Stop)) {
                $items.Add((New-StateItem 'Назначение роли' ([string]$a.Name) @{
                            Role = $role; Assignee = [string]$a.RoleAssigneeName; AssigneeType = [string]$a.RoleAssigneeType
                            Delegation = [string]$a.RoleAssignmentDelegationType; Enabled = [string]$a.Enabled; _WhenChanged = $a.WhenChanged
                        }))
            }
        }
    }
    & $run 'Пересылка ящика' 'Get-Mailbox' {
        foreach ($m in @(Get-Mailbox -ResultSize Unlimited -Filter '(ForwardingSmtpAddress -ne $null) -or (ForwardingAddress -ne $null)' -ErrorAction Stop)) {
            $items.Add((New-StateItem 'Пересылка ящика' ([string]$m.PrimarySmtpAddress) @{
                        ForwardingSmtpAddress = (([string]$m.ForwardingSmtpAddress) -replace '(?i)^smtp:', ''); ForwardingAddress = [string]$m.ForwardingAddress
                        DeliverToMailboxAndForward = [string]$m.DeliverToMailboxAndForward
                    }))
        }
    }
    if ($withRules) {
        & $run 'Правило входящих' 'Get-InboxRule' {
            $mbx = @(Get-Mailbox -ResultSize $rulesLimit -RecipientTypeDetails UserMailbox, SharedMailbox -ErrorAction Stop)
            $n = 0; $bad = 0
            foreach ($m in $mbx) {
                $n++
                if (($n % 10) -eq 0) { Set-Status ("Правила входящих: {0} из {1} ящиков..." -f $n, $mbx.Count) }
                $addr = [string]$m.PrimarySmtpAddress
                try {
                    foreach ($r in @(Get-InboxRule -Mailbox $addr -ErrorAction Stop)) {
                        $rd = ConvertTo-RuleData $r
                        if ((Get-InboxRuleRisk $rd).Risk -eq 'OK') { continue }
                        $rd.Mailbox = $addr
                        $items.Add((New-StateItem 'Правило входящих' ("$addr | " + [string]$r.Name) $rd))
                    }
                } catch { $bad++ }
            }
            Write-AppLog ("Правила входящих: проверено ящиков {0}, ошибок {1}" -f $mbx.Count, $bad)
        }
    }
    & $run 'Переопределение настроек' 'Get-SettingOverride' {
        foreach ($o in @(Get-SettingOverride -ErrorAction Stop)) {
            $items.Add((New-StateItem 'Переопределение настроек' ([string]$o.Name) @{
                        Component = [string]$o.ComponentName; Section = [string]$o.SectionName; Parameters = (@($o.Parameters) -join ', '); Server = (@($o.Server) -join ', ')
                    }))
        }
    }
    $exServers = @()
    & $run 'Сервер' 'Get-ExchangeServer' {
        foreach ($x in @(Get-ExchangeServer -ErrorAction Stop)) {
            $items.Add((New-StateItem 'Сервер' ([string]$x.Name) @{ Version = [string]$x.AdminDisplayVersion; Edition = [string]$x.Edition; Roles = [string]$x.ServerRole }))
        }
    }
    $exServers = @($items | Where-Object { $_.Категория -eq 'Сервер' -and $_.Data.Roles -match 'Mailbox|ClientAccess' } | ForEach-Object { $_.Ключ })
    & $run 'Виртуальный каталог' 'Get-WebServicesVirtualDirectory' {
        foreach ($cmd in 'Get-WebServicesVirtualDirectory', 'Get-OwaVirtualDirectory', 'Get-EcpVirtualDirectory', 'Get-ActiveSyncVirtualDirectory',
            'Get-OabVirtualDirectory', 'Get-MapiVirtualDirectory', 'Get-PowerShellVirtualDirectory', 'Get-AutodiscoverVirtualDirectory') {
            if (-not (Has-Cmd $cmd)) { continue }
            $vds = @()
            try { $vds = @(& $cmd -ADPropertiesOnly -ErrorAction Stop) } catch { try { $vds = @(& $cmd -ErrorAction Stop) } catch { Write-AppLog "${cmd}: $($_.Exception.Message)" } }
            foreach ($v in $vds) {
                $items.Add((New-StateItem 'Виртуальный каталог' ("{0} {1}" -f $v.Server, $v.Name) @{ ExtendedProtection = [string]$v.ExtendedProtectionTokenChecking }))
            }
        }
    }
    if ($exServers.Count) {
        & $run 'Сертификат' 'Get-ExchangeCertificate' {
            foreach ($sv in $exServers) {
                foreach ($c in @(Get-ExchangeCertificate -Server $sv -ErrorAction Stop)) {
                    $svc = [string]$c.Services
                    if (-not $svc -or $svc -eq 'None') { continue }
                    $na = [datetime]$c.NotAfter
                    $items.Add((New-StateItem 'Сертификат' ("$sv " + [string]$c.Thumbprint) @{ Subject = [string]$c.Subject; Services = $svc; NotAfter = $na.ToString('yyyy-MM-dd'); _NotAfter = $na }))
                }
            }
        }
    }
    return @{ Items = $items.ToArray(); Categories = $cats.ToArray(); Errors = $errs.ToArray(); Time = (Get-Date); WithRules = $withRules }
}

# Поддержка версий Exchange (таблица на 12.2026): 2013 — до 11.04.2023, 2016 и 2019 — до 14.10.2025, далее Exchange Server SE (15.2.2562+)
function Get-ExchangeBuildStatus([string]$v) {
    if ($v -notmatch '(\d+)\.(\d+)\D+?(\d+)\.(\d+)') { return @{ Risk = 'ВНИМАНИЕ'; Text = "версия не распознана: $v" } }
    $maj = [int]$Matches[1]; $min = [int]$Matches[2]; $bld = [int]$Matches[3]
    $b = '{0}.{1}.{2}.{3}' -f $maj, $min, $bld, $Matches[4]
    if ($maj -lt 15) { return @{ Risk = 'РИСК'; Text = "Exchange 2010 или старше ($b): поддержки нет давно" } }
    if ($maj -eq 15 -and $min -eq 0) { return @{ Risk = 'РИСК'; Text = "Exchange 2013 ($b): поддержка закончилась 11.04.2023, обновлений безопасности нет" } }
    if ($maj -eq 15 -and $min -eq 1) { return @{ Risk = 'РИСК'; Text = "Exchange 2016 ($b): поддержка закончилась 14.10.2025, обновлений безопасности нет" } }
    if ($maj -eq 15 -and $min -eq 2 -and $bld -lt 2562) { return @{ Risk = 'РИСК'; Text = "Exchange 2019 ($b): поддержка закончилась 14.10.2025 — нужен переход на Exchange Server SE" } }
    if ($maj -eq 15 -and $min -eq 2) { return @{ Risk = 'OK'; Text = "Exchange Server SE ($b): сверьте с последним обновлением безопасности (SU) на сайте Microsoft" } }
    return @{ Risk = 'ВНИМАНИЕ'; Text = "неизвестная версия ($b)" }
}

function Get-ConfigFindings($state, $internal, $trusted) {
    $out = New-Object System.Collections.Generic.List[object]
    $add = { param($r, $cat, $obj, $det, $rec) $out.Add([pscustomobject]@{ Оценка = $r; Категория = $cat; Объект = [string]$obj; Детали = [string]$det; Рекомендация = [string]$rec }) }
    $recent = (Get-Date).AddDays(-30)
    $isExt = { param($a) $a -and -not (Test-Internal (Get-MailDomain $a) $internal) }
    foreach ($it in @($state.Items)) {
        $d = $it.Data; $k = $it.Ключ; $cat = $it.Категория
        $chg = if ($d.Contains('_WhenChanged') -and $null -ne $d._WhenChanged -and ([datetime]$d._WhenChanged) -gt $recent) { ('изменено {0:dd.MM.yyyy}' -f [datetime]$d._WhenChanged) } else { '' }
        switch ($cat) {
            'Правило транспорта' {
                $rc = @(@($d.BlindCopyTo) + @($d.RedirectMessageTo) + @($d.CopyTo) + @($d.AddToRecipients) | Where-Object { $_ })
                $ext = @($rc | Where-Object { & $isExt $_ })
                $r = 'OK'; $why = @()
                if ($ext.Count) { $r = 'РИСК'; $why += 'копирует или перенаправляет письма наружу: ' + ($ext -join ', ') }
                elseif ($rc.Count) { $r = 'ВНИМАНИЕ'; $why += 'копирует или перенаправляет письма: ' + ($rc -join ', ') }
                if ($d.DeleteMessage -eq 'True') { $r = Get-MaxRisk $r 'ВНИМАНИЕ'; $why += 'удаляет письма без уведомления' }
                if ($d.SetSCL -eq '-1') { $r = Get-MaxRisk $r 'ВНИМАНИЕ'; $why += 'отключает антиспам (SCL -1)' }
                if ($d.RouteMessageOutboundConnector) { $r = Get-MaxRisk $r 'ВНИМАНИЕ'; $why += "отправляет через коннектор $($d.RouteMessageOutboundConnector)" }
                if ($chg) { $r = Get-MaxRisk $r 'ВНИМАНИЕ'; $why += $chg }
                if (-not $why.Count) { $why += 'без копирования и перенаправления' }
                & $add $r $cat $k ("состояние: $($d.State); " + ($why -join '; ')) $(if ($r -ne 'OK') { 'сверить с администраторами Exchange: кто и зачем создал правило' } else { '' })
            }
            'Правило журналирования' {
                $ja = [string]$d.JournalEmailAddress
                if (& $isExt $ja) { & $add 'РИСК' $cat $k "копии писем ($($d.Scope)) уходят на внешний адрес $ja; включено: $($d.Enabled)" 'если это не согласованный архив — отключить правило и расследовать' }
                else { & $add 'ВНИМАНИЕ' $cat $k "копии писем ($($d.Scope)) уходят на $ja; включено: $($d.Enabled)" 'убедиться, что это архив организации' }
            }
            'Коннектор отправки' {
                $why = @(); $r = 'OK'
                $sh = @($d.SmartHosts | Where-Object { $_ })
                if ($sh.Count -and $d.DNSRoutingEnabled -ne 'True') { $r = 'ВНИМАНИЕ'; $why += 'отправка через smart host: ' + ($sh -join ', ') }
                $as = @($d.AddressSpaces | Where-Object { $_ -and $_ -notmatch '^(smtp:)?\*(;\d+)?$' })
                if ($as.Count) { $r = 'ВНИМАНИЕ'; $why += 'отдельный маршрут для: ' + ($as -join ', ') }
                if ($chg) { $r = Get-MaxRisk $r 'ВНИМАНИЕ'; $why += $chg }
                if (-not $why.Count) { $why += 'обычная отправка в интернет (DNS)' }
                & $add $r $cat $k (($why -join '; ') + "; включён: $($d.Enabled)") $(if ($r -ne 'OK') { 'сверить маршрут с администраторами' } else { '' })
            }
            'Удалённый домен' {
                if ($d.AutoForwardEnabled -eq 'True' -and $d.DomainName -eq '*') { & $add 'ВНИМАНИЕ' $cat $k 'автопересылка разрешена для всех внешних доменов' 'запретить автопересылку (AutoForwardEnabled $false) или разрешить только нужным доменам' }
                elseif ($d.AutoForwardEnabled -eq 'True') { & $add '' $cat $k "автопересылка разрешена для $($d.DomainName)" '' }
                else { & $add 'OK' $cat $k "автопересылка запрещена ($($d.DomainName))" '' }
            }
            'Назначение роли' {
                if ($d.Delegation -like 'Delegating*') { & $add 'OK' $cat $k "$($d.Role) — $($d.Assignee): делегирующее (право выдавать роль)" '' }
                elseif ((Test-Trusted $d.Assignee $trusted) -or $script:DefaultRoleAssignees -contains $d.Assignee) { & $add 'OK' $cat $k "$($d.Role) — $($d.Assignee) ($($d.AssigneeType)): штатное или доверенное назначение" '' }
                elseif ($d.Role -eq 'ApplicationImpersonation') { & $add 'РИСК' $cat $k "ApplicationImpersonation — $($d.Assignee) ($($d.AssigneeType)): доступ ко всем ящикам через EWS от имени пользователей $chg" 'выяснить, какой системе нужна роль; если не нужна — удалить назначение' }
                else { & $add 'ВНИМАНИЕ' $cat $k "$($d.Role) — $($d.Assignee) ($($d.AssigneeType)): может выгружать или искать в любых ящиках $chg" 'сверить со списком согласованных учёток; добавить в «Доверенные», если согласовано' }
            }
            'Пересылка ящика' {
                $fs = [string]$d.ForwardingSmtpAddress
                if (& $isExt $fs) { & $add 'РИСК' $cat $k "пересылка на внешний адрес $fs; хранить копию: $($d.DeliverToMailboxAndForward)" 'проверить ящик на компрометацию (вкладка 6)' }
                else { & $add 'ВНИМАНИЕ' $cat $k ("пересылка на " + (($fs + ' ' + $d.ForwardingAddress).Trim())) 'убедиться, что пересылка согласована' }
            }
            'Правило входящих' {
                $ri = Get-InboxRuleRisk $d
                & $add $ri.Risk $cat $k (($ri.Why -join '; ') + "; включено: $($d.Enabled)") 'проверить ящик на компрометацию (вкладка 6)'
            }
            'Переопределение настроек' {
                $all = "$($d.Component) $($d.Section) $k $($d.Parameters)"
                if ($all -match '(?i)amsi|HttpRequestFiltering' -and $d.Parameters -match '(?i)enabled\s*=\s*false') { & $add 'РИСК' $cat $k "AMSI отключён: Exchange не передаёт запросы антивирусу ($($d.Parameters))" 'удалить переопределение, если отключение не согласовано' }
                else { & $add 'ВНИМАНИЕ' $cat $k "$($d.Component)/$($d.Section): $($d.Parameters)" 'сверить с администраторами' }
            }
            'Сервер' {
                $bs = Get-ExchangeBuildStatus $d.Version
                & $add $bs.Risk $cat $k ("$($bs.Text); роли: $($d.Roles)") $(if ($bs.Risk -ne 'OK') { 'обновить Exchange до поддерживаемой версии' } else { '' })
            }
            'Виртуальный каталог' {
                if ($d.ExtendedProtection -eq 'None' -or -not $d.ExtendedProtection) { & $add 'ВНИМАНИЕ' $cat $k 'Extended Protection выключена (защита от перехвата NTLM-аутентификации)' 'включить Extended Protection (скрипт Microsoft ExchangeExtendedProtectionManagement)' }
                else { & $add 'OK' $cat $k "Extended Protection: $($d.ExtendedProtection)" '' }
            }
            'Сертификат' {
                $na = [datetime]$d._NotAfter
                if ($na -lt (Get-Date)) { & $add 'РИСК' $cat $k "сертификат истёк $($na.ToString('dd.MM.yyyy')): $($d.Subject) ($($d.Services))" 'заменить сертификат' }
                elseif ($na -lt (Get-Date).AddDays(30)) { & $add 'ВНИМАНИЕ' $cat $k "сертификат истекает $($na.ToString('dd.MM.yyyy')): $($d.Subject) ($($d.Services))" 'запланировать замену' }
                else { & $add 'OK' $cat $k "действует до $($na.ToString('dd.MM.yyyy')): $($d.Subject)" '' }
            }
        }
    }
    foreach ($e in @($state.Errors)) { & $add 'нет доступа' $e.Категория '-' $e.Ошибка 'см. docs/rbac.md' }
    return @($out | Sort-Object @{ Expression = { Get-RiskRank $_.Оценка }; Descending = $true }, Категория, Объект)
}

function Save-ConfigSnapshot($state, [string]$dir = $script:SnapDir) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $file = Join-Path $dir ('state_{0}.json' -f (Stamp))
    $obj = [ordered]@{
        Program = "PostmasterLens $script:Version"; Created = (Get-Date).ToString('yyyy-MM-ddTHH:mm:ss'); By = $script:St.User; Computer = $env:COMPUTERNAME
        Server = $script:St.Server; WithRules = [bool]$state.WithRules; Categories = @($state.Categories)
        Items = @(@($state.Items) | ForEach-Object { [ordered]@{ Категория = $_.Категория; Ключ = $_.Ключ; Значение = $_.Значение } })
    }
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    [IO.File]::WriteAllText($file, ($obj | ConvertTo-Json -Depth 5), $utf8)
    $hash = (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash
    [IO.File]::WriteAllText($file + '.sha256', ('{0}  {1}' -f $hash, (Split-Path $file -Leaf)) + "`r`n", $utf8)
    Write-AppLog ("Снимок состояния: {0} (SHA256 {1}, объектов: {2})" -f $file, $hash, @($state.Items).Count)
    return $file
}

function Read-ConfigSnapshot([string]$file) {
    $j = [IO.File]::ReadAllText($file, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    $integrity = 'нет файла .sha256'
    if (Test-Path -LiteralPath ($file + '.sha256')) {
        $exp = (([IO.File]::ReadAllText($file + '.sha256')).Trim() -split '\s+')[0]
        $integrity = if ($exp -eq (Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash) { 'OK' } else { 'ИЗМЕНЁН' }
    }
    $items = @(@($j.Items) | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Категория = [string]$_.Категория; Ключ = [string]$_.Ключ; Значение = [string]$_.Значение } })
    return @{ File = $file; Created = [string]$j.Created; By = [string]$j.By; Categories = @(@($j.Categories) | ForEach-Object { [string]$_ }); Items = $items; Integrity = $integrity }
}

function Get-LastSnapshot([string]$dir = $script:SnapDir) {
    if (-not (Test-Path -LiteralPath $dir)) { return '' }
    $f = @(Get-ChildItem -LiteralPath $dir -Filter 'state_*.json' -File | Sort-Object Name -Descending | Select-Object -First 1)
    if ($f.Count) { return $f[0].FullName } else { return '' }
}

function Compare-ConfigState($old, $new) {
    $cats = @(@($old.Categories) | Where-Object { @($new.Categories) -contains $_ })
    $o = @{}; foreach ($i in @($old.Items)) { if ($cats -contains $i.Категория) { $o["$($i.Категория)|$($i.Ключ)"] = $i } }
    $n = @{}; foreach ($i in @($new.Items)) { if ($cats -contains $i.Категория) { $n["$($i.Категория)|$($i.Ключ)"] = $i } }
    $out = New-Object System.Collections.Generic.List[object]
    foreach ($k in $n.Keys) {
        $i = $n[$k]
        if (-not $o.ContainsKey($k)) {
            $r = if ($script:HotCats -contains $i.Категория) { 'РИСК' } else { 'ВНИМАНИЕ' }
            $out.Add([pscustomobject]@{ Оценка = $r; Изменение = 'добавлено'; Категория = $i.Категория; Объект = $i.Ключ; Было = ''; Стало = $i.Значение })
        } elseif ($o[$k].Значение -ne $i.Значение) {
            $out.Add([pscustomobject]@{ Оценка = 'ВНИМАНИЕ'; Изменение = 'изменено'; Категория = $i.Категория; Объект = $i.Ключ; Было = $o[$k].Значение; Стало = $i.Значение })
        }
    }
    foreach ($k in $o.Keys) {
        if (-not $n.ContainsKey($k)) { $i = $o[$k]; $out.Add([pscustomobject]@{ Оценка = ''; Изменение = 'удалено'; Категория = $i.Категория; Объект = $i.Ключ; Было = $i.Значение; Стало = '' }) }
    }
    foreach ($c in @(@($old.Categories) + @($new.Categories) | Sort-Object -Unique)) {
        if ($cats -notcontains $c) { $out.Add([pscustomobject]@{ Оценка = ''; Изменение = 'не сравнивалось'; Категория = $c; Объект = '-'; Было = ''; Стало = 'категория собрана только в одном из снимков' }) }
    }
    return @($out | Sort-Object @{ Expression = { Get-RiskRank $_.Оценка }; Descending = $true }, Категория, Объект)
}

# ================================================================
#  ПОДКЛЮЧЕНИЕ, ПРАВА
# ================================================================
function Disconnect-Exchange {
    if ($script:St.ExMod) { try { Remove-Module $script:St.ExMod -Force -ErrorAction SilentlyContinue } catch { } }
    if ($script:St.Session) { try { Remove-PSSession $script:St.Session -ErrorAction SilentlyContinue } catch { } ; Write-AppLog 'Отключено от Exchange.' }
    $script:St.Session = $null; $script:St.ExMod = $null; $script:St.Servers = @()
}

function Connect-Exchange([string]$server, [string]$domain, [string]$login, $pass, [bool]$https) {
    if (-not $server) { throw 'Укажите сервер Exchange (FQDN).' }
    if ($server -match '^\d{1,3}(\.\d{1,3}){3}$') { throw 'Нужен FQDN сервера, а не IP: Kerberos по IP не работает.' }
    Disconnect-Exchange
    $uri = '{0}://{1}/PowerShell/' -f $(if ($https) { 'https' } else { 'http' }), $server
    $p = @{ ConfigurationName = 'Microsoft.Exchange'; ConnectionUri = $uri; Authentication = 'Kerberos' }
    if ($null -ne $pass -and $pass.Length -gt 0) {
        if (-not $login) { throw 'Укажите логин.' }
        $user = if ($domain) { "$domain\$login" } else { $login }
        $p.Credential = New-Object System.Management.Automation.PSCredential($user, $pass)
    } else {
        $user = "$([Environment]::UserDomainName)\$([Environment]::UserName)"
    }
    Write-AppLog "Подключение к $uri как $user"
    $sess = New-PSSession @p
    $mod = Import-PSSession $sess -DisableNameChecking -AllowClobber
    Import-Module $mod -Global -DisableNameChecking
    $script:St.Session = $sess; $script:St.ExMod = $mod; $script:St.User = $user; $script:St.Server = $server
    $script:St.Servers = @(); $script:St.Accepted = @()
    if (Has-Cmd 'Get-AcceptedDomain') {
        try { $script:St.Accepted = @(Get-AcceptedDomain | ForEach-Object { ([string]$_.DomainName).ToLowerInvariant() }) } catch { }
    }
    Write-AppLog ("Подключено. Принятые домены: {0}" -f $(if ($script:St.Accepted.Count) { $script:St.Accepted -join ', ' } else { 'нет доступа' }))
}

function Get-RbacCheck {
    $need = [ordered]@{
        'Get-Mailbox'                 = 'View-Only Recipients: поиск ящиков'
        'Get-AcceptedDomain'          = 'View-Only Configuration: свои домены'
        'Get-TransportService'        = 'View-Only Configuration: транспортные серверы'
        'Get-MessageTrackingLog'      = 'Message Tracking: журнал доставки, охота'
        'Search-Mailbox'              = 'Mailbox Search: поиск/копирование в ящиках'
        'New-MailboxSearch'           = 'Mailbox Search: In-Place eDiscovery (альтернатива)'
        'New-MailboxExportRequest'    = 'Mailbox Import Export: выгрузка PST, удаление фишинга'
        'Get-MailboxExportRequest'    = 'Mailbox Import Export: статус выгрузок'
        'Remove-MailboxExportRequest' = 'Mailbox Import Export: очистка запросов'
        'Search-AdminAuditLog'        = 'Audit Logs: действия администраторов'
        'Search-MailboxAuditLog'      = 'Audit Logs: доступ к ящикам'
        'Get-InboxRule'               = 'Mail Recipients / View-Only Recipients: правила входящих'
        'Get-MailboxPermission'       = 'View-Only Recipients: делегирование ящика'
        'Get-RecipientPermission'     = 'View-Only Recipients: «отправить как»'
        'Get-TransportRule'           = 'View-Only Configuration / Transport Rules: правила транспорта (закрепление)'
        'Get-JournalRule'             = 'View-Only Configuration / Journaling: правила журналирования'
        'Get-SendConnector'           = 'View-Only Configuration: коннекторы отправки'
        'Get-RemoteDomain'            = 'View-Only Configuration: удалённые домены (автопересылка)'
        'Get-ManagementRoleAssignment' = 'View-Only Configuration / Role Management: кому выданы опасные роли'
        'Get-ExchangeServer'          = 'View-Only Configuration: версии серверов'
        'Get-WebServicesVirtualDirectory' = 'View-Only Configuration: Extended Protection'
        'Get-SettingOverride'         = 'View-Only Configuration: отключение AMSI и др. переопределения'
        'Get-ExchangeCertificate'     = 'Exchange Server Certificates / View-Only Configuration: сертификаты'
    }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($k in $need.Keys) { $rows.Add([pscustomobject]@{ Командлет = $k; Доступ = $(if (Has-Cmd $k) { 'ДА' } else { 'нет' }); Назначение = $need[$k] }) }
    if (Has-Cmd 'Get-ManagementRoleAssignment') {
        try {
            $login = ($script:St.User -split '\\')[-1]
            foreach ($a in @(Get-ManagementRoleAssignment -RoleAssignee $login -Delegating:$false -ErrorAction Stop)) {
                $rows.Add([pscustomobject]@{ Командлет = '(роль)'; Доступ = 'назначена'; Назначение = ('{0}  через {1}' -f $a.Role, $a.RoleAssigneeName) })
            }
        } catch { $rows.Add([pscustomobject]@{ Командлет = '(роли)'; Доступ = '?'; Назначение = "список ролей не получен: $($_.Exception.Message)" }) }
    }
    $rows.Add([pscustomobject]@{ Командлет = '(серверы)'; Доступ = 'инфо'; Назначение = ((Get-TransportServers) -join ', ') })
    if ($script:St.Share) {
        $ok = Test-Path $script:St.Share
        $rows.Add([pscustomobject]@{ Командлет = '(папка PST)'; Доступ = $(if ($ok) { 'ДА' } else { 'нет' }); Назначение = "$($script:St.Share) с этого ПК; Exchange Trusted Subsystem нужно право «Изменение»" })
    }
    return $rows.ToArray()
}

# ================================================================
#  НАСТРОЙКИ
# ================================================================
function Save-Settings {
    try {
        [pscustomobject]@{
            Server = $script:St.Server; Domain = $script:St.Domain; Login = $script:St.Login; Https = [bool]$script:St.Https
            Share = $script:St.Share; Internal = $script:St.Internal; Partners = $script:St.Partners; Evidence = $script:St.Evidence
            Trusted = $script:St.Trusted; YaraExe = $script:St.YaraExe; YaraRules = $script:St.YaraRules; RulesLimit = [int]$script:St.RulesLimit
        } | ConvertTo-Json | Set-Content -Path $script:SettingsFile -Encoding UTF8
    } catch { }
}

function Load-Settings {
    if (-not (Test-Path $script:SettingsFile)) { return }
    try {
        $j = Get-Content -Path $script:SettingsFile -Raw -Encoding UTF8 | ConvertFrom-Json
        foreach ($k in 'Server', 'Domain', 'Login', 'Share', 'Internal', 'Partners', 'Evidence', 'Trusted') { if ($j.$k) { $script:St[$k] = [string]$j.$k } }
        foreach ($k in 'YaraExe', 'YaraRules') { if ($j.$k -and -not $script:St[$k]) { $script:St[$k] = [string]$j.$k } }
        if ($j.RulesLimit) { $script:St.RulesLimit = [int]$j.RulesLimit }
        $script:St.Https = [bool]$j.Https
    } catch { }
}

# ================================================================
#  ОТЧЁТ ПО ИНЦИДЕНТУ, ОХОТА ПО РАСПИСАНИЮ (-Hunt), ВЫГРУЗКА ДЛЯ SIEM
# ================================================================
function Hide-Pii([string]$s) { [regex]::Replace([string]$s, '([A-Za-z0-9])[A-Za-z0-9._%+\-]*@', '$1***@') }

function ConvertTo-HtmlTable($rows, [bool]$mask = $false, [int]$max = 500) {
    $rows = @($rows)
    if (-not $rows.Count) { return '<p class="empty">нет данных</p>' }
    $enc = { param($s) $t = [string]$s; if ($mask) { $t = Hide-Pii $t }; [System.Net.WebUtility]::HtmlEncode($t) }
    $props = @($rows[0].PSObject.Properties | Where-Object { $_.Name -ne 'Data' } | ForEach-Object { $_.Name })
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<table><tr>')
    foreach ($p in $props) { [void]$sb.Append('<th>' + (& $enc $p) + '</th>') }
    [void]$sb.Append('</tr>')
    foreach ($r in ($rows | Select-Object -First $max)) {
        $cls = switch (Get-RiskRank ([string]$r.Оценка)) { 2 { ' class="r"' } 1 { ' class="w"' } default { '' } }
        [void]$sb.Append("<tr$cls>")
        foreach ($p in $props) {
            $v = $r.$p
            if ($v -is [datetime]) { $v = $v.ToString('dd.MM.yyyy HH:mm:ss') }
            elseif (($v -is [System.Collections.IEnumerable]) -and -not ($v -is [string])) { $v = (@($v) | ForEach-Object { [string]$_ }) -join '; ' }
            [void]$sb.Append('<td>' + (& $enc $v) + '</td>')
        }
        [void]$sb.Append('</tr>')
    }
    [void]$sb.Append('</table>')
    if ($rows.Count -gt $max) { [void]$sb.Append("<p class=""empty"">показаны первые $max из $($rows.Count) строк; полностью — в CSV</p>") }
    return $sb.ToString()
}

# $d: Case, Author, Computer, Program, ScriptHash, Server, Mask, Sections (@{Title; Text; Rows}), Iocs, Evidence, LogCheck
function New-IncidentReport([hashtable]$d) {
    $mask = [bool]$d.Mask
    $enc = { param($s) $t = [string]$s; if ($mask) { $t = Hide-Pii $t }; [System.Net.WebUtility]::HtmlEncode($t) }
    $css = 'body{font-family:Segoe UI,Arial,sans-serif;font-size:13px;margin:24px;color:#222}h1{font-size:22px}h2{font-size:17px;margin-top:28px;border-bottom:1px solid #ccc}' +
    'table{border-collapse:collapse;margin:8px 0;width:100%}td,th{border:1px solid #ccc;padding:3px 6px;vertical-align:top;text-align:left}th{background:#eef2f7}' +
    'tr.r td{background:#ffe4e1}tr.w td{background:#fffacd}pre{background:#f6f8fa;padding:8px;white-space:pre-wrap}.empty{color:#888}.meta td:first-child{width:220px;font-weight:bold}'
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append('<!DOCTYPE html><html lang="ru"><head><meta charset="utf-8"><title>' + (& $enc $d.Case) + '</title><style>' + $css + '</style></head><body>')
    [void]$sb.Append('<h1>Отчёт по инциденту: ' + (& $enc $d.Case) + '</h1><table class="meta">')
    foreach ($m in @(@('Составлен', (Get-Date).ToString('dd.MM.yyyy HH:mm:ss')), @('Кто составил', $d.Author), @('Компьютер', $d.Computer), @('Программа', $d.Program),
            @('SHA256 программы', $d.ScriptHash), @('Сервер Exchange', $d.Server), @('Адреса', $(if ($mask) { 'скрыты (u***@домен)' } else { 'показаны полностью' })))) {
        [void]$sb.Append('<tr><td>' + [System.Net.WebUtility]::HtmlEncode([string]$m[0]) + '</td><td>' + [System.Net.WebUtility]::HtmlEncode([string]$m[1]) + '</td></tr>')
    }
    [void]$sb.Append('</table>')
    $secs = @($d.Sections | Where-Object { $_ })
    [void]$sb.Append('<h2>Сводка</h2><table><tr><th>Раздел</th><th>Строк</th><th>РИСК</th><th>ВНИМАНИЕ</th></tr>')
    foreach ($s in $secs) {
        $rr = @($s.Rows)
        $nr = @($rr | Where-Object { (Get-RiskRank ([string]$_.Оценка)) -eq 2 }).Count
        $nw = @($rr | Where-Object { (Get-RiskRank ([string]$_.Оценка)) -eq 1 }).Count
        $cls = if ($nr) { ' class="r"' } elseif ($nw) { ' class="w"' } else { '' }
        [void]$sb.Append("<tr$cls><td>" + (& $enc $s.Title) + "</td><td>$($rr.Count)</td><td>$nr</td><td>$nw</td></tr>")
    }
    [void]$sb.Append('</table>')
    $iocs = @($d.Iocs | Where-Object { $_ })
    if ($iocs.Count) { [void]$sb.Append('<h2>IOC</h2><pre>' + (& $enc ($iocs -join "`n")) + '</pre>') }
    foreach ($s in $secs) {
        [void]$sb.Append('<h2>' + (& $enc $s.Title) + '</h2>')
        if ($s.Text) { [void]$sb.Append('<pre>' + (& $enc $s.Text) + '</pre>') }
        [void]$sb.Append((ConvertTo-HtmlTable $s.Rows $mask))
    }
    [void]$sb.Append('<h2>Доказательства и контрольные суммы</h2><p>SHA256 файлов на момент составления отчёта. Совпадение хэша подтверждает, что файл не изменялся после этого момента.</p>')
    [void]$sb.Append((ConvertTo-HtmlTable $d.Evidence $false 2000))
    [void]$sb.Append('<h2>Целостность протокола</h2><p>Каждая строка протокола содержит метку, зависящую от предыдущей строки: изменение, удаление или вставка записи в середине протокола обнаруживается.</p>')
    [void]$sb.Append((ConvertTo-HtmlTable @($d.LogCheck) $false))
    [void]$sb.Append('<p class="empty">Сформировано PostmasterLens. Отчёт не содержит паролей; содержимое писем — только в объёме таблиц выше.</p></body></html>')
    return $sb.ToString()
}

function Get-EvidenceRows([string]$dir, [datetime]$since) {
    $rows = New-Object System.Collections.Generic.List[object]
    $sums = Join-Path $dir 'SHA256SUMS.txt'
    if (Test-Path -LiteralPath $sums) {
        foreach ($l in [IO.File]::ReadAllLines($sums, [System.Text.Encoding]::UTF8)) {
            if ($l -match '^([0-9A-Fa-f]{64})\s+(.+?)\s{2}(.*)$') { $rows.Add([pscustomobject]@{ Файл = $Matches[2]; SHA256 = $Matches[1].ToUpperInvariant(); Сведения = 'из SHA256SUMS.txt: ' + $Matches[3] }) }
        }
    }
    $dirs = @($dir, (Join-Path $dir 'snapshots')) | Where-Object { Test-Path -LiteralPath $_ }
    foreach ($f in @(Get-ChildItem -LiteralPath $dirs -File -ErrorAction SilentlyContinue | Where-Object { $_.LastWriteTime -ge $since -and $_.Extension -in '.csv', '.json', '.jsonl', '.cef', '.txt', '.html' -and $_.Name -ne 'SHA256SUMS.txt' } | Sort-Object FullName)) {
        $rows.Add([pscustomobject]@{ Файл = $f.FullName; SHA256 = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash; Сведения = ('{0:N0} байт, изменён {1:dd.MM.yyyy HH:mm:ss}' -f $f.Length, $f.LastWriteTime) })
    }
    return $rows.ToArray()
}

function Get-ProgramHash {
    if ($PSCommandPath -and (Test-Path -LiteralPath $PSCommandPath)) { return (Get-FileHash -LiteralPath $PSCommandPath -Algorithm SHA256).Hash }
    return 'запуск из exe: см. build_info.txt'
}

# находка для SIEM и сводки: строка любой проверки с оценкой РИСК/ВНИМАНИЕ
function ConvertTo-Finding([string]$id, [string]$title, $r) {
    $sev = if (([string]$r.Оценка) -like 'РИСК*') { 'high' } else { 'medium' }
    $det = (@($r.PSObject.Properties | Where-Object { $_.Name -ne 'Оценка' -and $_.Name -ne 'Data' } | ForEach-Object {
                $v = $_.Value; if ($v -is [datetime]) { $v = $v.ToString('yyyy-MM-dd HH:mm:ss') }
                if ([string]$v) { '{0}={1}' -f $_.Name, $v } }) -join '; ')
    [pscustomobject]@{ Время = (Get-Date); Id = $id; Проверка = $title; Оценка = [string]$r.Оценка; Важность = $sev; Детали = $det }
}

function Get-Findings([string]$id, [string]$title, $rows) {
    @(@($rows) | Where-Object { (Get-RiskRank ([string]$_.Оценка)) -gt 0 } | ForEach-Object { ConvertTo-Finding $id $title $_ })
}

function ConvertTo-CefValue([string]$s, [switch]$Header) {
    $s = $s.Replace('\', '\\') -replace "[\r\n]+", ' '
    if ($Header) { return $s.Replace('|', '\|') }
    return $s.Replace('=', '\=')
}

function Write-HuntOutputs([string]$dir, $findings) {
    $utf8 = New-Object System.Text.UTF8Encoding($false)
    $json = New-Object System.Collections.Generic.List[string]
    $cef = New-Object System.Collections.Generic.List[string]
    foreach ($f in @($findings)) {
        $o = [ordered]@{
            time = $f.Время.ToString("yyyy-MM-dd'T'HH:mm:ssK"); product = 'PostmasterLens'; version = $script:Version; host = $env:COMPUTERNAME
            check = $f.Id; title = $f.Проверка; severity = $f.Важность; verdict = $f.Оценка; details = $f.Детали
        }
        $json.Add(($o | ConvertTo-Json -Compress))
        $sev = if ($f.Важность -eq 'high') { 8 } else { 5 }
        $hdr = (@('CEF:0', 'PostmasterLens', 'PostmasterLens', $script:Version, $f.Id, $f.Проверка, $sev) | ForEach-Object { ConvertTo-CefValue ([string]$_) -Header }) -join '|'
        $ms = ([DateTimeOffset]$f.Время).ToUnixTimeMilliseconds()
        $cef.Add(('{0}|rt={1} dvchost={2} msg={3}' -f $hdr, $ms, (ConvertTo-CefValue $env:COMPUTERNAME), (ConvertTo-CefValue ($f.Оценка + ': ' + $f.Детали))))
    }
    [IO.File]::WriteAllLines((Join-Path $dir 'findings.jsonl'), [string[]]$json.ToArray(), $utf8)
    [IO.File]::WriteAllLines((Join-Path $dir 'findings.cef'), [string[]]$cef.ToArray(), $utf8)
    @($findings) | Select-Object Время, Id, Проверка, Оценка, Важность, Детали | Export-Csv -Path (Join-Path $dir 'findings.csv') -NoTypeInformation -Encoding UTF8 -Delimiter ';'
}

function Get-HuntExitCode($findings) {
    $f = @($findings)
    if (@($f | Where-Object { $_.Оценка -like 'РИСК*' }).Count) { return 3 }
    if ($f.Count) { return 2 }
    return 0
}

# Охота по расписанию: без окна, вход под текущей учёткой Windows (Kerberos, в т.ч. gMSA) — пароли не хранятся.
function Invoke-HeadlessHunt([string]$srv, [int]$days, [bool]$https, $internal, $partners, $trusted, [bool]$withRules, [int]$rulesLimit) {
    $start = (Get-Date).AddDays(-$days); $end = Get-Date
    $dir = Join-Path $script:OutDir ('hunt_' + (Stamp))
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $findings = New-Object System.Collections.Generic.List[object]
    $sections = New-Object System.Collections.Generic.List[object]
    $errors = New-Object System.Collections.Generic.List[string]
    $step = {
        param([string]$id, [string]$title, [scriptblock]$sb)
        Write-Host "  $title ..."
        try {
            $rows = @(& $sb)
            if ($rows.Count) { $rows | Select-Object * -ExcludeProperty Data | Export-Csv -Path (Join-Path $dir ($id + '.csv')) -NoTypeInformation -Encoding UTF8 -Delimiter ';' }
            $ff = @(Get-Findings $id $title $rows)
            foreach ($x in $ff) { $findings.Add($x) }
            $sections.Add(@{ Title = $title; Text = ''; Rows = @($rows | Where-Object { (Get-RiskRank ([string]$_.Оценка)) -gt 0 }) })
            Write-Host ("    строк: {0}, находок: {1}" -f $rows.Count, $ff.Count)
            Write-AppLog ("Охота по расписанию [{0}]: строк {1}, находок {2}" -f $id, $rows.Count, $ff.Count)
        } catch {
            $errors.Add("${title}: $($_.Exception.Message)")
            Write-Host "    ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
            Write-AppLog "Охота по расписанию [$id]: ОШИБКА $($_.Exception.Message)"
        }
    }
    Write-Host "PostmasterLens $script:Version — охота по расписанию: $srv, период $($start.ToString('dd.MM.yyyy HH:mm')) – $($end.ToString('dd.MM.yyyy HH:mm'))"
    Write-AppLog "=== Охота по расписанию: сервер $srv, дней $days, папка $dir ==="
    Connect-Exchange $srv '' '' $null $https
    if (-not @($internal).Count) { $internal = @($script:St.Accepted) }
    $prot = @(@($internal) + @($partners) | Where-Object { $_ } | Sort-Object -Unique)
    $cache = @(); $script:hc = @(); $script:hs = $null
    & $step 'track' 'Журнал доставки' { $script:hc = @(Get-Track @{ Start = $start; End = $end } @('RECEIVE', 'DELIVER', 'SEND', 'FAIL')); @() }
    $cache = @($script:hc | Where-Object { $null -ne $_ })
    if ($cache.Count -and @($internal).Count) {
        $hours = [Math]::Max(1, [Math]::Min(24, [int]($days * 12)))
        & $step 'hunt_campaigns' 'Кампании' { Find-Campaigns $cache $internal 10 | ForEach-Object { $_ | Add-Member -NotePropertyName Оценка -NotePropertyValue $(if ($_.Доменов -le 2 -and $_.Получателей -ge 20) { 'ВНИМАНИЕ' } else { '' }) -PassThru } }
        & $step 'hunt_lookalikes' 'Похожие домены' { Find-Lookalikes $cache $internal $prot }
        & $step 'hunt_newdomains' "Новые домены за $hours ч" { Find-NewDomains $cache $internal $prot $hours $start $end }
        & $step 'hunt_outbound' 'Всплески исходящих' { Find-Outbound $cache $internal 100 }
        & $step 'hunt_external_ip' 'Свои домены с внешних IP' { Find-ExternalIp $cache $internal }
        & $step 'hunt_watchlist' 'Совпадения со списком IOC' {
            $w = @(Get-WatchIocs -NoHash)
            if ($w.Count) { Find-Ioc $cache $w | ForEach-Object { $_ | Add-Member -NotePropertyName Оценка -NotePropertyValue 'РИСК' -PassThru } }
        }
    } elseif (-not @($internal).Count) { $errors.Add('свои домены неизвестны: укажите -Internal') }
    $state = $null
    & $step 'config' 'Закрепление и конфигурация' { $script:hs = Get-ConfigState $withRules $rulesLimit; Get-ConfigFindings $script:hs $internal $trusted }
    $state = $script:hs
    if ($state) {
        & $step 'config_diff' 'Изменения с прошлого снимка' {
            $last = Get-LastSnapshot
            if ($last) {
                $old = Read-ConfigSnapshot $last
                if ($old.Integrity -eq 'ИЗМЕНЁН') { [pscustomobject]@{ Оценка = 'РИСК'; Изменение = 'снимок изменён'; Категория = '-'; Объект = $last; Было = ''; Стало = 'хэш снимка не совпадает с .sha256' } }
                Compare-ConfigState $old $state
            }
        }
        [void](Save-ConfigSnapshot $state)
    }
    & $step 'admin_audit' 'Подозрительные действия администраторов' { Find-SuspiciousAdmin (Get-AdminAuditEntries $start $end '' '') $internal $trusted }
    Disconnect-Exchange

    Write-HuntOutputs $dir $findings.ToArray()
    $html = New-IncidentReport @{
        Case = "Охота по расписанию $($end.ToString('dd.MM.yyyy HH:mm'))"; Author = $script:St.User; Computer = $env:COMPUTERNAME; Program = "PostmasterLens $script:Version"
        ScriptHash = (Get-ProgramHash); Server = $srv; Mask = $false; Sections = $sections.ToArray(); Iocs = @($errors | ForEach-Object { "ошибка: $_" })
        Evidence = @(Get-EvidenceRows $dir $start); LogCheck = (Test-LogChain $script:LogFile)
    }
    [IO.File]::WriteAllText((Join-Path $dir 'summary.html'), $html, (New-Object System.Text.UTF8Encoding($true)))
    $code = Get-HuntExitCode $findings.ToArray()
    if ($errors.Count -and -not $findings.Count -and -not $cache.Count -and -not $state) { $code = 1 }
    $nr = @($findings | Where-Object { $_.Важность -eq 'high' }).Count
    Write-Host ("Итого: находок {0} (РИСК: {1}), ошибок шагов: {2}. Результаты: {3}" -f $findings.Count, $nr, $errors.Count, $dir)
    Write-AppLog ("=== Охота по расписанию завершена: находок {0} (РИСК {1}), ошибок {2}, код {3}, папка {4} ===" -f $findings.Count, $nr, $errors.Count, $code, $dir)
    return $code
}

# ================================================================
#  ДЕМО-ДАННЫЕ (самопроверка и режим -Screenshots). Все адреса и домены вымышлены.
# ================================================================
function New-DemoTrackRow($ts, $ev, $src, $snd, $rcpt, $subj, $ip = '', $mid = $null, $srv = 'MBX01', $chost = 'h') {
    Convert-TrackRow ([pscustomobject]@{
            Timestamp = $ts; EventId = $ev; Source = $src; Sender = $snd; Recipients = @($rcpt); MessageSubject = $subj; TotalBytes = 1000
            ClientIp = $ip; ClientHostname = $chost; OriginalClientIp = ''; ServerHostname = $srv; ConnectorId = ''; Directionality = ''
            RecipientStatus = @(); ReturnPath = $snd; MessageId = $(if ($mid) { $mid } else { "<$([guid]::NewGuid())@test>" })
        })
}

function New-DemoData {
    $end = (Get-Date); $base = $end.AddDays(-6)
    $rows = New-Object System.Collections.Generic.List[object]
    for ($i = 1; $i -le 20; $i++) { $rows.Add((New-DemoTrackRow $base.AddHours($i * 5) 'DELIVER' 'STOREDRIVER' 'news@partner.ru' "user$i@contoso.kz" "Новости партнёра $i")) }
    for ($i = 1; $i -le 15; $i++) { $rows.Add((New-DemoTrackRow $end.AddHours(-3).AddMinutes($i) 'DELIVER' 'STOREDRIVER' 'billing@c0ntoso.kz' "user$i@contoso.kz" "Счёт №$(100 + $i) к оплате")) }
    $rows.Add((New-DemoTrackRow $end.AddHours(-2) 'DELIVER' 'STOREDRIVER' 'it@contoso-secure.com' 'user1@contoso.kz' 'Смена пароля'))
    $rows.Add((New-DemoTrackRow $end.AddHours(-2) 'DELIVER' 'STOREDRIVER' 'x@xn--ntso-0qaa.kz' 'user2@contoso.kz' 'IDN'))
    $hour = $end.AddHours(-5)
    for ($i = 1; $i -le 150; $i++) { $rows.Add((New-DemoTrackRow $hour.AddSeconds($i) 'SEND' 'SMTP' 'bob@contoso.kz' "victim$i@gmail.com" 'Срочно')) }
    for ($i = 1; $i -le 5; $i++) { $rows.Add((New-DemoTrackRow $hour.AddMinutes($i) 'SEND' 'SMTP' 'alice@contoso.kz' "client$i@mail.ru" 'Договор')) }
    for ($i = 1; $i -le 3; $i++) { $rows.Add((New-DemoTrackRow $hour.AddMinutes($i) 'FAIL' 'SMTP' 'bob@contoso.kz' "bad$i@nowhere.zz" 'Срочно')) }
    $rows.Add((New-DemoTrackRow $end.AddHours(-1) 'RECEIVE' 'SMTP' 'ceo@contoso.kz' 'buh@contoso.kz' 'Срочный платёж' '203.0.113.5'))
    $rows.Add((New-DemoTrackRow $end.AddHours(-1) 'RECEIVE' 'SMTP' 'user5@contoso.kz' 'user6@contoso.kz' 'Обед' '10.1.2.3'))
    return @{ Rows = $rows.ToArray(); Start = $base.AddHours(-1); End = $end }
}

# маршрут одного письма кампании: приём из интернета -> пересылка между серверами -> доставка
function New-DemoRoute {
    $t = (Get-Date).AddHours(-3).AddMinutes(1); $id = '<abc123@c0ntoso.kz>'; $s = 'billing@c0ntoso.kz'; $sub = 'Счёт №101 к оплате'
    @(
        (New-DemoTrackRow $t 'RECEIVE' 'SMTP' $s 'user1@contoso.kz' $sub '198.51.100.7' $id 'MBX01' 'evil-host.example'),
        (New-DemoTrackRow $t.AddSeconds(1) 'AGENTINFO' 'AGENT' $s 'user1@contoso.kz' $sub '' $id 'MBX01'),
        (New-DemoTrackRow $t.AddSeconds(2) 'SEND' 'SMTP' $s 'user1@contoso.kz' $sub '10.0.0.6' $id 'MBX01' 'MBX02'),
        (New-DemoTrackRow $t.AddSeconds(3) 'RECEIVE' 'SMTP' $s 'user1@contoso.kz' $sub '10.0.0.5' $id 'MBX02' 'MBX01'),
        (New-DemoTrackRow $t.AddSeconds(5) 'DELIVER' 'STOREDRIVER' $s 'user1@contoso.kz' $sub '' $id 'MBX02')
    )
}

# тестовое фишинговое письмо: подмена From, SPF/DMARC fail, ссылка-обманка, «invoice.pdf.exe», docx с макросами.
# Вложения безвредны: заголовок MZ + нули и пустой zip с именем vbaProject.bin.
function New-DemoEml {
    $mz = [byte[]](@(0x4D, 0x5A) + (1..200 | ForEach-Object { 0 }))
    $nm = [System.Text.Encoding]::ASCII.GetBytes('word/vbaProject.bin')
    $zip = [byte[]](@(0x50, 0x4B, 3, 4, 20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, $nm.Length, 0, 0, 0) + $nm + @(0, 0, 0, 0))
    $html = [System.Text.Encoding]::UTF8.GetBytes('<html><body><a href="http://c0ntoso.kz/login">https://contoso.kz/login</a> <a href="http://203.0.113.9/x.exe">файл</a></body></html>')
    $b64 = { param($b) [Convert]::ToBase64String($b, 'InsertLineBreaks') }
    $eml = @"
Received: from mx.contoso.kz (10.0.0.5) by mbx01.contoso.kz (10.0.0.6) with SMTP; Mon, 7 Dec 2026 10:15:30 +0500
Received: from evil-host.example (unknown [198.51.100.7]) by mx.contoso.kz with ESMTP; Mon, 7 Dec 2026 10:15:00 +0500
Authentication-Results: mx.contoso.kz; spf=fail smtp.mailfrom=c0ntoso.kz; dkim=none; dmarc=fail header.from=c0ntoso.kz
From: "Бухгалтерия contoso.kz <buh@contoso.kz>" <billing@c0ntoso.kz>
Reply-To: pay@evil.ru
To: user1@contoso.kz
Subject: =?utf-8?B?0KHRh9GR0YIg4oSWNzc3INC6INC+0L/Qu9Cw0YLQtQ==?=
Date: Mon, 7 Dec 2026 10:14:55 +0500
Message-ID: <abc123@c0ntoso.kz>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="BOUND1"

--BOUND1
Content-Type: text/html; charset=utf-8
Content-Transfer-Encoding: base64

$(& $b64 $html)
--BOUND1
Content-Type: application/octet-stream; name="invoice.pdf.exe"
Content-Disposition: attachment; filename="invoice.pdf.exe"
Content-Transfer-Encoding: base64

$(& $b64 $mz)
--BOUND1
Content-Type: application/vnd.openxmlformats-officedocument.wordprocessingml.document; name="=?utf-8?B?0J7RgtGH0ZHRgi5kb2N4?="
Content-Disposition: attachment; filename*=utf-8''%D0%9E%D1%82%D1%87%D1%91%D1%82.docx
Content-Transfer-Encoding: base64

$(& $b64 $zip)
--BOUND1--
"@
    return @{ Raw = $eml; Mz = $mz }
}

# ---------- демо-данные v2: конфигурация, аудит, вложения ----------
function New-DemoConfigState {
    $now = Get-Date
    $it = New-Object System.Collections.Generic.List[object]
    $tr = { param($name, $bcc, $changed) @{ State = 'Enabled'; Mode = 'Enforce'; Priority = '0'; BlindCopyTo = @($bcc | Where-Object { $_ }); RedirectMessageTo = @(); CopyTo = @(); AddToRecipients = @()
            DeleteMessage = 'False'; SetSCL = ''; RouteMessageOutboundConnector = ''; _WhenChanged = $changed; _Description = '' } }
    $it.Add((New-StateItem 'Правило транспорта' 'Копия для аудита' (& $tr 'Копия для аудита' @('audit-copy@contoso.kz') $now.AddDays(-200))))
    $it.Add((New-StateItem 'Правило транспорта' 'Sync' (& $tr 'Sync' @('collector@protonmail.com') $now.AddDays(-2))))
    $it.Add((New-StateItem 'Правило транспорта' 'Блок .iso' (& $tr 'Блок .iso' @() $now.AddDays(-300))))
    $it.Add((New-StateItem 'Правило журналирования' 'Backup journal' @{ JournalEmailAddress = 'journal@mail-backup.example'; Enabled = 'True'; Scope = 'Global'; Recipient = '' }))
    $it.Add((New-StateItem 'Коннектор отправки' 'Internet' @{ AddressSpaces = @('SMTP:*;1'); SmartHosts = @(); DNSRoutingEnabled = 'True'; Enabled = 'True'; _WhenChanged = $now.AddDays(-400) }))
    $it.Add((New-StateItem 'Удалённый домен' 'Default' @{ DomainName = '*'; AutoForwardEnabled = 'True' }))
    $ra = { param($role, $who, $type, $deleg) @{ Role = $role; Assignee = $who; AssigneeType = $type; Delegation = $deleg; Enabled = 'True'; _WhenChanged = $now.AddDays(-1) } }
    $it.Add((New-StateItem 'Назначение роли' 'ApplicationImpersonation-svc_sync' (& $ra 'ApplicationImpersonation' 'svc_sync' 'User' 'Regular')))
    $it.Add((New-StateItem 'Назначение роли' 'ApplicationImpersonation-Hygiene Management' (& $ra 'ApplicationImpersonation' 'Hygiene Management' 'RoleGroup' 'Regular')))
    $it.Add((New-StateItem 'Назначение роли' 'Mailbox Import Export-OIB-Audit' (& $ra 'Mailbox Import Export' 'OIB-Audit' 'RoleGroup' 'Regular')))
    $it.Add((New-StateItem 'Пересылка ящика' 'user1@contoso.kz' @{ ForwardingSmtpAddress = 'drop.box@gmail.com'; ForwardingAddress = ''; DeliverToMailboxAndForward = 'True' }))
    $rd = @{ Name = '.'; Enabled = 'True'; Forward = @('drop.box@gmail.com'); DeleteMessage = 'False'; MoveToFolder = 'RSS Feeds'; MarkAsRead = 'True'; _Description = ''; Mailbox = 'user1@contoso.kz' }
    $it.Add((New-StateItem 'Правило входящих' 'user1@contoso.kz | .' $rd))
    $it.Add((New-StateItem 'Переопределение настроек' 'DisablingAMSIScan' @{ Component = 'Cafe'; Section = 'HttpRequestFiltering'; Parameters = 'Enabled=False'; Server = '' }))
    $it.Add((New-StateItem 'Сервер' 'MBX01' @{ Version = 'Version 15.2 (Build 1748.10)'; Edition = 'Standard'; Roles = 'Mailbox' }))
    $it.Add((New-StateItem 'Сервер' 'MBX02' @{ Version = 'Version 15.2 (Build 2562.17)'; Edition = 'Standard'; Roles = 'Mailbox' }))
    $it.Add((New-StateItem 'Виртуальный каталог' 'MBX01 EWS (Default Web Site)' @{ ExtendedProtection = 'None' }))
    $it.Add((New-StateItem 'Виртуальный каталог' 'MBX01 owa (Default Web Site)' @{ ExtendedProtection = 'Allow' }))
    $na = $now.Date.AddDays(12)
    $it.Add((New-StateItem 'Сертификат' 'MBX01 4F2A9C' @{ Subject = 'CN=mail.contoso.kz'; Services = 'IIS, SMTP'; NotAfter = $na.ToString('yyyy-MM-dd'); _NotAfter = $na }))
    $cats = @('Правило транспорта', 'Правило журналирования', 'Коннектор отправки', 'Удалённый домен', 'Назначение роли', 'Пересылка ящика', 'Правило входящих', 'Переопределение настроек', 'Сервер', 'Виртуальный каталог', 'Сертификат')
    return @{ Items = $it.ToArray(); Categories = $cats; Errors = @(); Time = $now; WithRules = $true }
}

# прошлый снимок: без правила Sync, AMSI, svc_sync и пересылки; MBX01 на старой сборке
function New-DemoOldState {
    $s = New-DemoConfigState
    $items = @($s.Items | Where-Object { $_.Ключ -notin 'Sync', 'DisablingAMSIScan', 'ApplicationImpersonation-svc_sync', 'user1@contoso.kz', 'user1@contoso.kz | .' } | ForEach-Object {
            if ($_.Ключ -eq 'MBX01' -and $_.Категория -eq 'Сервер') { New-StateItem 'Сервер' 'MBX01' @{ Version = 'Version 15.2 (Build 1544.4)'; Edition = 'Standard'; Roles = 'Mailbox' } } else { $_ } })
    return @{ Items = $items; Categories = $s.Categories; Errors = @(); Time = (Get-Date).AddDays(-7); WithRules = $true }
}

# журнал аудита администраторов: 02.12.2026 — среда, 05.12.2026 — суббота
function New-DemoAuditEntries {
    $mk = { param($t, $who, $cmd, $obj, $prm) [pscustomobject]@{ Time = [datetime]::ParseExact($t, 'dd.MM.yyyy HH:mm', $script:Inv); Caller = $who; Cmdlet = $cmd; Object = $obj; Params = $prm; Succeeded = 'True'; Error = '' } }
    @(
        (& $mk '02.12.2026 02:14' 'CONTOSO\adm_exch2' 'New-MailboxExportRequest' 'ceo' ([ordered]@{ Mailbox = 'ceo'; FilePath = '\\10.9.9.9\c$\temp\ceo.pst' })),
        (& $mk '02.12.2026 11:00' 'CONTOSO\adm_oib' 'New-MailboxExportRequest' 'user1' ([ordered]@{ Mailbox = 'user1'; FilePath = '\\fs01\oib-pst$\user1.pst' })),
        (& $mk '02.12.2026 14:20' 'CONTOSO\adm_exch2' 'Set-Mailbox' 'contoso.kz/Users/user1' ([ordered]@{ Identity = 'user1'; ForwardingSmtpAddress = 'smtp:drop.box@gmail.com'; DeliverToMailboxAndForward = 'True' })),
        (& $mk '03.12.2026 23:40' 'CONTOSO\adm_exch2' 'New-TransportRule' 'Sync' ([ordered]@{ Name = 'Sync'; BlindCopyTo = 'collector@protonmail.com'; SentToScope = 'NotInOrganization' })),
        (& $mk '03.12.2026 23:45' 'CONTOSO\adm_exch2' 'New-ManagementRoleAssignment' 'ApplicationImpersonation-svc_sync' ([ordered]@{ Role = 'ApplicationImpersonation'; User = 'svc_sync' })),
        (& $mk '04.12.2026 10:00' 'CONTOSO\adm_exch1' 'Add-MailboxPermission' 'ceo' ([ordered]@{ Identity = 'ceo'; User = 'CONTOSO\adm_exch2'; AccessRights = 'FullAccess' })),
        (& $mk '04.12.2026 10:30' 'CONTOSO\adm_exch1' 'Set-Mailbox' 'user7' ([ordered]@{ Identity = 'user7'; Office = 'Каб. 5' })),
        (& $mk '05.12.2026 12:00' 'CONTOSO\adm_exch2' 'New-SettingOverride' 'DisablingAMSIScan' ([ordered]@{ Name = 'DisablingAMSIScan'; Component = 'Cafe'; Section = 'HttpRequestFiltering'; Parameters = 'Enabled=False' }))
    )
}

# zip из записей @{ Name; Data; Deflate; Encrypted } (только локальные заголовки — этого достаточно для разбора)
function New-DemoZip($entries) {
    $ms = New-Object System.IO.MemoryStream
    foreach ($e in @($entries)) {
        $nm = [System.Text.Encoding]::UTF8.GetBytes([string]$e.Name)
        $data = [byte[]]$e.Data; $comp = $data; $method = 0
        if ($e.Deflate) {
            $cs = New-Object System.IO.MemoryStream
            $ds = New-Object System.IO.Compression.DeflateStream($cs, [System.IO.Compression.CompressionMode]::Compress, $true)
            $ds.Write($data, 0, $data.Length); $ds.Dispose()
            $comp = $cs.ToArray(); $cs.Dispose(); $method = 8
        }
        $h = New-Object byte[] 30
        $h[0] = 0x50; $h[1] = 0x4B; $h[2] = 3; $h[3] = 4; $h[4] = 20
        $h[6] = $(if ($e.Encrypted) { 1 } else { 0 }); $h[8] = $method
        [Array]::Copy([BitConverter]::GetBytes([uint32]$comp.Length), 0, $h, 18, 4)
        [Array]::Copy([BitConverter]::GetBytes([uint32]$data.Length), 0, $h, 22, 4)
        $h[26] = $nm.Length
        $ms.Write($h, 0, 30); $ms.Write($nm, 0, $nm.Length); $ms.Write($comp, 0, $comp.Length)
    }
    $r = $ms.ToArray(); $ms.Dispose()
    return , $r
}

# минимальный ISO9660 с одним файлом в корне
function New-DemoIso([string]$name, [byte[]]$data) {
    $ss = 2048
    $b = New-Object byte[] ([int]((19 + [Math]::Ceiling($data.Length / $ss)) * $ss))
    $cd = [System.Text.Encoding]::ASCII.GetBytes('CD001')
    $rec = {
        param([int]$at, [int]$lba, [int]$size, [int]$flags, [byte[]]$nm)
        $len = 33 + $nm.Length; if ($len % 2) { $len++ }
        $b[$at] = $len
        [Array]::Copy([BitConverter]::GetBytes([uint32]$lba), 0, $b, $at + 2, 4)
        [Array]::Copy([BitConverter]::GetBytes([uint32]$size), 0, $b, $at + 10, 4)
        $b[$at + 25] = $flags; $b[$at + 32] = $nm.Length
        [Array]::Copy($nm, 0, $b, $at + 33, $nm.Length)
        return $len
    }
    $b[16 * $ss] = 1; [Array]::Copy($cd, 0, $b, 16 * $ss + 1, 5); $b[16 * $ss + 6] = 1
    [void](& $rec (16 * $ss + 156) 18 $ss 2 ([byte[]]@(0)))
    $b[17 * $ss] = 255; [Array]::Copy($cd, 0, $b, 17 * $ss + 1, 5); $b[17 * $ss + 6] = 1
    $p = 18 * $ss
    $p += (& $rec $p 18 $ss 2 ([byte[]]@(0)))
    $p += (& $rec $p 18 $ss 2 ([byte[]]@(1)))
    [void](& $rec $p 19 $data.Length 0 ([System.Text.Encoding]::ASCII.GetBytes($name.ToUpperInvariant() + ';1')))
    [Array]::Copy($data, 0, $b, 19 * $ss, $data.Length)
    return , $b
}

# OneNote: сигнатура файла + встроенный файл (FileDataStoreObject) + упоминание run.hta
function New-DemoOneNote([byte[]]$payload) {
    $ms = New-Object System.IO.MemoryStream
    $w = { param([byte[]]$x) $ms.Write($x, 0, $x.Length) }
    & $w ([byte[]](0xE4, 0x52, 0x5C, 0x7B, 0x8C, 0xD8, 0xA7, 0x4D, 0xAE, 0xB1, 0x53, 0x78, 0xD0, 0x29, 0x96, 0xD3))
    & $w (New-Object byte[] 64)
    & $w ([System.Text.Encoding]::Unicode.GetBytes('Нажмите дважды, чтобы открыть документ: run.hta'))
    & $w ([byte[]](0xE7, 0x16, 0xE3, 0xBD, 0x65, 0x26, 0x11, 0x45, 0xA4, 0xC4, 0x8D, 0x4D, 0x0B, 0x7A, 0x9E, 0xAC))
    & $w ([BitConverter]::GetBytes([uint64]$payload.Length))
    & $w (New-Object byte[] 12)
    & $w $payload
    & $w (New-Object byte[] 16)
    $r = $ms.ToArray(); $ms.Dispose()
    return , $r
}

function New-DemoMime([string]$headers, $parts) {
    $b64 = { param($b) [Convert]::ToBase64String([byte[]]$b, 'InsertLineBreaks') }
    $sb = New-Object System.Text.StringBuilder
    [void]$sb.Append($headers.TrimEnd() + "`r`nMIME-Version: 1.0`r`nContent-Type: multipart/mixed; boundary=""B2""`r`n`r`n")
    foreach ($p in $parts) {
        [void]$sb.Append("--B2`r`n" + $p.Head.TrimEnd() + "`r`nContent-Transfer-Encoding: base64`r`n`r`n" + (& $b64 $p.Data) + "`r`n")
    }
    [void]$sb.Append("--B2--`r`n")
    return $sb.ToString()
}

# письмо с «глубокими» вложениями: архив в архиве с exe, архив с паролем и пароль в тексте, ISO с ярлыком, OneNote с exe.
# Все «вредоносные» файлы безвредны: заголовок MZ/LNK + нули.
function New-DemoEml2 {
    $mz = [byte[]](@(0x4D, 0x5A) + (1..300 | ForEach-Object { 0 }))
    $lnk = [byte[]](@(0x4C, 0, 0, 0) + (1..120 | ForEach-Object { 0 }))
    $inner = New-DemoZip @(@{ Name = 'payload.exe'; Data = $mz; Deflate = $true })
    $docs = New-DemoZip @(@{ Name = 'Счёт.pdf'; Data = [System.Text.Encoding]::ASCII.GetBytes('%PDF-1.4 demo'); Deflate = $false }, @{ Name = 'inner.zip'; Data = $inner; Deflate = $false })
    $secret = New-DemoZip @(@{ Name = 'scan.js'; Data = [System.Text.Encoding]::ASCII.GetBytes('encrypted'); Encrypted = $true })
    $iso = New-DemoIso 'INVOICE.LNK' $lnk
    $one = New-DemoOneNote $mz
    $body = [System.Text.Encoding]::UTF8.GetBytes("Добрый день! Документы во вложении.`r`nПароль к архиву: 7731`r`nБухгалтерия")
    $hdr = "From: ""Бухгалтерия"" <docs@partner-docs.example>`r`nTo: user1@contoso.kz`r`nSubject: Documents`r`nDate: Mon, 7 Dec 2026 09:00:00 +0500`r`nMessage-ID: <deep1@partner-docs.example>"
    $parts = @(
        @{ Head = 'Content-Type: text/plain; charset=utf-8'; Data = $body },
        @{ Head = "Content-Type: application/zip; name=""docs.zip""`r`nContent-Disposition: attachment; filename=""docs.zip"""; Data = $docs },
        @{ Head = "Content-Type: application/zip; name=""secret.zip""`r`nContent-Disposition: attachment; filename=""secret.zip"""; Data = $secret },
        @{ Head = "Content-Type: application/octet-stream; name=""invoice.iso""`r`nContent-Disposition: attachment; filename=""invoice.iso"""; Data = $iso },
        @{ Head = "Content-Type: application/octet-stream; name=""notes.one""`r`nContent-Disposition: attachment; filename=""notes.one"""; Data = $one })
    return @{ Raw = (New-DemoMime $hdr $parts); Docs = $docs; Iso = $iso; One = $one }
}

# письмо-картинка (QR-фишинг): только изображение, текста нет
function New-DemoEml3 {
    $png = [byte[]](@(0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A) + (1..200 | ForEach-Object { 7 }))
    $html = [System.Text.Encoding]::UTF8.GetBytes('<html><body><img src="cid:qr1"></body></html>')
    $hdr = "From: it-support@helpdesk-mfa.example`r`nTo: user2@contoso.kz`r`nSubject: MFA`r`nDate: Mon, 7 Dec 2026 09:30:00 +0500`r`nMessage-ID: <qr1@helpdesk-mfa.example>"
    $parts = @(
        @{ Head = 'Content-Type: text/html; charset=utf-8'; Data = $html },
        @{ Head = "Content-Type: image/png; name=""qr.png""`r`nContent-ID: <qr1>`r`nContent-Disposition: inline; filename=""qr.png"""; Data = $png })
    return (New-DemoMime $hdr $parts)
}

# ================================================================
#  САМОПРОВЕРКА (без Exchange и без окна)
# ================================================================
function Invoke-SelfTest {
    $script:pass = 0; $script:fail = 0
    function Check([bool]$cond, [string]$name) {
        if ($cond) { Write-Host "  OK    $name" -ForegroundColor Green; $script:pass++ }
        else { Write-Host "  FAIL  $name" -ForegroundColor Red; $script:fail++ }
    }
    Write-Host "PostmasterLens $script:Version — самопроверка" -ForegroundColor Cyan
    $int = @('contoso.kz'); $prot = @('contoso.kz', 'partner.ru')
    $d = New-DemoData
    $rows = $d.Rows; $end = $d.End; $base = $d.Start.AddHours(1)

    Write-Host 'Похожие домены' -ForegroundColor Cyan
    Check ((Get-Lev 'contoso' 'c0ntoso') -eq 1) 'Левенштейн contoso/c0ntoso = 1'
    Check (@(Test-Lookalike 'c0ntoso.kz' $prot).Count -gt 0) 'c0ntoso.kz похож на contoso.kz'
    Check (@(Test-Lookalike 'сontoso.kz' $prot).Count -gt 0) 'кириллическая «с» в сontoso.kz'
    Check (@(Test-Lookalike 'contoso.kz' $prot).Count -eq 0) 'свой домен не помечается'
    Check (@(Test-Lookalike 'mail.contoso.kz' $prot).Count -eq 0) 'свой поддомен не помечается'
    Check (@(Test-Lookalike 'google.com' $prot).Count -eq 0) 'посторонний домен не помечается'
    Check (@(Test-Lookalike 'contoso.com' $prot).Count -gt 0) 'contoso.com (другая зона)'

    Write-Host 'Охота' -ForegroundColor Cyan
    $c = @(Find-Campaigns $rows $int 10)
    Check ($c.Count -eq 2 -and $c[0].Получателей -eq 20) 'кампании: партнёр 20 и счёт 15 получателей'
    Check (@($c | Where-Object { $_.Отправитель -eq 'billing@c0ntoso.kz' -and $_.Получателей -eq 15 }).Count -eq 1) 'кампания «Счёт №#» склеена из 15 разных тем'
    $l = @(Find-Lookalikes $rows $int $prot)
    Check (@($l | Where-Object { $_.Домен -eq 'c0ntoso.kz' }).Count -ge 1) 'lookalike: c0ntoso.kz'
    Check (@($l | Where-Object { $_.Домен -eq 'contoso-secure.com' }).Count -ge 1) 'lookalike: contoso-secure.com'
    Check (@($l | Where-Object { $_.Домен -eq 'xn--ntso-0qaa.kz' }).Count -ge 1) 'lookalike: punycode'
    Check (@($l | Where-Object { $_.Домен -eq 'partner.ru' }).Count -eq 0) 'партнёр не lookalike'
    $nd = @(Find-NewDomains $rows $int $prot 24 $base.AddHours(-1) $end)
    Check (@($nd | Where-Object { $_.Домен -eq 'c0ntoso.kz' -and $_.Оценка -eq 'РИСК' }).Count -eq 1) 'новый домен c0ntoso.kz с пометкой РИСК'
    Check (@($nd | Where-Object { $_.Домен -eq 'partner.ru' }).Count -eq 0) 'старый партнёр не новый'
    $o = @(Find-Outbound $rows $int 100)
    Check ($o[0].Отправитель -eq 'bob@contoso.kz' -and $o[0].'Внешних получателей' -eq 150 -and $o[0].FAIL -eq 3 -and $o[0].Оценка -like 'РИСК*') 'исходящие: bob 150 внешних, 3 FAIL, РИСК'
    Check (@($o | Where-Object { $_.Отправитель -eq 'alice@contoso.kz' -and -not $_.Оценка }).Count -eq 1) 'исходящие: alice без пометки'
    $x = @(Find-ExternalIp $rows $int)
    Check ($x.Count -eq 1 -and $x[0].IP -eq '203.0.113.5') 'свой домен с внешнего IP'
    $t = @(Find-TopSenders $rows $int)
    Check ($t[0].Домен -eq 'partner.ru' -and $t[0].Писем -eq 20) 'топ внешних доменов'
    $f = @(Find-Failures $rows $int)
    Check ($f[0].Отправитель -eq 'bob@contoso.kz' -and $f[0].FAIL -eq 3) 'ошибки доставки'

    Write-Host 'IOC' -ForegroundColor Cyan
    $iocs = ConvertFrom-IocText "c0ntoso[.]kz`r`n203.0.113.5`r`nhxxps://evil[.]ru/path`r`nbilling[@]c0ntoso.kz`r`nСмена пароля`r`n# комментарий"
    Check ($iocs.Count -eq 5) 'разбор IOC: 5 значений (комментарий пропущен)'
    Check (((@($iocs | ForEach-Object { $_.Type })) -join ',') -eq 'Domain,IP,Domain,Email,Тема') 'типы IOC'
    $h = @(Find-Ioc $rows $iocs)
    Check ($h.Count -eq 17) "совпадения IOC: 15 + 1 + 1 = 17 (получено $($h.Count))"

    Write-Host 'Запросы' -ForegroundColor Cyan
    $ctx = @{ Start = [datetime]'2026-12-01'; End = [datetime]'2026-12-08'; Sender = "o'brien@x.kz"; Recipient = ''; Subject = 'Счёт'; Keywords = '' }
    $cf = Build-ContentFilter $ctx
    Check ($cf -eq "(Received -ge '12/01/2026 00:00') -and (Received -lt '12/08/2026 00:00') -and (Sender -like '*o''brien@x.kz*') -and (Subject -like '*Счёт*')") 'ContentFilter: даты MM/dd/yyyy, экранирование кавычки'
    $kq = Build-Kql $ctx $false $true ''
    Check ($kq.StartsWith('received>=2026-12-01 AND received<2026-12-08 AND from:"o''brien@x.kz" AND subject:"Счёт" AND (attachment:exe OR')) 'KQL с опасными вложениями'

    Write-Host 'Заголовки и .eml' -ForegroundColor Cyan
    Check ((Decode-MimeWords '=?utf-8?B?0KHRh9GR0YIg4oSWNzc3INC6INC+?= =?utf-8?B?0L/Qu9Cw0YLQtQ==?=') -eq 'Счёт №777 к оплате') 'декодирование =?utf-8?B? (склейка слов)'
    Check ((Decode-MimeWords '=?utf-8?Q?=D0=A1=D1=87=D1=91=D1=82_1?=') -eq 'Счёт 1') 'декодирование =?utf-8?Q?'
    $demo = New-DemoEml; $eml = $demo.Raw; $mz = $demo.Mz
    $an = Get-MailAnalysis $eml $int @('partner.ru')
    $ar = $an.Rows
    $risk = { param($sec, $pat) @($ar | Where-Object { $_.Раздел -eq $sec -and ($_.Параметр + ' ' + $_.Значение) -match $pat -and $_.Оценка -eq 'РИСК' }).Count -gt 0 }
    Check ($ar[0].Раздел -eq 'ИТОГ' -and $ar[0].Оценка -eq 'РИСК') 'итог: РИСК'
    Check (@($ar | Where-Object { $_.Параметр -eq 'Subject' -and $_.Значение -eq 'Счёт №777 к оплате' }).Count -eq 1) 'тема декодирована'
    Check (& $risk 'Проверки' 'другой адрес') 'адрес в отображаемом имени'
    Check (& $risk 'Проверки' 'c0ntoso') 'From похож на свой домен'
    Check (@($ar | Where-Object { $_.Параметр -eq 'Reply-To' -and $_.Оценка -eq 'ВНИМАНИЕ' }).Count -eq 1) 'Reply-To на другой домен'
    Check (& $risk 'Аутентификация' 'SPF') 'SPF fail'
    Check (& $risk 'Аутентификация' 'DMARC') 'DMARC fail'
    Check (@($ar | Where-Object { $_.Параметр -eq 'Первый внешний IP' -and $_.Значение -like '198.51.100.7*' }).Count -eq 1) 'первый внешний IP из Received'
    Check (@($ar | Where-Object { $_.Раздел -eq 'Маршрут' -and $_.Значение -like '*(+30 с)*' }).Count -eq 1) 'задержка между хопами 30 с'
    Check (& $risk 'Ссылки' 'Текст ≠ адрес') 'текст ссылки не совпадает с адресом'
    Check (& $risk 'Ссылки' 'IP вместо домена') 'ссылка на IP'
    Check (& $risk 'Вложения' 'invoice.pdf.exe.*двойное расширение') 'вложение: двойное расширение'
    Check (& $risk 'Вложения' 'Отчёт\.docx.*макрос') 'вложение: docx с макросами, имя из filename*='
    Check (@($an.Attachments | Where-Object { $_.SHA256 -eq (Get-Sha256Bytes $mz) }).Count -eq 1) 'SHA256 вложения совпадает'
    Check ($an.Iocs -contains '198.51.100.7' -and $an.Iocs -contains 'c0ntoso.kz' -and $an.Iocs -contains 'pay@evil.ru') 'IOC из письма'

    Write-Host 'Версия 2.0: протокол с хэш-цепочкой' -ForegroundColor Cyan
    $tmp = Join-Path $script:OutDir ('selftest_' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $tmp -Force | Out-Null
    $saveLog = $script:LogFile; $savePrev = $script:LogPrev
    try {
        $script:LogFile = Join-Path $tmp 'log_test.txt'; $script:LogPrev = $null
        Write-AppLog 'строка 1'; Write-AppLog "строка 2`r`nс переводом"; Write-AppLog 'строка 3'
        $lc = Test-LogChain $script:LogFile
        Check ($lc.Оценка -eq 'OK' -and $lc.'С меткой' -eq 3) 'протокол: 3 записи, цепочка цела'
        $script:LogPrev = $null; Write-AppLog 'строка 4 (после перезапуска)'
        Check ((Test-LogChain $script:LogFile).Оценка -eq 'OK') 'протокол: продолжение цепочки после перезапуска'
        $ll = [IO.File]::ReadAllLines($script:LogFile, [System.Text.Encoding]::UTF8)
        $t2 = Join-Path $tmp 'log_edit.txt'; $e2 = [string[]]$ll.Clone(); $e2[1] = $e2[1].Replace('строка 2', 'строка X')
        [IO.File]::WriteAllLines($t2, [string[]]$e2, [System.Text.Encoding]::UTF8)
        $lc = Test-LogChain $t2
        Check ($lc.Оценка -eq 'РИСК' -and $lc.Нарушение -like 'строка 2*') 'протокол: изменение записи обнаружено'
        $t3 = Join-Path $tmp 'log_del.txt'
        [IO.File]::WriteAllLines($t3, [string[]]@($ll[0], $ll[2], $ll[3]), [System.Text.Encoding]::UTF8)
        Check ((Test-LogChain $t3).Оценка -eq 'РИСК') 'протокол: удаление записи обнаружено'
    } finally { $script:LogFile = $saveLog; $script:LogPrev = $savePrev }

    Write-Host 'Версия 2.0: список IOC' -ForegroundColor Cyan
    Check ((Get-IocType ('ab' * 32)) -eq 'SHA256') 'тип IOC SHA256'
    $wf = Join-Path $tmp 'watch.csv'
    $n1 = Add-ToWatchlist (ConvertFrom-IocText "evil[.]ru`nbad@x.kz`n$('cd' * 32)") 'тест' 'INC-1' $wf
    $n2 = Add-ToWatchlist (ConvertFrom-IocText "EVIL.ru`nnew.example") 'тест' '' $wf
    Check ($n1 -eq 3 -and $n2 -eq 1 -and @(Get-Watchlist $wf).Count -eq 4) 'список IOC: добавление без повторов'
    Check (@(Get-WatchIocs -NoHash -file $wf).Count -eq 3) 'список IOC без SHA256 для журнала'
    $fi = @(ConvertFrom-IocFile "Значение;Тип;Источник`r`n198.51.100.7;IP;CERT`r`nhxxp://phish[.]example/a;URL;CERT")
    Check ($fi.Count -eq 2 -and $fi[0].Type -eq 'IP' -and $fi[1].Value -eq 'phish.example') 'импорт IOC из CSV (первый столбец)'
    $wl = @{ 'evil.ru' = 1 }
    Check ((Find-WatchMatch 'a@mail.evil.ru' $wl) -eq 'evil.ru' -and (Find-WatchMatch 'notevil.ru' $wl) -eq '') 'совпадение по родительскому домену'

    Write-Host 'Версия 2.0: вложения' -ForegroundColor Cyan
    $d2 = New-DemoEml2
    $ta = Test-Attachment 'docs.zip' $d2.Docs
    Check ($ta.Оценка -eq 'РИСК' -and $ta.Примечания -match 'архив в архиве: inner\.zip' -and $ta.Примечания -match 'payload\.exe') 'архив в архиве с exe внутри (deflate)'
    $ti = Test-Attachment 'invoice.iso' $d2.Iso
    Check ($ti.Тип -eq 'ISO-образ' -and $ti.Примечания -match 'в образе: INVOICE\.LNK' -and $ti.Примечания -match 'LNK') 'содержимое ISO-образа'
    $to = Test-Attachment 'notes.one' $d2.One
    Check ($to.Тип -eq 'OneNote' -and $to.Оценка -eq 'РИСК' -and $to.Примечания -match 'встроенных файлов: 1' -and $to.Примечания -match 'run\.hta') "OneNote: встроенный exe и run.hta [$($to.Тип) | $($to.Оценка) | $($to.Примечания)]"
    $sm = [System.Text.Encoding]::ASCII.GetBytes('<html><script>var d=atob("' + ('QUFB' * 1200) + '");var u=URL.createObjectURL(new Blob([d]));</script></html>')
    Check ((Test-Attachment 'doc.html' $sm).Примечания -match 'собирается в браузере') 'HTML-smuggling: base64 + Blob'
    $a2 = Get-MailAnalysis $d2.Raw $int @() @([pscustomobject]@{ Value = 'partner-docs.example'; Type = 'Domain' })
    $r2 = $a2.Rows
    Check (@($r2 | Where-Object { $_.Параметр -eq 'Пароль в тексте' -and $_.Оценка -eq 'РИСК' }).Count -eq 1) 'пароль к архиву в тексте письма'
    Check (@($r2 | Where-Object { $_.Раздел -eq 'Список IOC' -and $_.Оценка -eq 'РИСК' }).Count -ge 1) 'письмо от домена из списка IOC'
    Check (@($a2.Iocs | Where-Object { $_ -match '^[0-9a-f]{64}$' }).Count -eq 4) 'SHA256 вложений в IOC письма'
    $a3 = Get-MailAnalysis (New-DemoEml3) $int @()
    Check (@($a3.Rows | Where-Object { $_.Параметр -eq 'Письмо-картинка' }).Count -eq 1) 'письмо-картинка (QR-фишинг)'
    Check (@($ar | Where-Object { $_.Параметр -eq 'Письмо-картинка' -or $_.Параметр -eq 'Пароль в тексте' }).Count -eq 0) 'обычное письмо без ложных срабатываний QR/пароля'
    $yd = Join-Path $tmp 'yara'; New-Item -ItemType Directory -Path $yd -Force | Out-Null
    [IO.File]::WriteAllText((Join-Path $yd 'yara.cmd'), "@echo Demo_Rule %3`r`n", [System.Text.Encoding]::ASCII)
    [IO.File]::WriteAllText((Join-Path $yd 'demo.yar'), 'rule Demo_Rule { condition: true }', [System.Text.Encoding]::ASCII)
    $script:St.YaraExe = Join-Path $yd 'yara.cmd'; $script:St.YaraRules = Join-Path $yd 'demo.yar'
    try { $ty = Test-Attachment 'a.txt' ([System.Text.Encoding]::ASCII.GetBytes('hello')) } finally { $script:St.YaraExe = ''; $script:St.YaraRules = '' }
    Check ($ty.Оценка -eq 'РИСК' -and $ty.Примечания -match 'YARA: Demo_Rule') 'YARA: срабатывание правила'
    Check (@(Get-ChildItem -LiteralPath ([IO.Path]::GetTempPath()) -Filter 'PML_yara_*' -Directory -ErrorAction SilentlyContinue).Count -eq 0) 'YARA: временный файл удалён'

    Write-Host 'Версия 2.0: закрепление и конфигурация' -ForegroundColor Cyan
    $cs = New-DemoConfigState
    $cfg = @(Get-ConfigFindings $cs $int @('CONTOSO\OIB-Audit'))
    $cv = { param($cat, $obj) $x = @($cfg | Where-Object { $_.Категория -eq $cat -and $_.Объект -eq $obj }); if ($x.Count) { $x[0].Оценка } else { '?' } }
    Check ((& $cv 'Правило транспорта' 'Sync') -eq 'РИСК' -and (& $cv 'Правило транспорта' 'Копия для аудита') -eq 'ВНИМАНИЕ' -and (& $cv 'Правило транспорта' 'Блок .iso') -eq 'OK') 'правила транспорта: BCC наружу РИСК, внутрь ВНИМАНИЕ'
    Check ((& $cv 'Правило журналирования' 'Backup journal') -eq 'РИСК') 'журналирование на внешний адрес'
    Check ((& $cv 'Назначение роли' 'ApplicationImpersonation-svc_sync') -eq 'РИСК' -and (& $cv 'Назначение роли' 'ApplicationImpersonation-Hygiene Management') -eq 'OK' -and (& $cv 'Назначение роли' 'Mailbox Import Export-OIB-Audit') -eq 'OK') 'роли: ApplicationImpersonation учётке РИСК, штатные и доверенные OK'
    Check ((& $cv 'Удалённый домен' 'Default') -eq 'ВНИМАНИЕ' -and (& $cv 'Пересылка ящика' 'user1@contoso.kz') -eq 'РИСК' -and (& $cv 'Правило входящих' 'user1@contoso.kz | .') -eq 'РИСК') 'автопересылка, пересылка ящика, правило входящих'
    Check ((& $cv 'Переопределение настроек' 'DisablingAMSIScan') -eq 'РИСК') 'отключение AMSI'
    Check ((& $cv 'Сервер' 'MBX01') -eq 'РИСК' -and (& $cv 'Сервер' 'MBX02') -eq 'OK' -and (& $cv 'Виртуальный каталог' 'MBX01 EWS (Default Web Site)') -eq 'ВНИМАНИЕ' -and (& $cv 'Сертификат' 'MBX01 4F2A9C') -eq 'ВНИМАНИЕ') 'версия, Extended Protection, сертификат'
    Check ((Get-ExchangeBuildStatus 'Version 15.1 (Build 2507.6)').Risk -eq 'РИСК' -and (Get-ExchangeBuildStatus 'Version 15.0 (Build 1497.2)').Risk -eq 'РИСК' -and (Get-ExchangeBuildStatus 'Version 15.2 (Build 2562.17)').Risk -eq 'OK') 'таблица версий Exchange'
    Check ($cfg[0].Оценка -eq 'РИСК') 'находки отсортированы: РИСК сверху'
    $sd = Join-Path $tmp 'snapshots'
    $sf = Save-ConfigSnapshot (New-DemoOldState) $sd
    $old = Read-ConfigSnapshot $sf
    Check ($old.Integrity -eq 'OK' -and @($old.Items).Count -eq @((New-DemoOldState).Items).Count -and (Get-LastSnapshot $sd) -eq $sf) 'снимок: сохранение, чтение, SHA256'
    $df = @(Compare-ConfigState $old $cs)
    $dv = { param($ch, $obj) @($df | Where-Object { $_.Изменение -eq $ch -and $_.Объект -eq $obj }) }
    Check (@(& $dv 'добавлено' 'Sync').Count -eq 1 -and (& $dv 'добавлено' 'Sync')[0].Оценка -eq 'РИСК' -and @(& $dv 'добавлено' 'ApplicationImpersonation-svc_sync').Count -eq 1) 'сравнение: новые правило и роль = РИСК'
    Check (@(& $dv 'изменено' 'MBX01').Count -eq 1 -and @($df | Where-Object { $_.Изменение -eq 'изменено' }).Count -eq 1) 'сравнение: изменена только версия MBX01'
    $old2 = @{ Items = $old.Items; Categories = @($old.Categories | Where-Object { $_ -ne 'Правило входящих' }) }
    Check (@(Compare-ConfigState $old2 $cs | Where-Object { $_.Изменение -eq 'не сравнивалось' -and $_.Категория -eq 'Правило входящих' }).Count -eq 1) 'сравнение: категория без данных не считается добавленной'
    Add-Content -LiteralPath $sf -Value ' ' -Encoding UTF8
    Check ((Read-ConfigSnapshot $sf).Integrity -eq 'ИЗМЕНЁН') 'снимок: изменение файла обнаружено'
    $rd = ConvertTo-RuleData ([pscustomobject]@{ Name = 'x'; Enabled = $true; ForwardTo = @(); ForwardAsAttachmentTo = @(); RedirectTo = @(); DeleteMessage = $true; MoveToFolder = ''; MarkAsRead = $false; Description = '' })
    Check ((Get-InboxRuleRisk $rd).Risk -eq 'ВНИМАНИЕ') 'правило входящих: удаление писем = ВНИМАНИЕ'

    Write-Host 'Версия 2.0: аудит администраторов' -ForegroundColor Cyan
    $sa = @(Find-SuspiciousAdmin (New-DemoAuditEntries) $int @('adm_oib'))
    $sv = { param($cmd, $who) @($sa | Where-Object { $_.Командлет -eq $cmd -and $_.Кто -like "*$who" }) }
    Check ($sa.Count -eq 7 -and $sa[0].Оценка -eq 'РИСК') 'правила аудита: 7 событий, РИСК сверху'
    $ex = @(& $sv 'New-MailboxExportRequest' 'adm_exch2')
    Check ($ex.Count -eq 1 -and $ex[0].Оценка -eq 'РИСК' -and $ex[0].Причина -match 'нерабочее время') 'ночная выгрузка PST не ОИБ'
    Check ((& $sv 'New-MailboxExportRequest' 'adm_oib')[0].Оценка -eq 'OK') 'выгрузка доверенной учёткой в рабочее время = OK'
    Check ((& $sv 'Set-Mailbox' 'adm_exch2')[0].Оценка -eq 'РИСК' -and (& $sv 'New-TransportRule' 'adm_exch2')[0].Оценка -eq 'РИСК') 'пересылка наружу и BCC-правило'
    Check ((& $sv 'New-ManagementRoleAssignment' 'adm_exch2')[0].Оценка -eq 'РИСК' -and (& $sv 'New-SettingOverride' 'adm_exch2')[0].Причина -match 'нерабочее') 'роль RBAC и AMSI в выходной'
    Check (@(& $sv 'Set-Mailbox' 'adm_exch1').Count -eq 0) 'обычное изменение ящика не попадает в находки'

    Write-Host 'Версия 2.0: отчёт и SIEM' -ForegroundColor Cyan
    Check ((Hide-Pii 'user1@contoso.kz; a@b.kz') -eq 'u***@contoso.kz; a***@b.kz') 'маскирование адресов'
    $html = New-IncidentReport @{ Case = '<b>INC-1</b>'; Author = 'CONTOSO\adm_oib'; Computer = 'PC'; Program = 'PostmasterLens'; ScriptHash = 'X'; Server = 'mail01'; Mask = $true
        Sections = @(@{ Title = 'Ящики'; Text = 'user1@contoso.kz'; Rows = @([pscustomobject]@{ Оценка = 'РИСК'; Ящик = 'user1@contoso.kz'; Детали = '<script>x</script>' }) })
        Iocs = @('bad@evil.ru'); Evidence = @(); LogCheck = (Test-LogChain $saveLog) }
    Check ($html.Contains('&lt;b&gt;INC-1') -and $html.Contains('&lt;script&gt;') -and $html.Contains('u***@contoso.kz') -and -not $html.Contains('user1@contoso.kz') -and $html.Contains('<tr class="r">')) 'отчёт: экранирование HTML и маскирование'
    $fd = @(Get-Findings 'config' 'Закрепление и конфигурация' $cfg)
    Write-HuntOutputs $tmp $fd
    $jl = @([IO.File]::ReadAllLines((Join-Path $tmp 'findings.jsonl')))
    $cf = @([IO.File]::ReadAllLines((Join-Path $tmp 'findings.cef')))
    $j0 = $jl[0] | ConvertFrom-Json
    Check ($jl.Count -eq $fd.Count -and $fd.Count -gt 5 -and $j0.severity -eq 'high' -and $j0.check -eq 'config' -and $j0.version -eq $script:Version) 'JSONL для SIEM'
    Check ($cf.Count -eq $fd.Count -and $cf[0].StartsWith("CEF:0|PostmasterLens|PostmasterLens|$($script:Version)|config|") -and $cf[0] -match '\|8\|rt=\d+ ') 'CEF для SIEM'
    Check ((Get-HuntExitCode $fd) -eq 3 -and (Get-HuntExitCode @($fd | Where-Object { $_.Важность -eq 'medium' })) -eq 2 -and (Get-HuntExitCode @()) -eq 0) 'коды выхода охоты 3/2/0'
    Check ((ConvertTo-CefValue 'a=b\c|d') -eq 'a\=b\\c|d' -and (ConvertTo-CefValue 'a|b' -Header) -eq 'a\|b') 'экранирование CEF'
    $ev = @(Get-EvidenceRows $tmp (Get-Date).Date)
    Check (@($ev | Where-Object { $_.Файл -like '*findings.jsonl' -and $_.SHA256.Length -eq 64 }).Count -eq 1) 'доказательства: SHA256 файлов результата'
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue

    Write-Host 'Таблицы' -ForegroundColor Cyan
    $dt = ConvertTo-DataTable $rows
    Check ($dt.Rows.Count -eq $rows.Count -and $dt.Columns['Timestamp'].DataType -eq [datetime] -and $dt.Columns['RcptCount'].DataType -eq [long]) 'DataTable: строки и типы столбцов'

    Write-Host ("Итого: {0} OK, {1} FAIL" -f $script:pass, $script:fail) -ForegroundColor $(if ($script:fail) { 'Red' } else { 'Green' })
    return $script:fail
}

# ================================================================
#  ТАБЛИЦЫ (используются и в самопроверке)
# ================================================================
function ConvertTo-DataTable($rows) {
    $dt = New-Object System.Data.DataTable
    $rows = @($rows)
    if (-not $rows.Count) { return , $dt }
    $props = @($rows[0].PSObject.Properties | ForEach-Object { $_.Name })
    foreach ($p in $props) {
        $t = [string]
        foreach ($r in ($rows | Select-Object -First 300)) {
            $v = $r.$p
            if ($null -eq $v -or ($v -is [string] -and $v -eq '')) { continue }
            if ($v -is [datetime]) { $t = [datetime] }
            elseif ($v -is [int] -or $v -is [long] -or $v -is [int16] -or $v -is [uint32] -or $v -is [uint64]) { $t = [long] }
            elseif ($v -is [double] -or $v -is [decimal] -or $v -is [single]) { $t = [double] }
            break
        }
        [void]$dt.Columns.Add($p, $t)
    }
    $dt.BeginLoadData()
    foreach ($r in $rows) {
        $dr = $dt.NewRow()
        foreach ($p in $props) {
            $v = $r.$p
            if ($null -eq $v) { continue }
            if (($v -is [System.Collections.IEnumerable]) -and -not ($v -is [string])) { $v = (@($v) | ForEach-Object { [string]$_ }) -join '; ' }
            try { $dr[$p] = $v } catch { try { $dr[$p] = [string]$v } catch { } }
        }
        $dt.Rows.Add($dr)
    }
    $dt.EndLoadData()
    return , $dt
}

if ($SelfTest) {
    $failed = Invoke-SelfTest
    if ($failed) { exit 1 } else { exit 0 }
}

# Анализ письма из командной строки, без окна
if ($AnalyzeEml) {
    try {
        $path = (Resolve-Path -LiteralPath $AnalyzeEml).Path
        $raw = [IO.File]::ReadAllText($path, [System.Text.Encoding]::UTF8)
        $res = Get-MailAnalysis $raw (Split-List $Internal) (Split-List $Partners) (Get-WatchIocs)
        Write-AppLog ("Анализ письма (командная строка): {0} (SHA256 {1}): {2}" -f $path, (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash, $res.Rows[0].Значение)
        $res.Rows | Format-Table -AutoSize -Wrap | Out-String -Width 220 | Write-Host
        $csv = Join-Path $script:OutDir ('mail_analysis_{0}.csv' -f (Stamp))
        $res.Rows | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
        Write-Host "CSV: $csv"
        $v = $res.Rows[0].Оценка
        if ($v -eq 'РИСК') { exit 3 } elseif ($v -eq 'ВНИМАНИЕ') { exit 2 } else { exit 0 }
    } catch { Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }
}

# Охота по расписанию (Планировщик заданий), без окна. Пароль не нужен и не хранится: вход под учёткой задания (Kerberos / gMSA).
if ($Hunt) {
    try {
        Load-Settings
        $srv = if ($Server) { $Server } else { $script:St.Server }
        if (-not $srv) { throw 'Укажите -Server <FQDN сервера Exchange>.' }
        $int = @(Split-List $(if ($Internal) { $Internal } else { $script:St.Internal }))
        $prt = @(Split-List $(if ($Partners) { $Partners } else { $script:St.Partners }))
        $tr = @(Split-Items $(if ($Trusted) { $Trusted } else { $script:St.Trusted }))
        $code = Invoke-HeadlessHunt $srv ([Math]::Max(1, $Days)) ([bool]$Https -or [bool]$script:St.Https) $int $prt $tr ([bool]$InboxRules) ([Math]::Max(1, $RulesLimit))
        exit $code
    } catch {
        Write-Host "ОШИБКА: $($_.Exception.Message)" -ForegroundColor Red
        Write-AppLog "Охота по расписанию: ОШИБКА $($_.Exception.Message)"
        try { Disconnect-Exchange } catch { }
        exit 1
    }
}

# ================================================================
#  ИНТЕРФЕЙС
# ================================================================
Add-Type -AssemblyName System.Windows.Forms, System.Drawing, Microsoft.VisualBasic
[System.Windows.Forms.Application]::EnableVisualStyles()

function Pad($l, $t, $r, $b) { New-Object System.Windows.Forms.Padding($l, $t, $r, $b) }

function New-Ctl([string]$type, $p) {
    $c = New-Object "System.Windows.Forms.$type"
    if ($p) { foreach ($k in $p.Keys) { $c.$k = $p[$k] } }
    return $c
}
function New-Label([string]$text) { New-Ctl Label ([ordered]@{ Text = $text; AutoSize = $true; Margin = (Pad 6 7 2 0) }) }
function New-Text([int]$w, [string]$text = '') { New-Ctl TextBox ([ordered]@{ Width = $w; Text = $text; Margin = (Pad 3 3 3 3) }) }
function New-Memo([int]$w, [int]$h, [bool]$ro = $false) {
    New-Ctl TextBox ([ordered]@{ Multiline = $true; ScrollBars = 'Vertical'; AcceptsReturn = $true; WordWrap = $true; MaxLength = 0
            Width = $w; Height = $h; ReadOnly = $ro; Font = (New-Object System.Drawing.Font('Consolas', 9)); Margin = (Pad 3 3 3 3) })
}
function New-Button([string]$text, [scriptblock]$onClick) {
    $b = New-Ctl Button ([ordered]@{ Text = $text; AutoSize = $true; AutoSizeMode = 'GrowAndShrink'; Padding = (Pad 6 2 6 2); Margin = (Pad 3 2 3 2) })
    $b.Add_Click($onClick)
    return $b
}
function New-Check([string]$text, [bool]$checked = $false) { New-Ctl CheckBox ([ordered]@{ Text = $text; AutoSize = $true; Checked = $checked; Margin = (Pad 6 6 3 0) }) }
function New-Num([int]$v, [int]$min, [int]$max) {
    $n = New-Object System.Windows.Forms.NumericUpDown
    $n.Minimum = $min; $n.Maximum = $max; $n.Value = $v; $n.Width = 70; $n.Margin = (Pad 3 3 3 3)
    return $n
}
function New-Dtp([datetime]$v) {
    $d = New-Ctl DateTimePicker ([ordered]@{ Format = 'Custom'; CustomFormat = 'dd.MM.yyyy HH:mm'; Width = 135; Margin = (Pad 3 3 3 3) })
    $d.Value = $v
    return $d
}
function New-Flow([object[]]$items) {
    $f = New-Ctl FlowLayoutPanel ([ordered]@{ AutoSize = $true; AutoSizeMode = 'GrowAndShrink'; WrapContents = $true; Margin = (Pad 0 0 0 0) })
    foreach ($i in $items) { $f.Controls.Add($i) }
    return $f
}
# Вертикальный стек: элементы по высоте содержимого, последний занимает остаток. @{C=ctl;H=высота} — фиксированная высота
function New-Stack([object[]]$items) {
    $t = New-Ctl TableLayoutPanel ([ordered]@{ Dock = 'Fill'; ColumnCount = 1; RowCount = $items.Count; Margin = (Pad 0 0 0 0) })
    [void]$t.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    for ($i = 0; $i -lt $items.Count; $i++) {
        $it = $items[$i]; $h = 0
        if ($it -is [hashtable]) { $h = $it.H; $it = $it.C }
        if ($i -eq $items.Count - 1) { $rs = New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Percent, 100) }
        elseif ($h) { $rs = New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::Absolute, $h) }
        else { $rs = New-Object System.Windows.Forms.RowStyle([System.Windows.Forms.SizeType]::AutoSize) }
        [void]$t.RowStyles.Add($rs)
        $it.Dock = 'Fill'
        $t.Controls.Add($it, 0, $i)
    }
    return $t
}

function Show-Msg([string]$text, [string]$icon = 'Information') {
    [void][System.Windows.Forms.MessageBox]::Show($text, 'PostmasterLens', [System.Windows.Forms.MessageBoxButtons]::OK, [System.Windows.Forms.MessageBoxIcon]$icon)
}
function Confirm-Ui([string]$text) {
    return ([System.Windows.Forms.MessageBox]::Show($text, 'Подтверждение', [System.Windows.Forms.MessageBoxButtons]::YesNo, [System.Windows.Forms.MessageBoxIcon]::Question) -eq [System.Windows.Forms.DialogResult]::Yes)
}

# Выполнение действия: курсор, статус, протокол, перехват ошибок, защита от повторного запуска
function Invoke-Ui([string]$what, [scriptblock]$sb, [switch]$NeedConn) {
    if ($script:Busy) { Set-Status "Подождите: выполняется «$($script:Busy)»"; return }
    if ($NeedConn -and -not $script:St.Session) { Show-Msg 'Сначала подключитесь к Exchange (строка вверху окна).' 'Warning'; return }
    $script:Busy = $what
    $script:UI.Form.Cursor = [System.Windows.Forms.Cursors]::WaitCursor
    Set-Status "$what ..."
    Write-AppLog ">> $what"
    try { & $sb; Set-Status "$what — готово" }
    catch {
        $m = $_.Exception.Message
        Write-AppLog "ОШИБКА [$what]: $m"
        Set-Status "Ошибка: $m"
        Show-Msg "$what`n`n$m" 'Error'
    }
    finally { $script:Busy = $null; $script:UI.Form.Cursor = [System.Windows.Forms.Cursors]::Default }
}

# ---------- таблицы с фильтром ----------
$script:FilterTimer = New-Object System.Windows.Forms.Timer
$script:FilterTimer.Interval = 400
$script:FilterTimer.Add_Tick({
        $script:FilterTimer.Stop()
        if ($script:FilterTarget) { try { Set-GridFilter $script:FilterTarget } catch { Set-Status "Фильтр: $($_.Exception.Message)" } }
    })

function Update-GridCount($grid) {
    $info = $grid.Tag
    $shown = if ($grid.DataSource -is [System.Data.DataView]) { $grid.DataSource.Count } else { 0 }
    $info.Count.Text = "строк: $shown из $(@($info.Rows).Count)"
}

function Set-GridFilter($grid) {
    $view = $grid.DataSource
    if (-not ($view -is [System.Data.DataView])) { return }
    $t = $grid.Tag.Filter.Text.Trim()
    if (-not $t) { $view.RowFilter = '' }
    else {
        $e = [regex]::Replace($t.Replace("'", "''"), '[\[\]\*%]', '[$0]')
        $parts = foreach ($c in $view.Table.Columns) { "CONVERT([{0}], 'System.String') LIKE '%{1}%'" -f $c.ColumnName, $e }
        $view.RowFilter = ($parts -join ' OR ')
    }
    Update-GridCount $grid
}

function Export-Grid($grid, [switch]$All) {
    $info = $grid.Tag
    if (-not @($info.Rows).Count) { return $null }
    $file = Join-Path $script:OutDir ('{0}_{1}.csv' -f $info.Name, (Stamp))
    $view = $grid.DataSource
    if (-not $All -and $info.Filter.Text.Trim() -and $view -is [System.Data.DataView]) {
        $cols = @($view.Table.Columns | ForEach-Object { $_.ColumnName })
        $objs = foreach ($rv in $view) { $o = [ordered]@{}; foreach ($c in $cols) { $o[$c] = $rv.Row[$c] }; [pscustomobject]$o }
        @($objs) | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    } else {
        $info.Rows | Export-Csv -Path $file -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    }
    return $file
}

function Set-Grid($grid, $rows, [string]$name, [switch]$NoSave) {
    $rows = @($rows)
    $info = $grid.Tag
    if ($name) { $info.Name = $name }
    $info.Rows = $rows
    $max = 50000
    $show = if ($rows.Count -gt $max) { $rows[0..($max - 1)] } else { $rows }
    $dt = ConvertTo-DataTable $show
    $grid.DataSource = $null
    $info.Filter.Text = ''
    $grid.DataSource = $dt.DefaultView
    foreach ($c in $grid.Columns) { if ($c.ValueType -eq [datetime]) { $c.DefaultCellStyle.Format = 'dd.MM.yyyy HH:mm:ss' } }
    try { $grid.AutoResizeColumns([System.Windows.Forms.DataGridViewAutoSizeColumnsMode]::DisplayedCells) } catch { }
    foreach ($c in $grid.Columns) { if ($c.Width -gt 420) { $c.Width = 420 } elseif ($c.Width -lt 50) { $c.Width = 50 } }
    $grid.ClearSelection()
    Update-GridCount $grid
    if ($rows.Count -gt $max) { Write-AppLog "Показаны первые $max из $($rows.Count) строк; полностью — в CSV." }
    if (-not $NoSave -and $rows.Count) { $csv = Export-Grid $grid -All; Write-AppLog "Сохранено ($($rows.Count) строк): $csv" }
}

function New-GridBox([string]$name) {
    $grid = New-Ctl DataGridView ([ordered]@{
            ReadOnly = $true; AllowUserToAddRows = $false; AllowUserToDeleteRows = $false; SelectionMode = 'FullRowSelect'; MultiSelect = $true
            RowHeadersVisible = $false; AutoSizeColumnsMode = 'None'; BackgroundColor = [System.Drawing.Color]::White; ContextMenuStrip = $script:GridMenu
        })
    $grid.AlternatingRowsDefaultCellStyle.BackColor = [System.Drawing.Color]::FromArgb(246, 248, 252)
    $filter = New-Text 240
    $count = New-Label ''
    $csv = New-Button 'Сохранить CSV (по фильтру)' {
        $g = $this.Tag
        $f = Export-Grid $g
        if ($f) { Write-AppLog "CSV: $f"; Set-Status "Сохранено: $f" }
    }
    $info = @{ Name = $name; Rows = @(); Filter = $filter; Count = $count; Grid = $grid }
    $grid.Tag = $info; $filter.Tag = $grid; $csv.Tag = $grid
    $filter.Add_TextChanged({ $script:FilterTarget = $this.Tag; $script:FilterTimer.Stop(); $script:FilterTimer.Start() })
    $grid.Add_CellMouseDown({
            param($s, $e)
            if ($e.Button -eq [System.Windows.Forms.MouseButtons]::Right -and $e.RowIndex -ge 0) {
                if (-not $s.Rows[$e.RowIndex].Selected) { $s.ClearSelection(); $s.Rows[$e.RowIndex].Selected = $true }
                $s.CurrentCell = $s.Rows[$e.RowIndex].Cells[[Math]::Max(0, $e.ColumnIndex)]
            }
        })
    $grid.Add_CellFormatting({
            param($s, $e)
            if ($e.RowIndex -lt 0 -or $e.ColumnIndex -lt 0) { return }
            $n = $s.Columns[$e.ColumnIndex].Name
            if ($n -ne 'Оценка' -and $n -ne 'Доступ') { return }
            $v = [string]$e.Value
            if ($v -match 'РИСК|^нет$') { $e.CellStyle.BackColor = [System.Drawing.Color]::MistyRose; $e.CellStyle.ForeColor = [System.Drawing.Color]::DarkRed }
            elseif ($v -match 'ВНИМАНИЕ|нет доступа') { $e.CellStyle.BackColor = [System.Drawing.Color]::LemonChiffon }
            elseif ($v -match '^(OK|ДА|назначена)$') { $e.CellStyle.ForeColor = [System.Drawing.Color]::DarkGreen }
        })
    $bar = New-Flow @((New-Label 'Фильтр по таблице:'), $filter, $csv, $count)
    return @{ Panel = (New-Stack @($bar, $grid)); Grid = $grid }
}

# ---------- контекстное меню таблиц ----------
function Get-MenuGrid { $script:GridMenu.SourceControl }
function Get-CellValue($row, [string[]]$names) {
    if (-not $row) { return '' }
    foreach ($n in $names) {
        if ($row.DataGridView.Columns.Contains($n)) {
            $v = $row.Cells[$n].Value
            if ($null -ne $v -and -not ($v -is [DBNull]) -and [string]$v) { return [string]$v }
        }
    }
    return ''
}
function Get-RowVal([string[]]$names) { $g = Get-MenuGrid; if (-not $g) { return '' }; Get-CellValue $g.CurrentRow $names }
function Get-SelectedValues($grid, [string[]]$names) {
    $vals = foreach ($r in $grid.SelectedRows) { foreach ($x in ((Get-CellValue $r $names) -split '; ')) { if ($x) { $x } } }
    @(Get-UniqueOrdered $vals)
}
function Add-ToBox($box, $values) {
    $cur = @($box.Lines | Where-Object { $_.Trim() })
    $new = @(Get-UniqueOrdered (@($cur) + @($values)))
    $box.Lines = [string[]]$new
}

$script:GridMenu = New-Object System.Windows.Forms.ContextMenuStrip
function Add-MenuItem([string]$text, [scriptblock]$sb) { $i = $script:GridMenu.Items.Add($text); $i.Add_Click($sb) | Out-Null }

Add-MenuItem 'Копировать значение ячейки' {
    $g = Get-MenuGrid
    if ($g -and $g.CurrentCell -and $null -ne $g.CurrentCell.Value -and [string]$g.CurrentCell.Value) { [System.Windows.Forms.Clipboard]::SetText([string]$g.CurrentCell.Value) }
}
Add-MenuItem 'Копировать выделенные строки' {
    $g = Get-MenuGrid
    if ($g) { $d = $g.GetClipboardContent(); if ($d) { [System.Windows.Forms.Clipboard]::SetDataObject($d) } }
}
[void]$script:GridMenu.Items.Add('-')
Add-MenuItem 'Маршрут письма (по MessageId)' {
    $id = Get-RowVal @('MessageId')
    if (-not $id) { Show-Msg 'В строке нет MessageId.'; return }
    $script:UI.RouteId.Text = $id
    $script:UI.Tabs.SelectedTab = $script:UI.TabRoute
    Invoke-Ui 'Маршрут письма' { Do-Route } -NeedConn
}
Add-MenuItem 'Охват: кому доставлено (по MessageId или отправителю + теме)' {
    $id = Get-RowVal @('MessageId')
    $snd = Get-RowVal @('Sender', 'Отправитель')
    $sub = Get-RowVal @('Subject', 'Пример темы', 'Тема')
    Invoke-Ui 'Охват рассылки' { Do-Blast $id $snd $sub } -NeedConn
}
Add-MenuItem 'Все письма этого отправителя (журнал доставки)' {
    $snd = Get-RowVal @('Sender', 'Отправитель')
    if (-not $snd) { Show-Msg 'В строке нет отправителя.'; return }
    $script:UI.Sender.Text = $snd; $script:UI.Recipient.Text = ''; $script:UI.Subject.Text = ''; $script:UI.TrackMsgId.Text = ''
    $script:UI.Tabs.SelectedTab = $script:UI.TabTrack
    Invoke-Ui 'Журнал доставки' { Do-Track } -NeedConn
}
Add-MenuItem 'Добавить значение ячейки в IOC' {
    $g = Get-MenuGrid
    if ($g -and $g.CurrentCell -and $null -ne $g.CurrentCell.Value) { Add-ToBox $script:UI.Ioc @(([string]$g.CurrentCell.Value) -split '; ') ; Set-Status 'Добавлено в IOC (вкладка «Охота»).' }
}
Add-MenuItem 'Добавить значение ячейки в постоянный список IOC' {
    $g = Get-MenuGrid
    if (-not ($g -and $g.CurrentCell -and $null -ne $g.CurrentCell.Value)) { return }
    Invoke-Ui 'Список IOC' {
        $n = Add-ToWatchlist (ConvertFrom-IocText ((([string]$g.CurrentCell.Value) -split '; ') -join "`n")) 'из таблицы' ''
        Update-WatchInfo; Set-Status "В постоянный список IOC добавлено: $n"
    }
}
[void]$script:GridMenu.Items.Add('-')
Add-MenuItem 'Получатели / ящики строк -> список ящиков для поиска' {
    $g = Get-MenuGrid
    $v = Get-SelectedValues $g @('Получатель', 'Адрес', 'Ящик', 'Recipients')
    Add-ToBox $script:UI.MbxList $v
    $script:UI.Tabs.SelectedTab = $script:UI.TabMbx
    Set-Status "В список ящиков добавлено: $($v.Count)"
}
Add-MenuItem 'Ящик: проверить на компрометацию' {
    $g = Get-MenuGrid
    $v = Get-SelectedValues $g @('Адрес', 'Получатель', 'Ящик', 'Отправитель', 'Sender')
    Invoke-Ui 'Проверка ящиков на компрометацию' { Do-Compromise $v } -NeedConn
}
Add-MenuItem 'Ящик: выбрать для выгрузки PST и аудита' {
    $a = Get-RowVal @('Адрес', 'Получатель', 'Ящик')
    if ($a) { $script:St.Mailbox = $a; $script:St.MailboxName = (Get-RowVal @('Имя')); Update-MbxLabel }
}

# ---------- действия ----------
function Get-Ctx {
    $c = @{
        Start = $script:UI.Start.Value; End = $script:UI.End.Value
        Sender = $script:UI.Sender.Text.Trim(); Recipient = $script:UI.Recipient.Text.Trim()
        Subject = $script:UI.Subject.Text.Trim(); Keywords = $script:UI.Keywords.Text.Trim()
    }
    if ($c.End -le $c.Start) { throw 'Конец периода должен быть позже начала.' }
    return $c
}
function Get-InternalList { @(@(Split-List $script:UI.Internal.Text) + @($script:St.Accepted) | Where-Object { $_ } | Sort-Object -Unique) }
function Get-PartnerList { @(Split-List $script:UI.Partners.Text) }
function Sync-FromUi {
    $script:St.Server = $script:UI.Server.Text.Trim(); $script:St.Domain = $script:UI.Domain.Text.Trim(); $script:St.Login = $script:UI.Login.Text.Trim()
    $script:St.Https = $script:UI.Https.Checked; $script:St.Share = $script:UI.Share.Text.Trim()
    $script:St.Internal = $script:UI.Internal.Text.Trim(); $script:St.Partners = $script:UI.Partners.Text.Trim(); $script:St.Evidence = $script:UI.Evidence.Text.Trim()
    $script:St.Trusted = $script:UI.Trusted.Text.Trim(); $script:St.YaraExe = $script:UI.YaraExe.Text.Trim(); $script:St.YaraRules = $script:UI.YaraRules.Text.Trim()
    $script:St.RulesLimit = [int]$script:UI.RulesLimit.Value
}
# доверенные учётки: из поля «Доверенные» + текущая учётка (ОИБ)
function Get-TrustedList { @(@(Split-Items $script:UI.Trusted.Text) + @(([string]$script:St.User -split '\\')[-1]) | Where-Object { $_ } | Sort-Object -Unique) }
function Read-UiText([string]$prompt, [string]$def = '') {
    Add-Type -AssemblyName Microsoft.VisualBasic
    [Microsoft.VisualBasic.Interaction]::InputBox($prompt, 'PostmasterLens', $def)
}
function Update-MbxLabel {
    $script:UI.MbxLabel.Text = if ($script:St.Mailbox) { "Выбранный ящик: $($script:St.MailboxName) <$($script:St.Mailbox)>" } else { 'Выбранный ящик: — (вкладка «Ящики»)' }
    $script:UI.PstMbx.Text = $script:UI.MbxLabel.Text
    if ($script:St.Mailbox) { $script:UI.AuditMbx.Text = $script:St.Mailbox }
}
function Set-Period([int]$days) {
    $script:UI.Start.Value = (Get-Date).Date.AddDays(-$days)
    $script:UI.End.Value = (Get-Date).Date.AddDays(1)
}

function Do-Connect {
    $sec = New-Object System.Security.SecureString
    foreach ($ch in $script:UI.Pass.Text.ToCharArray()) { $sec.AppendChar($ch) }
    $script:UI.Pass.Text = ''
    if ($sec.Length -eq 0 -and -not (Confirm-Ui "Пароль пуст. Подключиться под текущей учётной записью Windows ($([Environment]::UserDomainName)\$([Environment]::UserName))?")) { return }
    Connect-Exchange $script:UI.Server.Text.Trim() $script:UI.Domain.Text.Trim() $script:UI.Login.Text.Trim() $sec $script:UI.Https.Checked
    $script:UI.ConnState.Text = "подключено: $($script:St.User) @ $($script:St.Server)"
    $script:UI.ConnState.ForeColor = [System.Drawing.Color]::DarkGreen
    if (-not $script:UI.Internal.Text.Trim() -and $script:St.Accepted.Count) { $script:UI.Internal.Text = ($script:St.Accepted -join ', ') }
    Sync-FromUi; Save-Settings
    $script:UI.Tabs.SelectedTab = $script:UI.TabCheck
    Do-Check
}

function Do-Check {
    $rows = Get-RbacCheck
    Set-Grid $script:UI.CheckGrid $rows 'check'
    $no = @($rows | Where-Object { $_.Доступ -eq 'нет' } | ForEach-Object { $_.Командлет })
    Write-AppLog ('Проверка прав: нет доступа к ' + $(if ($no.Count) { $no -join ', ' } else { '— (всё есть)' }))
}

function Do-Track {
    $c = Get-Ctx
    $p = @{ Start = $c.Start; End = $c.End }
    if ($c.Sender) { $p.Sender = $c.Sender }
    if ($c.Recipient) { $p.Recipients = $c.Recipient }
    if ($c.Subject) { $p.MessageSubject = $c.Subject }
    $mid = $script:UI.TrackMsgId.Text.Trim()
    if ($mid) { $p.MessageId = $mid; $p.Remove('Start'); $p.Remove('End') }
    $ev = [string]$script:UI.TrackEvent.SelectedItem
    $evs = if ($ev -and $ev -ne '(все)') { @($ev) } else { @('') }
    if (-not ($c.Sender -or $c.Recipient -or $c.Subject -or $mid)) {
        if (-not (Confirm-Ui 'Фильтры не заданы — будет весь журнал за период (может быть очень много). Для охоты удобнее вкладка «Охота». Продолжить?')) { return }
    }
    Write-AppLog ('Журнал доставки: ' + (Format-Params $p) + "; EventId=$ev")
    $rows = @(Get-Track $p $evs | Sort-Object Timestamp)
    Set-Grid $script:UI.TrackGrid $rows 'track'
    $byEv = (@($rows | Group-Object EventId | Sort-Object Count -Descending | ForEach-Object { "$($_.Name): $($_.Count)" }) -join ', ')
    $uniq = @($rows | ForEach-Object { $_.MessageId } | Sort-Object -Unique).Count
    $script:UI.TrackInfo.Text = "Записей: $($rows.Count)   уникальных писем: $uniq   $byEv   (журнал хранится ~30 дней)"
}

function Do-Route {
    $rows = Get-Route $script:UI.RouteId.Text
    $script:UI.RouteSummary.Text = Get-RouteSummary $rows
    Set-Grid $script:UI.RouteGrid $rows 'route'
}

function Do-Blast([string]$id, [string]$snd, [string]$sub) {
    if (-not $id -and -not $snd) { throw 'Нужен MessageId или отправитель (выберите строку журнала/охоты).' }
    $c = Get-Ctx
    $rows = Get-BlastRadius $id $snd $sub $c.Start $c.End
    Set-Grid $script:UI.HuntGrid $rows 'blast'
    $script:UI.Tabs.SelectedTab = $script:UI.TabHunt
    $by = if ($id) { "MessageId $id" } else { "отправитель $snd, тема «$sub»" }
    $script:UI.HuntInfo.Text = "Охват ($by): доставлено $(@($rows).Count) получателям. ПКМ -> «Получатели -> список ящиков для поиска», чтобы найти/удалить письмо."
    Write-AppLog $script:UI.HuntInfo.Text
}

function Do-LoadCache {
    $c = Get-Ctx
    $evs = @()
    foreach ($cb in $script:UI.CacheEvents) { if ($cb.Checked) { $evs += $cb.Text } }
    if (-not $evs.Count) { throw 'Отметьте хотя бы один тип событий.' }
    $p = @{ Start = $c.Start; End = $c.End }
    Write-AppLog ('Загрузка кэша охоты: ' + (Format-Params $p) + '; события: ' + ($evs -join ','))
    $rows = @(Get-Track $p $evs)
    $script:St.Cache = $rows; $script:St.CacheStart = $c.Start; $script:St.CacheEnd = $c.End
    $script:UI.CacheInfo.Text = ('Кэш: {0} записей за {1:dd.MM.yyyy HH:mm} – {2:dd.MM.yyyy HH:mm} ({3})' -f $rows.Count, $c.Start, $c.End, ($evs -join ', '))
    Write-AppLog $script:UI.CacheInfo.Text
    $script:UI.HuntInfo.Text = 'Кэш загружен. Запустите анализ кнопками ниже. Результаты сохраняются в CSV автоматически.'
    $w = @(Get-WatchIocs -NoHash)
    if ($w.Count -and $rows.Count) {
        $hits = @(Find-Ioc $rows $w)
        Write-AppLog ("Проверка кэша по списку IOC ({0} шт.): совпадений {1}" -f $w.Count, $hits.Count)
        if ($hits.Count) {
            Set-Grid $script:UI.HuntGrid $hits 'hunt_watchlist'
            $script:UI.HuntInfo.Text = "ВНИМАНИЕ: в загруженном журнале есть совпадения с постоянным списком IOC: $($hits.Count). Они показаны в таблице."
        }
    }
}

function Do-Hunt([string]$kind) {
    $rows = $script:St.Cache
    if (-not @($rows).Count) { throw 'Сначала загрузите журнал за период (кнопка «1. Загрузить журнал»).' }
    $int = Get-InternalList
    if (-not $int.Count) { throw 'Укажите свои домены (поле «Свои домены»): без них не отличить внешних отправителей.' }
    $prot = @(@($int) + @(Get-PartnerList) | Sort-Object -Unique)
    Sync-FromUi; Save-Settings
    switch ($kind) {
        'top' { $r = Find-TopSenders $rows $int; $t = 'Топ внешних доменов по доставленным письмам' }
        'camp' { $r = Find-Campaigns $rows $int ([int]$script:UI.MinRcpt.Value); $t = "Кампании: одна тема (цифры обобщены) у ≥ $($script:UI.MinRcpt.Value) получателей" }
        'look' { $r = Find-Lookalikes $rows $int $prot; $t = 'Похожие на свои/партнёрские домены' }
        'new' { $r = Find-NewDomains $rows $int $prot ([int]$script:UI.NewHours.Value) $script:St.CacheStart $script:St.CacheEnd; $t = "Домены, впервые появившиеся за последние $($script:UI.NewHours.Value) ч загруженного периода" }
        'out' { $r = Find-Outbound $rows $int ([int]$script:UI.OutThr.Value); $t = "Исходящие наружу по отправителям (порог $($script:UI.OutThr.Value) внешних получателей)" }
        'ip' { $r = Find-ExternalIp $rows $int; $t = 'Письма от своих доменов, принятые с внешних IP' }
        'fail' { $r = Find-Failures $rows $int; $t = 'Ошибки доставки (FAIL/DSN) по отправителям' }
        'ioc' {
            $iocs = ConvertFrom-IocText $script:UI.Ioc.Text
            if (-not $iocs.Count) { throw 'Список IOC пуст.' }
            $r = Find-Ioc $rows $iocs
            $t = "Совпадения IOC ($($iocs.Count) шт.: " + ((@($iocs | Group-Object Type | ForEach-Object { "$($_.Name) $($_.Count)" })) -join ', ') + ')'
            Write-AppLog ('IOC: ' + (@($iocs | ForEach-Object { $_.Value }) -join ', '))
        }
        'watch' {
            $w = @(Get-WatchIocs -NoHash)
            if (-not $w.Count) { throw 'Постоянный список IOC пуст (SHA256 в журнале доставки не ищутся).' }
            $r = Find-Ioc $rows $w
            $t = "Совпадения с постоянным списком IOC ($($w.Count) шт.)"
        }
    }
    $r = @($r)
    Set-Grid $script:UI.HuntGrid $r "hunt_$kind"
    $nr = @($r | Where-Object { ([string]$_.Оценка) -like 'РИСК*' }).Count
    $script:UI.HuntInfo.Text = "$t — строк: $($r.Count)" + $(if ($nr) { ", с пометкой РИСК: $nr" } else { '' }) + '.  ПКМ по строке: маршрут, охват, проверка ящика.'
    Write-AppLog ("Охота [{0}]: {1}" -f $kind, $script:UI.HuntInfo.Text)
}

function Do-Analyze {
    $raw = if ($script:St.MailFromFile) { $script:St.MailRaw } else { $script:UI.MailText.Text }
    Sync-FromUi
    $res = Get-MailAnalysis $raw (Get-InternalList) (Get-PartnerList) (Get-WatchIocs)
    $script:St.MailIocs = $res.Iocs
    Set-Grid $script:UI.MailGrid $res.Rows 'mail_analysis'
    Write-AppLog ("Анализ письма: {0}" -f $res.Rows[0].Значение)
}

function Do-OpenEml {
    $d = New-Object System.Windows.Forms.OpenFileDialog
    $d.Filter = 'Письма (*.eml;*.txt;*.msg-headers)|*.eml;*.txt;*.msg-headers|Все файлы|*.*'
    if ($d.ShowDialog() -ne 'OK') { return }
    $raw = [IO.File]::ReadAllText($d.FileName, [System.Text.Encoding]::UTF8)
    $script:UI.MailText.Text = if ($raw.Length -gt 60000) { $raw.Substring(0, 60000) + "`r`n`r`n... (показано начало; анализируется весь файл: $($raw.Length) символов)" } else { $raw }
    $script:St.MailRaw = $raw; $script:St.MailFromFile = $true
    Write-AppLog "Открыт файл письма: $($d.FileName) (SHA256 $((Get-FileHash -Path $d.FileName -Algorithm SHA256).Hash))"
    Do-Analyze
}

function Get-MbxListValues { @($script:UI.MbxList.Lines | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique) }

function Get-KqlText {
    $k = $script:UI.Kql.Text.Trim()
    if (-not $k) { $k = Build-Kql (Get-Ctx) $script:UI.HasAtt.Checked $script:UI.DangerAtt.Checked $script:UI.AttName.Text.Trim(); $script:UI.Kql.Text = $k }
    return $k
}

function Do-MbxSearch([string]$mode) {
    $mbx = Get-MbxListValues
    if (-not $mbx.Count) { throw 'Список «Ящики для поиска» пуст. Добавьте адреса (по одному в строке) или через ПКМ в таблицах.' }
    $kql = Get-KqlText
    $target = $script:UI.Evidence.Text.Trim(); $folder = $script:UI.EvFolder.Text.Trim()
    if ($mode -ne 'estimate') {
        if (-not $target -or -not $folder) { throw 'Укажите ящик-доказательство и папку: найденное копируется туда (для удаления — обязательно).' }
        Sync-FromUi; Save-Settings
    }
    Write-AppLog ("Поиск в ящиках [{0}] ({1} шт.) KQL: {2}" -f $mode, $mbx.Count, $kql)
    if ($mode -eq 'delete') {
        $est = @(Invoke-MailboxSearch $mbx $kql 'estimate' '' '')
        Set-Grid $script:UI.MbxGrid $est 'search_estimate_before_delete'
        $total = ($est | Measure-Object -Property 'Найдено' -Sum).Sum
        if (-not $total) { Show-Msg 'По запросу ничего не найдено — удалять нечего.'; return }
        $msg = "Будет удалено писем: $total в $(@($est | Where-Object { $_.Найдено -gt 0 }).Count) ящиках.`nКопия попадёт в $target \ $folder.`n`nKQL: $kql`n`nДля подтверждения введите слово УДАЛИТЬ"
        $ans = [Microsoft.VisualBasic.Interaction]::InputBox($msg, 'Удаление писем из ящиков', '')
        if ($ans -cne 'УДАЛИТЬ') { Write-AppLog 'Удаление отменено пользователем.'; Set-Status 'Удаление отменено.'; return }
        Write-AppLog "Подтверждено удаление $total писем, копия в $target\$folder"
    } elseif ($mode -eq 'copy') {
        if (-not (Confirm-Ui "Скопировать найденное из $($mbx.Count) ящиков в $target \ $($folder)?`n`nKQL: $kql")) { return }
    }
    $rows = Invoke-MailboxSearch $mbx $kql $mode $target $folder
    Set-Grid $script:UI.MbxGrid $rows "search_$mode"
    $total = (@($rows) | Measure-Object -Property 'Найдено' -Sum).Sum
    Set-Status "Search-Mailbox [$mode]: всего $total"
}

function Do-FindMbx {
    $q = $script:UI.MbxQuery.Text.Trim()
    if (-not $q) { throw 'Введите часть ФИО, логина или адреса.' }
    $rows = Find-Mailboxes $q
    Set-Grid $script:UI.MbxGrid $rows 'mailboxes' -NoSave
    if (-not @($rows).Count) { Set-Status 'Ничего не найдено.' }
}

function Do-PickMbx {
    $g = $script:UI.MbxGrid
    $a = Get-CellValue $g.CurrentRow @('Адрес')
    if (-not $a) { throw 'Выберите строку с ящиком (после «Найти»).' }
    $script:St.Mailbox = $a; $script:St.MailboxName = Get-CellValue $g.CurrentRow @('Имя')
    Update-MbxLabel
    Write-AppLog "Выбран ящик: $($script:St.MailboxName) <$a>"
}

function Do-Compromise($list) {
    $list = @($list | Where-Object { $_ })
    if (-not $list.Count) { $list = @(Get-SelectedValues $script:UI.MbxGrid @('Адрес', 'Ящик')) }
    if (-not $list.Count -and $script:St.Mailbox) { $list = @($script:St.Mailbox) }
    if (-not $list.Count) { throw 'Выберите ящики в таблице или выберите ящик кнопкой «Выбрать».' }
    $int = Get-InternalList
    $rows = foreach ($m in $list) { Set-Status "Проверка $m ..."; Test-MailboxCompromise $m $int }
    Set-Grid $script:UI.MbxGrid @($rows) 'mailbox_compromise'
    $script:UI.Tabs.SelectedTab = $script:UI.TabMbx
}

function Do-PstFilter { $script:UI.PstFilter.Text = Build-ContentFilter (Get-Ctx) }

function Do-ExportStart {
    if (-not (Has-Cmd 'New-MailboxExportRequest')) { throw 'Нет роли Mailbox Import Export.' }
    if (-not $script:St.Mailbox) { throw 'Сначала выберите ящик (вкладка «Ящики» -> «Выбрать для выгрузки»).' }
    $share = $script:UI.Share.Text.Trim()
    if ($share -notmatch '^\\\\[^\\]+\\') { throw 'Укажите UNC-папку вида \\сервер\папка.' }
    if ($script:St.ExportName -and $script:UI.ExportTimer.Enabled) { throw "Уже отслеживается выгрузка $($script:St.ExportName)." }
    Sync-FromUi; Save-Settings
    $c = Get-Ctx
    $filter = $script:UI.PstFilter.Text.Trim()
    if (-not $filter) { $filter = Build-ContentFilter $c; $script:UI.PstFilter.Text = $filter }
    $name = 'OIB_{0}' -f (Stamp)
    $safe = $script:St.Mailbox -replace '[^\w\.\-]', '_'
    $file = $share.TrimEnd('\') + '\' + ('{0}_{1:yyyyMMdd}-{2:yyyyMMdd}_{3}.pst' -f $safe, $c.Start, $c.End.AddSeconds(-1), (Stamp))
    $msg = "Ящик:   $($script:St.MailboxName) <$($script:St.Mailbox)>`nПериод: " + $c.Start.ToString('dd.MM.yyyy HH:mm') + ' - ' + $c.End.ToString('dd.MM.yyyy HH:mm') + "`nФильтр: $filter`nФайл:   $file`n`nЗапустить выгрузку?"
    if (-not (Confirm-Ui $msg)) { return }
    New-MailboxExportRequest -Name $name -Mailbox $script:St.Mailbox -FilePath $file -ContentFilter $filter | Out-Null
    $script:St.ExportName = $name; $script:St.ExportFile = $file
    Write-AppLog "Выгрузка PST: запрос $name, ящик $($script:St.Mailbox), файл $file, фильтр: $filter"
    $script:UI.PstState.Text = "Запрос $name создан, ожидание..."
    $script:UI.Progress.Value = 0
    $script:UI.ExportTimer.Start()
}

function Invoke-ExportPoll {
    if (-not $script:St.ExportName -or $script:Busy) { return }
    $script:Busy = 'опрос выгрузки'
    try {
        $st = Get-MailboxExportRequest -Name $script:St.ExportName | Get-MailboxExportRequestStatistics
        $pct = [int]$st.PercentComplete
        $script:UI.Progress.Value = [Math]::Max(0, [Math]::Min(100, $pct))
        $script:UI.PstState.Text = ('{0}: {1}  {2}%  {3}  элементов: {4}' -f $script:St.ExportName, $st.Status, $pct, $st.BytesTransferred, $st.ItemsTransferred)
        if ([string]$st.Status -in 'Completed', 'CompletedWithWarning', 'Failed', 'Suspended') {
            $script:UI.ExportTimer.Stop()
            $script:Busy = $null
            Complete-Export $st
        }
    } catch { Write-AppLog "Опрос выгрузки: $($_.Exception.Message)" }
    finally { $script:Busy = $null }
}

function Add-HashLine([string]$file) {
    $h = Get-FileHash -Path $file -Algorithm SHA256
    $line = '{0}  {1}  {2} байт  {3:dd.MM.yyyy HH:mm:ss}  {4}' -f $h.Hash, $file, (Get-Item $file).Length, (Get-Date), $script:St.User
    Add-Content -Path (Join-Path $script:OutDir 'SHA256SUMS.txt') -Value $line -Encoding UTF8
    Write-AppLog "SHA256: $line"
    return $h.Hash
}

function Complete-Export($st) {
    $name = $script:St.ExportName; $file = $script:St.ExportFile
    if ([string]$st.Status -like 'Completed*') {
        Write-AppLog "Выгрузка $name завершена: $($st.ItemsTransferred) элементов, статус $($st.Status)"
        if (Test-Path $file) {
            $hash = Add-HashLine $file
            Show-Msg "Выгрузка завершена: $($st.ItemsTransferred) элементов.`n`n$file`nSHA256: $hash`n`nЗаписано в SHA256SUMS.txt"
        } else { Show-Msg "Выгрузка завершена, но файл не виден с этого ПК.`nХэш снимите вручную кнопкой «SHA256 файла...»:`n$file" 'Warning' }
    } else {
        $rep = ''
        try { $rep = (Get-MailboxExportRequest -Name $name | Get-MailboxExportRequestStatistics -IncludeReport | Select-Object -ExpandProperty Report | Out-String) } catch { }
        Write-AppLog "Выгрузка ${name}: статус $($st.Status). $rep"
        Show-Msg "Выгрузка завершилась со статусом $($st.Status). Подробности — в протоколе." 'Error'
    }
    $script:St.ExportName = ''
    Do-ExportStatus
}

function Do-ExportStatus {
    if (-not (Has-Cmd 'Get-MailboxExportRequest')) { throw 'Нет роли Mailbox Import Export.' }
    $rows = @(Get-MailboxExportRequest | Get-MailboxExportRequestStatistics | ForEach-Object {
            [pscustomobject]@{ Имя = [string]$_.Name; Ящик = [string]$_.SourceAlias; Статус = [string]$_.Status; Процент = [int]$_.PercentComplete; Элементов = [long]$_.ItemsTransferred; Файл = [string]$_.FilePath }
        })
    Set-Grid $script:UI.PstGrid $rows 'export_status' -NoSave
    if (-not $rows.Count) { Set-Status 'Запросов на выгрузку нет.' }
}

function Do-ExportCleanup {
    if (-not (Has-Cmd 'Remove-MailboxExportRequest')) { throw 'Нет роли Mailbox Import Export.' }
    $done = @(Get-MailboxExportRequest | Where-Object { $_.Name -like 'OIB_*' -and [string]$_.Status -like 'Completed*' })
    if (-not $done.Count) { Show-Msg 'Завершённых запросов OIB_* нет.'; return }
    if (-not (Confirm-Ui ("Удалить {0} завершённых запросов OIB_*? PST-файлы останутся.`n`n{1}" -f $done.Count, ((@($done | ForEach-Object { $_.Name })) -join "`n")))) { return }
    $done | Remove-MailboxExportRequest -Confirm:$false
    Write-AppLog ('Удалены запросы: ' + (@($done | ForEach-Object { $_.Name }) -join ', '))
    Do-ExportStatus
}

function Do-HashFile {
    $d = New-Object System.Windows.Forms.OpenFileDialog
    $d.Filter = 'PST (*.pst)|*.pst|Все файлы|*.*'
    if ($script:UI.Share.Text -and (Test-Path $script:UI.Share.Text)) { $d.InitialDirectory = $script:UI.Share.Text }
    if ($d.ShowDialog() -ne 'OK') { return }
    $hash = Add-HashLine $d.FileName
    Show-Msg "SHA256: $hash`n`nЗаписано в SHA256SUMS.txt"
}

# ---------- режим -Screenshots: демо-данные и снимки вкладок ----------
# ---------- v2.0: список IOC, закрепление, аудит, отчёт ----------
function Update-WatchInfo { if ($script:UI.WatchInfo) { $script:UI.WatchInfo.Text = "в списке: $(@(Get-Watchlist).Count)" } }

function Do-WatchAdd {
    $iocs = @(ConvertFrom-IocText $script:UI.Ioc.Text)
    if (-not $iocs.Count) { throw 'Поле IOC пусто.' }
    $cm = Read-UiText 'Комментарий к IOC (номер инцидента, источник). Можно оставить пустым.' ''
    $n = Add-ToWatchlist $iocs 'вручную' $cm
    Update-WatchInfo; Set-Status "В постоянный список IOC добавлено: $n (повторы пропущены)"
}

function Do-WatchImport {
    $d = New-Object System.Windows.Forms.OpenFileDialog
    $d.Filter = 'Списки IOC (*.txt;*.csv)|*.txt;*.csv|Все файлы|*.*'
    if ($d.ShowDialog() -ne 'OK') { return }
    $iocs = @(ConvertFrom-IocFile ([IO.File]::ReadAllText($d.FileName, [System.Text.Encoding]::UTF8)))
    if (-not $iocs.Count) { throw 'В файле не найдено IOC.' }
    $n = Add-ToWatchlist $iocs ('файл ' + [IO.Path]::GetFileName($d.FileName)) ''
    Update-WatchInfo; Show-Msg "Прочитано IOC: $($iocs.Count), добавлено новых: $n"
}

function Do-WatchShow {
    $w = @(Get-Watchlist)
    Set-Grid $script:UI.HuntGrid $w 'watchlist' -NoSave
    $script:UI.HuntInfo.Text = "Постоянный список IOC: $($w.Count) шт. Файл: $script:WatchFile (можно править в Excel/блокноте, разделитель «;»)"
}

function Do-WatchFromMail {
    if (-not @($script:St.MailIocs).Count) { throw 'Сначала разберите письмо.' }
    $cm = Read-UiText 'Комментарий к IOC письма (номер инцидента). Можно оставить пустым.' ''
    $n = Add-ToWatchlist (ConvertFrom-IocText (@($script:St.MailIocs) -join "`n")) 'письмо' $cm
    Update-WatchInfo; Show-Msg "В постоянный список IOC добавлено: $n (адреса, домены, IP, SHA256 вложений; повторы пропущены)."
}

function Do-ConfigCheck([bool]$withRules) {
    Sync-FromUi; Save-Settings
    $lim = [int]$script:St.RulesLimit
    if ($withRules -and -not (Confirm-Ui "Будут прочитаны правила входящих до $lim ящиков: это может занять много времени (порядка секунды на ящик). Продолжить?")) { return }
    $state = Get-ConfigState $withRules $lim
    $script:St.ConfigState = $state
    $rows = @(Get-ConfigFindings $state (Get-InternalList) (Get-TrustedList))
    Set-Grid $script:UI.CfgGrid $rows 'config_findings'
    $nr = @($rows | Where-Object { (Get-RiskRank $_.Оценка) -eq 2 }).Count
    $nw = @($rows | Where-Object { (Get-RiskRank $_.Оценка) -eq 1 }).Count
    $script:UI.CfgInfo.Text = "Проверено объектов: $(@($state.Items).Count); РИСК: $nr; ВНИМАНИЕ: $nw; недоступных разделов: $(@($state.Errors).Count). Сравните с прошлым снимком, затем сохраните новый."
    Write-AppLog ("Проверка конфигурации (правила входящих: {0}): {1}" -f $withRules, $script:UI.CfgInfo.Text)
}

function Do-Snapshot {
    if (-not $script:St.ConfigState) { throw 'Сначала нажмите «Проверить конфигурацию».' }
    $f = Save-ConfigSnapshot $script:St.ConfigState
    $script:St.SnapSaved = $f
    $script:UI.CfgInfo.Text = "Снимок сохранён: $f  (SHA256 — в файле .sha256 рядом; изменение снимка будет обнаружено)"
}

function Do-CompareSnapshot([string]$file) {
    if (-not $script:St.ConfigState) { throw 'Сначала нажмите «Проверить конфигурацию»: сравнивается текущее состояние со снимком.' }
    if (-not $file) {
        $f = @(Get-ChildItem -LiteralPath $script:SnapDir -Filter 'state_*.json' -File -ErrorAction SilentlyContinue | Sort-Object Name -Descending | Where-Object { $_.FullName -ne $script:St.SnapSaved } | Select-Object -First 1)
        if (-not $f.Count) { throw 'Прошлых снимков нет. Сохраните снимок сейчас — в следующий раз будет с чем сравнить.' }
        $file = $f[0].FullName
    }
    $old = Read-ConfigSnapshot $file
    $rows = @(Compare-ConfigState $old $script:St.ConfigState)
    if ($old.Integrity -ne 'OK') {
        $rows = @([pscustomobject]@{ Оценка = $(if ($old.Integrity -eq 'ИЗМЕНЁН') { 'РИСК' } else { 'ВНИМАНИЕ' }); Изменение = 'целостность снимка'; Категория = '-'; Объект = $file; Было = ''; Стало = $old.Integrity }) + $rows
    }
    Set-Grid $script:UI.CfgGrid $rows 'config_diff'
    $script:UI.CfgInfo.Text = "Сравнение со снимком $([IO.Path]::GetFileName($file)) от $($old.Created) ($($old.By)); целостность снимка: $($old.Integrity); различий: $($rows.Count)"
    Write-AppLog $script:UI.CfgInfo.Text
}

function Do-AuditRules {
    $c = Get-Ctx; Sync-FromUi; Save-Settings
    $e = @(Get-AdminAuditEntries $c.Start $c.End '' $script:UI.AuditUser.Text)
    $rows = @(Find-SuspiciousAdmin $e (Get-InternalList) (Get-TrustedList))
    Set-Grid $script:UI.AuditGrid $rows 'audit_suspicious'
    $nr = @($rows | Where-Object { $_.Оценка -eq 'РИСК' }).Count
    Set-Status "Аудит: событий $($e.Count), подозрительных $($rows.Count), РИСК: $nr"
    Write-AppLog ("Аудит администраторов, готовые правила: событий {0}, отобрано {1}, РИСК {2}" -f $e.Count, $rows.Count, $nr)
}

function New-ReportFile([string]$case, [bool]$mask) {
    $U = $script:UI
    $src = @(
        @('Охота', $U.HuntGrid, $U.HuntInfo.Text), @('Журнал доставки', $U.TrackGrid, $U.TrackInfo.Text), @('Маршрут письма', $U.RouteGrid, $U.RouteSummary.Text),
        @('Анализ письма', $U.MailGrid, ''), @('Ящики', $U.MbxGrid, ''), @('Закрепление и конфигурация', $U.CfgGrid, $U.CfgInfo.Text),
        @('Аудит', $U.AuditGrid, ''), @('Выгрузки PST', $U.PstGrid, $U.PstState.Text))
    $secs = New-Object System.Collections.Generic.List[object]
    foreach ($p in $src) {
        $rows = @($p[1].Tag.Rows | Where-Object { $null -ne $_ })
        if (-not $rows.Count) { continue }
        $secs.Add(@{ Title = ('{0} ({1})' -f $p[0], $p[1].Tag.Name); Text = [string]$p[2]; Rows = $rows })
    }
    $who = if ($script:St.User) { $script:St.User } else { "$([Environment]::UserDomainName)\$([Environment]::UserName)" }
    $html = New-IncidentReport @{
        Case = $case; Author = $who; Computer = $env:COMPUTERNAME; Program = "PostmasterLens $script:Version"; ScriptHash = (Get-ProgramHash)
        Server = $script:St.Server; Mask = $mask; Sections = $secs.ToArray(); Iocs = @(ConvertFrom-IocText $U.Ioc.Text | ForEach-Object { $_.Value })
        Evidence = @(Get-EvidenceRows $script:OutDir (Get-Date).Date); LogCheck = (Test-LogChain $script:LogFile)
    }
    $safe = ($case -replace '[\\/:*?"<>|\s]+', '_').Trim('_')
    if ($safe.Length -gt 60) { $safe = $safe.Substring(0, 60) }
    if (-not $safe) { $safe = 'incident' }
    $file = Join-Path $script:OutDir ('report_{0}_{1}.html' -f $safe, (Stamp))
    [IO.File]::WriteAllText($file, $html, (New-Object System.Text.UTF8Encoding($true)))
    [void](Add-HashLine $file)
    Write-AppLog ("Отчёт по инциденту «{0}»: {1} (разделов {2}, адреса скрыты: {3})" -f $case, $file, $secs.Count, $mask)
    return $file
}

function Do-Report {
    $case = Read-UiText 'Название инцидента (номер заявки, краткое описание):' ('Инцидент ' + (Get-Date).ToString('dd.MM.yyyy'))
    if (-not $case) { return }
    $mask = Confirm-Ui "Скрыть адреса в отчёте (u***@домен)?`n`nДа — отчёт для передачи за пределы ОИБ.`nНет — полный отчёт для расследования."
    $file = New-ReportFile $case $mask
    Show-Msg "Отчёт сохранён:`n$file`n`nВ отчёт вошли последние результаты каждой вкладки. SHA256 отчёта записан в SHA256SUMS.txt."
    Start-Process $file
}

function Do-LogCheck {
    $rows = @(Get-ChildItem -LiteralPath $script:OutDir -Filter 'log_*.txt' -File | Sort-Object Name | ForEach-Object { Test-LogChain $_.FullName })
    if (-not $rows.Count) { throw 'Файлов протокола нет.' }
    $csv = Join-Path $script:OutDir ('log_check_{0}.csv' -f (Stamp))
    $rows | Export-Csv -Path $csv -NoTypeInformation -Encoding UTF8 -Delimiter ';'
    $bad = @($rows | Where-Object { $_.Оценка -eq 'РИСК' })
    Write-AppLog ("Проверка целостности протокола: файлов {0}, нарушений {1}; {2}" -f $rows.Count, $bad.Count, $csv)
    $txt = (@($rows | ForEach-Object { '{0}  {1}: записей {2}, без метки {3} {4}' -f $_.Оценка, [IO.Path]::GetFileName($_.Файл), $_.Записей, $_.'Без метки', $_.Нарушение }) -join "`n")
    Show-Msg ("$txt`n`nOK — цепочка цела; ВНИМАНИЕ — есть строки без метки (записаны версией 1.x); РИСК — запись изменена, удалена или вставлена.`nCSV: $csv") $(if ($bad.Count) { 'Warning' } else { 'Information' })
}

function Save-Shot([string]$name) {
    $f = $script:UI.Form
    for ($i = 0; $i -lt 5; $i++) { Pump; Start-Sleep -Milliseconds 100 }
    $bmp = New-Object System.Drawing.Bitmap($f.Width, $f.Height)
    try {
        $f.DrawToBitmap($bmp, (New-Object System.Drawing.Rectangle(0, 0, $f.Width, $f.Height)))
        $file = Join-Path $script:ShotDir "$name.png"
        $bmp.Save($file, [System.Drawing.Imaging.ImageFormat]::Png)
        Write-Host "  снимок: $file"
    } finally { $bmp.Dispose() }
}

function Show-DemoTab($tab) { $script:UI.Tabs.SelectedTab = $tab; Pump }

function Invoke-DemoCapture {
    if (-not [IO.Path]::IsPathRooted($script:ShotDir)) { $script:ShotDir = Join-Path (Get-Location).Path $script:ShotDir }
    New-Item -ItemType Directory -Path $script:ShotDir -Force | Out-Null
    $U = $script:UI
    $d = New-DemoData
    $U.Server.Text = 'mail01.contoso.kz'; $U.Domain.Text = 'CONTOSO'; $U.Login.Text = 'adm_oib'
    $U.ConnState.Text = 'ДЕМО: без подключения, данные вымышленные'; $U.ConnState.ForeColor = [System.Drawing.Color]::DarkOrange
    $script:St.User = 'CONTOSO\adm_oib'
    $U.Start.Value = $d.Start.Date; $U.End.Value = $d.End.Date.AddDays(1)
    $U.Internal.Text = 'contoso.kz'; $U.Partners.Text = 'partner.ru'
    $script:St.Mailbox = 'user1@contoso.kz'; $script:St.MailboxName = 'Иванов Иван'; Update-MbxLabel
    Write-AppLog 'ДЕМО-режим: подключение к Exchange не выполняется, все данные вымышлены.'

    # 1. Права
    Show-DemoTab $U.TabCheck
    $chk = @(
        @('Get-Mailbox', 'ДА', 'View-Only Recipients: поиск ящиков'), @('Get-AcceptedDomain', 'ДА', 'View-Only Configuration: свои домены'),
        @('Get-TransportService', 'ДА', 'View-Only Configuration: транспортные серверы'), @('Get-MessageTrackingLog', 'ДА', 'Message Tracking: журнал доставки, охота'),
        @('Search-Mailbox', 'ДА', 'Mailbox Search: поиск/копирование в ящиках'), @('New-MailboxSearch', 'ДА', 'Mailbox Search: In-Place eDiscovery (альтернатива)'),
        @('New-MailboxExportRequest', 'нет', 'Mailbox Import Export: выгрузка PST, удаление фишинга'), @('Get-MailboxExportRequest', 'нет', 'Mailbox Import Export: статус выгрузок'),
        @('Remove-MailboxExportRequest', 'нет', 'Mailbox Import Export: очистка запросов'), @('Search-AdminAuditLog', 'ДА', 'Audit Logs: действия администраторов'),
        @('Search-MailboxAuditLog', 'ДА', 'Audit Logs: доступ к ящикам'), @('Get-InboxRule', 'ДА', 'Mail Recipients / View-Only Recipients: правила входящих'),
        @('Get-MailboxPermission', 'ДА', 'View-Only Recipients: делегирование ящика'), @('Get-RecipientPermission', 'ДА', 'View-Only Recipients: «отправить как»'),
        @('(роль)', 'назначена', 'View-Only Recipients  через OIB-Audit'), @('(роль)', 'назначена', 'Message Tracking  через OIB-Audit'),
        @('(роль)', 'назначена', 'Mailbox Search  через OIB-Audit'), @('(серверы)', 'инфо', 'MBX01, MBX02'))
    Set-Grid $U.CheckGrid @($chk | ForEach-Object { [pscustomobject]@{ Командлет = $_[0]; Доступ = $_[1]; Назначение = $_[2] } }) 'check'
    Save-Shot '01-prava'

    # 2. Журнал доставки
    Show-DemoTab $U.TabTrack
    $U.Sender.Text = 'billing@c0ntoso.kz'
    $tr = @($d.Rows | Where-Object { $_.Sender -eq 'billing@c0ntoso.kz' } | Sort-Object Timestamp)
    Set-Grid $U.TrackGrid $tr 'track'
    $U.TrackInfo.Text = "Записей: $($tr.Count)   уникальных писем: $($tr.Count)   DELIVER: $($tr.Count)   (журнал хранится ~30 дней)"
    Save-Shot '02-zhurnal-dostavki'
    $U.Sender.Text = ''

    # 3. Маршрут
    Show-DemoTab $U.TabRoute
    $rt = @(New-DemoRoute)
    $U.RouteId.Text = '<abc123@c0ntoso.kz>'
    $U.RouteSummary.Text = Get-RouteSummary $rt
    Set-Grid $U.RouteGrid $rt 'route'
    Save-Shot '03-marshrut-pisma'

    # 4. Охота
    Show-DemoTab $U.TabHunt
    $script:St.Cache = $d.Rows; $script:St.CacheStart = $d.Start; $script:St.CacheEnd = $d.End
    $U.CacheInfo.Text = ('Кэш: {0} записей за {1:dd.MM.yyyy HH:mm} – {2:dd.MM.yyyy HH:mm} (RECEIVE, DELIVER, SEND, FAIL)' -f $d.Rows.Count, $d.Start, $d.End)
    $U.Ioc.Text = "c0ntoso[.]kz`r`n203.0.113.5`r`nhxxps://evil[.]ru/login"
    Do-Hunt 'camp'; Save-Shot '04-ohota-kampanii'
    Do-Hunt 'look'; Save-Shot '05-ohota-pohozhie-domeny'
    Do-Hunt 'out'; Save-Shot '06-ohota-ishodyashie'
    Do-Hunt 'ioc'; Save-Shot '07-ohota-ioc'
    [void](Add-ToWatchlist (ConvertFrom-IocText "c0ntoso[.]kz`r`nevil.ru`r`n198.51.100.7`r`ndrop.box@gmail.com`r`npartner-docs.example") 'демо' 'INC-2026-118')
    Update-WatchInfo
    Do-Hunt 'watch'; Save-Shot '14-ohota-spisok-ioc'

    # 5. Анализ письма
    Show-DemoTab $U.TabMail
    $eml = (New-DemoEml).Raw
    $U.MailText.Text = $eml
    $script:St.MailRaw = $eml; $script:St.MailFromFile = $true
    Do-Analyze
    Save-Shot '08-analiz-pisma'
    $eml2 = (New-DemoEml2).Raw
    $U.MailText.Text = $eml2
    $script:St.MailRaw = $eml2; $script:St.MailFromFile = $true
    Do-Analyze
    Save-Shot '15-analiz-vlozheniy'

    # 6. Ящики: проверка на компрометацию
    Show-DemoTab $U.TabMbx
    $U.MbxQuery.Text = 'иванов'
    $U.MbxList.Lines = [string[]]@(1..6 | ForEach-Object { "user$_@contoso.kz" })
    $U.DangerAtt.Checked = $true
    $U.Kql.Text = Build-Kql @{ Start = $d.Start.Date; End = $d.End.Date.AddDays(1); Sender = 'billing@c0ntoso.kz'; Recipient = ''; Subject = ''; Keywords = '' } $false $false ''
    $U.Evidence.Text = 'oib-evidence@contoso.kz'
    $cmp = @(
        [pscustomobject]@{ Ящик = 'user1@contoso.kz'; Проверка = 'Пересылка (ящик)'; Объект = 'drop.box@gmail.com'; Детали = 'внешняя: True; хранить копию: True'; Оценка = 'РИСК' },
        [pscustomobject]@{ Ящик = 'user1@contoso.kz'; Проверка = 'Правило входящих'; Объект = '.'; Детали = 'пересылка: "x" [SMTP:drop.box@gmail.com] | перемещает в RSS-каналы | помечает прочитанным | подозрительное имя правила | включено: True'; Оценка = 'РИСК' },
        [pscustomobject]@{ Ящик = 'user1@contoso.kz'; Проверка = 'Правило входящих'; Объект = 'Рассылки'; Детали = 'включено: True | Если в теме «новости» — переместить в «Рассылки»'; Оценка = 'OK' },
        [pscustomobject]@{ Ящик = 'user1@contoso.kz'; Проверка = 'Делегирование'; Объект = 'CONTOSO\petrov'; Детали = 'FullAccess'; Оценка = 'ВНИМАНИЕ' },
        [pscustomobject]@{ Ящик = 'user2@contoso.kz'; Проверка = 'Пересылка (ящик)'; Объект = '-'; Детали = 'не настроена'; Оценка = 'OK' },
        [pscustomobject]@{ Ящик = 'user2@contoso.kz'; Проверка = 'Правила входящих'; Объект = '-'; Детали = 'правил нет'; Оценка = 'OK' },
        [pscustomobject]@{ Ящик = 'user2@contoso.kz'; Проверка = 'Делегирование'; Объект = '-'; Детали = 'явных прав других учёток нет'; Оценка = 'OK' })
    Set-Grid $U.MbxGrid $cmp 'mailbox_compromise'
    Save-Shot '09-yashiki-komprometaciya'
    $est = @(1..6 | ForEach-Object { [pscustomobject]@{ Ящик = "user$_@contoso.kz"; Режим = 'estimate'; Найдено = [long]$(if ($_ -le 4) { 1 } else { 0 }); Объём = $(if ($_ -le 4) { '48.2 KB (49,357 bytes)' } else { '0 B (0 bytes)' }); Успех = 'True'; 'Папка-доказательство' = ''; Ошибка = '' } })
    Set-Grid $U.MbxGrid $est 'search_estimate'
    Save-Shot '10-yashiki-ocenka-poiska'

    # 7. Выгрузка PST
    Show-DemoTab $U.TabPst
    $U.Share.Text = '\\fs01\oib-pst$'
    $U.PstFilter.Text = Build-ContentFilter @{ Start = $d.End.Date; End = $d.End.Date.AddDays(1); Sender = ''; Recipient = ''; Subject = ''; Keywords = '' }
    $U.Progress.Value = 100
    $U.PstState.Text = 'OIB_20261207_101500: Completed  100%  12.4 MB  элементов: 37'
    $pst = @([pscustomobject]@{ Имя = 'OIB_20261207_101500'; Ящик = 'user1'; Статус = 'Completed'; Процент = 100; Элементов = [long]37; Файл = '\\fs01\oib-pst$\user1_contoso.kz_20261207-20261207_20261207_101500.pst' })
    Set-Grid $U.PstGrid $pst 'export_status' -NoSave
    Save-Shot '11-vygruzka-pst'

    # 8. Аудит
    Show-DemoTab $U.TabAudit
    $U.AuditCmd.Text = 'Set-Mailbox, Add-MailboxPermission, New-InboxRule, New-TransportRule, New-MailboxExportRequest'
    $t0 = (Get-Date).AddDays(-2)
    $aud = @(
        [pscustomobject]@{ Время = $t0; Кто = 'CONTOSO\adm_exch1'; Командлет = 'Add-MailboxPermission'; Объект = 'contoso.kz/Users/Иванов Иван'; Параметры = 'User=CONTOSO\petrov; AccessRights=FullAccess'; Успех = 'True'; Ошибка = '' },
        [pscustomobject]@{ Время = $t0.AddHours(3); Кто = 'CONTOSO\adm_exch2'; Командлет = 'Set-Mailbox'; Объект = 'contoso.kz/Users/Иванов Иван'; Параметры = 'ForwardingSmtpAddress=smtp:drop.box@gmail.com; DeliverToMailboxAndForward=True'; Успех = 'True'; Ошибка = '' },
        [pscustomobject]@{ Время = $t0.AddHours(5); Кто = 'CONTOSO\adm_exch1'; Командлет = 'New-TransportRule'; Объект = 'Блок .iso'; Параметры = 'AttachmentExtensionMatchesWords=iso; RejectMessageReasonText=Blocked'; Успех = 'True'; Ошибка = '' })
    Set-Grid $U.AuditGrid $aud 'audit_admin'
    Save-Shot '12-audit'
    $U.Trusted.Text = 'OIB-Audit, adm_oib'
    Set-Grid $U.AuditGrid (Find-SuspiciousAdmin (New-DemoAuditEntries) @('contoso.kz') (Get-TrustedList)) 'audit_suspicious'
    Save-Shot '18-audit-podozritelnye'

    # 9. Закрепление и конфигурация
    Show-DemoTab $U.TabCfg
    $script:St.ConfigState = New-DemoConfigState
    $cf = @(Get-ConfigFindings $script:St.ConfigState @('contoso.kz') (Get-TrustedList))
    Set-Grid $U.CfgGrid $cf 'config_findings'
    $U.CfgInfo.Text = "Проверено объектов: $(@($script:St.ConfigState.Items).Count); РИСК: $(@($cf | Where-Object { $_.Оценка -eq 'РИСК' }).Count); ВНИМАНИЕ: $(@($cf | Where-Object { $_.Оценка -eq 'ВНИМАНИЕ' }).Count); недоступных разделов: 0."
    Save-Shot '16-zakreplenie'
    $diff = @(Compare-ConfigState (New-DemoOldState) $script:St.ConfigState)
    Set-Grid $U.CfgGrid $diff 'config_diff'
    $U.CfgInfo.Text = "Сравнение со снимком state_$((Get-Date).AddDays(-7).ToString('yyyyMMdd'))_090000.json (CONTOSO\adm_oib); целостность снимка: OK; различий: $($diff.Count)"
    Save-Shot '17-sravnenie-snimkov'
    Set-Grid $U.CfgGrid $cf 'config_findings' -NoSave

    # отчёт по инциденту (HTML) — копия рядом со снимками
    $rf = New-ReportFile 'INC-2026-118 Фишинг «Счёт к оплате» и закрепление' $false
    Copy-Item -LiteralPath $rf -Destination (Join-Path $script:ShotDir 'report-demo.html') -Force
    Write-Host "  отчёт: $rf"

    # 10. Протокол
    Show-DemoTab $U.TabLog
    Save-Shot '13-protokol'
}

# ---------- форма ----------
if (-not $script:ShotDir) { Load-Settings }
$U = $script:UI
$form = New-Ctl Form ([ordered]@{
        Text = "APP-PostmasterLens $script:Version — расследование почтовых инцидентов и Threat Hunting (Exchange)"
        Width = 1400; Height = 900; StartPosition = 'CenterScreen'; Font = (New-Object System.Drawing.Font('Segoe UI', 9))
    })
$form.MinimumSize = New-Object System.Drawing.Size(1000, 640)
$U.Form = $form

# строка подключения
$U.Server = New-Text 220 $script:St.Server
$U.Domain = New-Text 110 $script:St.Domain
$U.Login = New-Text 140 $script:St.Login
$U.Pass = New-Text 140; $U.Pass.UseSystemPasswordChar = $true
$U.Https = New-Check 'HTTPS' ([bool]$script:St.Https)
$U.ConnState = New-Label 'не подключено'; $U.ConnState.ForeColor = [System.Drawing.Color]::Firebrick
$U.Pass.Add_KeyDown({ param($s, $e) if ($e.KeyCode -eq 'Return') { $e.SuppressKeyPress = $true; Invoke-Ui 'Подключение' { Do-Connect } } })
$rowConn = New-Flow @(
    (New-Label 'Сервер Exchange (FQDN):'), $U.Server, (New-Label 'Домен:'), $U.Domain, (New-Label 'Логин:'), $U.Login,
    (New-Label 'Пароль:'), $U.Pass, $U.Https,
    (New-Button 'Подключиться' { Invoke-Ui 'Подключение' { Do-Connect } }),
    (New-Button 'Отключиться' { Disconnect-Exchange; $script:UI.ConnState.Text = 'не подключено'; $script:UI.ConnState.ForeColor = [System.Drawing.Color]::Firebrick }),
    $U.ConnState)

# строка периода и фильтров
$U.Start = New-Dtp ((Get-Date).Date.AddDays(-7))
$U.End = New-Dtp ((Get-Date).Date.AddDays(1))
$U.Sender = New-Text 170; $U.Recipient = New-Text 170; $U.Subject = New-Text 150; $U.Keywords = New-Text 120
$rowCtx = New-Flow @(
    (New-Label 'Период с'), $U.Start, (New-Label 'по'), $U.End,
    (New-Button 'Сегодня' { Set-Period 0 }), (New-Button '7 дн' { Set-Period 7 }), (New-Button '30 дн' { Set-Period 30 }),
    (New-Label '  Отправитель:'), $U.Sender, (New-Label 'Получатель:'), $U.Recipient, (New-Label 'Тема:'), $U.Subject, (New-Label 'Слова в тексте:'), $U.Keywords,
    (New-Button 'Сбросить' { foreach ($t in 'Sender', 'Recipient', 'Subject', 'Keywords') { $script:UI[$t].Text = '' } }))
$U.MbxLabel = New-Label ''; $U.MbxLabel.Font = New-Object System.Drawing.Font('Segoe UI', 9, [System.Drawing.FontStyle]::Bold)
$rowInfo = New-Flow @($U.MbxLabel, (New-Label '   Время — по часам этого ПК; журнал доставки хранится ~30 дней.'))

$U.Tabs = New-Object System.Windows.Forms.TabControl
function Add-Tab([string]$title, $content) {
    $tp = New-Object System.Windows.Forms.TabPage($title)
    $content.Dock = 'Fill'
    $tp.Controls.Add($content)
    $script:UI.Tabs.TabPages.Add($tp)
    return $tp
}

# --- вкладка: права
$g = New-GridBox 'check'; $U.CheckGrid = $g.Grid
$U.TabCheck = Add-Tab '1. Права' (New-Stack @(
        (New-Flow @(
                (New-Button 'Проверить выданные права' { Invoke-Ui 'Проверка прав' { Do-Check } -NeedConn }),
                (New-Label 'Фиксация того, что выдал ДИТ: CSV сохраняется автоматически. Mailbox Import Export назначается только явно; после выдачи ролей — переподключиться.'))),
        $g.Panel))

# --- вкладка: журнал доставки
$U.TrackMsgId = New-Text 280
$U.TrackEvent = New-Ctl ComboBox ([ordered]@{ DropDownStyle = 'DropDownList'; Width = 120; Margin = (Pad 3 3 3 3) })
$U.TrackEvent.Items.AddRange([object[]]@('(все)', 'RECEIVE', 'DELIVER', 'SEND', 'FAIL', 'DSN', 'EXPAND', 'REDIRECT', 'RESOLVE', 'TRANSFER', 'SUBMIT', 'DEFER', 'POISONMESSAGE', 'AGENTINFO', 'DROP'))
$U.TrackEvent.SelectedIndex = 0
$U.TrackInfo = New-Label 'Фильтры периода/отправителя/получателя/темы — в верхней строке.'
$g = New-GridBox 'track'; $U.TrackGrid = $g.Grid
$U.TabTrack = Add-Tab '2. Журнал доставки' (New-Stack @(
        (New-Flow @((New-Label 'MessageId:'), $U.TrackMsgId, (New-Label 'Событие:'), $U.TrackEvent,
                (New-Button 'Найти в журнале' { Invoke-Ui 'Журнал доставки' { Do-Track } -NeedConn }), $U.TrackInfo)),
        $g.Panel))

# --- вкладка: маршрут
$U.RouteId = New-Text 420
$U.RouteSummary = New-Memo 900 150 $true
$g = New-GridBox 'route'; $U.RouteGrid = $g.Grid
$U.TabRoute = Add-Tab '3. Маршрут письма' (New-Stack @(
        (New-Flow @((New-Label 'MessageId:'), $U.RouteId,
                (New-Button 'Показать маршрут' { Invoke-Ui 'Маршрут письма' { Do-Route } -NeedConn }),
                (New-Button 'Кому доставлено (охват)' { Invoke-Ui 'Охват рассылки' { Do-Blast $script:UI.RouteId.Text.Trim() '' '' } -NeedConn }))),
        @{ C = $U.RouteSummary; H = 150 },
        $g.Panel))

# --- вкладка: охота
$U.CacheEvents = @((New-Check 'RECEIVE' $true), (New-Check 'DELIVER' $true), (New-Check 'SEND' $true), (New-Check 'FAIL' $true), (New-Check 'DSN' $false))
$U.CacheInfo = New-Label 'Кэш пуст'
$U.Internal = New-Text 260 $script:St.Internal
$U.Partners = New-Text 220 $script:St.Partners
$U.MinRcpt = New-Num 10 2 100000
$U.OutThr = New-Num 100 5 1000000
$U.NewHours = New-Num 24 1 2000
$U.Ioc = New-Memo 520 70
$U.WatchInfo = New-Label ''
$U.HuntInfo = New-Label 'Порядок: 1) задайте период вверху (7-30 дней), 2) загрузите журнал, 3) запускайте анализы.'
$g = New-GridBox 'hunt'; $U.HuntGrid = $g.Grid
$U.TabHunt = Add-Tab '4. Охота (Threat Hunting)' (New-Stack @(
        (New-Flow (@((New-Button '1. Загрузить журнал за период' { Invoke-Ui 'Загрузка журнала для охоты' { Do-LoadCache } -NeedConn }), (New-Label 'события:')) + $U.CacheEvents + @($U.CacheInfo))),
        (New-Flow @((New-Label 'Свои домены:'), $U.Internal, (New-Label 'Партнёры/бренды:'), $U.Partners,
                (New-Label 'Кампания от, получателей:'), $U.MinRcpt, (New-Label 'Порог исходящих:'), $U.OutThr, (New-Label 'Новые за, ч:'), $U.NewHours)),
        (New-Flow @(
                (New-Button 'Кампании (рассылки)' { Invoke-Ui 'Охота: кампании' { Do-Hunt 'camp' } }),
                (New-Button 'Похожие домены' { Invoke-Ui 'Охота: похожие домены' { Do-Hunt 'look' } }),
                (New-Button 'Новые домены' { Invoke-Ui 'Охота: новые домены' { Do-Hunt 'new' } }),
                (New-Button 'Топ внешних доменов' { Invoke-Ui 'Охота: топ доменов' { Do-Hunt 'top' } }),
                (New-Button 'Всплески исходящих' { Invoke-Ui 'Охота: исходящие' { Do-Hunt 'out' } }),
                (New-Button 'Свои домены с внешних IP' { Invoke-Ui 'Охота: внешние IP' { Do-Hunt 'ip' } }),
                (New-Button 'Ошибки доставки' { Invoke-Ui 'Охота: ошибки' { Do-Hunt 'fail' } }))),
        (New-Flow @((New-Label 'IOC (по одному в строке: адрес, домен, IP, URL, MessageId, текст темы; hxxp и [.] понимаются):'), $U.Ioc,
                (New-Button 'Искать IOC в кэше' { Invoke-Ui 'Охота: IOC' { Do-Hunt 'ioc' } }),
                (New-Button 'Очистить IOC' { $script:UI.Ioc.Text = '' }))),
        (New-Flow @((New-Label 'Постоянный список IOC:'),
                (New-Button 'Добавить IOC из поля' { Invoke-Ui 'Список IOC' { Do-WatchAdd } }),
                (New-Button 'Импорт из файла...' { Invoke-Ui 'Список IOC' { Do-WatchImport } }),
                (New-Button 'Показать список' { Invoke-Ui 'Список IOC' { Do-WatchShow } }),
                (New-Button 'Проверить кэш по списку' { Invoke-Ui 'Охота: список IOC' { Do-Hunt 'watch' } }),
                (New-Button 'Открыть файл списка' { if (Test-Path -LiteralPath $script:WatchFile) { Start-Process notepad.exe $script:WatchFile } else { Show-Msg 'Список пока пуст.' } }),
                $U.WatchInfo, (New-Label '(кэш проверяется по списку автоматически при загрузке; письма — при разборе)'))),
        (New-Flow @($U.HuntInfo)),
        $g.Panel))

# --- вкладка: анализ письма
$U.MailText = New-Memo 900 200
$U.YaraExe = New-Text 220 $script:St.YaraExe
$U.YaraRules = New-Text 220 $script:St.YaraRules
$U.MailText.Add_TextChanged({ $script:St.MailFromFile = $false })
$g = New-GridBox 'mail_analysis'; $U.MailGrid = $g.Grid
$U.TabMail = Add-Tab '5. Анализ письма / вложений' (New-Stack @(
        (New-Flow @(
                (New-Button 'Открыть .eml...' { Invoke-Ui 'Анализ письма' { Do-OpenEml } }),
                (New-Button 'Разобрать вставленное' { Invoke-Ui 'Анализ письма' { Do-Analyze } }),
                (New-Button 'IOC письма -> Охота' {
                        if (-not @($script:St.MailIocs).Count) { Show-Msg 'Сначала разберите письмо.'; return }
                        Add-ToBox $script:UI.Ioc $script:St.MailIocs; $script:UI.Tabs.SelectedTab = $script:UI.TabHunt
                        Set-Status "IOC добавлены: $(@($script:St.MailIocs).Count). Загрузите журнал и нажмите «Искать IOC»." }),
                (New-Button 'Очистить' { $script:UI.MailText.Text = ''; $script:St.MailRaw = ''; $script:St.MailFromFile = $false }),
                (New-Label 'Вставьте заголовки (Outlook: Файл - Свойства - Заголовки Интернета) или откройте полный .eml — тогда проверяются и вложения.'))),
        (New-Flow @((New-Button 'IOC письма -> в постоянный список' { Invoke-Ui 'Список IOC' { Do-WatchFromMail } }),
                (New-Label '   YARA (необязательно) — yara.exe:'), $U.YaraExe, (New-Label 'правила (.yar или папка):'), $U.YaraRules,
                (New-Label 'архивы, ISO, OneNote разбираются без внешних программ'))),
        @{ C = $U.MailText; H = 200 },
        $g.Panel))

# --- вкладка: ящики
$U.MbxQuery = New-Text 220
$U.MbxQuery.Add_KeyDown({ param($s, $e) if ($e.KeyCode -eq 'Return') { $e.SuppressKeyPress = $true; Invoke-Ui 'Поиск ящика' { Do-FindMbx } -NeedConn } })
$U.MbxList = New-Memo 260 66
$U.Kql = New-Memo 640 66
$U.HasAtt = New-Check 'только с вложениями'
$U.DangerAtt = New-Check 'опасные вложения (exe, js, lnk, iso, docm, zip...)'
$U.AttName = New-Text 140
$U.Evidence = New-Text 200 $script:St.Evidence
$U.EvFolder = New-Text 170 ('PML_' + (Get-Date).ToString('yyyyMMdd'))
$g = New-GridBox 'mailboxes'; $U.MbxGrid = $g.Grid
$U.TabMbx = Add-Tab '6. Ящики и поиск' (New-Stack @(
        (New-Flow @((New-Label 'Найти ящик (ФИО, логин, адрес):'), $U.MbxQuery,
                (New-Button 'Найти' { Invoke-Ui 'Поиск ящика' { Do-FindMbx } -NeedConn }),
                (New-Button 'Выбрать для выгрузки/аудита' { Invoke-Ui 'Выбор ящика' { Do-PickMbx } }),
                (New-Button 'Проверить на компрометацию' { Invoke-Ui 'Проверка ящиков на компрометацию' { Do-Compromise @() } -NeedConn }),
                (New-Button 'Все ящики с пересылкой' { Invoke-Ui 'Ящики с пересылкой' { Set-Grid $script:UI.MbxGrid (Find-ForwardingMailboxes (Get-InternalList)) 'forwarding' } -NeedConn }),
                (New-Button 'Выделенные -> в список поиска' { Add-ToBox $script:UI.MbxList (Get-SelectedValues $script:UI.MbxGrid @('Адрес', 'Получатель', 'Ящик')) }))),
        (New-Flow @((New-Label 'Ящики для поиска (по строке):'), $U.MbxList, (New-Label 'KQL:'), $U.Kql)),
        (New-Flow @(
                (New-Button 'Собрать KQL из фильтров' { Invoke-Ui 'KQL' { $script:UI.Kql.Text = ''; [void](Get-KqlText) } }),
                $U.HasAtt, $U.DangerAtt, (New-Label 'имя вложения:'), $U.AttName,
                (New-Button 'Оценить (без копирования)' { Invoke-Ui 'Оценка поиска' { Do-MbxSearch 'estimate' } -NeedConn }))),
        (New-Flow @((New-Label 'Ящик-доказательство:'), $U.Evidence, (New-Label 'папка:'), $U.EvFolder,
                (New-Button 'Копировать найденное в ящик-доказательство' { Invoke-Ui 'Копирование в ящик-доказательство' { Do-MbxSearch 'copy' } -NeedConn }),
                (New-Button 'Удалить найденное (с копией)' { Invoke-Ui 'Удаление писем' { Do-MbxSearch 'delete' } -NeedConn }))),
        $g.Panel))

# --- вкладка: PST
$U.Share = New-Text 320 $script:St.Share
$U.PstMbx = New-Label ''
$U.PstFilter = New-Memo 900 55
$U.Progress = New-Ctl ProgressBar ([ordered]@{ Width = 300; Height = 20; Minimum = 0; Maximum = 100; Margin = (Pad 6 5 3 3) })
$U.PstState = New-Label ''
$U.ExportTimer = New-Object System.Windows.Forms.Timer
$U.ExportTimer.Interval = 10000
$U.ExportTimer.Add_Tick({ Invoke-ExportPoll })
$g = New-GridBox 'export_status'; $U.PstGrid = $g.Grid
$U.TabPst = Add-Tab '7. Выгрузка PST' (New-Stack @(
        (New-Flow @((New-Label 'Папка для PST (UNC):'), $U.Share,
                (New-Button 'Проверить доступ' {
                        $v = $script:UI.Share.Text.Trim()
                        if ($v -notmatch '^\\\\') { Show-Msg 'Нужен UNC-путь вида \\сервер\папка.' 'Warning'; return }
                        Sync-FromUi; Save-Settings
                        if (Test-Path $v) { Show-Msg 'Папка доступна с этого ПК.' } else { Show-Msg 'Папка не видна с этого ПК (Exchange может видеть её иначе). Права «Изменение» нужны группе Exchange Trusted Subsystem.' 'Warning' } }),
                $U.PstMbx)),
        (New-Flow @((New-Label 'ContentFilter:'), $U.PstFilter, (New-Button 'Собрать из периода и фильтров' { Invoke-Ui 'ContentFilter' { Do-PstFilter } }))),
        (New-Flow @(
                (New-Button 'Запустить выгрузку' { Invoke-Ui 'Выгрузка PST' { Do-ExportStart } -NeedConn }), $U.Progress, $U.PstState)),
        (New-Flow @(
                (New-Button 'Состояние выгрузок' { Invoke-Ui 'Состояние выгрузок' { Do-ExportStatus } -NeedConn }),
                (New-Button 'Очистить завершённые OIB_*' { Invoke-Ui 'Очистка запросов' { Do-ExportCleanup } -NeedConn }),
                (New-Button 'SHA256 файла...' { Invoke-Ui 'SHA256' { Do-HashFile } }))),
        $g.Panel))

# --- вкладка: аудит
$U.AuditCmd = New-Text 280
$U.AuditUser = New-Text 160
$U.AuditMbx = New-Text 240
$U.AuditForeign = New-Check 'только чужие входы (Admin, Delegate)' $true
$U.Trusted = New-Text 240 $script:St.Trusted
$g = New-GridBox 'audit'; $U.AuditGrid = $g.Grid
$U.TabAudit = Add-Tab '8. Аудит' (New-Stack @(
        (New-Flow @((New-Label 'Действия админов. Командлеты (через запятую, пусто = все):'), $U.AuditCmd, (New-Label 'Кто:'), $U.AuditUser,
                (New-Button 'Найти' { Invoke-Ui 'Аудит администраторов' { $c = Get-Ctx; Set-Grid $script:UI.AuditGrid (Find-AdminAudit $c.Start $c.End $script:UI.AuditCmd.Text $script:UI.AuditUser.Text) 'audit_admin' } -NeedConn }),
                (New-Button 'Пример: пересылки и права' { $script:UI.AuditCmd.Text = 'Set-Mailbox, Add-MailboxPermission, Add-ADPermission, New-InboxRule, Set-InboxRule, New-TransportRule, Set-TransportRule, New-MailboxExportRequest, Search-Mailbox' }))),
        (New-Flow @((New-Label 'Доступ к ящику:'), $U.AuditMbx, $U.AuditForeign,
                (New-Button 'Найти' { Invoke-Ui 'Аудит ящика' { $c = Get-Ctx; $m = $script:UI.AuditMbx.Text.Trim(); if (-not $m) { throw 'Укажите ящик.' }; Set-Grid $script:UI.AuditGrid (Find-MailboxAudit $c.Start $c.End $m $script:UI.AuditForeign.Checked) 'audit_mailbox' } -NeedConn }),
                (New-Label 'Период — из верхней строки. Аудит ящиков должен быть включён (по умолчанию с Exchange 2019 CU / 2016 CU — проверить).'))),
        (New-Flow @((New-Button 'Подозрительные действия (готовые правила)' { Invoke-Ui 'Аудит: готовые правила' { Do-AuditRules } -NeedConn }),
                (New-Label 'Доверенные учётки (ОИБ, служебные; через запятую):'), $U.Trusted,
                (New-Label 'выгрузки PST, права на ящики, пересылки, правила транспорта и журналирования, роли RBAC, отключение аудита и AMSI; ночь и выходные отмечаются'))),
        $g.Panel))

# --- вкладка: закрепление и конфигурация
$U.RulesLimit = New-Num ([int]$script:St.RulesLimit) 10 1000000
$U.CfgInfo = New-Label 'Правила транспорта и журналирования, коннекторы, автопересылка, опасные роли, пересылка ящиков, AMSI, версия Exchange, Extended Protection, сертификаты.'
$g = New-GridBox 'config'; $U.CfgGrid = $g.Grid
$U.TabCfg = Add-Tab '9. Закрепление и конфигурация' (New-Stack @(
        (New-Flow @(
                (New-Button 'Проверить конфигурацию' { Invoke-Ui 'Проверка конфигурации' { Do-ConfigCheck $false } -NeedConn }),
                (New-Button 'То же + правила входящих всех ящиков' { Invoke-Ui 'Проверка конфигурации и правил входящих' { Do-ConfigCheck $true } -NeedConn }),
                (New-Label 'ящиков не больше:'), $U.RulesLimit)),
        (New-Flow @(
                (New-Button 'Сравнить с последним снимком' { Invoke-Ui 'Сравнение снимков' { Do-CompareSnapshot '' } }),
                (New-Button 'Сравнить с выбранным...' { Invoke-Ui 'Сравнение снимков' {
                            $d = New-Object System.Windows.Forms.OpenFileDialog
                            $d.Filter = 'Снимки (state_*.json)|state_*.json'; $d.InitialDirectory = $script:SnapDir
                            if ($d.ShowDialog() -eq 'OK') { Do-CompareSnapshot $d.FileName } } }),
                (New-Button 'Сохранить снимок' { Invoke-Ui 'Снимок конфигурации' { Do-Snapshot } }),
                (New-Button 'Папка снимков' { New-Item -ItemType Directory -Path $script:SnapDir -Force | Out-Null; Start-Process explorer.exe $script:SnapDir }))),
        (New-Flow @($U.CfgInfo)),
        $g.Panel))

# --- вкладка: протокол
$U.Log = New-Memo 900 400 $true
$U.TabLog = Add-Tab '10. Протокол' (New-Stack @(
        (New-Flow @((New-Label "Папка результатов: $script:OutDir"),
                (New-Button 'Открыть папку' { Start-Process explorer.exe $script:OutDir }),
                (New-Button 'Отчёт по инциденту...' { Invoke-Ui 'Отчёт по инциденту' { Do-Report } }),
                (New-Button 'Проверить целостность протокола' { Invoke-Ui 'Проверка протокола' { Do-LogCheck } }))),
        $U.Log))

# сборка формы
$top = New-Stack @($rowConn, $rowCtx, $rowInfo, $U.Tabs)
$ss = New-Object System.Windows.Forms.StatusStrip
$U.Status = New-Object System.Windows.Forms.ToolStripStatusLabel
$U.Status.Text = 'Готово. Подключитесь к Exchange; вкладка «Анализ письма» работает и без подключения.'
[void]$ss.Items.Add($U.Status)
$form.Controls.Add($top)
$form.Controls.Add($ss)
$top.BringToFront()
Update-MbxLabel
Update-WatchInfo

$form.Add_FormClosing({
        try { Sync-FromUi; Save-Settings } catch { }
        try { $script:UI.ExportTimer.Stop() } catch { }
        if ($script:St.ExportName) { Write-AppLog "Окно закрыто во время выгрузки $($script:St.ExportName): выгрузка продолжится на сервере, проверьте её позже (вкладка 7)." }
    })

Write-AppLog "=== PostmasterLens $script:Version запущен на $env:COMPUTERNAME под $([Environment]::UserDomainName)\$([Environment]::UserName) ==="
if ($script:ShotDir) {
    $form.Size = New-Object System.Drawing.Size(1400, 860)
    $form.Add_Shown({
            try { Invoke-DemoCapture }
            catch { $script:DemoError = "$($_.Exception.Message) $($_.InvocationInfo.PositionMessage)"; Write-Host "ОШИБКА демо: $script:DemoError" -ForegroundColor Red }
            finally { $script:UI.Form.Close() }
        })
}
try { [void]$form.ShowDialog() }
finally {
    Disconnect-Exchange
    Write-AppLog '=== PostmasterLens закрыт ==='
}
if ($script:ShotDir -and $script:DemoError) { exit 1 }
