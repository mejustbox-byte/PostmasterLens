# Примеры

| Файл | Что это |
|---|---|
| [`phishing-sample.eml`](phishing-sample.eml) | вымышленное фишинговое письмо: опечатка в домене (`c0ntoso.kz`), чужой адрес в имени отправителя, Reply-To на другой домен, SPF/DMARC fail, ссылка-обманка, ссылка на IP, вложения `invoice.pdf.exe` и `Отчёт.docx` с «макросом». Вложения безвредны: заголовок исполняемого файла без кода и пустой архив |
| [`iocs-sample.txt`](iocs-sample.txt) | список IOC для вкладки 4 «Охота» → поле IOC, в «обезвреженной» записи (`[.]`, `[@]`, `hxxp`) |

Все домены, адреса и IP вымышлены или взяты из диапазонов для документации (RFC 5737: `198.51.100.0/24`, `203.0.113.0/24`).

## Примеры запуска

Все команды — из папки программы, в Windows PowerShell 5.1.

### Обычный запуск

```bat
PostmasterLens.cmd
```

С видимой консолью (самопроверка, затем окно; ошибки видны в консоли):

```bat
PostmasterLens-debug.cmd
```

### Самопроверка

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\PostmasterLens.ps1 -SelfTest
```

```
PostmasterLens 1.0 — самопроверка
Похожие домены
  OK    Левенштейн contoso/c0ntoso = 1
  OK    c0ntoso.kz похож на contoso.kz
  ...
Итого: 43 OK, 0 FAIL
```

### Анализ письма без окна

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\PostmasterLens.ps1 -AnalyzeEml .\examples\phishing-sample.eml -Internal contoso.kz -Partners partner.ru
```

Вывод (из CI, сокращён по ширине):

```
Раздел         Параметр                       Значение
------         --------                       --------
ИТОГ           Оценка письма                  признаков риска: 9, требуют внимания: 3, вложений: 2, ссылок: 3
Отправитель    From                           "Бухгалтерия contoso.kz <buh@contoso.kz>" <billing@c0ntoso.kz>
Отправитель    Subject                        Счёт №777 к оплате
Отправитель    Date                           Mon, 7 Dec 2026 10:14:55 +0500
Отправитель    Message-ID                     <abc123@c0ntoso.kz>
Проверки       Имя отправителя                в отображаемом имени другой адрес: buh@contoso.kz
Проверки       Домен From                     c0ntoso.kz похож на contoso.kz: опечатка в домене (отличие: 1)
Проверки       Reply-To                       ответ уйдёт на другой домен: pay@evil.ru (From: c0ntoso.kz)
Аутентификация SPF                            fail
Аутентификация DKIM                           none
Аутентификация DMARC                          fail
Exchange       X-MS-Exchange-Organization-SCL 6
Маршрут        хоп 1                          07.12.2026 05:15:00  from evil-host.example (unknown [198.51.100.7]) -> by mx.contoso.kz
Маршрут        хоп 2                          07.12.2026 05:15:30  from mx.contoso.kz (10.0.0.5) -> by mbx01.contoso.kz  (+30 с)
Маршрут        Первый внешний IP              198.51.100.7 (evil-host.example (unknown [198.51.100.7]))
Ссылки         c0ntoso.kz                     http://c0ntoso.kz/login   [похож на contoso.kz: опечатка в домене (отличие: 1)]
Ссылки         contoso.kz                     https://contoso.kz/login
Ссылки         203.0.113.9                    http://203.0.113.9/x.exe   [IP вместо домена; ссылка на файл опасного типа]
Ссылки         Текст ≠ адрес                  показано «https://contoso.kz/login», ведёт на c0ntoso.kz
Вложения       invoice.pdf.exe                опасное расширение .exe; двойное расширение  |  EXE/DLL (MZ)  |  202 байт  |  SHA256 DCB8DAF9...7144F8EA
Вложения       Отчёт.docx                     Office-документ с макросами (vbaProject.bin)  |  ZIP / Office  |  53 байт  |  SHA256 CE9A4BF5...34F68291
```

Код выхода `3` (РИСК). Время в маршруте — по часам компьютера (в CI это UTC).

Коды выхода удобно использовать в сценариях, например проверить папку с письмами из карантина:

```powershell
Get-ChildItem C:\Quarantine\*.eml | ForEach-Object {
    powershell -NoProfile -ExecutionPolicy Bypass -File .\PostmasterLens.ps1 -AnalyzeEml $_.FullName -Internal contoso.kz | Out-Null
    [pscustomobject]@{ Файл = $_.Name; Оценка = @{0='OK';2='ВНИМАНИЕ';3='РИСК';1='ОШИБКА'}[$LASTEXITCODE] }
} | Format-Table -AutoSize
```

### Охота по расписанию (версия 2.0)

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\PostmasterLens.ps1 -Hunt -Server mail01.contoso.kz -Days 1 -Internal contoso.kz -Partners partner.ru -Trusted "OIB-Audit" -ResultDir D:\OIB\PostmasterLens
```

Без окна, под текущей учёткой (Kerberos/gMSA). Результаты — в `D:\OIB\PostmasterLens\hunt_<дата>`: CSV по шагам,
`summary.html`, `findings.jsonl` и `findings.cef` для SIEM. Код выхода: 0 — находок нет, 2 — ВНИМАНИЕ, 3 — РИСК,
1 — ошибка. Настройка Планировщика заданий и SIEM — в [docs/scheduled-hunt.md](../docs/scheduled-hunt.md).

### Постоянный список IOC из файла (версия 2.0)

`iocs-sample.txt` можно загрузить на вкладке 4 кнопкой **Импорт из файла…**: значения попадут в
`Документы\PostmasterLens\ioc_watchlist.csv` и будут проверяться при каждой загрузке журнала и каждом разборе
письма. Подходит и CSV из бюллетеня (берётся первый столбец).

### Демо-режим со снимками окна

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -STA -File .\PostmasterLens.ps1 -Screenshots .\shots
```

Сохраняет PNG всех вкладок с вымышленными данными в `.\shots` — так сделаны снимки в [docs/screenshots](../docs/screenshots).

### Сборка exe

```powershell
powershell -ExecutionPolicy Bypass -File .\Build-Exe.ps1
```

## Как попробовать в окне

1. Вкладка **5. Анализ письма** → **Открыть .eml…** → `phishing-sample.eml`, в поле «Свои домены» — `contoso.kz`.
2. **IOC письма → Охота** — адреса, домены и IP письма перейдут на вкладку 4.
3. Или на вкладке 4 вставьте содержимое `iocs-sample.txt` в поле IOC (поиск в кэше требует загруженного журнала,
   то есть подключения к Exchange).
