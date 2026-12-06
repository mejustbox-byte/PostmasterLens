# Для разработчиков

## Устройство

Вся программа — один файл `PostmasterLens.ps1` для Windows PowerShell 5.1 и WinForms. Разделы файла
(отмечены строками `# ====`):

| Раздел | Что внутри |
|---|---|
| Вспомогательное | протокол с хэш-цепочкой (`Write-AppLog`, `Test-LogChain`), разбор списков, свой/чужой домен, частные IP, «худшая» оценка, доверенные учётки |
| Похожие домены | расстояние Левенштейна, «скелет» по похожим символам, punycode, `Test-Lookalike` |
| Журнал доставки | `Get-Track` по всем транспортным серверам, маршрут, охват |
| Охота по кэшу журнала | кампании, топ отправителей, похожие и новые домены, всплески исходящих, свои домены с внешних IP, ошибки |
| IOC | определение типа (в т. ч. SHA256), снятие «обезвреживания» (`hxxp`, `[.]`), поиск в кэше, постоянный список `ioc_watchlist.csv` |
| Разбор заголовков / .eml / вложений | MIME, кодировки, ссылки, вложения по содержимому — `Get-MailAnalysis`; zip (stored/deflate), ISO9660/Joliet, OneNote, YARA — `Test-Attachment` |
| Поиск в ящиках / выгрузка | KQL, ContentFilter для PST, Search-Mailbox |
| Ящики, аудит | компрометация, пересылка (`ConvertTo-RuleData`, `Get-InboxRuleRisk`), аудит админов (`Get-AdminAuditEntries`, правила `Find-SuspiciousAdmin`) и ящиков |
| Закрепление и конфигурация | `Get-ConfigState` (сбор), `Get-ConfigFindings` (оценка), `Get-ExchangeBuildStatus`, снимки `Save-/Read-ConfigSnapshot`, `Compare-ConfigState` |
| Подключение, права, настройки | удалённый PowerShell Exchange, проверка RBAC, `settings.json` |
| Отчёт, охота по расписанию | `New-IncidentReport` (HTML), `Get-EvidenceRows`, находки для SIEM (`Write-HuntOutputs`: JSONL, CEF, CSV), `Invoke-HeadlessHunt` |
| Демо-данные, самопроверка | вымышленные данные и проверки `-SelfTest` |
| Интерфейс | форма, вкладки, таблицы с фильтром, контекстное меню, демо-режим `-Screenshots` |

Функции анализа не трогают интерфейс и Exchange: получают данные и возвращают строки (`pscustomobject`). Поэтому их
можно проверять без сервера.

## Режимы запуска

| Параметр | Что делает | Код выхода |
|---|---|---|
| *(нет)* | обычное окно | — |
| `-SelfTest` | проверки логики без Exchange и без окна | 0 — всё OK, 1 — есть FAIL |
| `-AnalyzeEml <файл> [-Internal …] [-Partners …]` | анализ письма в консоли | 0 OK, 2 ВНИМАНИЕ, 3 РИСК, 1 ошибка |
| `-Hunt -Server <FQDN> [-Days N] [-Internal …] [-Partners …] [-Trusted …] [-InboxRules] [-RulesLimit N] [-Https] [-ResultDir …] [-WatchList …]` | охота по расписанию без окна ([scheduled-hunt.md](scheduled-hunt.md)) | 0 нет находок, 2 ВНИМАНИЕ, 3 РИСК, 1 ошибка |
| `-Screenshots <папка>` | окно с демо-данными, PNG каждой вкладки и `report-demo.html`, закрытие | 0 / 1 |

В режимах `-SelfTest` и `-Screenshots` результаты пишутся во временную папку `%TEMP%\PostmasterLens-selftest`, а
`settings.json` пользователя не читается.

## Правила для правок

- **Кодировка:** UTF-8 с BOM, CRLF. Иначе PowerShell 5.1 неверно читает кириллицу. `.gitattributes` задаёт CRLF.
- **Только PowerShell 5.1:** без `??`, `?.`, тернарного оператора, `ForEach-Object -Parallel`, `ConvertFrom-Json -AsHashtable`.
- **Имена переменных не различают регистр:** `$S` и `$s` — одна переменная.
- **В строках:** `"$name:"` — ошибка (воспринимается как диск/область), пишите `"${name}:"`; так же `"${x}?"`.
- **Списки:** `@($list)` над `List[object]` в 5.1 может дать «Argument types do not match» — возвращайте `.ToArray()`.
- **Один объект — не массив:** у одиночного `pscustomobject` в 5.1 нет `.Count`; результат функции или `& $sb`,
  который может вернуть одну строку, оборачивайте в `@(...)`.
- **Параметры скрипта и переменные `$script:`** — одно пространство имён: параметр `-OutDir` перекрыл бы
  `$script:OutDir`, поэтому папка результатов задаётся параметром `-ResultDir`.
- **Протокол:** пишите только через `Write-AppLog`, иначе нарушится хэш-цепочка.
- **Командлеты Exchange** появляются только после подключения; перед вызовом проверяйте `Has-Cmd 'Имя-Командлета'`
  и сообщайте, какой роли не хватает.
- **Длинные операции** — через `Invoke-Ui` (курсор, статус, протокол, перехват ошибок, защита от повторного нажатия).
- **Новая проверка логики** — добавьте её в `Invoke-SelfTest` (`Check (условие) 'название'`).
- **Новая вкладка или кнопка** — добавьте демо-данные в `Invoke-DemoCapture`, чтобы она попала в снимки.
- **Ничего во внешние сервисы:** никаких запросов в интернет из программы.

## Проверка изменений

Локально (Windows):

```powershell
# синтаксис
$e = $null; [void][System.Management.Automation.Language.Parser]::ParseFile("$PWD\PostmasterLens.ps1", [ref]$null, [ref]$e); $e
# логика
powershell -NoProfile -ExecutionPolicy Bypass -File .\PostmasterLens.ps1 -SelfTest
# интерфейс
powershell -NoProfile -ExecutionPolicy Bypass -STA -File .\PostmasterLens.ps1 -Screenshots .\shots
```

## CI (GitHub Actions)

`.github/workflows/ci.yml`, раннер `windows-latest`, Windows PowerShell 5.1:

1. Синтаксис всех `.ps1` парсером PowerShell.
2. `-SelfTest` — должно быть 0 FAIL (90 проверок).
3. `-AnalyzeEml examples/phishing-sample.eml` — ожидается код 3 (РИСК).
4. `-Hunt` без сервера — ожидается код 1 (проверка разбора параметров и обработки ошибки).
5. Разрешение экрана 1920×1080 и `-Screenshots` — не меньше 18 снимков и `report-demo.html`.
6. `Build-Exe.ps1` — сборка exe.
7. Артефакты: `screenshots` (PNG и HTML) и `PostmasterLens-exe` (exe + `build_info.txt`).

Встроенные скрипты шагов CI сохраняются раннером без BOM, поэтому сообщения в них — только латиницей.

Релиз по тегу `v*` собирает отдельный сценарий `.github/workflows/release.yml` — см. [build-exe.md](build-exe.md#выпуск-релиза).

Обновить снимки в `docs/screenshots`: скачать артефакт `screenshots` последнего зелёного запуска и заменить файлы.
`19-otchet.png` — снимок `report-demo.html` в браузере (Playwright/Chromium, окно 1280×900).

## Exe

`launcher/Launcher.cs` (C# 5, компилятор `csc.exe` из .NET Framework 4.x): создаёт пространство выполнения PowerShell
в своём процессе (STA, ExecutionPolicy Bypass), читает скрипт из встроенного ресурса и выполняет его. Подробно —
[build-exe.md](build-exe.md).

## Идеи на следующие версии

- Поиск через New-ComplianceSearch для сборок Exchange, где нет Search-Mailbox.
- Проверка вложений прямо в ящиках через EWS (нужна роль ApplicationImpersonation) — сознательно не делается.
- Пороги охоты в настройках вместо констант в коде (в т. ч. для `-Hunt`).
- Таблица сборок Exchange с номерами обновлений безопасности (сейчас — только сроки поддержки).
- Сравнение с прошлым периодом («новые» отправители относительно базовой недели).
