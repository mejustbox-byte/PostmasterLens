# Охота по расписанию и выгрузка в SIEM (`-Hunt`)

Режим `-Hunt` выполняет основные проверки без окна и без участия человека: подходит для Планировщика заданий
Windows. Результаты сохраняются в отдельную папку в виде CSV, HTML-сводки и файлов для SIEM (JSONL и CEF), а код
выхода показывает, есть ли находки.

## Что выполняется

| Шаг | Что делает | Файл |
|---|---|---|
| Журнал доставки | RECEIVE, DELIVER, SEND, FAIL за последние `-Days` суток со всех транспортных серверов | — (используется ниже) |
| Кампании | одна тема у 10 и более получателей; ВНИМАНИЕ, если 20+ получателей от 1–2 доменов | `hunt_campaigns.csv` |
| Похожие домены | lookalike своих и партнёрских доменов | `hunt_lookalikes.csv` |
| Новые домены | впервые появившиеся за последние сутки периода (не больше 24 ч, не больше половины периода) | `hunt_newdomains.csv` |
| Всплески исходящих | порог 100 внешних получателей | `hunt_outbound.csv` |
| Свои домены с внешних IP | подмена своего домена или SMTP AUTH из интернета | `hunt_external_ip.csv` |
| Список IOC | совпадения журнала с постоянным списком IOC | `hunt_watchlist.csv` |
| Закрепление и конфигурация | всё с вкладки 9 (правила входящих — только с `-InboxRules`) | `config.csv` |
| Изменения с прошлого снимка | сравнение с последним снимком, затем сохранение нового | `config_diff.csv`, `snapshots\state_*.json` |
| Аудит администраторов | готовые правила по журналу аудита за период | `admin_audit.csv` |
| Итог | все находки с оценкой ВНИМАНИЕ или РИСК | `findings.csv`, `findings.jsonl`, `findings.cef`, `summary.html` |

Каждый шаг выполняется независимо: если для шага нет прав, он записывается как ошибка, остальные продолжаются.

## Параметры

| Параметр | Значение по умолчанию | Описание |
|---|---|---|
| `-Hunt` | — | включает режим |
| `-Server` | из `settings.json` | FQDN сервера Exchange |
| `-Days` | 1 | за сколько суток смотреть журнал доставки и аудит |
| `-Internal` | принятые домены Exchange | свои домены через запятую |
| `-Partners` | из `settings.json` | партнёрские домены и бренды для поиска похожих |
| `-Trusted` | из `settings.json` | доверенные учётки (ОИБ, системы архивации): их выгрузки PST и назначения ролей не считаются подозрительными |
| `-InboxRules` | выкл. | читать правила входящих всех ящиков (долго) |
| `-RulesLimit` | 500 | не больше скольких ящиков читать с `-InboxRules` |
| `-Https` | выкл. | подключаться по HTTPS |
| `-ResultDir` | `Документы\PostmasterLens` | папка результатов, протокола, списка IOC и снимков |
| `-WatchList` | `<ResultDir>\ioc_watchlist.csv` | путь к постоянному списку IOC (например, общий файл ОИБ) |

Пароль не передаётся и не хранится: подключение выполняется под учётной записью, от имени которой запущено задание
(Kerberos). Лучше всего — **gMSA** (групповая управляемая учётная запись службы): у неё нет пароля, который можно
украсть или забыть сменить.

Коды выхода: `0` — находок нет, `2` — есть ВНИМАНИЕ, `3` — есть РИСК, `1` — ошибка (например, нет подключения).

## Пример запуска вручную

```
powershell -NoProfile -ExecutionPolicy Bypass -File C:\Tools\PostmasterLens\PostmasterLens.ps1 -Hunt -Server mail01.contoso.kz -Days 1 -Internal contoso.kz -Partners partner.ru -Trusted "OIB-Audit, svc_backup" -ResultDir D:\OIB\PostmasterLens
```

В консоли видны шаги и итог:

```
PostmasterLens 2.0 — охота по расписанию: mail01.contoso.kz, период 06.12.2026 06:00 – 07.12.2026 06:00
  Журнал доставки ...
  Кампании ...
    строк: 3, находок: 1
  ...
Итого: находок 7 (РИСК: 2), ошибок шагов: 0. Результаты: D:\OIB\PostmasterLens\hunt_20261207_060002
```

## Настройка Планировщика заданий с gMSA

1. Администратор домена создаёт gMSA и разрешает её использовать на компьютере ОИБ (пример, имена свои):
   ```powershell
   New-ADServiceAccount -Name gmsa-pml -DNSHostName gmsa-pml.contoso.kz -PrincipalsAllowedToRetrieveManagedPassword "PC-OIB01$"
   ```
   На компьютере ОИБ: `Install-ADServiceAccount gmsa-pml` и проверка `Test-ADServiceAccount gmsa-pml` (должно быть `True`).
2. Администратор Exchange выдаёт `CONTOSO\gmsa-pml$` те же роли, что учётке ОИБ, кроме Mailbox Import Export и
   Mailbox Search — для охоты они не нужны (см. [rbac.md](rbac.md)), и разрешает удалённый PowerShell:
   `Set-User gmsa-pml$ -RemotePowerShellEnabled $true`.
3. Папка результатов: gMSA — «Изменение», ОИБ — «Чтение», администраторам Exchange доступа нет.
4. Задание создаётся так (PowerShell от имени администратора компьютера):
   ```powershell
   $a = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument '-NoProfile -ExecutionPolicy Bypass -File C:\Tools\PostmasterLens\PostmasterLens.ps1 -Hunt -Server mail01.contoso.kz -Days 1 -Internal contoso.kz -ResultDir D:\OIB\PostmasterLens'
   $t = New-ScheduledTaskTrigger -Daily -At 06:00
   $p = New-ScheduledTaskPrincipal -UserId 'CONTOSO\gmsa-pml$' -LogonType Password
   Register-ScheduledTask -TaskName 'PostmasterLens Hunt' -Action $a -Trigger $t -Principal $p
   ```
   `-LogonType Password` для gMSA означает «пароль берётся из AD», вводить его не нужно.
5. Проверка: `Start-ScheduledTask 'PostmasterLens Hunt'`, затем посмотреть папку `hunt_*` и `log_*.txt`.
   «Результат последнего запуска» в Планировщике — это код выхода: `0x2` и `0x3` означают находки, а не ошибку.

Файл скрипта и папку с ним защитите от записи всеми, кроме ОИБ: задание выполняет то, что лежит в файле.
SHA256 скрипта записывается в `summary.html`.

## Передача в SIEM

`findings.jsonl` — одна находка в строке (UTF-8 без BOM):

```json
{"time":"2026-12-07T06:01:12+05:00","product":"PostmasterLens","version":"2.0","host":"PC-OIB01","check":"config","title":"Закрепление и конфигурация","severity":"high","verdict":"РИСК","details":"Категория=Правило транспорта; Объект=Sync; Детали=состояние: Enabled; копирует или перенаправляет письма наружу: collector@protonmail.com; ..."}
```

`findings.cef` — то же в формате CEF (для ArcSight, QRadar, MaxPatrol SIEM, KUMA и т. п.):

```
CEF:0|PostmasterLens|PostmasterLens|2.0|config|Закрепление и конфигурация|8|rt=1796608872000 dvchost=PC-OIB01 msg=РИСК: Категория\=Правило транспорта; Объект\=Sync; ...
```

| Поле | Значение |
|---|---|
| `check` / Signature ID | `hunt_campaigns`, `hunt_lookalikes`, `hunt_newdomains`, `hunt_outbound`, `hunt_external_ip`, `hunt_watchlist`, `config`, `config_diff`, `admin_audit` |
| `severity` / Severity | `high` = 8 (РИСК), `medium` = 5 (ВНИМАНИЕ) |

Как забирать: агент SIEM (Winlogbeat/Filebeat, NXLog, агент KUMA и т. п.) читает `hunt_*\findings.jsonl` или
`findings.cef` из папки результатов. Программа сама в сеть ничего не отправляет.

## Ограничения

- Пороги охоты в этом режиме фиксированы (10 получателей для кампании, 100 — для исходящих).
- Журнал доставки за много дней большой: для ежедневного задания достаточно `-Days 1`; задание раз в неделю — `-Days 7`.
- Правила входящих всех ящиков (`-InboxRules`) — долго; запускайте их отдельным заданием реже (например, раз в неделю).
- Первый запуск не находит «изменений»: снимка для сравнения ещё нет, он сохраняется в конце.
