# Сборка exe

## Почему основа — PowerShell

- У Exchange on-premises нет другого интерфейса к журналу доставки, ролям RBAC, Search-Mailbox и выгрузкам PST, кроме
  удалённого PowerShell. Программа на C# всё равно запускала бы внутри те же командлеты: переписывание не добавило бы
  возможностей, а прибавило бы риск.
- Скрипт открыт для проверки — для инструмента ОИБ это важно. Его можно прочитать и поправить на месте.
- Неподписанные самодельные exe чаще блокируют антивирус, EDR и AppLocker, чем скрипты.

Exe удобен, если нужен запуск двойным щелчком «как у программы», без `ExecutionPolicy`. Поэтому он собирается из того же
скрипта, без отдельного кода программы.

## Как собрать

В **Windows PowerShell 5.1** (не PowerShell 7):

```powershell
cd C:\Tools\PostmasterLens
powershell -ExecutionPolicy Bypass -File .\Build-Exe.ps1
```

Что происходит:

1. Прогоняется самопроверка (`-SelfTest`). Если есть ошибки, exe не собирается.
2. Компилятор C# из состава Windows (`C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe`) собирает
   `launcher\Launcher.cs`, а `PostmasterLens.ps1` встраивается в exe как ресурс. Интернет и сторонние программы (PS2EXE
   и т. п.) не нужны.
3. В `build_info.txt` записываются дата, кто собирал, SHA256 скрипта и SHA256 exe.

Пример вывода (из CI):

```
Самопроверка скрипта...
PostmasterLens 1.0 — самопроверка
...
Итого: 43 OK, 0 FAIL
Компиляция: C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe
Сборка:  06.12.2026 16:56:58  ...
Скрипт:  A8274562E556F09D256E114D23002C2C9DB86FC2623803AC151265B07B818464  PostmasterLens.ps1
EXE:     E62BA45C1EF6D800C06577D7BE96554A2B38FD6F54DA7AF8FC62ED3A287AD787  PostmasterLens.exe
```

Готовый exe также собирается в CI при каждом изменении: GitHub → Actions → нужный запуск → Artifacts →
`PostmasterLens-exe`.

## Как работает exe

`PostmasterLens.exe` — тонкая оболочка: при запуске создаёт среду Windows PowerShell 5.1 внутри своего процесса
и выполняет встроенный скрипт. Поведение то же, что у `PostmasterLens.cmd`. Отличия:

- параметры командной строки (`-SelfTest`, `-Screenshots`, `-AnalyzeEml`) exe не принимает — для них запускайте `.ps1`;
- ошибки, которые не удалось показать в окне, пишутся в `Документы\PostmasterLens\exe_errors.txt`;
- политика выполнения для встроенного скрипта не применяется (иначе Import-PSSession не сможет загрузить командлеты Exchange).

Проверить, что в exe тот же скрипт: сравните SHA256 `PostmasterLens.ps1` с хэшем в `build_info.txt`.

## Подпись и блокировки

- Если антивирус или AppLocker блокирует неподписанный exe, подпишите его корпоративным сертификатом подписи кода:
  ```powershell
  $cert = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Select-Object -First 1
  Set-AuthenticodeSignature .\PostmasterLens.exe $cert -TimestampServer http://timestamp.digicert.com
  ```
  (сервер меток времени — тот, что принят в организации).
- Если на компьютере включён **ограниченный языковой режим** PowerShell (WDAC/AppLocker), окна WinForms не создаются ни
  в exe, ни в скрипте. Тогда программу нужно разрешить политикой (подписью) — обход здесь не предусмотрен.

## Отдельная программа на C#

Имеет смысл на втором этапе: для проверки вложений прямо в ящиках через EWS (скачать вложение, посчитать хэш,
передать в песочницу). Для этого нужна роль ApplicationImpersonation, которой сейчас нет в согласованном наборе.
