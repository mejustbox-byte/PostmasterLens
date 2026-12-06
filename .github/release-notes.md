Выпуск PostmasterLens {{VERSION}} — инструмента с графическим интерфейсом для расследования почтовых инцидентов и охоты за угрозами в Microsoft Exchange Server (on-premises).

## Файлы

| Файл | Что это |
|---|---|
| `PostmasterLens-{{TAG}}-windows.zip` | **полный пакет**: `PostmasterLens.exe`, скрипт `PostmasterLens.ps1`, файлы запуска `.cmd`, документация, примеры |
| `PostmasterLens-{{TAG}}-exe.zip` | только exe в архиве (если браузер не даёт скачать `.exe` напрямую) |
| `PostmasterLens.exe` | только exe |
| `SHA256SUMS.txt` | контрольные суммы файлов |

## Требования

- Windows 10/11 или Windows Server, **Windows PowerShell 5.1** и .NET Framework 4.x (есть в Windows по умолчанию).
- Доменный компьютер, учётка с ролями Exchange — см. `docs/rbac.md`.

## Запуск

1. Распакуйте `PostmasterLens-{{TAG}}-windows.zip`, например в `C:\Tools\PostmasterLens`.
2. Запустите `PostmasterLens.exe` (или `PostmasterLens.cmd`).
3. Первый запуск лучше сделать через `PostmasterLens-debug.cmd`: самопроверка и видимая консоль.

Параметры командной строки (`-SelfTest`, `-AnalyzeEml`, `-Hunt`, `-Screenshots`) поддерживает только `PostmasterLens.ps1`, не exe. Охота по расписанию для SIEM — `docs/scheduled-hunt.md`.

## Проверка подлинности

exe собран в GitHub Actions из коммита `{{COMMIT}}` встроенным в Windows компилятором C#; внутри — тот же `PostmasterLens.ps1`. Перед сборкой пройдены самопроверка ({{SELFTEST}}) и анализ тестового письма.

```
Скрипт:  {{SCRIPT_SHA}}  PostmasterLens.ps1
EXE:     {{EXE_SHA}}  PostmasterLens.exe
```

Проверить на Windows: `Get-FileHash .\PostmasterLens.exe`.

## ⚠️ Важно

- **exe не подписан.** SmartScreen, антивирус или AppLocker могут его заблокировать. Тогда подпишите корпоративным сертификатом (`docs/build-exe.md`) или используйте `PostmasterLens.cmd` — функциональность та же.
- **С настоящим Exchange программа ещё не проверялась** (первый тест — 07.12.2026, `docs/test-plan-2026-12-07.md`). После теста обновите этот абзац в `.github/release-notes.md`.

Что изменилось — в `CHANGELOG.md`.
