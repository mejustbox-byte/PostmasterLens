# Роли Exchange (RBAC): что просить у администраторов

PostmasterLens работает только с теми командлетами, которые разрешены учётке. Кнопки, для которых нет роли, сообщают
об этом при нажатии; остальное продолжает работать. Что выдано на самом деле, показывает вкладка **1. Права**.

## Нужные роли

| Роль Exchange | Что даёт | Командлеты | Вкладки |
|---|---|---|---|
| **View-Only Recipients** | поиск ящиков, свойства (пересылка), делегирование | Get-Mailbox, Get-MailboxPermission, Get-RecipientPermission | 6 |
| **View-Only Configuration** | свои (принятые) домены, список транспортных серверов | Get-AcceptedDomain, Get-TransportService | 1, 2, 4 |
| **Message Tracking** | журнал доставки | Get-MessageTrackingLog | 2, 3, 4 |
| **Mailbox Search** | поиск по содержимому ящиков, копия найденного в ящик-доказательство | Search-Mailbox, New-MailboxSearch | 6 |
| **Mailbox Import Export** | выгрузка в PST; **удаление** найденных писем | New/Get/Remove-MailboxExportRequest, Search-Mailbox -DeleteContent | 6, 7 |
| **View-Only Audit Logs** | журнал действий администраторов, аудит доступа к ящикам | Search-AdminAuditLog, Search-MailboxAuditLog | 8 |
| Mail Recipients *(по желанию)* | правила входящих при проверке на компрометацию, если Get-InboxRule не входит в View-Only Recipients в вашей версии | Get-InboxRule | 6 |

`Mail Recipients` даёт и права на изменение получателей. Если это нежелательно, администратор может создать
собственную роль только с `Get-InboxRule` (New-ManagementRole на основе Mail Recipients с удалением лишних командлетов).

## Как выдать (выполняет администратор Exchange)

Удобнее всего — отдельная группа ролей:

```powershell
New-RoleGroup -Name "OIB-Audit" -Members adm_<логин> -Roles `
  "View-Only Recipients","Message Tracking","View-Only Configuration",
  "Mailbox Search","Mailbox Import Export","View-Only Audit Logs"
```

Проверка:

```powershell
Get-ManagementRoleAssignment -RoleAssignee adm_<логин> | Format-Table Role, RoleAssigneeName
```

Особенности:

- **Mailbox Import Export по умолчанию никому не назначена**, даже Organization Management. Её назначают явно. Без неё
  нет выгрузки PST и удаления писем.
- После назначения ролей учётке нужно **переподключиться** («Отключиться» → «Подключиться»): новые командлеты
  появляются только в новой сессии. Иногда изменения применяются через несколько минут (репликация AD).
- Все действия, выполненные через эти роли, сами записываются в журнал аудита администраторов Exchange: работа ОИБ
  прозрачна и проверяема.

## Закрепление и конфигурация (версия 2.0)

Вкладка **9. Закрепление и конфигурация**, правила аудита и режим `-Hunt` только **читают** настройки. Нужные
командлеты обычно входят в **View-Only Configuration** и **View-Only Recipients**, но набор зависит от версии и CU
Exchange, поэтому проверьте их на вкладке 1 после подключения:

| Командлет | Что проверяется | Роль (обычно) |
|---|---|---|
| Get-TransportRule | правила транспорта | View-Only Configuration (или Transport Rules) |
| Get-JournalRule | правила журналирования | View-Only Configuration (или Journaling) |
| Get-SendConnector | коннекторы отправки | View-Only Configuration |
| Get-RemoteDomain | автопересылка на внешние домены | View-Only Configuration |
| Get-ManagementRoleAssignment | кому выданы ApplicationImpersonation, Mailbox Import Export, Mailbox Search | View-Only Configuration (или Role Management) |
| Get-ExchangeServer | версии серверов | View-Only Configuration |
| Get-WebServicesVirtualDirectory, Get-OwaVirtualDirectory, Get-EcpVirtualDirectory, Get-OabVirtualDirectory, Get-ActiveSyncVirtualDirectory | Extended Protection | View-Only Configuration |
| Get-SettingOverride | отключение AMSI и другие переопределения | View-Only Configuration (в Exchange 2016 CU21+/2019 CU11+) |
| Get-ExchangeCertificate | срок действия сертификатов | Exchange Server Certificates или View-Only Configuration |
| Get-InboxRule (по всем ящикам) | правила входящих | Mail Recipients или своя роль только с Get-InboxRule |

Если какого-то командлета нет, соответствующий раздел будет помечен «нет доступа», остальные проверятся.
**Никакие права на изменение для этих проверок не нужны** — не соглашайтесь на Organization Management «для удобства».

Для охоты по расписанию под gMSA достаточно View-Only Recipients, View-Only Configuration, Message Tracking и
View-Only Audit Logs (без Mailbox Search и Mailbox Import Export) — см. [scheduled-hunt.md](scheduled-hunt.md).

## Папка для PST

Выгрузку в PST пишет **сам Exchange** (служба Mailbox Replication на сервере), а не учётка ОИБ. Поэтому:

| Кому | Право на общую папку `\\сервер\папка` |
|---|---|
| группа **Exchange Trusted Subsystem** | «Изменение» (и на общий ресурс, и на NTFS) |
| учётка ОИБ | «Чтение» — чтобы снять SHA256 и забрать файл |

Путь указывается только как UNC (`\\fs01\oib-pst$`), не как локальный диск. Если программа пишет «папка не видна
с этого ПК», выгрузка всё равно может работать (Exchange видит папку со своих серверов), но хэш придётся снять позже.

## Ящик-доказательство

Для копирования найденных писем и для удаления (удаление всегда идёт с копией) нужен ящик, куда складываются копии:

- встроенный Discovery Search Mailbox или отдельный ящик ОИБ;
- у учётки ОИБ должно быть право FullAccess на этот ящик, чтобы просматривать собранное;
- в нём для каждого поиска создаётся папка (по умолчанию `PML_ггггММдд`) с подпапками по исходным ящикам.

## Аудит ящиков

Вкладка 8 «Доступ к ящику» показывает данные, только если аудит ящиков включён:

```powershell
Get-Mailbox user1 | Format-List AuditEnabled, AuditAdmin, AuditDelegate, AuditOwner
```

В новых версиях Exchange 2016/2019 он включён по умолчанию; в старых администратор включает его командой
`Set-Mailbox <ящик> -AuditEnabled $true`.

## Хранение данных в Exchange

| Данные | Сколько хранятся по умолчанию |
|---|---|
| Журнал доставки (Message Tracking) | ~30 дней или до 1000 МБ на сервер — что раньше |
| Журнал аудита администраторов | 90 дней |
| Аудит ящиков | 90 дней |

Нужные записи сохраняйте заранее: каждый результат программы сохраняется в CSV автоматически.
