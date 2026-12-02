Keenetic DNS List Cleaner

**v1.0.0** - Validate and normalize DNS-based routing lists
(`object-group fqdn`) on **KeeneticOS 5.1+** routers.

- Platform: Windows 10 / 11
- Runtime: Windows PowerShell 5.1+
- Dependencies: none
- Router: KeeneticOS 5.1+ with DNS-based routes configured

A lightweight PowerShell tool that connects to a Keenetic router through its
native RCI/REST web-UI API, downloads every domain list used by **DNS-based
routes**, cleans it up, and writes ready-to-upload text files. The router
configuration is **never modified automatically** - re-uploading cleaned
lists is a deliberate manual step in the KeeneticOS web UI.

---

## What it does

1. **Connects** to the router via the standard RCI API (`/auth`
   challenge-response; HTTP Basic as fallback).
2. **Downloads** all `object-group fqdn` lists (domains and IP/CIDR entries)
   with their route bindings.
3. **Normalizes** every entry: strips protocols, paths, ports and quotes;
   lowercases; converts IDN to punycode; rejects `*`.
4. **Deduplicates** case-insensitively and removes subdomains covered by a
   parent domain (public-suffix aware, so `co.uk` never swallows
   `domain.co.uk`).
5. **Verifies DNS** (A / AAAA / NS, parallel workers, configurable servers
   and timeout).
6. **Optionally removes** IP/CIDR entries covered by a wider subnet.
7. **Writes** `<list>_cleaned.txt`, `<list>_deleted.txt` and a detailed
   `report.csv`.

---

## Quick start

Launch the GUI:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\KeeneticDnsCleaner.ps1
```

Headless self-test (no router, no GUI; exit code 0 = PASS):

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\KeeneticDnsCleaner.ps1 -SelfTest
```

No router available? Press **Demo** in the GUI - built-in test lists exercise
every class of problem without a Keenetic device.

---

## Requirements

- OS: Windows 10 / 11
- Runtime: Windows PowerShell 5.1 or newer (ships with the OS)
- Dependencies: none (no modules, no extra interpreters)
- Router: KeeneticOS 5.1+ with the DNS-based routes feature configured
- Credentials: administrator login and password, used **in memory only**
  (never written to disk or to logs)

---

## List names - friendly vs. internal

KeeneticOS stores the name you type in the web UI as the group **Description**
and auto-generates the internal name (`domain-list1`, `domain-list2`, ...).

| Displayed in GUI | Stored on router | Used for |
| --- | --- | --- |
| Friendly name (Description) | `description "My Streaming"` | UI labels, output file names |
| Internal name | `object-group fqdn domain-list1` | `report.csv` ("Internal name"), exact mapping back to the router |

When the two differ, both are shown: `My Streaming (domain-list1)`.

---

## Output files (per run)

Output folder: `Documents\KeeneticDnsCleaner\<YYYY-MM-DD_HH-MM-SS>\`

| File | Contents | Upload back? |
| --- | --- | :---: |
| `<list>_cleaned.txt` | Cleaned list, one entry per line, UTF-8 with BOM. | Yes |
| `<list>_deleted.txt` | Removed entries with reason: `entry<TAB>reason<TAB>details` plus header. Created only when something was removed. | No |
| `report.csv` | Per-entry report for every list: list, internal name, raw entry, normalized, type, status, reason, details (`;`-separated, UTF-8 BOM). | No |
| `check_run.log` | Full run journal. | No |

---

## Check settings (in the GUI)

| Setting | Default | Notes |
| --- | --- | --- |
| DNS servers | `8.8.8.8, 1.1.1.1` | Comma-separated |
| Query timeout | 3 s | Per query |
| Attempts per domain | 2 | Anti false-positive |
| Parallel threads | 30 | DNS workers |
| Exclude dead domains | On | A / AAAA / NS |
| Remove `*` entries | On | Forbidden in KeeneticOS |
| Remove IPs covered by wider subnet | On | IPv4 and IPv6 |

---

## Safety notes

- **Router config is never modified** - you re-upload cleaned lists manually.
- **Password lives in memory only**; it is never persisted or logged.
- **HTTPS uses the router's self-signed certificate** - accepted for the
  session only.
- **Full log** of every run is written to `check_run.log` and to the GUI
  journal panel.

---

## Project

- Author: Andrew Afanasiev - `AfanasievAA@yandex.ru`
- Source: https://github.com/AfanasievAA/KeeneticDnsCleaner

# Keenetic DNS List Cleaner

**v1.0.0** - Проверка и нормализация списков DNS-маршрутизации
(`object-group fqdn`) на роутерах **KeeneticOS 5.1+**.

- Платформа: Windows 10 / 11
- Среда: Windows PowerShell 5.1+
- Зависимости: нет
- Роутер: KeeneticOS 5.1+ с настроенной функцией «Маршруты на основе DNS»

Лёгкий инструмент на PowerShell: подключается к роутеру Keenetic через
штатный RCI/REST API веб-интерфейса, выгружает все списки, привязанные к
**маршрутам на основе DNS**, наводит порядок и сохраняет готовые к загрузке
текстовые файлы. Конфигурация роутера **никогда не меняется автоматически** -
загрузка очищенных списков обратно выполняется вручную в веб-интерфейсе.

---

## Что делает программа

1. **Подключение** к роутеру через штатный RCI API (`/auth`
   challenge-response, резервно HTTP Basic).
2. **Выгрузка** всех списков `object-group fqdn` (домены и IP/CIDR) с их
   привязками к политикам.
3. **Нормализация** записей: убирает протоколы, пути, порты и кавычки;
   приводит к нижнему регистру; конвертирует IDN в punycode; отклоняет `*`.
4. **Дедупликация** без учёта регистра и удаление поддоменов, покрытых
   родительским доменом (с учётом многоуровневых зон: `co.uk` не «съедает»
   `domain.co.uk`).
5. **DNS-проверка** (A / AAAA / NS, параллельные потоки, настраиваемые
   серверы и таймаут).
6. **Опциональное удаление** IP/CIDR, покрытых более широкой подсетью.
7. **Сохранение** результатов: `<список>_cleaned.txt`,
   `<список>_deleted.txt`, подробный `report.csv`.

---

## Быстрый старт

Запуск GUI:

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\KeeneticDnsCleaner.ps1
```

Самопроверка без роутера и без GUI (код выхода 0 = PASS):

```powershell
powershell.exe -ExecutionPolicy Bypass -File .\KeeneticDnsCleaner.ps1 -SelfTest
```

Нет роутера под рукой? Нажмите **Demo** в интерфейсе - встроенные тестовые
списки покрывают все классы проблем, разбираемых программой.

---

## Требования

- ОС: Windows 10 / 11
- Среда: Windows PowerShell 5.1 или новее (входит в состав ОС)
- Зависимости: нет (ни модулей, ни сторонних интерпретаторов)
- Роутер: KeeneticOS 5.1+ с настроенной функцией «Маршруты на основе DNS»
- Учётные данные: логин и пароль администратора, **только в памяти**
  (не сохраняются на диск и не пишутся в логи)

---

## Имена списков - «человеческое» и внутреннее

KeeneticOS хранит введённое в веб-интерфейсе имя как **Description** группы,
а внутреннее имя генерируется автоматически (`domain-list1`, `domain-list2`, ...).

| Отображается в GUI | Хранится на роутере | Используется |
| --- | --- | --- |
| Человеческое имя (Description) | `description "Мой стриминг"` | Подписи в GUI, имена файлов результатов |
| Внутреннее имя | `object-group fqdn domain-list1` | `report.csv` (колонка «Internal name»), точное сопоставление с роутером |

Если имена различаются, показываются оба: `Мой стриминг (domain-list1)`.

---

## Файлы результатов (за каждый запуск)

Папка: `Documents\KeeneticDnsCleaner\<ГГГГ-ММ-ДД_ЧЧ-ММ-СС>\`

| Файл | Содержимое | Загружать обратно? |
| --- | --- | :---: |
| `<список>_cleaned.txt` | Очищенный список, по одной записи на строку, UTF-8 с BOM. | Да |
| `<список>_deleted.txt` | Удалённые записи с причиной: `запись<TAB>причина<TAB>детали` плюс шапка. Создаётся, только если были удаления. | Нет |
| `report.csv` | Подробный отчёт по каждой записи всех списков: список, внутреннее имя, исходная запись, нормализованная, тип, статус, причина, детали (разделитель `;`, UTF-8 BOM). | Нет |
| `check_run.log` | Полный журнал запуска. | Нет |

---

## Настройки проверки (в интерфейсе)

| Настройка | По умолчанию | Примечание |
| --- | --- | --- |
| DNS-серверы | `8.8.8.8, 1.1.1.1` | Через запятую |
| Таймаут запроса | 3 с | На один запрос |
| Попыток на домен | 2 | Защита от ложных срабатываний |
| Параллельных потоков | 30 | DNS-воркеры |
| Исключать «мёртвые» домены | Вкл. | A / AAAA / NS |
| Удалять записи с `*` | Вкл. | Запрещены в KeeneticOS |
| Удалять IP, покрытые более широкой подсетью | Вкл. | IPv4 и IPv6 |

---

## Безопасность

- **Конфигурация роутера не меняется** - очищенные списки загружаются
  вручную.
- **Пароль хранится только в памяти**; никогда не пишется на диск и в
  логи.
- **HTTPS использует самоподписанный сертификат роутера** - принимается
  только в рамках текущей сессии.
- **Полный журнал** каждого запуска пишется в `check_run.log` и в панель
  журнала GUI.

---

## Проект

- Автор: Афанасьев Андрей - `AfanasievAA@yandex.ru`
- Репозиторий: https://github.com/AfanasievAA/KeeneticDnsCleaner