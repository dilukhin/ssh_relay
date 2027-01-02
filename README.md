# ssh_relay

`ssh_relay.py` — локальный SSH-relay для коротких неинтерактивных команд, управляемых длительных удалённых задач и контролируемых передач файлов через заранее открытую именованную SSH-сессию.

Пользователь вручную запускает `daemon` и проходит SSH-аутентификацию. После этого CLI-агент, в частности OpenCode, работает только через локальный relay: `exec`/`sudo-exec` для коротких команд, `job` для длительных удалённых процессов и `upload`/`download` для передачи файлов. Для длительных операций root с версии 0.12.0 доступен отдельный `sudo-job` с наблюдением через systemd. Прямой `ssh` агенту не нужен.

Текущая версия: `0.20.1`.

Внутренняя структура:

* `ssh_relay.py` — основной CLI и фактическая semantic version;
* `ssh_relay_build.py` — build metadata, exact source SHA и canonical diagnostic identity установленного runtime;
* `ssh_relay_core.py` — daemon, reconnect, SFTP и базовый протокол коротких команд;
* `ssh_relay_session.py` — защита локальной регистрации живого daemon, безопасный retry `status`, подключение machine/receipt-слоёв и редукция известных relay-секретов в диагностике зависимостей;
* `ssh_relay_outcomes.py` — структурированные границы `not_started`/`unknown` и базовый JSON-контракт коротких команд;
* `ssh_relay_receipts.py` — safe risky receipt v1 и корреляция транзакций;
* `ssh_relay_p0_contract.py` — единый machine result для risky-команд, включая `partial_success`;
* `ssh_relay_jobs.py` — протокол управляемых длительных удалённых задач;
* `ssh_relay_transfers.py` — прогресс, чанки, таймауты и безопасные частичные файлы для длительных передач.

Каноническая спецификация машинного интерфейса находится в `MACHINE_CONTRACT.md`.

Короткие привилегированные проверки #58 находятся на **неактивном этапе**:
[граница доверия и контракт](docs/sudo_inspect_design_ru.md). Закрытый каталог
и подготовка намерения не дают права sudo; daemon безусловно отказывает в
`sudo_inspect`. Публичного `sudo-inspect`/`--enable-sudo-inspect` пока нет.
Существующий `sudo-exec` не является безопасной заменой этого допуска в OpenCode.

## Version и diagnostic identity

Для установленного runtime, собранного из Git commit, `ssh_relay --version` возвращает каноническую identity:

```text
ssh_relay MAJOR.MINOR.PATCH.<8hex>
```

Восемь hex-символов — только компактное представление. Полный 40-hex exact source SHA внедряется при сборке и остаётся authoritative provenance установленной копии; runtime не читает `.git` developer checkout при запуске. `ssh_relay doctor` печатает ту же identity и полный `Source SHA`.

Сборка из Git checkout использует exact `HEAD` и отклоняется при незакоммиченных изменениях tracked-файлов. Для сборки исходного архива без `.git` полный SHA нужно явно передать через `SSH_RELAY_SOURCE_SHA`; если provenance определить нельзя, production package не создаётся.

Обычный вызов установленной команды записывает identity один раз в отдельный локальный диагностический журнал, не добавляя banner в stdout/stderr команды и не нарушая machine JSON:

* Windows: `%LOCALAPPDATA%\ssh_relay\diagnostics.log`;
* Linux: `${XDG_STATE_HOME:-~/.local/state}/ssh_relay/diagnostics.log`.

Запись содержит время UTC, canonical identity, полный source SHA и PID. В неё не включаются argv, удалённая команда, stdout/stderr, session token и другие секреты. Ошибка записи диагностического журнала не меняет результат рабочей операции.

`py .\ssh_relay.py` остаётся source-entrypoint для разработки и проверок. Canonical build identity установленной Git-sourced копии проверяется через штатную команду `ssh_relay`.

## Возможности

* именованные SSH-сессии с парольной или key/certificate-аутентификацией;
* обязательная проверка host key через доверенный `known_hosts`;
* `exec` для коротких команд с раздельными stdout/stderr и исходным exit code;
* `sudo-exec` для коротких команд и `sudo-job` для длительных заданий при явном `daemon --enable-sudo`;
* `exec --json` и `sudo-exec --json` с машинно различимыми исходами `succeeded`, `not_started`, `command_failed`, `partial_success`, `unknown`;
* safe `--risky` receipt без полного текста команды, stdout/stderr и session token;
* `transaction_id`, заранее созданный `receipt_id`, `command_hash` и `receipt_hash` для risky-корреляции;
* `job start/status/tail/wait/stop/list` для длительных неинтерактивных процессов;
* `download` и `upload` одного обычного файла через активное соединение;
* наблюдаемый прогресс длительной передачи без чтения всего файла в память;
* общий аварийный timeout и отдельный timeout отсутствия прогресса;
* безопасные `.ssh-relay.part`, которые не выглядят как готовый файл;
* SSH keepalive и автоматический reconnect с backoff `1, 2, 5, 10, 30` секунд;
* сохранение session-файла при неоднозначной локальной ошибке и восстановление исчезнувшей регистрации живым daemon;
* локальный TCP-server только на `127.0.0.1` и токен сессии;
* `status`, `status --all`, `list`, `stop`, `stop --all`.

## Ключевое различие: `job` и file transfer

`job` управляет удалённым процессом. После подтверждённого старта такой процесс может продолжать работать независимо от управляющего SSH-канала. Поэтому сборки, CTest и другие длительные процессы запускаются через `job`.

Для передачи файлов relay использует активное SSH-соединение, счётчик прогресса, таймауты и временные файлы. Для Linux и Windows без SFTP доступны скачивание и отправка через SSH exec.

## Длительные задания Windows

С версии 0.18.0 для Windows OpenSSH Server доступны `job start/status/wait/tail/stop` с параметром `--windows`. Владелец задаёт программы в `jobs.json` и запускает исполнитель вручную или через Планировщик. Например, `ssh_relay job start --windows --name win --job check01 check` ставит в очередь заранее настроенную проверку. После обрыва прочитайте `ssh_relay job status --windows --name win --job check01`. Не повторяйте запуск автоматически.

[Настройка обоих способов запуска, проверка и адресная отмена](docs/windows_jobs_ru.md).

## Ограничения

`exec` и `sudo-exec` предназначены только для коротких неинтерактивных команд. Не поддерживаются PTY, интерактивный stdin, редакторы, shell, `top`, `less`, `passwd`, повторные запросы пароля и потенциально большой вывод. Вывод ограничен 4 МиБ, время — `--command-timeout`.

Без `--windows` команда `job` поддерживает длительные **неинтерактивные** процессы на Linux/Ubuntu. Команды, которые самостоятельно daemonize и покидают process group job, не поддерживаются. Встроенный sudo-пароль daemon для long-job не используется.

`upload`/`download` работают только с обычными файлами, доступными текущему SSH-пользователю. Не поддерживаются каталоги, рекурсивная передача, специальные файлы, `sudo-upload` и `sudo-download`.

Докачка всегда требует явного выбора. Для Windows доступен `--resume` с проверкой SHA-256.

Machine JSON и safe receipt реализованы только для коротких `exec`/`sudo-exec`. Они не расширяют поддержку интерактивного stdin/PTY и не добавляют автоматический retry. `operation_status=unknown` и `partial_success` запрещено автоматически повторять.

## Требования

Локально:

* Windows, PowerShell или `cmd.exe`;
* Python 3.12+;
* `paramiko`.

Для удалённой Windows нужны OpenSSH Server и Python 3.12+ для передачи без SFTP. Для длительных заданий дополнительно нужен [исполнитель](docs/windows_jobs_ru.md).

Требования к удалённой Linux-системе:

* Linux/Ubuntu и SSH;
* POSIX shell;
* для `job`: Linux `/proc`, `setsid`, `base64`, `date`, `stat`, `tail`, `wc`;
* для `sudo-exec`: право выполнять нужные команды через `sudo`.

Установка зависимости:

```powershell
py -m pip install paramiko
```

## known_hosts

Relay не принимает неизвестный host key автоматически. До запуска добавьте проверенный ключ сервера в `%USERPROFILE%\.ssh\known_hosts` либо передайте отдельный файл через `--known-hosts`.

```powershell
New-Item -ItemType Directory -Force "$env:USERPROFILE\.ssh" | Out-Null
ssh-keyscan -H 198.51.100.42 | Out-File -Append -Encoding ascii "$env:USERPROFILE\.ssh\known_hosts"
ssh-keygen -lf "$env:USERPROFILE\.ssh\known_hosts"
```

Fingerprint, полученный через сеть, нужно сверить по доверенному каналу.

## Команды

```text
ssh_relay --version
ssh_relay doctor
py .\ssh_relay.py daemon [--name NAME] --host HOST --user USER [--port PORT] [-i PATH] [--ask-key-passphrase] [--known-hosts PATH] [--command-timeout SECONDS] [--download-timeout SECONDS] [--download-max-size SIZE] [--upload-timeout SECONDS] [--upload-max-size SIZE] [--enable-sudo] [--detach] [--detach-log PATH]
py .\ssh_relay.py exec [--name NAME] [--json] [--risky] [--receipt-path REMOTE_JSONL] [--transaction-id ID] [--change-target TEXT] [--change-description TEXT] "COMMAND"
py .\ssh_relay.py sudo-exec [--name NAME] [--json] [--risky] [--receipt-path REMOTE_JSONL] [--transaction-id ID] [--change-target TEXT] [--change-description TEXT] "COMMAND"
py .\ssh_relay.py job start [--name NAME] --job JOB "COMMAND"
py .\ssh_relay.py job status [--name NAME] --job JOB
py .\ssh_relay.py job tail [--name NAME] --job JOB [--lines N] [--bytes SIZE]
py .\ssh_relay.py job wait [--name NAME] --job JOB [--poll-interval SECONDS] [--timeout SECONDS]
py .\ssh_relay.py job stop [--name NAME] --job JOB [--grace SECONDS] [--force]
py .\ssh_relay.py job list [--name NAME]
py .\ssh_relay.py download [--name NAME] [--windows] [--backend auto|sftp|exec-stream] [--overwrite] [--create-dirs] [--idle-timeout SECONDS] [--discard-partial|--resume] REMOTE_PATH LOCAL_PATH
py .\ssh_relay.py upload [--name NAME] [--windows] [--backend auto|sftp|exec-stream] [--overwrite] [--create-dirs] [--idle-timeout SECONDS] [--discard-partial|--resume] LOCAL_PATH REMOTE_PATH
py .\ssh_relay.py status [--name NAME] [--all]
py .\ssh_relay.py stop [--name NAME] [--all]
py .\ssh_relay.py list
```

## daemon и именованные сессии

Обычный запуск:

```powershell
py .\ssh_relay.py daemon --name prod --host 198.51.100.42 --user donpedro
```

По ключу:

```powershell
py .\ssh_relay.py daemon --name prod --host 198.51.100.42 --user donpedro -i "$env:USERPROFILE\.ssh\id_ed25519"
```

Эквивалент для `cmd.exe`:

```cmd
py .\ssh_relay.py daemon --name prod --host 198.51.100.42 --user donpedro -i "%USERPROFILE%\.ssh\id_ed25519"
```

Для зашифрованного ключа используйте `--ask-key-passphrase`. Пароль, passphrase и sudo-пароль не записываются в session-файл. При reconnect необходимые секреты остаются только в памяти daemon до его остановки. Начиная с `0.8.2`, если SSH-библиотека включает известный relay пароль или passphrase в текст исключения, relay заменяет этот секрет на `[СКРЫТО]` перед выводом диагностики; то же правило применяется к sudo-паролю при исключениях выполнения sudo-команды.

Справка `--help` и ошибки разбора аргументов выводятся без временных меток, с исходными отступами argparse. Метки времени включаются после успешного разбора аргументов только для диагностики daemon, включая запуск через `--detach`.

`--detach` доступен только с `--identity-file` без интерактивного passphrase и без `--enable-sudo`.

После обновления daemon старую активную сессию нужно остановить и запустить заново. Клиент `0.10.0` откажется запускать протокол длительных `upload`/`download` через daemon старее `0.8.0`, чтобы старый daemon не интерпретировал служебные чанки как обычную передачу. Перед risky-командой клиент также требует capability safe receipt v1; старый daemon без capability получает только read-only `status`, а пользовательская risky-команда не отправляется.

## Автоматический reconnect

Daemon сохраняет локальный TCP-server и session-файл при разрыве SSH. Повторные попытки выполняются с backoff `1, 2, 5, 10, 30` секунд, затем каждые 30 секунд. Host key проверяется заново тем же `known_hosts`.

Начиная с `0.8.1`, временная недоступность локального control-plane сама по себе не удаляет session-файл. Read-only запрос `status` безопасно повторяется до трёх попыток с короткими задержками; `exec`, `sudo-exec`, `upload`, `download` и `stop` автоматически не повторяются, потому что после потери ответа результат операции может быть неизвестен.

Живой daemon контролирует собственный session-файл. Если файл отсутствует, daemon сначала полностью записывает и закрывает временный файл, затем атомарно публикует его через hard link без перезаписи существующего имени. Поэтому другой daemon с тем же именем и новым токеном не должен быть затронут.

Если SSH недоступен **до начала** новой операции, relay может ждать восстановления. Если разрыв произошёл **после начала** команды или чанка передачи, relay не считает его подтверждённым автоматически.

Для `job start` после неопределённого результата сначала проверяйте `job status`/`job list`. Для передачи сначала проверяйте готовый и частичный файлы без записи и только затем решайте, как продолжать.

## exec и sudo-exec

```powershell
py .\ssh_relay.py exec --name prod "hostname && whoami && pwd"
```

Sudo-режим включается только вручную при старте daemon:

```powershell
py .\ssh_relay.py daemon --name prod --host 198.51.100.42 --user donpedro --enable-sudo
py .\ssh_relay.py sudo-exec --name prod "whoami"
```

Для короткой изменяющей команды используется safe `--risky` receipt v1:

```powershell
py .\ssh_relay.py exec --name prod --risky --transaction-id deploy-001 --change-target "~/work/app" --change-description "создан каталог приложения" "mkdir -p ~/work/app"
```

При подтверждённом exit code `0` receipt пишется в `~/.local/state/agent-safe/changes.jsonl` либо путь из `--receipt-path`. Receipt содержит hash команды и корреляционные идентификаторы, но не содержит полный текст команды, stdout/stderr, session token, SSH/sudo-пароли и приватные ключи.

Повторный `transaction_id` не делает команду идемпотентной: writer отклоняет duplicate receipt. Если команда уже успела успешно выполниться, итог является `partial_success`, и повторять команду автоматически нельзя.

### Машинный режим 0.9

Для внешнего агента используйте `--json`:

```powershell
py .\ssh_relay.py exec --name prod --json "hostname"
py .\ssh_relay.py sudo-exec --name prod --json "whoami"
py .\ssh_relay.py exec --name prod --json --risky --transaction-id deploy-001 --change-target "/etc/app.conf" --change-description "обновлена конфигурация" "true"
```

Process exit code машинного режима:

* `0` — `succeeded`;
* `10` — `not_started`;
* `11` — `command_failed`;
* `12` — `partial_success`: команда завершилась успешно, но receipt failed/unknown;
* `13` — `unknown`: команда могла быть запущена, но достоверный результат потерян.

Remote exit code хранится отдельно в `command_exit_code`. Полный текст команды в JSON не включается. Для risky-команды `transaction_id` и `receipt_id` создаются до изменяющего запроса, поэтому они остаются доступны даже при неизвестном результате.

Начиная с 0.11.0, машинная risky-команда требует совпадения версии клиента и запущенного daemon и подтверждения контракта идентичности до отправки команды. В результате `remote_host_key_sha256` содержит SHA-256 отпечаток ключа сервера из активного SSH-соединения, проверенного через `known_hosts`; квитанция содержит тот же отпечаток. При отсутствии или расхождении подтверждений результат не считается успешным и команду нельзя автоматически повторять. После обновления установки обязательно остановите прежний daemon и запустите новый.

Для строгой интеграции `agent-safe` кандидат предлагает read-only `status --name prod --json` и отдельный `exec|sudo-exec --json --risky --require-verified-identity` с полным набором `--expected-*` (host/port/user/host key/daemon instance/generation/source SHA). Daemon сравнивает pin **в том же запросе до SSH-команды**. Обычный `--json --risky` остаётся без обязательного заранее известного pin и не является разрешением на развёртывание v5. Формат и ограничения: `MACHINE_CONTRACT.md`. Идентичность установленного клиента и daemon сверяется по полному внедрённому Source SHA; один номер версии `0.11.0` недостаточен. Отдельное доверенное согласие человека остаётся задачей `opencode_permissions`/`agent-safe`.

`operation_status=unknown` и `partial_success` нельзя автоматически retry. Полная схема, failure matrix, `receipt_status` и правила hash описаны в `MACHINE_CONTRACT.md`.

## job — длительные удалённые процессы Linux

Типичный цикл:

```powershell
py .\ssh_relay.py job start --name prod --job build-app "cd ~/src/app && cmake --build build -j2"
py .\ssh_relay.py job status --name prod --job build-app
py .\ssh_relay.py job tail --name prod --job build-app
py .\ssh_relay.py job wait --name prod --job build-app --poll-interval 5 --timeout 7200
```

`job start` подтверждает запуск механизма job, а не успешное завершение команды. `job wait` локально опрашивает короткий status. Локальный timeout `job wait` не останавливает удалённую задачу. `job tail` возвращает только ограниченный хвост журнала.

Остановка сначала мягкая; `--force` — отдельная явная ступень:

```powershell
py .\ssh_relay.py job stop --name prod --job build-app
py .\ssh_relay.py job stop --name prod --job build-app --force
```

## Длительные download/upload

### Как скопировать файл в папку

С версии 0.20.0 в обеих командах можно указать папку назначения. Обновите клиент
и перезапустите демон после обновления. Команды для cmd.exe и PowerShell совпадают.

```cmd
ssh_relay upload --name prod report.txt /tmp
ssh_relay download --name prod /tmp/report.txt .
ssh_relay upload --name prod --backend exec-stream --create-dirs report.txt /tmp/reports/
ssh_relay upload --name dima-hp --windows --create-dirs report.txt "Мои отчёты/"
ssh_relay download --name dima-hp --windows "Мои отчёты\report.txt" "C:\Temp"
```

Первая команда создаёт `/tmp/report.txt`, вторая сохраняет файл в текущей папке.
В последнем примере папка `C:\Temp` уже существует. Подстановка работает через
SFTP и без него, в том числе через обратный проброс.

- Для существующей папки конечный разделитель необязателен. Точка означает текущую папку на стороне назначения.
- Для новой папки укажите в конце `/` и добавьте `--create-dirs`. В Windows подходит и `\`. В кавычках удобнее использовать `/`, чтобы конечный `\` не повлиял на разбор аргумента.
- Если пути ещё нет и разделитель в конце отсутствует, последний компонент считается именем файла. Так можно дать копии другое имя.
- При совпадении имён нужно явно указать `--overwrite`. Если под этим именем уже есть вложенная папка, передача завершится ошибкой. Второй раз имя не подставляется.
- Правила для `--resume` и `--discard-partial` применяются к файлу внутри выбранной папки. Если исходное имя недопустимо на стороне назначения, укажите другое имя явно.

При выборе `auto` смысл обратной косой черты зависит от способа передачи.
В SFTP и при работе с Windows это разделитель, поэтому `dst\`, `dst\.` и `dst/`
обозначают папку. В SFTP `dst\..` указывает на родительскую папку. Помощник
Windows без SFTP не допускает переход через `..`. На Linux без SFTP разделителем
служит только `/`. Если локальный файл в Linux называется `a\b`, обе формы
`dir` и `dir/` сохранят это имя через Linux `exec-stream`. Для передачи такого
файла через SFTP или на Windows задайте новое имя явно.

Для отправки в папку используйте клиент и демон версии 0.20.0 или новее.
Старый демон может принять путь с конечным `\` за имя файла.
Если после выбора SFTP клиент обнаружит такое расхождение, он прервёт
операцию до записи и попросит обновить и перезапустить демон.

Старый одноразовый запрос `upload` без передачи по частям требует полного
пути к файлу. Обновлённый демон отклоняет такой запрос с конечным `/` или `\`
даже при разрешённой перезаписи. Для замены существующего файла требуется
поддержка `posix-rename` на сервере SFTP. Демон не удаляет файл назначения
и не повторяет переименование при ошибке. Если подтверждение не пришло,
перед повторной отправкой проверьте содержимое файла на сервере.

При отправке по SFTP relay проверяет каждый компонент пути к папке по порядку.
Если один из них — символическая ссылка, команда завершается до записи.
Например, для ссылки `link` не допускаются ни `link/.`, ни `link/sub/`.
Переход `..` работает через существующие обычные папки. Если `regular/sub`
уже существует, `--create-dirs` с целью `regular/sub/../added/` создаст
`regular/added`. Если `missing` отсутствует, для `missing/../added/` команда
вернёт ошибку до создания первой папки.

Выбирайте каталог, защищённый от посторонней записи. Не изменяйте его и
частичный файл во время передачи. Если SFTP не может проверить атрибуты,
передача прерывается. При создании частичного файла relay требует свободное
имя. Он проверяет тип файла без перехода по ссылке перед записью и публикацией.
Проверка и открытие по SFTP выполняются раздельно, поэтому исключить подмену
между этими операциями в доступном для чужой записи каталоге нельзя.

### Передача без SFTP на Windows и обратно

С версии 0.19.0 параметр `--windows` указывает ОС **конечного** узла. По умолчанию
он сразу выбирает `exec-stream`, даже если сервер предлагает SFTP. Нужны обновлённые
клиент и daemon. Демон загружает код помощника один раз при запуске.
После обновления перезапустите демон, чтобы он использовал новую версию. В SSH-сеансе Windows должна
работать команда `py.exe -3 -I -S --version` с Python 3.12 или новее. Используйте
доверенный каталог запуска и проверенный путь поиска программ. Исполнитель `job`
и установка модулей Python на сервере для этой операции не нужны.

Для уже открытой сессии `dima-hp` команды одинаковы в cmd.exe и PowerShell.
Они работают и при прямом подключении, и через [обратный проброс](docs/reverse_ssh_route_ru.md)
с `daemon --via-host`. Python запускается только на конечной Windows.

```cmd
ssh_relay status --name dima-hp
ssh_relay upload --name dima-hp --windows --create-dirs "./archive.bin" "incoming/Мой архив.bin"
ssh_relay download --name dima-hp --windows "incoming/Мой архив.bin" "./copy.bin"
```

Можно явно указать `--backend exec-stream`. При явном `--backend auto` relay пробует
SFTP и переходит к Python только при явном отказе в открытии подсистемы. Выбранный
способ фиксируется до конца операции. Обрыв соединения прерывает передачу.

Используйте обычный файл в защищённом от чужой записи каталоге. Укажите относительный
путь от рабочего каталога SSH или полный путь вида `C:/Users/donpedro/file.bin`.
Допустимы оба разделителя. В режиме Windows exec-stream исключены UNC, пути устройств,
потоки NTFS, переходы через `..`, точки повторной обработки (включая ссылки и соединения
каталогов) и файлы с несколькими жёсткими ссылками. Не меняйте файлы параллельно.
Новый файл наследует права каталога. Путь и двоичные блоки идут через стандартный ввод.
Перед переименованием частичного файла relay сверяет размер и SHA-256. Существующее
назначение заменяется только при `--overwrite`.

При Ctrl+C клиент `upload` завершается с кодом 130. Прерывание клиента не отменяет
уже отправленный запрос. Если нажать Ctrl+C во время ожидания подтверждения
финальной записи или потерять ответ, **результат неизвестен**, даже если индикатор
показывает 100 %. Замена могла состояться или ещё выполняется.
Не запускайте `upload` для проверки. Проверьте
готовый и частичный файлы без записи. Сравните размер и SHA-256 готового файла
с исходным, а частичного файла с началом исходного той же длины. Например,
на конечной Windows для проверки обоих файлов в PowerShell можно выполнить

```powershell
$files = 'incoming/Мой архив.bin', 'incoming/.Мой архив.bin.ssh-relay.part'
foreach ($file in $files) {
    if (Test-Path -LiteralPath $file -PathType Leaf) {
        Get-Item -LiteralPath $file | Select-Object FullName, Length
        Get-FileHash -LiteralPath $file -Algorithm SHA256
    }
}
```

Запускайте проверку из того же каталога, с которого начинается относительный
путь в SSH. Если готовый файл совпадает с исходным, повторная отправка не нужна.
Если состояние меняется, дождитесь завершения записи и повторите только проверку.

При обрыве до завершения проверьте, остался ли `.имя.ssh-relay.part`.
Для продолжения добавьте `--resume` к исходной команде. Например,

```cmd
ssh_relay upload --name dima-hp --windows --resume "./archive.bin" "incoming/Мой архив.bin"
ssh_relay download --name dima-hp --windows --resume "incoming/Мой архив.bin" "./copy.bin"
```

Relay сравнит SHA-256 частичного файла с началом источника до записи новых байтов.
При несовпадении докачка остановится. Для явного перезапуска есть `--discard-partial`.
Докачка доступна только с `--windows` и `exec-stream`. На медленном диске для проверки
хеша большого файла может потребоваться увеличить `--idle-timeout` и общий таймаут.
Клиент проверяет общий срок между блоками при подсчёте SHA-256. Помощник проверяет
оставшееся время между блоками и перед переименованием. Таймаут ожидания ответа
не отменяет уже начавшуюся операцию файловой системы.

### Скачивание с Linux без SFTP

Команда `ssh_relay download --name prod "/tmp/fixture.bin" "./fixture.bin"` сначала запрашивает SFTP.
Если конечный сервер явно отклонил запрос подсистемы, relay открывает канал exec в том же соединении.
Это работает и через `--via-host`. Посредник только передаёт данные.

Параметр `--backend sftp` или `--backend exec-stream` выбирает один способ для всего файла.
Режим `exec-stream` рассчитан на Linux с POSIX shell, `/proc`, `stat -Lc`, `cat` и `dd`
(включая совместимые утилиты BusyBox). Имя файла передаётся через stdin. Relay читает по одному блоку до 1 МиБ
из обычного файла, проверяет код завершения каждого чтения и пишет байты в локальный частичный файл.
При таймауте, обрыве, отказе в доступе или закрытии канала без явного ответа скачивание заканчивается ошибкой.
Переподключение SSH прерывает скачивание, даже если оно произошло между блоками.
Сервер может принять запрос SFTP и затем закрыть канал из-за отсутствующей программы sftp-server.
Для такого Linux-узла можно явно выбрать `--backend exec-stream`.

После обновления до 0.15.0 перезапустите daemon. С daemon 0.8–0.14 клиент продолжает использовать SFTP;
для явного выбора exec-stream требуется новая версия.

### Отправка на Linux без SFTP

С версии 0.17.0 в cmd.exe и PowerShell работает одна команда.

```cmd
ssh_relay upload --name prod --backend auto "./archive.bin" "/tmp/archive.bin"
```

По умолчанию `auto` проверяет SFTP до создания каталогов и записи данных.
Только явный отказ в открытии подсистемы разрешает перейти на SSH exec.
Параметры `--backend sftp` и `--backend exec-stream` исключают переключение.
CLI показывает выбранный способ. При обрыве, смене соединения, тайм-ауте или
неясном результате проверьте готовый и частичный файлы перед повторным запуском.
После обновления перезапустите daemon. С версиями 0.8–0.16 доступен только SFTP.

Для `exec-stream` нужны POSIX shell и совместимые с GNU coreutils утилиты Linux
(`dd` с `oflag=append,nofollow conv=notrunc,nocreat`, `stat`, `sha256sum`, `ln -T`,
`mv -T`, `mkdir`, `cat`, `rm`). Используйте каталог, защищённый от посторонней записи.
При отправке relay проходит путь к папке по компонентам и отклоняет символические
ссылки. Он сверяет номер устройства и inode (номер каталога в файловой системе)
между этапами. Для новой папки эти значения фиксируются при создании. Запись
выполняется относительно открытой рабочей папки. При её замене передача
останавливается. Не меняйте дерево каталогов параллельно с передачей.
Имя и бинарные данные идут по stdin. После проверки размера и SHA-256 временного
файла сервер публикует его жёсткой ссылкой без замены либо переименовывает при
`--overwrite`. Символические ссылки вместо файла назначения или частичного файла
отклоняются. Права нового файла ограничены владельцем.

### Прогресс

Передача разбивается на последовательные чанки по 1 МиБ. После подтверждённого роста количества байтов CLI печатает прогресс не чаще примерно одного раза в секунду и всегда печатает начало/завершение:

```text
Прогресс: transferred_bytes=4194304 total_bytes=16777216 percent=25.0 elapsed=3.2s speed=1310720.0B/s
```

Поля:

* `transferred_bytes` — подтверждённое количество переданных байтов;
* `total_bytes` — известный размер файла;
* `percent` — процент от `0.0` до `100.0`;
* `elapsed` — время текущего вызова передачи;
* `speed` — средняя скорость по байтам, переданным за текущий запуск. При докачке
  уже имевшиеся байты учитываются только в объёме и проценте готовности. Если
  частичный файл полный, скорость равна нулю даже при 100 % готовности.

Рост `transferred_bytes`/`percent` означает, что передача продвигается. Отсутствие текстового вывода не используется как признак зависания.

`upload` читает локальный файл чанками, а не целиком в память. В локальном JSON-запросе одновременно находится только текущий чанк.

### Два разных timeout

Сохраняется прежний смысл daemon-параметров:

* `--download-timeout` — общий аварийный предел всего download;
* `--upload-timeout` — общий аварийный предел всего upload.

Они по-прежнему задаются при старте daemon и **не меняют смысл** в `0.9.0`.

Дополнительно у `download` и `upload` есть `--idle-timeout`, по умолчанию 60 секунд. Это максимальный интервал без подтверждения одного сетевого шага/чанка. Пока чанки подтверждаются быстрее этого интервала, transfer считается живым. Общий аварийный предел при этом всё равно действует.

Пример большого download с большим общим пределом:

```powershell
py .\ssh_relay.py daemon --name prod --host 198.51.100.42 --user donpedro --download-timeout 7200 --download-max-size 4G
py .\ssh_relay.py download --name prod "/srv/archive.bin" ".\archive.bin" --idle-timeout 90
```

Пример upload:

```powershell
py .\ssh_relay.py daemon --name prod --host 198.51.100.42 --user donpedro --upload-timeout 7200 --upload-max-size 4G
py .\ssh_relay.py upload --name prod ".\archive.bin" "/srv/incoming/archive.bin" --idle-timeout 90
```

В `cmd.exe` параметры те же:

```cmd
py .\ssh_relay.py upload --name prod ".\archive.bin" "/srv/incoming/archive.bin" --idle-timeout 90
```

### Частичный download

Download пишет рядом с целевым локальным файлом детерминированный временный файл:

```text
.<имя>.ssh-relay.part
```

Готовый целевой файл не появляется до получения всех байтов, `fsync`, проверки размера и финального `os.replace`. При сбое partial сохраняется для диагностики и не выглядит как готовый результат.

Если следующий вызов видит partial, он сначала получает актуальный размер удалённого файла и сообщает оба размера. Автоматическое resume не выполняется. После проверки можно явно удалить partial и начать заново:

```powershell
py .\ssh_relay.py download --name prod "/srv/archive.bin" ".\archive.bin" --discard-partial
```

Если удалённый размер или `mtime` меняется во время одного download, финализация запрещается.

### Частичный upload

Upload использует рядом с удалённым целевым путём:

```text
.<имя>.ssh-relay.part
```

Каждый следующий чанк разрешён только если фактический размер partial совпадает с ожидаемым offset. После полной передачи размер проверяется ещё раз. Если целевого файла не было, partial переименовывается в него только после успешной проверки.

При `--overwrite` существующий готовый файл не удаляется заранее. Для его замены через SFTP требуется поддержка `posix-rename`; если безопасная замена недоступна или завершается ошибкой, старый готовый файл сохраняется, а partial остаётся для диагностики.

При повторном вызове существующий partial сначала обнаруживается и его размер показывается. Автоматическое resume не выполняется. Для явного перезапуска:

```powershell
py .\ssh_relay.py upload --name prod ".\archive.bin" "/srv/incoming/archive.bin" --overwrite --discard-partial
```

`probe` не создаёт удалённые каталоги даже при `--create-dirs`; создание начинается только на подтверждённой фазе `begin`.

### Обрыв SSH/SFTP

Обрыв текущего чанка не считается успехом. Relay не повторяет изменяющий upload-чанк вслепую: сервер мог принять данные до потери подтверждения.

После восстановления связи сначала проверьте готовый и частичный файлы без записи. Обычный `upload` может заново записать файл после проверки. Частичный файл можно сохранить для проверки, продолжить через `--windows --resume` либо удалить через `--discard-partial` и начать заново.

`--overwrite` при этом не обходится.

## Размеры

Сохраняются лимиты `--download-max-size` и `--upload-max-size`. Размер задаётся числом байт либо с суффиксом `K`, `M`, `G`.

Большой лимит следует выставлять осознанно. Relay по-прежнему передаёт только один файл за вызов и не поддерживает рекурсивную передачу.

## agent-safe

Safe receipt v1 относится только к коротким `exec`/`sudo-exec`. `upload` также меняет удалённое состояние, но для transfer в `0.9.0` не создаётся новый несовместимый lifecycle receipt и `--risky` к `upload` не добавляется.

Это явное ограничение: если для file transfer потребуется lifecycle receipt, его нужно проектировать отдельно с состояниями начала/завершения/ошибки и стабильным transfer ID. До этого upload остаётся существующей явной изменяющей командой relay без agent-safe receipt.

`download` обычно не меняет удалённое состояние; локальный overwrite по-прежнему требует `--overwrite`.

Внешний агент должен интерпретировать machine result по полям и process exit code, а не разбирать русский `error_message`. Для `partial_success`/`unknown` повтор risky-команды запрещён до read-only проверки состояния.

## status, list, stop

```powershell
py .\ssh_relay.py status --name prod
py .\ssh_relay.py status --all
py .\ssh_relay.py list
py .\ssh_relay.py stop --name prod
py .\ssh_relay.py stop --all
```

`stop` завершает daemon только через аутентифицированный локальный запрос и токен, а не по PID из session-файла. Если ответ `stop` потерян или daemon временно не отвечает, session-файл сохраняется: отсутствие ответа не считается доказательством завершения процесса.

Session-файлы:

* Windows: `%LOCALAPPDATA%\ssh_relay\sessions\<name>.json`;
* Linux: `${XDG_STATE_HOME:-~/.local/state}/ssh_relay/sessions/<name>.json`.

На Linux каталоги состояния создаются с `0700`, session-файлы — `0600`. Токен чувствителен и не должен попадать в Git, логи или недоверенные процессы.

## Использование с OpenCode

Авторитетная инструкция находится в `opencode/skills/ssh-relay/SKILL.md`. Основной порядок:

```text
1. Не используй прямой ssh.
2. status --name <session>.
3. Короткая диагностика: exec "hostname && whoami && pwd".
4. Короткие команды — exec/sudo-exec; для машинной интеграции — --json.
5. После partial_success/unknown не повторяй risky-команду автоматически.
6. Длительные удалённые процессы — job.
7. Большие upload/download — собственный transfer-механизм, не job.
8. Рост байтов/процента означает живую передачу.
9. Idle timeout и общий timeout — разные причины остановки.
10. После обрыва не повторяй upload/download вслепую; сначала проверь готовый и частичный файлы без записи.
11. Не раскрывай секреты в командах, выводе, логах и receipts.
```

## Безопасность

* SSH-пароль, passphrase и sudo-пароль не сохраняются на диск и не выводятся в логи; известные relay-секреты редактируются из текста исключений зависимостей перед диагностическим выводом.
* Приватный ключ не копируется в session-файл.
* Session token не выводится в CLI; защищайте session-файл.
* `known_hosts` обязателен; неизвестный host key автоматически не принимается.
* Все локальные relay-запросы идут только на `127.0.0.1` и проверяются по токену.
* Safe risky receipt не хранит полный текст команды, stdout/stderr, session token, SSH/sudo-пароль или приватный ключ.
* `transaction_id`, `change_target` и `change_description` не должны содержать секреты.
* Receipt writer использует `umask 077`, права `0600`, проверку final symlink и типа файла. Portable POSIX shell не устраняет полностью symlink TOCTOU, поэтому parent directory receipt должен быть доверенным и недоступным для записи посторонним пользователям.
* `download` не заменяет готовый локальный файл без `--overwrite`.
* `upload` не заменяет готовый удалённый файл без `--overwrite`.
* Частичный файл никогда не выдаётся за готовый результат.
* Возможность выполнения произвольной shell-команды — назначение relay; её не следует расширять без оценки угроз.

## Проверка

Без SSH-сервера:

```powershell
py -m py_compile .\ssh_relay.py .\ssh_relay_build.py .\ssh_relay_entrypoint.py .\ssh_relay_core.py .\ssh_relay_session.py .\ssh_relay_outcomes.py .\ssh_relay_receipts.py .\ssh_relay_p0_contract.py .\ssh_relay_jobs.py .\ssh_relay_transfers.py
py -m unittest discover -s .\tests -v
py .\ssh_relay.py --version
py .\ssh_relay.py --help
ssh_relay --version
ssh_relay doctor
py .\ssh_relay.py exec --help
py .\ssh_relay.py sudo-exec --help
py .\ssh_relay.py download --help
py .\ssh_relay.py upload --help
py .\ssh_relay.py job --help
```

Перед ручным тестом изменённого daemon старую сессию обязательно остановите и запустите заново.

Минимальная проверка machine-mode после перезапуска daemon:

```powershell
py .\ssh_relay.py status --name prod
py .\ssh_relay.py exec --name prod --json "hostname && whoami && pwd"
py .\ssh_relay.py exec --name prod --json --risky --transaction-id relay-test-001 --change-description "тестовая безопасная операция" "true"
$LASTEXITCODE
```

Для проверки установленного пакета сначала выполните `ssh_relay doctor` и `ssh_relay --version`, затем отдельно согласуйте перезапуск daemon этой же установки. Успешный рискованный пробный вызов должен вернуть `operation_status=succeeded`, `receipt_status=succeeded` и `remote_host_key_sha256=SHA256:…`. Безопасный **локальный** probe установленной 0.10.1 с несуществующей сессией и заведомо неправильным receipt path `/` вернул `not_started/invalid_risky_metadata`: P0-dispatch доступен, хотя нижний обработчик ещё содержит строку `risky_machine_contract_not_ready`. Этот probe не проверяет исполнение remote risky и не устраняет потребность в независимом pin и доверенном разрешении.

Минимальный transfer-тест:

```powershell
Set-Content -NoNewline .\relay-transfer-test.txt "transfer-ok"
py .\ssh_relay.py upload --name prod ".\relay-transfer-test.txt" "/tmp/relay-transfer-test.txt" --overwrite
py .\ssh_relay.py download --name prod "/tmp/relay-transfer-test.txt" ".\relay-transfer-test.downloaded.txt" --overwrite
Get-Content .\relay-transfer-test.downloaded.txt
$LASTEXITCODE
```

PowerShell проверяет код через `$LASTEXITCODE`.

В `cmd.exe` код проверяйте через `%ERRORLEVEL%` в том же `cmd.exe`. В Far Manager не полагайтесь на отдельную следующую команду `echo %ERRORLEVEL%`, потому что она может выполняться в другом экземпляре командного процессора.

## Дальнейшие доработки

* read-only диагностика risky transaction/receipt для последующей проверки `unknown`;
* докачка с проверкой начала файла для Linux и SFTP;
* lifecycle receipts agent-safe для long-job и transfer;
* завершение приёмки длительных sudo-заданий и интеграция с agent-safe (см. раздел ниже);
* рекурсивная передача каталогов только после отдельной оценки лимитов и угроз;
* дополнительные fault-injection тесты обрывов SFTP.


## Локальный двоичный replay (0.10.0)

Короткие `exec` и `sudo-exec` сохраняют исходные байты stdout/stderr до декодирования
в приватный временный буфер. Команда `replay` позволяет выбрать другую кодировку
**без повторного выполнения удалённой команды** и работает после остановки daemon.

Пример для cmd.exe и PowerShell (синтаксис одинаков):

```text
ssh_relay exec --name prod --request-id 3d33f5d8-9b2e-4f5b-8ad7-1b23e7142860 "hostname"
ssh_relay replay --name prod --request-id 3d33f5d8-9b2e-4f5b-8ad7-1b23e7142860 --encoding cp866
ssh_relay replay --name prod --last --encoding utf-8 --json
```

Для каждой новой команды используйте новый UUIDv4. Без `--request-id` клиент создаёт
его автоматически; `exec --json` возвращает `request_id`, `replay_status` и
`replay_truncated`. В обычном текстовом режиме служебные строки не добавляются.
`--last` выбирает только однозначную запись своей сессии, учитывая процессы-владельцы;
при нескольких подходящих записях нужен явный идентификатор.

`replay` строго декодирует оба потока до их вывода. Код завершения относится к
локальному чтению: `0` — полный replay, `2` — частичный/усечённый/неизвестный исход,
`1` — ошибка чтения, прав или кодировки. Исходный удалённый код доступен в JSON как
`source_command_exit_code`; он не становится кодом завершения replay.

Лимиты: последние 4 МиБ каждого потока, резерв 8 МиБ на запрос, 16 МиБ на сессию,
64 МиБ суммарно; максимум 8 записей на сессию и 32 суммарно. Реализация консервативно
учитывает активные записи также в лимитах количества. Чистый вывод хранится 5 минут,
подозрительный или неизвестный — 30 минут. Чтение не сдвигает время завершения.
Переход к другой кодировке переводит ещё живую запись в подозрительную.
Сборка мусора выполняется при обращениях и раз в минуту работающим daemon.

Буфер может содержать чувствительный **вывод команды**. Для таких вызовов используйте
`--no-replay`; команда, пароли аутентификации и session token в метаданные не записываются.
Приватные права обязательны: POSIX 0700/0600; на Windows проверяется ACL, ссылки и
reparse points отклоняются. При невозможности безопасного хранения команда выполняется
с `replay_status=unavailable`, без резервного незащищённого каталога.
Повреждённые записи или неподтверждённый владелец блокировки могут сделать буфер
недоступным: принудительного удаления неизвестных файлов нет.

После обновления остановите и заново запустите daemon. Старый daemon продолжает
выполнять команды нового клиента, но replay для них недоступен. Jobs, передачи файлов
и внутренние команды квитанций не участвуют в replay. Наличие сохранённого вывода
не разрешает повторять команды с исходом `unknown` или `partial_success`.


## Длительные операции с правами root: начиная с 0.12.0

Для установки системных пакетов добавлена команда `sudo-job`. Обычный `job`
по-прежнему не получает пароль sudo. Новая команда запускает отдельную службу
systemd: она продолжает работу после обрыва SSH и перезапуска локального daemon.
Подробности и условия выпуска: [решение по #52](docs/sudo_jobs_design_ru.md).
Автоматические испытания Windows → Ubuntu 22.04/24.04 и совместный прогон
с agent-safe прошли на точной сборке кандидата. Поддерживаемый агентский выпуск
по-прежнему требует доверенного одноразового разрешения в OpenCode для запуска
и отдельной остановки задания; пользовательские VPS не обновлялись.

Пользователь вручную запускает daemon с `--enable-sudo`: этот флаг разрешает
и короткие команды `sudo-exec`, и длительные задания `sudo-job`.

```text
ssh_relay daemon --name vps --host 198.51.100.42 --user donpedro --enable-sudo
```

Клиент и daemon должны иметь один полный SHA сборки. Нужны Linux с systemd как
PID 1, cgroup v2 и системный Python 3. Агент не получает sudo-пароль. При каждой
операции sudo проверяет его заново; временное разрешение другой команды не нужно.

Перед запуском сохранить два UUID и SHA-256 точных UTF-8 байт команды. Пример
создания UUID одинаков для cmd.exe и PowerShell:

```text
python -c "import uuid; print(uuid.uuid4()); print(uuid.uuid4())"
```

Файл `expected-identity.json` содержит объект `verified_identity` из
`ssh_relay status --name vps --json`, сверенный с заранее доверенной SSH-целью,
ключом и SHA установленной сборки. Сам вывод status не даёт согласия человека
на изменение сервера. После reconnect или перезапуска daemon ожидание нужно
обновить: UUID задания и hash команды при этом остаются прежними.
Для завершающей проверки через agent-safe предусмотрен `exec --json
--require-verified-identity` с теми же восемью ожидаемыми полями SSH-цели.
Он подтверждает транспорт, не создаёт квитанцию и не разрешает изменение узла;
см. машинную спецификацию и [решение по #52](docs/sudo_jobs_design_ru.md).

Все команды ниже возвращают один JSON. Подставить сохранённые UUID и hash:

```text
ssh_relay sudo-job start --name vps --job-id <UUID_задания> --transaction-id <UUID_операции> --expected-identity-file expected-identity.json "DEBIAN_FRONTEND=noninteractive apt-get -y install hello"
ssh_relay sudo-job status --name vps --job-id <UUID_задания> --transaction-id <UUID_операции> --expected-identity-file expected-identity.json --command-sha256 <SHA256_команды>
ssh_relay sudo-job wait --name vps --job-id <UUID_задания> --transaction-id <UUID_операции> --expected-identity-file expected-identity.json --command-sha256 <SHA256_команды> --timeout 300
ssh_relay sudo-job tail --name vps --job-id <UUID_задания> --transaction-id <UUID_операции> --expected-identity-file expected-identity.json --command-sha256 <SHA256_команды> --stream stderr --bytes 16384
```

Успешный ответ start с `state=running` означает только запуск. Установка завершена
при `state=succeeded`, `exit_code=0` и проверенном `completion_witness`; отдельно
проверить пакет и `dpkg --audit`. Ненулевой код сохраняется в `exit_code`.
Если получен `unknown`, читать состояние того же задания; повторять start нельзя.
UUID завершённого задания и транзакции также нельзя использовать для нового запуска.

Предел ожидания wait возвращает 124 и не останавливает пакетный менеджер.
Отдельная команда stop с теми же параметрами отправляет только SIGTERM. Она
требует самостоятельного согласования: остановка apt/dpkg может потребовать
восстановления состояния пакетов. Принудительной остановки в `sudo-job` нет.

Журналы сохраняют первые 1 МиБ каждого потока, затем вывод считывается и
отбрасывается. Чтение ограничено 64 КиБ. Свидетельства не содержат команды,
паролей и вывода. До 256 заданий сохраняются без автоматической очистки;
неизвестный результат не уничтожается ради освобождения места.

В cmd.exe проверять код непосредственно через `%ERRORLEVEL%`, в PowerShell —
через `$LASTEXITCODE`. В Far Manager не делать отдельную следующую команду
проверки `%ERRORLEVEL%`. При обновлении остановить старый daemon и вручную
запустить новый: уже начатые службы systemd продолжают работу и требуют чтения
по сохранённым идентификаторам.



## Подключение через обратный SSH-туннель (кандидат 0.14.0)

Для узла за NAT добавлены параметры `daemon --via-host`, `--via-user` и
`--via-target-port`. Relay отдельно проверяет ключ посредника и ключ конечного
узла; обратный туннель поддерживается независимым процессом. Пример и условия
проверки Windows-ПК: [маршрут через посредника](docs/reverse_ssh_route_ru.md).

С версии 0.16.0 конечный ПК может предложить резервные VPS. При изменении списка
daemon запрашивает решение оператора до отправки команды. Настройка
`--peer-login`, режимы `--peer-routes=accept|ignore` и подтверждение смены ключа
описаны в [руководстве по обратному маршруту](docs/reverse_ssh_route_ru.md).

Для одного `--via-host` без объявлений можно указать `--peer-routes=ignore`.
При запуске и восстановлении daemon не запрашивает список по SFTP. Ранее
разрешённые маршруты остаются доступны. Без этого параметра закрытие отдельного
канала до ответа SFTP VERSION допускается на основном маршруте при рабочем SSH.
