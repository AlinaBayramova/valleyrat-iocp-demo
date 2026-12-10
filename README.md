# iocp_tp_direct.py — исполнение кода через порт завершения (Remote TP_DIRECT Insertion)

`iocp_tp_direct.py` показывает технику на изолированной ВМ: в целевой процесс пишется shellcode из [SafeBreach PoolParty](https://github.com/SafeBreach-Labs/PoolParty) (`g_Shellcode`), который резолвит `WinExec` через PEB и запускает `C:\\Windows\\System32\\calc.exe`; в порт завершения цели отправляется пакет с ключом — адресом поддельной `TP_DIRECT`. Пул целевого процесса вызывает callback, и `calc.exe` появляется как дочерний процесс цели.

Скрипт не использует `CreateRemoteThread` и APC. Он перебирает хэндлы цели, находит `IoCompletion`, дублирует его, пишет в цель shellcode и 72-байтовую структуру, а затем вызывает `PostQueuedCompletionStatus`.

> Только изолированная ВМ. Не запускать на рабочей машине или продуктивных службах.

## Требования

- Windows x64, Python 3.11 x64.
- Запуск от администратора.
- Цель — x64-процесс, у которого есть порт `IoCompletion`. Для системного процесса нужен `SeDebugPrivilege` — скрипт пытается включить его сам.
- PID цели передаётся через `--pid`. Скрипт не ищет цель сам.
- Для видимого окна калькулятора — интерактивная сессия (RDP), не WinRM: иначе процесс окажется в session 0.

## Запуск

Например, для службы `Schedule`, как в статье:

```powershell
$svcPid = (Get-CimInstance Win32_Service -Filter "Name='Schedule'").ProcessId
python iocp_tp_direct.py --pid $svcPid
```

Для любого другого процесса с IOCP:

```powershell
python iocp_tp_direct.py --pid <PID>
```

## Что считается успехом

```text
calc.exe PID 5678, родитель PID 1234 (цель PID 1234)
РЕЗУЛЬТАТ: УСПЕХ — calc.exe создан процессом-целью.
```

Критерий: `ParentProcessId` у `calc.exe` равен PID цели.

Проверка руками:

- Process Explorer: дерево `<цель>` → `calc.exe` (для UWP может быть `CalculatorApp.exe`);
- Task Manager → Details → колонка Parent;
- Sysmon Event 1: `Image = C:\Windows\System32\calc.exe`, `ParentImage` — путь цели.

## Почему нет окна калькулятора

Если цель — `svchost.exe` или другая системная служба, `calc.exe` запускается в session 0. Окна в вашей RDP-сессии не будет, даже если процесс создан. Проверяйте результат по `ParentProcessId`, Sysmon Event 1 или Process Explorer.

Для видимого окна нужна цель в вашей интерактивной сессии. Например, `explorer.exe` (лабораторная ВМ, explorer можно уронить) или тестовый процесс с IOCP, запущенный в этой же сессии.

## Ограничения

- Shellcode резолвит `WinExec` через PEB, поэтому база `kernel32` в цели не важна. После вызова он уходит в цикл `EB FE`, поэтому один worker-поток цели остаётся занятым.
- На Windows 10/11 `calc.exe` может быть UWP-заглушкой: в процессах появится `CalculatorApp.exe`, а его родитель может быть `ApplicationFrameHost`/`svchost`, а не жертва. Для строгой проверки смотрите дерево процессов и Sysmon Event 1.
- Только лаборатория.
