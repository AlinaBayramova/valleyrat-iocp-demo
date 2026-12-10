# demo_calc.py — исполнение кода через порт завершения (Remote TP_DIRECT Insertion)

`demo_calc.py` показывает технику на изолированной ВМ: в целевой процесс пишется небольшой shellcode, который вызывает `WinExec("C:\\Windows\\System32\\calc.exe")`; в порт завершения цели отправляется пакет с ключом — адресом поддельной `TP_DIRECT`. Пул целевого процесса вызывает callback, и `calc.exe` появляется как дочерний процесс цели.

Скрипт не использует `CreateRemoteThread` и APC. Он перебирает хэндлы цели, находит `IoCompletion`, дублирует его, пишет в цель shellcode и 72-байтовую структуру, а затем вызывает `PostQueuedCompletionStatus`.

> Только изолированная ВМ. Не запускать на рабочей машине или продуктивных службах.

## Требования

- Windows x64, Python 3.11 x64.
- Запуск от администратора.
- Для `--target svchost` нужен `SeDebugPrivilege` — скрипт пытается включить его сам.
- Для видимого окна калькулятора — интерактивная сессия (RDP), не WinRM: иначе процесс окажется в session 0.

## Режимы

| Режим | Команда | Что видно |
| --- | --- | --- |
| Тестовая жертва | `python demo_calc.py --target victim` | `calc.exe` с родителем — отдельным Python-процессом-жертвой. Если запускать в интерактивной сессии, окно видно. Самый безопасный вариант |
| Служба, как в статье | `python demo_calc.py --target svchost` | `calc.exe` с родителем `svchost.exe` службы `Schedule`. Окна не будет: служба в session 0, смотрите Sysmon / Process Explorer |
| Пользовательская сессия | `python demo_calc.py --target explorer` | Тоже даёт окно, но explorer можно уронить |

## Запуск

```powershell
python demo_calc.py --target victim
```

Для службы `Schedule`:

```powershell
python demo_calc.py --target svchost
```

## Что считается успехом

```text
calc.exe PID 5678, родитель PID 1234 (python.exe, тестовая жертва)
РЕЗУЛЬТАТ: УСПЕХ — calc.exe создан процессом-целью.
```

Критерий: `ParentProcessId` у `calc.exe` равен PID цели. Это значит, что код исполнился в пуле целевого процесса, а не в инъекторе.

Проверка руками:

- Process Explorer: дерево `<жертва>` → `calc.exe` (для UWP может быть `CalculatorApp.exe`);
- Task Manager → Details → колонка Parent;
- Sysmon Event 1: `Image = C:\Windows\System32\calc.exe`, `ParentImage` — путь цели.

## Ограничения

- Shellcode вызывает `WinExec` по адресу из `kernel32` инъектора. Для системных DLL база обычно общая, но если в цели она другая, калькулятор не появится или цель упадёт. Для строгого варианта нужен shellcode с резолвом через PEB.
- На Windows 10/11 `calc.exe` может быть UWP-заглушкой: в процессах появится `CalculatorApp.exe`, а его родитель может быть `ApplicationFrameHost`/`svchost`, а не жертва. Для строгой проверки смотрите дерево процессов и Sysmon Event 1.
- Только лаборатория.
