# svchost_iocp_injector.py — инъекция через порт завершения в svchost

Скрипт из приложения к статье. Он находит `svchost.exe` службы `Schedule`, открывает процесс с маской `0x478`, перебирает его хэндлы, дублирует порт `IoCompletion`, пишет в цель 72-байтовую структуру с callback по `+0x38` и отправляет в порт пакет через `PostQueuedCompletionStatus`.

Вместо полезной нагрузки используется маркер: callback пишет в память цели `rcx`, `rdx`, `r8` и возвращается.

> Только изолированная ВМ. Скрипт открывает чужой процесс и пишет в его память. Не запускать на рабочей машине или продуктивных службах.

## Требования

- Windows x64, Python 3.11 x64.
- Запуск от администратора: скрипт сам включает `SeDebugPrivilege`; без него `NtOpenProcess` к системному процессу не пройдёт.

## Запуск

```powershell
python svchost_iocp_injector.py
```

Цель — `svchost.exe`, который хостит службу `Schedule` (Планировщик заданий). На стандартной Windows она запущена; если остановлена, скрипт напечатает `FAILED: svchost hosting Schedule not found` и выйдет.

## Что считается успехом

Пример вывода:

```text
svchost Schedule PID: 1244
SeDebugPrivilege: OK
svchost IoCompletion ports: ['0x18', '0x80', '0x158', '0x268', '0x328', '0x3a0', '0x3d4']
posted=7 rc=0x3efd2ffcc8 rdx=0x1716bb40200 r8=0x0
SUCCESS: callback executed in target process (rdx=0x1716bb40200)
```

- `posted` — в скольких портах удалось поставить пакет; больше нуля;
- `rcx` — адрес `TP_CALLBACK_INSTANCE`;
- `rdx` — адрес поддельной `TP_DIRECT` (тот самый ключ);
- `r8` — 0.

Если `posted > 0` и `rdx` указывает на структуру в памяти цели, callback исполнился.
