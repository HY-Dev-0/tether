<p align="center">
  <img src="tether/targets/brand/assets/128x128.png" width="72" height="72" alt="Tether logo">
</p>

<h1 align="center">Tether</h1>

<p align="center">
  <a href="README.md">English</a> ·
  <a href="README.zh-CN.md">简体中文</a> ·
  <a href="README.ja.md">日本語</a> ·
  <a href="README.ko.md">한국어</a> ·
  <a href="README.es.md">Español</a> ·
  <a href="README.fr.md">Français</a> ·
  <a href="README.pt-BR.md">Português brasileiro</a> ·
  <a href="README.ru.md">Русский</a> ·
  <a href="README.ar.md">العربية</a>
</p>

<p align="center">
  <strong>Безагентная SSH-среда разработки для ИИ-агентов</strong><br>
  Храните исходники локально, управляйте удалёнными Linux-хостами только через порт <code>:22</code> и работайте с десктопа, веба и телефона.
</p>

---

**Tether** (`hydev.tether`) — независимый проприетарный производный проект на базе **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). Он сохраняет 100 % совместимость протокола и сквозного шифрования с немодифицированными мобильными приложениями, добавляя безагентную оркестрацию по SSH, MFA для бастионов, опциональную локальную VFS на `/dev/fuse` и двойную поставку Desktop / Standalone Web.

## 4 уникальные возможности

### 1. Безагентный SSH (только `:22`, нулевой след на сервере)

- **Без установки Node.js и демона на сервере**: нужен только порт SSH `:22`, никаких упоминаний `"paseo"` в удалённых бинарниках, каталогах кэша, переменных окружения и аргументах процессов.
- **Поддержка JumpServer и MFA**: составные адреса бастионов, ключи PuTTY `.ppk` v2/v3 (Argon2id), OpenSSH PEM и RFC 6238 TOTP MFA (офлайн-декодирование `otpauth://` и `otpauth-migration://` с защитой от повтора до TCP-соединения).
- **Поиск CLI и живые хуки терминала**: обнаружение удалённых CLI (`claude`, `codex`, `agy`, `bun` и др.) через `PATH` login-shell и потоковая передача событий хуков через Unix-сокет `rtmuxd` (`0x3c HookEventPush`).

### 2. Опциональная Linux `/dev/fuse` VFS и живая 3-сторонняя миграция

- **Локальная машина как источник истины**: файлы репозитория остаются у вас, а удалённые агенты выполняют сборку и тесты по SSH.
- **Трёхрежимная маршрутизация синхронизации**: визуальный редактор капсул (`:sync`, `:server`, `:hide`), встроенные пресеты (`core`, `bun-node`, `rust`, `go`, `env-logs`, опциональные `python`/`c-zig`/`jvm-gradle`) и автоматический приоритет для файлов под управлением Git.
- **Шифрованный CAS-кэш и миграция RMA1**: кэш блоков `XXH3_128 + AEGIS-128L` и трёхфазная миграция `RMA1` Zstd LDM (`LocalBase <-> RemoteOverlay <-> ExternalTarget`) с автооткатом при ошибке.
- **Изоляция по линии сеанса**: проверка LCA `(pid, starttime)` блокирует перекрёстный доступ к FUSE между SSH-сеансами даже под rootless `sshd`, с плавным переходом на удалённый диск при отсутствии `/dev/fuse`.

### 3. Двойная поставка — Desktop (Electron) и одиночный исполняемый Web-файл

- **Десктоп-приложение (`Tether`, `hydev.tether`)**: изолированная сборка Electron с перенаправлением `tether://` и отключённым автообновлением upstream.
- **Автономный Web-режим (`tether`)**: единый бинарник со встроенным брендированным Web UI (`tether-i18n-patch.<hash>.js` внедряется при сборке для всех 9 языков без правок `packages/app/**`).
- **Внешняя автоматизация браузера**: `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1` отключает встроенные Electron `<webview>`-инструменты в пользу внешних CDP / Playwright.

### 4. Сосуществование и 100 % совместимость с мобильными клиентами

- **Изолированное локальное состояние**: `~/.tether`, порт `:6777` (`~/.tether-dev` / `:6778` в dev) и схема `tether://` не конфликтуют с официальным Paseo (`:6767`).
- **Оригинальные мобильные приложения**: полная совместимость по протоколу и E2E-ретранслятору с клиентами App Store и Google Play.

## Быстрый старт

```bash
# Автономный Web-режим (--no-open для headless-окружения)
tether
tether --no-open --listen 127.0.0.1:6777

# Изолированный режим разработки (~/.tether-dev, :6778)
TETHER_DEV=1 tether --no-open

# Проверка изоляции FUSE между двумя SSH-сессиями
cd tether
bun run probe:dual-fuse -- --target user@bastion:22 --key /path/to/key.ppk --tofu
```

## Руководства

- [Tether Exclusive Features Guide (English)](tether/docs/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/docs/guides/tether-exclusive-features.zh-CN.md)

## Благодарности, авторские права и лицензия

Tether создан с благодарностью на основе **[Paseo](https://github.com/getpaseo/paseo)** от **Mohamed Boudra** и участников (Apache License, Version 2.0 — корневой [LICENSE](LICENSE)).

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Согласно заключительному абзацу раздела 4 Apache License, Version 2.0, Tether в целом и оригинальный код в `tether/` распространяются по **проприетарной лицензии на бесплатное использование и оценку** ([tether/LICENSE](tether/LICENSE) и [NOTICE](NOTICE)): бесплатная загрузка, установка и запуск официальных немодифицированных сборок для личной разработки и оценки; обратная разработка, перераспространение и коммерческий SaaS/управляемый хостинг запрещены без письменного разрешения.

«Paseo» — товарный знак соответствующего правообладателя. Tether является независимым проектом и не связан с Paseo. О проблемах Tether сообщайте исключительно в **[Tether (CNB)](https://cnb.cool/HY-Dev/tether)**.
