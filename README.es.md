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
  <strong>Entorno de desarrollo SSH sin agente para agentes de programación con IA</strong><br>
  Mantén el código en tu máquina, controla hosts Linux remotos solo por el puerto <code>:22</code> y trabaja desde escritorio, Web o móvil.
</p>

---

**Tether** (`hydev.tether`) es un proyecto derivado propietario independiente construido sobre **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). Mantiene compatibilidad total de protocolo y relay cifrado E2E con las apps móviles oficiales sin modificar, añadiendo orquestación SSH sin agente, autenticación MFA para bastiones, espacios de trabajo locales opcionales mediante `/dev/fuse` y entrega dual Desktop / Web independiente.

## 4 Pilares Exclusivos

### 1. SSH sin Agente (solo `:22`, huella cero en destino)

- **Sin Node.js ni daemon en el servidor remoto**: Solo requiere el puerto SSH `:22`, sin rastros de `"paseo"` en binarios, cachés, variables de entorno ni argumentos de proceso.
- **MFA para JumpServer y bastiones**: Admite destinos compuestos, claves PuTTY `.ppk` v2/v3 (Argon2id), claves OpenSSH PEM y TOTP MFA RFC 6238 (`otpauth://` y `otpauth-migration://` sin conexión con dispensador antirreenvío previo al TCP).
- **Descubrimiento de CLI y hooks en tiempo real**: Detecta CLIs remotas (`claude`, `codex`, `agy`, `bun`, etc.) mediante el `PATH` del shell de inicio de sesión y transmite eventos de hooks de terminal por socket Unix de `rtmuxd` (`0x3c HookEventPush`).

### 2. VFS Local Opcional con `/dev/fuse` y Migración en Vivo de 3 Vías

- **Tu equipo como fuente de verdad**: Conserva el repositorio en local mientras los agentes remotos compilan y prueban por SSH.
- **Enrutamiento de sincronización en 3 modos**: Editor visual de cápsulas (`:sync`, `:server`, `:hide`) con ajustes preestablecidos (`core`, `bun-node`, `rust`, `go`, `env-logs`, y opcionales `python`/`c-zig`/`jvm-gradle`) más cesión automática para archivos rastreados por Git.
- **Caché CAS cifrada y migración RMA1**: Caché de bloques `XXH3_128 + AEGIS-128L` y migración de 3 fases `RMA1` Zstd LDM (`LocalBase <-> RemoteOverlay <-> ExternalTarget`) con verificación y reversión automática.
- **Aislamiento por linaje de sesión**: La verificación LCA `(pid, starttime)` impide el espionaje FUSE entre sesiones SSH incluso bajo `sshd` sin privilegios, con alternativa automática a disco remoto si falta `/dev/fuse`.

### 3. Entrega Dual — Escritorio (Electron) y Modo Web Independiente

- **App de escritorio (`Tether`, `hydev.tether`)**: Empaquetado Electron aislado con enlaces `tether://` y actualización automática del proyecto original deshabilitada.
- **Ejecutable único Web (`tether`)**: Binario autónomo con la interfaz Web personalizada (`tether-i18n-patch.<hash>.js` inyectado en compilación para los 9 idiomas sin modificar `packages/app/**`).
- **Automatización externa del navegador**: Activa `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1` para deshabilitar las herramientas `<webview>` exclusivas de Electron y usar CDP / Playwright externos.

### 4. Coexistencia y 100% Compatibilidad Móvil

- **Estado local aislado**: Utiliza `~/.tether`, puerto `:6777` (`~/.tether-dev` / `:6778` en desarrollo) y esquema `tether://` para coexistir con Paseo oficial (`:6767`).
- **Clientes móviles sin modificar**: 100% compatible con las apps de App Store y Google Play y el relay cifrado E2E.

## Inicio Rápido

```bash
# Modo Web independiente (añade --no-open para uso sin interfaz gráfica)
tether
tether --no-open --listen 127.0.0.1:6777

# Modo de desarrollo aislado (~/.tether-dev, :6778)
TETHER_DEV=1 tether --no-open

# Verificación de aislamiento FUSE entre dos sesiones SSH
cd tether
bun run probe:dual-fuse -- --target user@bastion:22 --key /path/to/key.ppk --tofu
```

## Guías

- [Tether Exclusive Features Guide (English)](tether/docs/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/docs/guides/tether-exclusive-features.zh-CN.md)

## Agradecimientos, Derechos de Autor y Licencia

Tether se basa con gratitud en **[Paseo](https://github.com/getpaseo/paseo)** de **Mohamed Boudra** y sus colaboradores (Apache License, Version 2.0 — [LICENSE](LICENSE) raíz).

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Conforme al párrafo final de la Sección 4 de Apache License, Version 2.0, Tether en su conjunto y el código original en `tether/` se rigen por la **Licencia Propietaria Gratuita de Uso y Evaluación** ([tether/LICENSE](tether/LICENSE) y [NOTICE](NOTICE)): descarga, instalación y ejecución gratuitas de lanzamientos oficiales sin modificar únicamente para desarrollo personal y evaluación; prohibida la ingeniería inversa, redistribución y reventa como SaaS o alojamiento gestionado sin permiso escrito.

“Paseo” es una marca comercial de su propietario. Tether es un proyecto independiente sin afiliación ni respaldo de Paseo. Reporta cualquier incidencia exclusivamente en **[Tether (CNB)](https://cnb.cool/HY-Dev/tether)**.
