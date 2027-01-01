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
  <strong>Dirige tus asistentes de programación con IA en tu equipo y en servidores SSH remotos desde escritorio, navegador y móvil</strong><br>
  Conéctate mediante SSH estándar sin instalar software en segundo plano en el servidor y usa Claude Code, Codex, Antigravity y más;<br>
  Mantén tu código en disco local mientras revisas el progreso, apruebas acciones y retomas el trabajo desde cualquier lugar.
</p>

---

## ¿Qué es Tether?

Tether nace para resolver tres problemas habituales al programar:

- Alejarte de tu escritorio y perder visibilidad sobre una tarea en curso o no poder aprobar el siguiente paso.
- Conectarte a servidores Linux detrás de bastiones corporativos donde no conviene ni está permitido instalar Node.js ni servicios permanentes.
- Conservar el código fuente y las claves privadas en tu disco local mientras aprovechas la CPU y GPU de un servidor remoto para compilaciones y pruebas pesadas.

**Tether** (`hydev.tether`) se construye sobre el proyecto de código abierto **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). Mantiene la experiencia de escritorio, web y móvil, y añade orquestación directa por SSH y mapeo opcional de directorios entre tu equipo y el servidor.

Coordina desde un solo lugar **`Claude Code`**, **`Codex`**, **`Antigravity`**, además de **`GitHub Copilot`**, **`Cursor`**, **`OpenCode`**, **`Kimi Code`** y cerca de 50 herramientas nativas y ACP.

## Capacidades principales en 3 escenarios

### 1. Cero instalaciones en el servidor: si hay SSH, funciona

- **Puerto SSH `22` estándar**: no requiere instalar Node.js ni servicios en segundo plano en el servidor remoto y no deja rastros de la marca original en el destino.
- **Bastiones y autenticación completa**: admite destinos compuestos de JumpServer / bastiones (`user@asset@bastion:22`), claves PuTTY `.ppk` (v2/v3 Argon2id) y OpenSSH PEM, contraseña y TOTP MFA (`otpauth://` y `otpauth-migration://` sin conexión).
- **Bóveda local cifrada y copias de seguridad**: tus credenciales se guardan cifradas localmente y pueden exportarse o restaurarse en formato `.enc.json` con Argon2id + AES-256-GCM.
- **Detección automática de CLIs**: descubre automáticamente las herramientas instaladas en el shell de inicio de sesión remoto.

### 2. Código en tu disco local, compilaciones pesadas en el servidor (opcional)

- **Mapeo opcional con `/dev/fuse`**: en servidores Linux con `/dev/fuse`, puedes proyectar tu proyecto local hacia el servidor; si no está disponible, Tether cambia automáticamente al modo normal de directorio remoto.
- **Reglas visuales de 3 cajas**:
  - **`:sync`**: sincronización bidireccional entre local y servidor (por defecto).
  - **`:server`**: carpetas de compilación y caché solo en el servidor, con ajustes integrados para Node/Bun, Rust, Go, Python, C/Zig y JVM.
  - **`:hide`**: archivos privados locales ocultos al servidor incluso si están versionados en Git.
- **Migración en vivo sin pérdidas**: mueve carpetas entre disco local y remoto con verificación y reversión automática si algo falla.
- **Aislamiento por sesión SSH**: protege los montajes incluso en entornos `sshd` sin privilegios root o con UID compartido.

### 3. App de escritorio + binario web único, 100 % compatible con la app móvil

- **Dos formatos listos para usar**: aplicación nativa de escritorio para Windows x64, macOS Apple Silicon (`arm64`) y Linux x64, más un ejecutable único con interfaz web en 9 idiomas.
- **Vinculación móvil con QR**: escanea un código QR para conectarte con las apps oficiales de Paseo en iOS y Android mediante relé cifrado de extremo a extremo.
- **Coexistencia limpia**: usa `~/.tether`, el puerto `127.0.0.1:6777` (`~/.tether-dev` y `127.0.0.1:6778` en desarrollo) y enlaces `tether://` para convivir sin conflictos con Paseo oficial (`:6767`).

## Empieza en 1 minuto

Descarga la última versión para tu sistema en **[GitHub Releases](https://github.com/HY-Dev-0/tether/releases)**:

- **Opción 1: Cliente de escritorio (recomendado)**
  Instala y abre **Tether** (`hydev.tether`). Al iniciar por primera vez crea su configuración aislada y arranca el servicio integrado; luego añade tu servidor en **Ajustes → Hosts remotos SSH**.
- **Opción 2: Binario único CLI / Web**

  ```bash
  # Inicia y abre automáticamente la interfaz web
  ./tether-linux-x64

  # Modo sin interfaz gráfica en loopback local
  ./tether-linux-x64 --no-open --listen 127.0.0.1:6777
  ```

## Guías avanzadas

- [Tether Exclusive Features Guide (English)](tether/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/guides/tether-exclusive-features.zh-CN.md)

## Agradecimientos, derechos de autor y licencia

### Agradecimientos al proyecto base

Tether está construido con gratitud sobre **[Paseo](https://github.com/getpaseo/paseo)**, creado por **Mohamed Boudra** y sus colaboradores. Los componentes originales sin modificar siguen bajo Apache License, Version 2.0 (ver [LICENSE](LICENSE) en la raíz).

### Derechos de autor y licencia propietaria

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Tether como obra derivada, todo el código original en `tether/` y las modificaciones realizadas por He Yang (贺旸, @wildfire / HY-Dev) se rigen por la Licencia Propietaria Gratuita de Uso y Evaluación — consulta [tether/LICENSE](tether/LICENSE) y [NOTICE](NOTICE):

- **Permitido**: descargar, instalar y ejecutar lanzamientos oficiales sin modificar para desarrollo personal y evaluación.
- **Prohibido**: ingeniería inversa, descompilación o desensamblado (salvo cuando la ley obligatoria lo permita), eliminar avisos legales, redistribuir o modificar partes propietarias, u ofrecer SaaS comercial o alojamiento gestionado sin permiso escrito previo.

### Marcas y soporte

“Paseo” es una marca comercial de Mohamed Boudra / Paseo. Tether es un proyecto independiente y no está afiliado, patrocinado ni respaldado por Paseo. Envía todas las incidencias y comentarios de Tether exclusivamente a **[GitHub Issues](https://github.com/HY-Dev-0/tether/issues)**, nunca al repositorio original de Paseo.
