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
  <strong>Ambiente de desenvolvimento SSH sem agente para agentes de código com IA</strong><br>
  Mantenha o código-fonte na sua máquina, controle hosts Linux remotos apenas pela porta <code>:22</code> e trabalhe pelo desktop, Web ou celular.
</p>

---

**Tether** (`hydev.tether`) é um projeto derivado proprietário independente construído sobre o **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). Ele mantém compatibilidade total de protocolo e relay criptografado E2E com os aplicativos móveis oficiais sem modificações, adicionando orquestração SSH sem agente, MFA para bastiões, workspaces locais opcionais via `/dev/fuse` e entrega dual Desktop / Web independente.

## 4 Pilares Exclusivos

### 1. SSH sem Agente (apenas `:22`, zero pegada no servidor)

- **Sem Node.js ou daemon no destino**: exige somente a porta SSH `:22`, sem nenhum vestígio de `"paseo"` em binários, diretórios de cache, variáveis de ambiente ou argumentos de processo.
- **JumpServer / Bastião com MFA**: suporta alvos compostos, chaves PuTTY `.ppk` v2/v3 (Argon2id), chaves OpenSSH PEM e TOTP MFA RFC 6238 (`otpauth://` e decodificação offline `otpauth-migration://` com dispensador anti-replay pré-TCP).
- **Descoberta de CLIs e hooks em tempo real**: descobre CLIs remotas (`claude`, `codex`, `agy`, `bun`, etc.) pelo `PATH` do shell de login e envia eventos de hooks de terminal em tempo real via socket Unix `rtmuxd` (`0x3c HookEventPush`).

### 2. VFS Local Opcional `/dev/fuse` e Migração ao Vivo de 3 Vias

- **Código local como fonte da verdade**: mantenha o repositório localmente enquanto agentes remotos compilam e testam via SSH.
- **Roteamento de sincronização em 3 modos**: editor visual em cápsulas (`:sync`, `:server`, `:hide`) com presets integrados (`core`, `bun-node`, `rust`, `go`, `env-logs`, além de `python`/`c-zig`/`jvm-gradle` opcionais) e cedência automática para arquivos rastreados pelo Git.
- **Cache CAS criptografado e migração RMA1**: cache de blocos `XXH3_128 + AEGIS-128L` e migração em 3 fases `RMA1` Zstd LDM (`LocalBase <-> RemoteOverlay <-> ExternalTarget`) com verificação e rollback automático.
- **Isolamento por linhagem de sessão**: validação LCA `(pid, starttime)` bloqueia espionagem FUSE entre sessões SSH mesmo em `sshd` sem root, com fallback automático para disco remoto quando `/dev/fuse` não está disponível.

### 3. Entrega Dual — Desktop (Electron) e Executável Único Web

- **App Desktop (`Tether`, `hydev.tether`)**: empacotamento Electron isolado com mapeamento `tether://` e atualização automática upstream desativada.
- **Modo Web independente (`tether`)**: executável único servindo a Web UI personalizada (`tether-i18n-patch.<hash>.js` injetado em build nos 9 idiomas sem alterar `packages/app/**`).
- **Automação de navegador externa**: `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1` desativa ferramentas `<webview>` exclusivas do Electron em favor de CDP / Playwright externos.

### 4. Coexistência e 100% Compatibilidade Móvel

- **Estado local isolado**: `~/.tether`, porta `:6777` (`~/.tether-dev` / `:6778` em dev) e esquema `tether://` coexistem sem conflito com o Paseo oficial (`:6767`).
- **Apps móveis originais**: compatibilidade total de protocolo e relay E2E com os clientes da App Store e Google Play.

## Início Rápido

```bash
# Modo Web independente (use --no-open para ambientes headless)
tether
tether --no-open --listen 127.0.0.1:6777

# Modo de desenvolvimento isolado (~/.tether-dev, :6778)
TETHER_DEV=1 tether --no-open

# Verificar isolamento FUSE entre duas sessões SSH
cd tether
bun run probe:dual-fuse -- --target user@bastion:22 --key /path/to/key.ppk --tofu
```

## Guias

- [Tether Exclusive Features Guide (English)](tether/docs/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/docs/guides/tether-exclusive-features.zh-CN.md)

## Agradecimentos, Direitos Autorais e Licença

Tether é construído com gratidão sobre o **[Paseo](https://github.com/getpaseo/paseo)** de **Mohamed Boudra** e colaboradores (Apache License, Version 2.0 — arquivo [LICENSE](LICENSE) na raiz).

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Conforme o parágrafo final da Seção 4 da Apache License, Version 2.0, o Tether como um todo e o código original em `tether/` seguem a **Licença Proprietária Gratuita para Uso e Avaliação** ([tether/LICENSE](tether/LICENSE) e [NOTICE](NOTICE)): download, instalação e execução gratuitos de releases oficiais não modificados apenas para desenvolvimento pessoal e avaliação; engenharia reversa, redistribuição e revenda como SaaS ou hospedagem gerenciada são proibidas sem permissão prévia por escrito.

“Paseo” é uma marca registrada de seu respectivo titular. Tether é independente e não é afiliado nem endossado pelo Paseo. Envie problemas e feedback exclusivamente para **[Tether (CNB)](https://cnb.cool/HY-Dev/tether)**.
