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
  <strong>Comande assistentes de código com IA na sua máquina e em servidores SSH remotos pelo desktop, navegador e celular</strong><br>
  Conecte-se via SSH padrão sem instalar serviços em segundo plano no servidor e use Claude Code, Codex, Antigravity e muito mais;<br>
  Mantenha o código-fonte no disco local enquanto acompanha o progresso, aprova ações e retoma o trabalho de qualquer lugar.
</p>

---

## O que é o Tether?

Três problemas do dia a dia inspiraram o Tether:

- Sair da mesa e perder a chance de acompanhar o progresso de uma tarefa ou aprovar o próximo passo.
- Trabalhar em servidores Linux atrás de bastiões corporativos onde não faz sentido instalar Node.js ou serviços persistentes.
- Manter o código-fonte e as chaves privadas no seu disco local enquanto usa a CPU e a GPU do servidor remoto para compilações e testes pesados.

O **Tether** (`hydev.tether`) é construído sobre o projeto de código aberto **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). Ele mantém a experiência de desktop, web e celular e acrescenta orquestração direta via SSH e mapeamento opcional de diretórios entre o computador local e o servidor.

Gerencie no mesmo lugar **`Claude Code`**, **`Codex`**, **`Antigravity`**, além de **`GitHub Copilot`**, **`Cursor`**, **`OpenCode`**, **`Kimi Code`** e cerca de 50 ferramentas nativas e ACP.

## Principais recursos em 3 cenários

### 1. Zero instalação no servidor: se conecta por SSH, funciona

- **Porta SSH `22` padrão**: não exige Node.js nem serviços em segundo plano no servidor remoto e não deixa vestígios da marca original no destino.
- **Bastiões e autenticação flexível**: suporta alvos compostos de JumpServer / bastiões (`user@asset@bastion:22`), chaves PuTTY `.ppk` (v2/v3 Argon2id) e OpenSSH PEM, senha e TOTP MFA (`otpauth://` e `otpauth-migration://` offline).
- **Cofre local criptografado e backup**: as credenciais ficam protegidas localmente com exportação e restauração em `.enc.json` usando Argon2id + AES-256-GCM.
- **Descoberta automática de CLIs**: detecta automaticamente as ferramentas instaladas no shell de login remoto.

### 2. Código no disco local, compilação pesada no servidor (opcional)

- **Mapeamento opcional com `/dev/fuse`**: em servidores Linux com `/dev/fuse`, o projeto local pode ser montado diretamente no servidor; sem `/dev/fuse`, o Tether alterna automaticamente para o modo normal de diretório remoto.
- **Regras visuais em 3 caixas**:
  - **`:sync`**: sincronização bidirecional entre local e servidor (padrão).
  - **`:server`**: diretórios de build e cache exclusivos do servidor, com presets para Node/Bun, Rust, Go, Python, C/Zig e JVM.
  - **`:hide`**: regras privadas locais que ocultam arquivos do servidor mesmo se estiverem rastreados pelo Git.
- **Migração ao vivo sem perdas**: mova pastas entre o disco local e o remoto com verificação e rollback automático se houver falha.
- **Isolamento por sessão SSH**: mantém as montagens isoladas mesmo em ambientes `sshd` sem root ou com UID compartilhado.

### 3. App Desktop + binário web único, 100% compatível com o app móvel

- **Dois formatos prontos para uso**: app desktop nativo para Windows x64, macOS Apple Silicon (`arm64`) e Linux x64, além de um executável único com interface web em 9 idiomas.
- **Pareamento móvel via QR Code**: conecte diretamente os apps oficiais Paseo iOS / Android usando relay criptografado de ponta a ponta.
- **Convivência tranquila**: usa `~/.tether`, porta `127.0.0.1:6777` (`~/.tether-dev` e `127.0.0.1:6778` em dev) e links `tether://` lado a lado com o Paseo oficial (`:6767`).

## Comece em 1 minuto

Baixe a versão mais recente para o seu sistema em **[GitHub Releases](https://github.com/HY-Dev-0/tether/releases)**:

- **Opção 1: Cliente Desktop (recomendado)**
  Instale e abra o **Tether** (`hydev.tether`). Na primeira execução ele cria a configuração isolada e inicia o serviço integrado; depois basta adicionar o servidor em **Configurações → Hosts remotos SSH**.
- **Opção 2: Binário único CLI / Web**

  ```bash
  # Iniciar e abrir a interface web automaticamente
  ./tether-linux-x64

  # Modo headless vinculado ao loopback local
  ./tether-linux-x64 --no-open --listen 127.0.0.1:6777
  ```

## Guias avançados

- [Tether Exclusive Features Guide (English)](tether/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/guides/tether-exclusive-features.zh-CN.md)

## Agradecimentos, direitos autorais e licença

### Agradecimentos ao projeto base

O Tether é construído com gratidão sobre o **[Paseo](https://github.com/getpaseo/paseo)**, criado por **Mohamed Boudra** e colaboradores. Os componentes originais não modificados permanecem sob Apache License, Version 2.0 (veja o arquivo [LICENSE](LICENSE)).

### Direitos autorais e licença proprietária

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

O Tether como obra derivada, todo o código original em `tether/` e as modificações feitas por He Yang (贺旸, @wildfire / HY-Dev) seguem a Licença Proprietária Gratuita para Uso e Avaliação — veja [tether/LICENSE](tether/LICENSE) e [NOTICE](NOTICE):

- **Permitido**: baixar, instalar e executar versões oficiais não modificadas para desenvolvimento pessoal e avaliação.
- **Proibido**: engenharia reversa, descompilação ou desmontagem (exceto quando permitido por lei obrigatória), remoção de avisos legais, redistribuição ou modificação das partes proprietárias e oferta como SaaS comercial ou hospedagem gerenciada sem permissão prévia por escrito.

### Marcas e feedback

“Paseo” é marca registrada de Mohamed Boudra / Paseo. O Tether é um projeto independente, sem afiliação, patrocínio ou endosso do Paseo. Envie dúvidas e relatos de problemas exclusivamente para **[GitHub Issues](https://github.com/HY-Dev-0/tether/issues)**, nunca para o repositório original do Paseo.
