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
  <strong>데스크톱, 브라우저, 모바일에서 로컬과 원격 SSH 서버의 AI 코딩 도구를 하나로 지휘하세요</strong><br>
  원격 서버에 백그라운드 환경을 설치할 필요 없이 일반 SSH 로그인만으로 Claude Code, Codex, Antigravity 등을 바로 연결할 수 있으며,<br>
  소스 코드는 로컬에 둔 채 어디서나 진행 상황을 확인하고 작업을 승인하며 이어서 개발할 수 있습니다.
</p>

---

## Tether란 무엇인가요?

개발 현장에서 자주 겪는 세 가지 불편함을 해결하기 위해 만들어졌습니다.

- 자리를 비우면 실행 중인 AI 코딩 도구의 진행 상황을 확인하거나 다음 작업을 승인할 수 없는 문제.
- 사내 배스천 뒤에 있는 Linux 서버에서 작업해야 하지만 Node.js나 상주 서비스를 설치하고 싶지 않은 상황.
- 소스 코드와 개인 키는 내 PC 디스크에 안전하게 보관하면서 무거운 빌드와 테스트에만 원격 서버의 CPU / GPU를 빌리고 싶은 경우.

**Tether**(`hydev.tether`)는 오픈소스 **[Paseo](https://github.com/getpaseo/paseo)**(Apache License, Version 2.0) 위에 구축되었습니다. 기존의 데스크톱·웹·모바일 경험은 그대로 유지하면서 직접 SSH 원격 호스트 오케스트레이션과 선택적 로컬-원격 디렉터리 매핑 기능을 더했습니다.

**`Claude Code`**, **`Codex`**, **`Antigravity`**를 비롯해 **`GitHub Copilot`**, **`Cursor`**, **`OpenCode`**, **`Kimi Code`** 등 약 50종의 네이티브 및 ACP 코딩 도구를 한곳에서 관리할 수 있습니다.

## 핵심 기능 (세 가지 대표 시나리오)

### 1. 원격 서버 “설치 제로”, SSH만 연결되면 바로 사용

- **표준 SSH 포트 `22`**: 원격 서버에 Node.js나 상주 백그라운드 서비스를 설치할 필요가 없으며, 서버에 상류 브랜드 흔적을 남기지 않습니다.
- **배스천 및 다양한 인증 지원**: JumpServer / 기업 배스천 복합 주소(`user@asset@bastion:22`), PuTTY `.ppk`(v2/v3 Argon2id) 및 OpenSSH PEM 개인 키, 비밀번호, TOTP MFA(`otpauth://` 및 오프라인 `otpauth-migration://`)를 지원합니다.
- **암호화 자격 증명 보관함 및 백업**: 자격 증명은 로컬에 암호화되어 저장되며 Argon2id + AES-256-GCM 기반 `.enc.json` 파일로 일괄 백업·복원할 수 있습니다.
- **자동 CLI 탐색**: 로그인 셸에서 원격에 설치된 코딩 도구를 자동으로 찾아 연결 직후 바로 사용할 수 있습니다.

### 2. 소스 코드는 로컬 디스크에, 무거운 빌드는 서버에 (선택 사항)

- **필요할 때만 디렉터리 매핑**: Linux `/dev/fuse`를 지원하는 서버에 로컬 프로젝트를 매핑할 수 있으며, 미지원 환경에서는 일반 원격 디렉터리 모드로 자동 전환됩니다.
- **시각적 3박스 동기화 규칙**:
  - **`:sync`**: 로컬과 서버 간 양방향 동기화(기본값).
  - **`:server`**: 서버 전용 빌드 및 캐시 디렉터리(Node/Bun, Rust, Go, Python, C/Zig, JVM 프리셋 내장).
  - **`:hide`**: 로컬 전용 비밀 파일 규칙으로, Git이 추적하는 파일이라도 서버에 숨깁니다.
- **무손실 실시간 디렉터리 마이그레이션**: 검증과 자동 롤백을 지원해 로컬 디스크와 원격 디스크 사이에서 디렉터리를 안전하게 이동할 수 있습니다.
- **SSH 세션별 마운트 격리**: 동일 사용자 공유 UID나 비루트 `sshd` 환경에서도 세션별로 마운트를 철저히 분리합니다.

### 3. 데스크톱 앱 + 단일 파일 웹 버전, 모바일 앱 100% 호환

- **두 가지 실행 형태**: Windows x64, macOS Apple Silicon(`arm64`), Linux x64용 네이티브 데스크톱 앱과 9개 언어 웹 UI가 내장된 단일 실행 파일을 제공합니다.
- **QR 코드로 모바일 연결**: 종단간 암호화 릴레이를 통해 공식 Paseo iOS / Android 모바일 앱과 바로 페어링할 수 있습니다.
- **공식 Paseo와 안전한 공존**: 독립된 `~/.tether` 홈, `127.0.0.1:6777` 포트(개발 모드 `~/.tether-dev` 및 `127.0.0.1:6778`), `tether://` 딥링크를 사용해 공식 Paseo(`:6767`)와 충돌 없이 함께 실행됩니다.

## 1분 만에 시작하기

**[GitHub Releases](https://github.com/HY-Dev-0/tether/releases)**에서 운영체제에 맞는 최신 빌드를 다운로드하세요.

- **방법 1: 데스크톱 클라이언트 (권장)**
  **Tether**(`hydev.tether`)를 설치하고 실행합니다. 첫 실행 시 독립 설정과 내장 서비스가 자동 구성되며, **설정 → SSH 원격 호스트**에서 서버를 추가할 수 있습니다.
- **방법 2: 단일 파일 CLI / 웹 실행 파일**

  ```bash
  # 실행 후 웹 UI 자동 열기
  ./tether-linux-x64

  # 헤드리스 모드 (로컬 루프백 바인딩)
  ./tether-linux-x64 --no-open --listen 127.0.0.1:6777
  ```

## 심화 가이드

- [Tether Exclusive Features Guide (English)](tether/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/guides/tether-exclusive-features.zh-CN.md)

## 감사, 저작권 및 라이선스

### 상류 프로젝트 감사

Tether는 **Mohamed Boudra**와 기여자들이 만든 오픈소스 프로젝트 **[Paseo](https://github.com/getpaseo/paseo)**를 바탕으로 감사하는 마음으로 제작되었습니다. 수정되지 않은 상류 구성 요소에는 Apache License, Version 2.0이 계속 적용됩니다(루트 [LICENSE](LICENSE) 참조).

### 저작권 및 독점 라이선스

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Tether 파생물 전체, `tether/` 내 독창 코드 및 He Yang (贺旸, @wildfire / HY-Dev)의 모든 수정 사항은 무료 사용 및 평가용 독점 라이선스의 적용을 받습니다([tether/LICENSE](tether/LICENSE) 및 [NOTICE](NOTICE) 참조).

- **허용**: 공식 미수정 Tether 릴리스를 개인 개발 및 평가 목적으로 다운로드, 설치 및 실행하는 행위.
- **금지**: 사전 서면 허가 없는 리버스 엔지니어링·디컴파일·디스어셈블(강행법규가 허용하는 경우 제외), 저작권 고지 제거, 독점 영역 재배포·수정 및 상용 SaaS/매니지드 호스팅 제공.

### 상표 및 피드백

“Paseo”는 Mohamed Boudra / Paseo의 상표입니다. Tether는 독립 프로젝트이며 상류 Paseo와 제휴·후원·보증 관계가 없습니다. 모든 Tether 문의 및 버그 제보는 상류 저장소가 아닌 **[GitHub Issues](https://github.com/HY-Dev-0/tether/issues)**로 제출해 주세요.
