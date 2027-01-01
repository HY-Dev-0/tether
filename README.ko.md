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
  <strong>AI 코딩 에이전트를 위한 에이전트리스 SSH 개발 환경</strong><br>
  소스 코드는 로컬에 유지하고 SSH <code>:22</code> 포트만으로 원격 Linux 호스트를 제어하며 데스크톱·웹·모바일에서 작업하세요.
</p>

---

**Tether**(`hydev.tether`)는 **[Paseo](https://github.com/getpaseo/paseo)**(Apache License, Version 2.0)를 기반으로 구축된 독립 독점 파생 프로젝트입니다. 수정되지 않은 공식 모바일 앱과의 100% 프로토콜 및 E2E 암호화 릴레이 호환성을 유지하면서, 에이전트리스 SSH 오케스트레이션, 배스천 MFA 인증, 선택적 `/dev/fuse` 로컬 기반 워크스페이스, 데스크톱/단일 실행 파일 웹 이중 배포를 제공합니다.

## 4가지 핵심 독자 기능

### 1. 에이전트리스 SSH (`:22` 전용, 대상 호스트 흔적 제로)

- **원격 Node.js/데몬 설치 불필요**: SSH `:22` 포트만 있으면 되며 원격 바이너리, 캐시 디렉터리, 환경 변수, 프로세스 인자에 `"paseo"` 흔적을 남기지 않습니다.
- **JumpServer / 배스천 MFA 지원**: 복합 대상 주소, PuTTY `.ppk` v2/v3(Argon2id), OpenSSH PEM 개인 키, RFC 6238 TOTP MFA(`otpauth://` 및 오프라인 `otpauth-migration://` 디코딩과 TCP 연결 전 재전송 방지 발급)를 지원합니다.
- **로그인 셸 CLI 탐색 및 실시간 훅**: 로그인 셸 `PATH`에서 원격 CLI(`claude`, `codex`, `agy`, `bun` 등)를 탐색하고 `rtmuxd` Unix 소켓을 통해 터미널 에이전트 훅 이벤트(`0x3c HookEventPush`)를 실시간 전송합니다.

### 2. 선택적 Linux `/dev/fuse` 로컬 기반 VFS 및 3방향 라이브 마이그레이션

- **로컬 소스 진실 원천**: 리포지토리 파일은 로컬에 두고 원격 Linux 호스트에서 빌드·테스트·셸을 실행합니다.
- **3모드 동기화 규칙**: 시각적 캡슐 편집기에서 `:sync`, `:server`, `:hide` 규칙을 구성하고 내장 프리셋(`core`, `bun-node`, `rust`, `go`, `env-logs`, 선택형 `python`/`c-zig`/`jvm-gradle`)과 Git 추적 파일 자동 양보를 활용합니다.
- **암호화 CAS 캐시 및 RMA1 마이그레이션**: `XXH3_128 + AEGIS-128L` 블록 캐시와 `RMA1` Zstd LDM 3단계 라이브 마이그레이션(`LocalBase <-> RemoteOverlay <-> ExternalTarget`) 및 자동 롤백을 지원합니다.
- **세션 계보 격리**: `(pid, starttime)` LCA 계보 검증으로 rootless `sshd` 환경에서도 교차 SSH 세션 FUSE 엿보기를 차단하며, `/dev/fuse`가 없으면 원격 디스크 모드로 안전하게 전환됩니다.

### 3. 이중 배포 — 데스크톱(Electron) 및 단일 실행 파일 웹 모드

- **데스크톱 앱(`Tether`, `hydev.tether`)**: 격리된 리소스, `tether://` 딥링크 매핑, 비활성화된 상류 자동 업데이트 훅을 포함한 네이티브 패키징.
- **독립형 웹 모드(`tether`)**: 브랜드화된 웹 UI를 내장한 단일 실행 파일(`packages/app/**` 수정 없이 빌드 시 9개 언어 `tether-i18n-patch.<hash>.js` 주입).
- **외부 브라우저 자동화**: 웹 모드에서 `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1`을 설정해 Electron 전용 `<webview>` 도구를 비활성화하고 외부 CDP / Playwright 사용을 권장합니다.

### 4. 병행 공존 및 100% 모바일 호환성

- **독립된 로컬 상태**: `~/.tether`, 데몬 포트 `:6777`(개발 모드 `~/.tether-dev` / `:6778`), `tether://` 스킴으로 공식 Paseo(`:6767`)와 나란히 실행할 수 있습니다.
- **공식 모바일 앱 호환**: App Store / Google Play의 미수정 모바일 앱과 와이어 프로토콜 및 E2E 암호화 릴레이가 100% 호환됩니다.

## 빠른 시작

```bash
# 독립형 웹 모드 실행 (헤드리스 환경은 --no-open)
tether
tether --no-open --listen 127.0.0.1:6777

# 개발 격리 모드 (~/.tether-dev, :6778)
TETHER_DEV=1 tether --no-open

# 이중 SSH 세션 FUSE 격리 검증
cd tether
bun run probe:dual-fuse -- --target user@bastion:22 --key /path/to/key.ppk --tofu
```

## 가이드 문서

- [Tether Exclusive Features Guide (English)](tether/docs/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/docs/guides/tether-exclusive-features.zh-CN.md)

## 감사, 저작권 및 라이선스

Tether는 **Mohamed Boudra**와 기여자들의 **[Paseo](https://github.com/getpaseo/paseo)**(Apache License, Version 2.0 — 루트 [LICENSE](LICENSE))에 감사하며 구축되었습니다.

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Apache License, Version 2.0 제4조 마지막 단락에 따라 Tether 전체 및 `tether/`의 독창 코드는 **무료 사용 및 평가용 독점 라이선스**([tether/LICENSE](tether/LICENSE) 및 [NOTICE](NOTICE))의 적용을 받습니다. 공식 미수정 릴리스를 개인 개발 및 평가 목적으로 무료 다운로드·설치·실행할 수 있으나, 리버스 엔지니어링, 재배포, 상용 SaaS/매니지드 호스팅 제공은 사전 서면 허가 없이 금지됩니다.

“Paseo”는 해당 소유자의 상표이며 Tether는 상류 Paseo와 제휴·후원·보증 관계가 없습니다. 모든 Tether 문의 및 버그 제보는 **[Tether(CNB)](https://cnb.cool/HY-Dev/tether)**로 제출해 주세요.
