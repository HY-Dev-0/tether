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
  <strong>Pilotez vos assistants de code IA sur votre machine et vos serveurs SSH distants depuis le bureau, le navigateur et le mobile</strong><br>
  Connectez-vous via SSH standard sans installer de service en arrière-plan sur le serveur et utilisez Claude Code, Codex, Antigravity et plus encore ;<br>
  Gardez vos sources sur votre disque local tout en suivant l’avancement, en approuvant les actions et en reprenant le travail où que vous soyez.
</p>

---

## Qu’est-ce que Tether ?

Tether répond à trois frustrations très concrètes du quotidien :

- Quitter son bureau et ne plus pouvoir suivre la progression d’un assistant de code ni approuver la prochaine étape.
- Travailler sur des serveurs Linux derrière un bastion d’entreprise où l’installation de Node.js ou de services permanents n’est pas souhaitable.
- Garder le code source et les clés privées sur son propre disque tout en profitant du CPU et du GPU du serveur distant pour compiler et tester.

**Tether** (`hydev.tether`) s’appuie sur le projet open source **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). Il conserve l’expérience bureau, web et mobile tout en ajoutant l’orchestration directe d’hôtes SSH et le mappage optionnel de répertoires local-distant.

Centralisez **`Claude Code`**, **`Codex`**, **`Antigravity`**, ainsi que **`GitHub Copilot`**, **`Cursor`**, **`OpenCode`**, **`Kimi Code`** et environ 50 outils natifs et ACP.

## Fonctionnalités clés en 3 scénarios

### 1. Zéro installation côté serveur : si SSH passe, tout fonctionne

- **Port SSH `22` standard** : aucun Node.js ni service persistant à installer sur le serveur distant, et aucune trace de la marque amont sur la machine cible.
- **Bastions et authentification complète** : prend en charge les cibles composites JumpServer / bastion (`user@asset@bastion:22`), les clés PuTTY `.ppk` (v2/v3 Argon2id) et OpenSSH PEM, le mot de passe et le TOTP MFA (`otpauth://` et `otpauth-migration://` hors ligne).
- **Coffre-fort chiffré et sauvegardes** : vos identifiants sont chiffrés localement et sauvegardables au format `.enc.json` (Argon2id + AES-256-GCM).
- **Détection automatique des CLI** : identifie automatiquement les outils installés dans le shell de connexion distant.

### 2. Sources sur le disque local, compilations lourdes sur le serveur (optionnel)

- **Mappage `/dev/fuse` optionnel** : montez votre projet local sur un serveur Linux compatible `/dev/fuse` ; en son absence, Tether bascule automatiquement vers le mode répertoire distant classique.
- **Règles visuelles en 3 zones** :
  - **`:sync`** : synchronisation bidirectionnelle par défaut.
  - **`:server`** : dossiers de build et de cache réservés au serveur, avec préréglages Node/Bun, Rust, Go, Python, C/Zig et JVM.
  - **`:hide`** : fichiers privés locaux masqués au serveur même s’ils sont suivis par Git.
- **Migration à chaud sans perte** : déplacez des dossiers entre disque local et disque distant avec vérification et retour arrière automatique en cas d’erreur.
- **Isolation par session SSH** : protège chaque montage même sous un `sshd` sans privilèges root ou à UID partagé.

### 3. Application bureau + binaire web unique, compatible à 100 % avec l’app mobile

- **Deux formats prêts à l’emploi** : application bureau native pour Windows x64, macOS Apple Silicon (`arm64`) et Linux x64, plus un exécutable autonome intégrant l’interface web en 9 langues.
- **Association mobile par QR code** : reliez directement les applications mobiles officielles Paseo iOS / Android via un relais chiffré de bout en bout.
- **Cohabitation sans conflit** : utilise `~/.tether`, le port `127.0.0.1:6777` (`~/.tether-dev` et `127.0.0.1:6778` en développement) et les liens `tether://` aux côtés de Paseo officiel (`:6767`).

## Démarrer en 1 minute

Téléchargez la dernière version pour votre système sur **[GitHub Releases](https://github.com/HY-Dev-0/tether/releases)** :

- **Option 1 : Client de bureau (recommandé)**
  Installez et lancez **Tether** (`hydev.tether`). Au premier démarrage, il initialise sa configuration isolée et démarre le service intégré ; ajoutez ensuite votre serveur dans **Paramètres → Hôtes distants SSH**.
- **Option 2 : Binaire unique CLI / Web**

  ```bash
  # Lancer et ouvrir automatiquement l’interface web
  ./tether-linux-x64

  # Mode sans interface graphique sur la boucle locale
  ./tether-linux-x64 --no-open --listen 127.0.0.1:6777
  ```

## Guides avancés

- [Tether Exclusive Features Guide (English)](tether/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/guides/tether-exclusive-features.zh-CN.md)

## Remerciements, droits d’auteur et licence

### Remerciements au projet amont

Tether est conçu avec gratitude à partir de **[Paseo](https://github.com/getpaseo/paseo)**, créé par **Mohamed Boudra** et ses contributeurs. Les composants amont non modifiés restent sous licence Apache License, Version 2.0 (voir [LICENSE](LICENSE)).

### Droits d’auteur et licence propriétaire

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Tether en tant qu’œuvre dérivée, l’ensemble du code original sous `tether/` et les modifications apportées par He Yang (贺旸, @wildfire / HY-Dev) sont soumis à la Licence Propriétaire Gratuite d’Utilisation et d’Évaluation — voir [tether/LICENSE](tether/LICENSE) et [NOTICE](NOTICE) :

- **Autorisé** : télécharger, installer et exécuter les versions officielles non modifiées pour le développement personnel et l’évaluation.
- **Interdit** : rétro-ingénierie, décompilation ou désassemblage (sauf disposition légale impérative), suppression des mentions légales, redistribution ou modification des parties propriétaires, et offre SaaS commerciale ou d’hébergement géré sans accord écrit préalable.

### Marques et retours

« Paseo » est une marque de Mohamed Boudra / Paseo. Tether est un projet indépendant qui n’est ni affilié, ni parrainé, ni approuvé par Paseo. Merci d’envoyer tous les signalements et retours concernant Tether uniquement sur **[GitHub Issues](https://github.com/HY-Dev-0/tether/issues)**, jamais sur le dépôt amont de Paseo.
