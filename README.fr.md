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
  <strong>Environnement de développement SSH sans agent pour agents de code IA</strong><br>
  Gardez vos sources en local, pilotez vos hôtes Linux distants via le port <code>:22</code> uniquement et travaillez depuis le bureau, le Web ou le mobile.
</p>

---

**Tether** (`hydev.tether`) est un projet dérivé propriétaire indépendant basé sur **[Paseo](https://github.com/getpaseo/paseo)** (Apache License, Version 2.0). Il conserve une compatibilité totale de protocole et de relais chiffré de bout en bout avec les applications mobiles officielles non modifiées tout en ajoutant l’orchestration SSH sans agent, l’authentification MFA pour bastions, le VFS local optionnel `/dev/fuse` et la double distribution Desktop / Web autonome.

## 4 Piliers Exclusifs

### 1. SSH sans Agent (`:22` uniquement, zéro empreinte cible)

- **Aucun Node.js ni daemon sur le serveur distant** : seul le port SSH `:22` est requis, sans aucune trace `"paseo"` dans les binaires, caches, variables d’environnement ou arguments de processus distants.
- **Bastion & JumpServer MFA** : prend en charge les cibles composites, les clés PuTTY `.ppk` v2/v3 (Argon2id), les clés OpenSSH PEM et le TOTP MFA RFC 6238 (`otpauth://` et décodage hors ligne `otpauth-migration://` avec anti-rejeu pré-TCP).
- **Découverte CLI & hooks temps réel** : détecte les CLI distantes (`claude`, `codex`, `agy`, `bun`, etc.) via le `PATH` du shell de connexion et pousse les hooks de terminal en temps réel via socket Unix `rtmuxd` (`0x3c HookEventPush`).

### 2. VFS Local Optionnel `/dev/fuse` & Migration en Direct 3 Voies

- **Sources locales de référence** : conservez le dépôt en local pendant que les agents distants compilent et testent via SSH.
- **Routage de synchronisation 3 modes** : éditeur visuel à pastilles (`:sync`, `:server`, `:hide`) avec préréglages intégrés (`core`, `bun-node`, `rust`, `go`, `env-logs`, et `python`/`c-zig`/`jvm-gradle` en option) et priorité automatique pour les fichiers suivis par Git.
- **Cache CAS chiffré & migration RMA1** : cache de blocs `XXH3_128 + AEGIS-128L` et migration en direct en 3 phases `RMA1` Zstd LDM (`LocalBase <-> RemoteOverlay <-> ExternalTarget`) avec retour arrière automatique.
- **Isolation par lignée de session** : l’ancrage LCA `(pid, starttime)` bloque toute lecture FUSE inter-sessions même sous `sshd` sans privilèges, avec repli transparent vers le disque distant si `/dev/fuse` est absent.

### 3. Double Distribution — Bureau (Electron) & Exécutable Unique Web

- **Application de bureau (`Tether`, `hydev.tether`)** : empaquetage Electron isolé avec redirection `tether://` et mise à jour automatique amont désactivée.
- **Mode Web autonome (`tether`)** : exécutable unique servant l’interface Web personnalisée (`tether-i18n-patch.<hash>.js` injecté à la compilation pour les 9 langues sans modifier `packages/app/**`).
- **Automatisation navigateur externe** : `TETHER_DISABLE_BUILTIN_BROWSER_TOOLS=1` désactive les outils `<webview>` réservés à Electron au profit de CDP / Playwright externes.

### 4. Coexistence & Compatibilité Mobile 100 %

- **État local isolé** : `~/.tether`, port `:6777` (`~/.tether-dev` / `:6778` en dev) et schéma `tether://` coexistent proprement avec Paseo officiel (`:6767`).
- **Applications mobiles inchangées** : compatibilité complète avec les applications App Store et Google Play via le relais chiffré E2E.

## Démarrage Rapide

```bash
# Mode Web autonome (--no-open pour mode sans interface)
tether
tether --no-open --listen 127.0.0.1:6777

# Mode développement isolé (~/.tether-dev, :6778)
TETHER_DEV=1 tether --no-open

# Vérifier l’isolation FUSE double session SSH
cd tether
bun run probe:dual-fuse -- --target user@bastion:22 --key /path/to/key.ppk --tofu
```

## Guides

- [Tether Exclusive Features Guide (English)](tether/docs/guides/tether-exclusive-features.md)
- [Tether 独家功能使用指南（简体中文）](tether/docs/guides/tether-exclusive-features.zh-CN.md)

## Remerciements, Droits d’Auteur et Licence

Tether s’appuie avec gratitude sur **[Paseo](https://github.com/getpaseo/paseo)** créé par **Mohamed Boudra** et ses contributeurs (Apache License, Version 2.0 — fichier [LICENSE](LICENSE)).

**Copyright (c) 2026-present He Yang (贺旸, @wildfire / HY-Dev). All Rights Reserved.**

Conformément au dernier paragraphe de la section 4 d’Apache License, Version 2.0, Tether dans son ensemble et le code original sous `tether/` sont régis par la **Licence Propriétaire d’Utilisation Gratuite et d’Évaluation** ([tether/LICENSE](tether/LICENSE) et [NOTICE](NOTICE)) : téléchargement, installation et exécution gratuits des versions officielles non modifiées pour le développement personnel et l’évaluation ; rétro-ingénierie, redistribution et revente SaaS/hébergement géré interdites sans autorisation écrite.

« Paseo » est une marque déposée de son propriétaire. Tether est indépendant et n’est ni affilié ni soutenu par Paseo. Merci d’envoyer tous les retours et bogues Tether exclusivement sur **[Tether (CNB)](https://cnb.cool/HY-Dev/tether)**.
