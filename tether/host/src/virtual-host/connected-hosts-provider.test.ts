import { createHash } from "node:crypto";
import { access, mkdir, mkdtemp, readFile, rm, stat, unlink, writeFile } from "node:fs/promises";
import path from "node:path";
import os from "node:os";
import { fileURLToPath, pathToFileURL } from "node:url";
import net, { type AddressInfo } from "node:net";
import { spawn, type ChildProcess } from "node:child_process";
import ssh2, { type Connection } from "ssh2";
import { afterEach, describe, expect, it } from "vitest";
import { SshCredentialStore } from "../auth/credential-store.js";
import { computeTotpAt, parseTotpInput, type TotpConfig } from "../auth/totp.js";
import {
  resolveNativeRtmuxdTestBin,
  shouldSkipHostRtmuxdE2eInPublicExport,
} from "../test-utils/rtmuxd-test-bin.js";
import { RTMUX_OP, scrubOutboundEnv } from "../transport/mux-client.js";
import { deriveSshVirtualServerId } from "./host-runtime.js";
import {
  createExtSshVirtualHostProvider,
  SshConnectedHostsProvider,
} from "./connected-hosts-provider.js";
import * as providerMod from "./connected-hosts-provider.js";

const { Server: SshServer, utils: sshUtils } = ssh2;

const TEST_DIR = path.dirname(fileURLToPath(import.meta.url));
const EXT_ROOT = path.resolve(TEST_DIR, "..", "..", "..");
const NATIVE_RTMUXD_BIN = resolveNativeRtmuxdTestBin();
const SKIP_PUBLIC_NON_LINUX_RTMUXD = shouldSkipHostRtmuxdE2eInPublicExport();

function fingerprintFromPublicKey(publicKey: string): string {
  const parsed = sshUtils.parseKey(publicKey);
  if (parsed instanceof Error) throw parsed;
  const digest = createHash("sha256")
    .update(parsed.getPublicSSH())
    .digest("base64")
    .replace(/=+$/u, "");
  return `SHA256:${digest}`;
}

function terminateChildProcess(child: ChildProcess): Promise<void> {
  if (child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve();
  }
  const exited = new Promise<void>((resolve) => {
    child.once("close", () => resolve());
  });
  const timeout = new Promise<void>((resolve) => {
    const timer = setTimeout(() => {
      try {
        child.kill("SIGKILL");
      } catch {
        // Ignore already-exited child.
      }
      resolve();
    }, 1500);
    timer.unref();
    void exited.then(() => clearTimeout(timer));
  });
  try {
    child.kill();
  } catch {
    return Promise.resolve();
  }
  return Promise.race([exited, timeout]);
}

function attachMockRtmuxdExec(
  session: import("ssh2").Session,
  spawnedChildren: Set<ChildProcess>,
): void {
  session.on("exec", (acceptExec) => {
    const stream = acceptExec();
    stream.on("error", () => {});
    stream.stderr.on("error", () => {});
    const child = spawn(NATIVE_RTMUXD_BIN, ["mux"], {
      stdio: ["pipe", "pipe", "pipe"],
      env: scrubOutboundEnv(process.env),
    });
    spawnedChildren.add(child);
    child.on("error", () => {});
    child.stdin.on("error", () => {});
    child.stdout.on("error", () => {});
    child.stderr.on("error", () => {});
    child.once("close", () => spawnedChildren.delete(child));
    stream.pipe(child.stdin);
    child.stdout.pipe(stream);
    child.stderr.pipe(stream.stderr);
    child.once("exit", (code) => {
      stream.exit(code ?? 0);
      stream.end();
    });
    stream.once("close", () => {
      try {
        child.kill();
      } catch {
        // Ignore already-exited child.
      }
    });
  });
}

function startMockSshServer(options?: { authDelayMs?: number }): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  getTotalConnectionCount(): number;
  dropAllClients(): void;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const activeSockets = new Set<Connection>();
  const spawnedChildren = new Set<ChildProcess>();
  let totalConnectionCount = 0;

  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    totalConnectionCount += 1;
    activeSockets.add(client);
    client.on("error", () => {});
    client.on("close", () => activeSockets.delete(client));
    client.on("authentication", (ctx) => {
      const respond = () => {
        if (ctx.method === "publickey") {
          if (!ctx.signature || parsedClient.verify(ctx.blob!, ctx.signature, ctx.hashAlgo)) {
            ctx.accept();
            return;
          }
        }
        ctx.reject(["publickey"]);
      };
      if (options?.authDelayMs) {
        setTimeout(respond, options.authDelayMs);
      } else {
        respond();
      }
    });
    client.on("ready", () => {
      client.on("session", (accept) => {
        attachMockRtmuxdExec(accept(), spawnedChildren);
      });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address() as AddressInfo;
      resolve({
        port: addr.port,
        hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
        clientPrivateKey: clientKeys.private,
        getTotalConnectionCount: () => totalConnectionCount,
        dropAllClients: () => {
          for (const sock of activeSockets) sock.end();
        },
        close: async () => {
          for (const sock of activeSockets) sock.end();
          await new Promise<void>((done) => server.close(() => done()));
          await Promise.all([...spawnedChildren].map(terminateChildProcess));
        },
      });
    });
  });
}

describe("SshConnectedHostsProvider", () => {
  const cleanups: Array<() => Promise<void>> = [];

  afterEach(async () => {
    while (cleanups.length > 0) {
      await cleanups.pop()!();
    }
  });

  it("returns [] on fresh home without creating master.key, maps HostSummary without leaking secrets, and observes vault changes", async () => {
    const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-provider-fresh-"));
    cleanups.push(() => rm(home, { recursive: true, force: true }));

    const provider = createExtSshVirtualHostProvider({ home, autoConnect: false });
    cleanups.push(() => provider.close());

    expect(await provider.list()).toEqual([]);
    await expect(stat(path.join(home, "ssh-hosts", "master.key"))).rejects.toThrow();

    // Populate vault externally with RFC 5737 target and sensitive credentials.
    const clientKeys = sshUtils.generateKeyPairSync("ed25519");
    const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
    const created = await store.upsertHost({
      id: "alpha",
      label: "RFC Bastion",
      target: "dev@198.51.100.10:22",
      hostKeyFingerprintSha256: "SHA256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      privateKeyOriginal: clientKeys.private,
      privateKeyPassphrase: "top-secret-passphrase",
      password: "top-secret-login-password",
      totpInput: "JBSWY3DPEHPK3PXP",
      vfs: { parentMode: "virtual_sandbox" },
    });

    let changedCount = 0;
    const unsub = provider.observe(() => {
      changedCount += 1;
    });
    await provider.notifyVaultChanged();
    expect(changedCount).toBe(1);

    const summaries = await provider.list();
    expect(summaries).toHaveLength(1);
    const expectedServerId = deriveSshVirtualServerId(created.id, { target: created.target });
    expect(summaries[0]).toMatchObject({
      registrationId: "hst_ssh_alpha",
      serverId: expectedServerId,
      label: "RFC Bastion",
      source: { id: "plugin:ssh-remote-hosts", key: "alpha" },
      metadata: {
        transport: "tether-ssh",
        platform: "linux",
        parentMode: "virtual_sandbox",
      },
      enabled: true,
      status: "offline",
      nextRetryAt: null,
      error: null,
    });

    // Zero credential leakage anywhere in serialized summaries.
    const json = JSON.stringify(summaries);
    expect(json).not.toContain("PRIVATE KEY");
    expect(json).not.toContain("top-secret-passphrase");
    expect(json).not.toContain("top-secret-login-password");
    expect(json).not.toContain("JBSWY3DPEHPK3PXP");

    // Unsubscribe stops notifications.
    unsub();
    await provider.notifyVaultChanged();
    expect(changedCount).toBe(1);

    // Unknown serverId returns null from openRoute; known offline host throws host_offline.
    expect(
      await provider.openRoute({
        serverId: "srv_unknown",
        scopeId: "sc1",
        sourceId: "owner",
        originSessionId: "os1",
        permissions: [],
        signal: new AbortController().signal,
        frame: () => {},
        ended: () => {},
      }),
    ).toBeNull();

    await expect(
      provider.openRoute({
        serverId: expectedServerId,
        scopeId: "sc1",
        sourceId: "owner",
        originSessionId: "os1",
        permissions: [],
        signal: new AbortController().signal,
        frame: () => {},
        ended: () => {},
      }),
    ).rejects.toMatchObject({ code: "host_offline" });
  });

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "connects, serves routed hello/server_info, handles disable/passive disconnect/abort, and exports barrel dynamically",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-provider-e2e-"));
      cleanups.push(() => rm(home, { recursive: true, force: true }));
      const sshServer = await startMockSshServer();
      cleanups.push(() => sshServer.close());

      const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
      const target = `test@127.0.0.1:${sshServer.port}`;
      await store.upsertHost({
        id: "live1",
        label: "Live Mock",
        target,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
        vfs: { parentMode: "real_parent" },
      });
      const expectedServerId = deriveSshVirtualServerId("live1", { target });

      const provider = new SshConnectedHostsProvider({
        home,
        store,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => provider.close());

      const runtime = await provider.connectHost("live1");
      expect(runtime.isConnected()).toBe(true);
      expect(provider.getRuntime("live1")).toBe(runtime);
      expect(provider.getRuntime("hst_ssh_live1")).toBe(runtime);
      expect(provider.getRuntime(expectedServerId)).toBe(runtime);

      const listOnline = await provider.list();
      expect(listOnline[0]?.status).toBe("online");
      expect(listOnline[0]?.metadata).toMatchObject({
        transport: "tether-ssh",
        platform: "linux",
        parentMode: "real_parent",
      });

      // openRoute replies to hello with server_info containing platform: linux and connectedHosts: true.
      const frames: Array<string | Uint8Array> = [];
      const endedEvents: Array<{ code: string; message: string }> = [];
      const controller = new AbortController();
      const route = await provider.openRoute({
        serverId: expectedServerId,
        scopeId: "scope-1",
        sourceId: "owner",
        originSessionId: "sess-1",
        permissions: [],
        signal: controller.signal,
        frame: (data) => {
          frames.push(data);
        },
        ended: (code, message) => {
          endedEvents.push({ code, message });
        },
      });
      expect(route).not.toBeNull();
      route!.send(JSON.stringify({ type: "hello", clientId: "c1" }));
      expect(frames).toHaveLength(1);
      const serverInfoEnvelope = JSON.parse(String(frames[0])) as {
        type: string;
        message: {
          type: string;
          payload: {
            status: string;
            serverId: string;
            platform: string;
            features: { connectedHosts: boolean };
          };
        };
      };
      expect(serverInfoEnvelope.type).toBe("session");
      expect(serverInfoEnvelope.message.type).toBe("status");
      expect(serverInfoEnvelope.message.payload).toMatchObject({
        status: "server_info",
        serverId: expectedServerId,
        platform: "linux",
        features: { connectedHosts: true },
      });

      // Abort closes route and notifies ended.
      controller.abort();
      expect(endedEvents).toHaveLength(1);

      // Passive disconnect flips summary status -> offline.
      sshServer.dropAllClients();
      await new Promise<void>((resolve, reject) => {
        const deadline = Date.now() + 1500;
        const poll = async () => {
          const cur = await provider.list();
          if (cur[0]?.status === "offline") {
            resolve();
            return;
          }
          if (Date.now() >= deadline) {
            reject(new Error(`Expected offline status, got ${cur[0]?.status}`));
            return;
          }
          setTimeout(() => void poll(), 20);
        };
        void poll();
      });

      // Reconnect then disable host closes runtime and blocks connectHost/openRoute.
      await provider.connectHost("live1");
      await provider.setHostEnabled("live1", false);
      const disabledList = await provider.list();
      expect(disabledList[0]?.enabled).toBe(false);
      expect(disabledList[0]?.status).toBe("disabled");
      await expect(provider.connectHost("live1")).rejects.toMatchObject({ code: "host_disabled" });
      await expect(
        provider.openRoute({
          serverId: expectedServerId,
          scopeId: "scope-2",
          sourceId: "owner",
          originSessionId: "sess-2",
          permissions: [],
          signal: new AbortController().signal,
          frame: () => {},
          ended: () => {},
        }),
      ).rejects.toMatchObject({ code: "host_disabled" });

      // Unused helper import guard: ensure mock port is reachable check works before close.
      const probeSock = net.connect({ host: "127.0.0.1", port: sshServer.port });
      await new Promise<void>((resolve) => {
        probeSock.once("connect", () => {
          probeSock.destroy();
          resolve();
        });
        probeSock.once("error", () => resolve());
      });

      // Dynamic import of tether/host/src/index.ts exports all module groups.
      const barrelPath = path.join(EXT_ROOT, "host", "src", "index.ts");
      const mod = (await import(pathToFileURL(barrelPath).href)) as Record<string, unknown>;
      expect(typeof mod.createExtSshVirtualHostProvider).toBe("function");
      expect(typeof mod.SshCredentialStore).toBe("function");
      expect(typeof mod.RtmuxClient).toBe("function");
      expect(typeof mod.evaluateSyncRoute).toBe("function");
      expect(typeof mod.SshVirtualHostRuntime).toBe("function");
      expect(typeof mod.inspectRemoteCli).toBe("function");
      expect(typeof mod.inspectRemoteProviders).toBe("function");
      expect(typeof mod.createVirtualSessionRouteHandle).toBe("function");
    },
  );

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "isolates bad vaults, routes non-ssh directly, singleflights concurrent connectHost, manages provider registry, and preloads builtin plugins safely",
    async () => {
      const repoRoot = path.resolve(EXT_ROOT, "..");
      const loadServerMod = async <T>(segments: readonly string[]): Promise<T> => {
        return (await import(pathToFileURL(path.resolve(repoRoot, ...segments)).href)) as T;
      };

      const { ConnectedHosts } = await loadServerMod<{
        ConnectedHosts: new (opts: {
          home: string;
          self: { serverId: string; label: string };
          virtualProviders?: readonly unknown[];
        }) => {
          list(): Promise<{ hosts: Array<{ registrationId: string; serverId: string | null }> }>;
          openRoute(input: {
            serverId: string;
            scopeId: string;
            sourceId: string;
            originSessionId: string;
            permissions: readonly string[];
            signal: AbortSignal;
            frame(data: string | Uint8Array): void | Promise<void>;
            ended(code: string, message: string): void;
          }): Promise<{ send(data: string | Uint8Array): void; close(): void }>;
          close(): Promise<void>;
        };
      }>(["packages", "server", "src", "server", "connected-hosts", "index.ts"]);

      const { BuiltinPluginLoader } = await loadServerMod<{
        BuiltinPluginLoader: new (root?: string) => {
          readonly ids: ReadonlySet<string>;
          preload(): Promise<{ readonly ids: ReadonlySet<string> }>;
        };
      }>(["packages", "server", "src", "server", "plugins", "builtin", "index.ts"]);

      // 1. Corrupt vault must not break ConnectedHosts.list(), and colliding/self entries are filtered.
      const makeTempDir = async () => {
        const dir = await mkdtemp(path.join(os.tmpdir(), "rtmux-provider-r2-"));
        cleanups.push(() =>
          rm(dir, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
        );
        return dir;
      };
      const badHome = await makeTempDir();
      await mkdir(path.join(badHome, "ssh-hosts"), { recursive: true });
      await writeFile(path.join(badHome, "ssh-hosts", "vault.enc.json"), "{corrupt-json", "utf8");
      const badProvider = createExtSshVirtualHostProvider({ home: badHome });
      const getProviderFn = (providerMod as Record<string, unknown>)
        .getExtSshVirtualHostProvider as ((home: string) => unknown) | undefined;
      expect(typeof getProviderFn).toBe("function");
      expect(getProviderFn!(badHome)).toBe(badProvider);
      expect(getProviderFn!(`${badHome}${path.sep}`)).toBe(badProvider);

      let selfRouteCalls = 0;
      const collidingProvider = {
        list: async () => [
          {
            registrationId: "reg_self",
            serverId: "srv_self",
            label: "Self Collision",
            source: { id: "stub", key: "k1" },
            metadata: {},
            enabled: true,
            status: "online",
            targetDescription: "x",
            lastOnlineAt: null,
            nextRetryAt: null,
            error: null,
          },
          {
            registrationId: "reg_dup",
            serverId: "ssh_ok_1",
            label: "OK 1",
            source: { id: "stub", key: "k2" },
            metadata: {},
            enabled: true,
            status: "online",
            targetDescription: "x",
            lastOnlineAt: null,
            nextRetryAt: null,
            error: null,
          },
          {
            registrationId: "reg_dup",
            serverId: "ssh_dup_reg",
            label: "Dup Reg",
            source: { id: "stub", key: "k3" },
            metadata: {},
            enabled: true,
            status: "online",
            targetDescription: "x",
            lastOnlineAt: null,
            nextRetryAt: null,
            error: null,
          },
          {
            registrationId: "reg_dup_srv",
            serverId: "ssh_ok_1",
            label: "Dup Srv",
            source: { id: "stub", key: "k4" },
            metadata: {},
            enabled: true,
            status: "online",
            targetDescription: "x",
            lastOnlineAt: null,
            nextRetryAt: null,
            error: null,
          },
        ],
        observe: () => () => {},
        openRoute: async (input: { serverId: string }) => {
          if (input.serverId === "srv_self") selfRouteCalls += 1;
          return null;
        },
        close: async () => {},
      };

      const hosts = new ConnectedHosts({
        home: badHome,
        self: { serverId: "srv_self", label: "Self" },
        virtualProviders: [badProvider, collidingProvider],
      });
      cleanups.push(() => hosts.close());

      const listed = await hosts.list();
      expect(listed.hosts.map((h) => h.registrationId)).toEqual(["reg_dup"]);

      // Non-ssh_ route returns null immediately on SshConnectedHostsProvider.
      expect(
        await badProvider.openRoute({
          serverId: "srv_native_other",
          scopeId: "s",
          sourceId: "src",
          originSessionId: "o",
          permissions: [],
          signal: new AbortController().signal,
          frame: () => {},
          ended: () => {},
        }),
      ).toBeNull();

      // Self serverId route must never delegate to virtual providers.
      await expect(
        hosts.openRoute({
          serverId: "srv_self",
          scopeId: "s",
          sourceId: "src",
          originSessionId: "o",
          permissions: [],
          signal: new AbortController().signal,
          frame: () => {},
          ended: () => {},
        }),
      ).rejects.toMatchObject({ code: "host_unknown" });
      expect(selfRouteCalls).toBe(0);

      await badProvider.close();
      expect(getProviderFn!(badHome)).toBeUndefined();
      expect(await badProvider.list()).toEqual([]);
      // Non-ssh_ openRoute still returns null even after close().
      expect(
        await badProvider.openRoute({
          serverId: "srv_native_other",
          scopeId: "s",
          sourceId: "src",
          originSessionId: "o",
          permissions: [],
          signal: new AbortController().signal,
          frame: () => {},
          ended: () => {},
        }),
      ).toBeNull();

      // 2. Concurrent connectHost calls singleflight into one SSH connection & runtime.
      const sfServer = await startMockSshServer({ authDelayMs: 60 });
      cleanups.push(() => sfServer.close());
      const sfHome = await makeTempDir();
      const sfStore = new SshCredentialStore(path.join(sfHome, "ssh-hosts"));
      await sfStore.upsertHost({
        id: "sf1",
        label: "Singleflight Host",
        target: `test@127.0.0.1:${sfServer.port}`,
        privateKeyOriginal: sfServer.clientPrivateKey,
        hostKeyFingerprintSha256: sfServer.hostKeyFingerprintSha256,
      });
      const sfProvider = new SshConnectedHostsProvider({
        home: sfHome,
        store: sfStore,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => sfProvider.close());
      const [rtA, rtB] = await Promise.all([
        sfProvider.connectHost("sf1"),
        sfProvider.connectHost("sf1"),
      ]);
      expect(rtA).toBe(rtB);
      expect(sfServer.getTotalConnectionCount()).toBe(1);

      // 3. BuiltinPluginLoader.preload() discovers tether plugin before load(),
      //    while explicit root disables external plugin auto-discovery.
      const defaultLoader = new BuiltinPluginLoader();
      expect(typeof defaultLoader.preload).toBe("function");
      await defaultLoader.preload();
      expect(defaultLoader.ids.has("ssh-remote-hosts")).toBe(true);

      const scopedTarget = await makeTempDir();
      const scopedLoader = new BuiltinPluginLoader(scopedTarget);
      await scopedLoader.preload();
      expect(scopedLoader.ids.has("ssh-remote-hosts")).toBe(false);
    },
  );

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "automatically syncs external store upsertHost/update/deleteHost/importBackup via vault stat fingerprint and fs.watch without notifyVaultChanged",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const waitFor = async (predicate: () => Promise<boolean> | boolean, label: string) => {
        const deadline = Date.now() + 2500;
        while (Date.now() < deadline) {
          if (await predicate()) return;
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        throw new Error(`Timed out waiting for: ${label}`);
      };

      const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-provider-dual-"));
      cleanups.push(() =>
        rm(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
      );
      const backupHome = await mkdtemp(path.join(os.tmpdir(), "rtmux-provider-bkp-"));
      cleanups.push(() =>
        rm(backupHome, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
      );
      const sshServer = await startMockSshServer();
      cleanups.push(() => sshServer.close());

      const provider = new SshConnectedHostsProvider({
        home,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => provider.close());

      // Warm up before ssh-hosts/ exists.
      expect(await provider.list()).toEqual([]);

      let changes = 0;
      const unsub = provider.observe(() => {
        changes += 1;
      });
      cleanups.push(async () => unsub());

      const externalStore = new SshCredentialStore(path.join(home, "ssh-hosts"));
      await externalStore.upsertHost({
        id: "dual_1",
        label: "Initial",
        target: "ops@198.51.100.41:22",
        vfs: { parentMode: "virtual_sandbox" },
      });
      await waitFor(() => changes >= 1, "initial external upsertHost observe");
      const list1 = await provider.list();
      expect(list1).toHaveLength(1);
      expect(list1[0]).toMatchObject({
        source: { key: "dual_1" },
        label: "Initial",
        metadata: { parentMode: "virtual_sandbox" },
      });

      const changesBeforeUpdate = changes;
      await new Promise((resolve) => setTimeout(resolve, 15));
      await externalStore.upsertHost({
        id: "dual_1",
        label: "Renamed",
        target: "ops@198.51.100.42:22",
        vfs: { parentMode: "real_parent" },
      });
      await waitFor(() => changes > changesBeforeUpdate, "external update observe");
      const list2 = await provider.list();
      expect(list2[0]).toMatchObject({
        source: { key: "dual_1" },
        label: "Renamed",
        metadata: { parentMode: "real_parent" },
      });

      const hasHostKey = async (key: string) =>
        (await provider.list()).some((h) => h.source.key === key);

      await externalStore.upsertHost({
        id: "dual_live",
        label: "Live Dual",
        target: `test@127.0.0.1:${sshServer.port}`,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
        vfs: { parentMode: "virtual_sandbox" },
      });
      await waitFor(() => hasHostKey("dual_live"), "dual_live appears in list");

      const rt1 = await provider.connectHost("dual_live");
      expect(rt1.isConnected()).toBe(true);

      await new Promise((resolve) => setTimeout(resolve, 15));
      await externalStore.upsertHost({
        id: "dual_live",
        label: "Live Dual Updated",
        target: `test@127.0.0.1:${sshServer.port}`,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
        vfs: { parentMode: "virtual_sandbox" },
      });
      await waitFor(
        () => provider.getRuntime("dual_live") === undefined,
        "dual_live runtime evicted",
      );
      expect(rt1.isConnected()).toBe(false);
      const afterLiveUpdate = await provider.list();
      expect(afterLiveUpdate.find((h) => h.source.key === "dual_live")?.status).toBe("offline");

      const rt2 = await provider.connectHost("dual_live");
      expect(rt2.isConnected()).toBe(true);
      await externalStore.removeHost("dual_live");
      await waitFor(async () => !(await hasHostKey("dual_live")), "dual_live removed from list");
      expect(rt2.isConnected()).toBe(false);
      expect(provider.getRuntime("dual_live")).toBeUndefined();

      const backupStore = new SshCredentialStore(path.join(backupHome, "ssh-hosts"));
      await backupStore.upsertHost({
        id: "dual_imported",
        label: "Imported Host",
        target: "ops@198.51.100.55:22",
      });
      const envelope = await backupStore.exportEncryptedBackup("pw-1234", undefined, {
        memoryKiB: 8192,
        passes: 1,
        parallelism: 1,
      });
      const changesBeforeImport = changes;
      await externalStore.importEncryptedBackup(envelope, "pw-1234", "replace");
      await waitFor(() => changes > changesBeforeImport, "external importBackup observe");
      const afterImport = await provider.list();
      expect(afterImport.map((h) => h.source.key)).toEqual(["dual_imported"]);
    },
  );

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "reads and hot-watches config.json for enableTerminalAgentHooks (default false, BOM-tolerant) and agents.providers overrides",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const waitFor = async (predicate: () => Promise<boolean> | boolean, label: string) => {
        const deadline = Date.now() + 2500;
        while (Date.now() < deadline) {
          if (await predicate()) return;
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        throw new Error(`Timed out waiting for: ${label}`);
      };

      const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-provider-cfg-"));
      cleanups.push(() =>
        rm(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
      );
      const configPath = path.join(home, "config.json");
      const sshServer = await startMockSshServer();
      cleanups.push(() => sshServer.close());

      const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
      await store.upsertHost({
        id: "cfg1",
        label: "Config Host",
        target: `test@127.0.0.1:${sshServer.port}`,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
      });

      // 1. Missing config.json defaults enableTerminalAgentHooks = false and providerOverrides = {}
      const provider = new SshConnectedHostsProvider({
        home,
        store,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => provider.close());

      expect(provider.isTerminalAgentHooksEnabled()).toBe(false);
      expect(provider.getProviderOverrides()).toEqual({});
      const rt = await provider.connectHost("cfg1");
      expect(rt.isTerminalAgentHooksEnabled()).toBe(false);

      // 2. UTF-8 BOM config.json enables hooks and loads agents.providers overrides
      await writeFile(
        configPath,
        `\uFEFF${JSON.stringify({
          daemon: { enableTerminalAgentHooks: true },
          agents: {
            providers: {
              claude: {
                command: ["/opt/bin/claude", "--fast"],
                env: { CUSTOM_KEY: "1" },
              },
            },
          },
        })}`,
        "utf8",
      );
      await waitFor(
        () => provider.isTerminalAgentHooksEnabled() && rt.isTerminalAgentHooksEnabled(),
        "BOM config.json enables hooks via fs.watch",
      );
      expect(provider.getProviderOverrides()).toEqual({
        claude: {
          command: ["/opt/bin/claude", "--fast"],
          env: { CUSTOM_KEY: "1" },
        },
      });

      // Track a live hook view via prepareAgentHookViewIfEnabled and verify toggling true -> false cleans it up.
      const hookActions: Array<{ phase: string; viewRoot: string }> = [];
      const origExec = rt.exec.bind(rt);
      rt.exec = async (req) => {
        if (req.command === "sh" && req.args?.[0] === "-c") {
          const script = req.args[1] ?? "";
          if (script.includes("rm -rf -- '/run/user/1000/.rtmux-cfg-watch-1'")) {
            hookActions.push({ phase: "cleanup", viewRoot: "/run/user/1000/.rtmux-cfg-watch-1" });
            return {
              exitCode: 0,
              stdout: Buffer.alloc(0),
              stderr: Buffer.alloc(0),
              timedOut: false,
              error: null,
            };
          }
          hookActions.push({ phase: "setup", viewRoot: "/run/user/1000/.rtmux-cfg-watch-1" });
          return {
            exitCode: 0,
            stdout: Buffer.from("/run/user/1000/.rtmux-cfg-watch-1\n"),
            stderr: Buffer.alloc(0),
            timedOut: false,
            error: null,
          };
        }
        return origExec(req);
      };
      const plan = await rt.prepareAgentHookViewIfEnabled({
        sessionId: "cfg-watch-1",
        terminalId: "term-cfg-1",
        uid: 1000,
        remoteHomeDir: "/home/ubuntu",
      });
      expect(plan).not.toBeNull();
      expect(hookActions.map((a) => a.phase)).toEqual(["setup"]);

      const hooksDisabledAndCleaned = () =>
        !provider.isTerminalAgentHooksEnabled() &&
        !rt.isTerminalAgentHooksEnabled() &&
        hookActions.some((a) => a.phase === "cleanup");

      // 3. Updating config.json to false disables hooks and cleans up active hook view automatically
      await new Promise((r) => setTimeout(r, 15));
      await writeFile(
        configPath,
        JSON.stringify({ daemon: { enableTerminalAgentHooks: false } }),
        "utf8",
      );
      await waitFor(
        hooksDisabledAndCleaned,
        "config.json false disables hooks and cleans up active hook view",
      );

      // 4. Corrupt config.json fails safe without breaking list() or connectHost()
      await new Promise((r) => setTimeout(r, 15));
      await writeFile(configPath, "{broken-json", "utf8");
      await provider.notifyHostConfigChanged();
      expect(provider.isTerminalAgentHooksEnabled()).toBe(false);
      expect(provider.getProviderOverrides()).toEqual({});
      expect(await provider.list()).toHaveLength(1);

      // 5. Re-enable, create view, then delete config.json -> reverts to false and cleans up view
      await new Promise((r) => setTimeout(r, 15));
      await writeFile(
        configPath,
        JSON.stringify({ daemon: { enableTerminalAgentHooks: true } }),
        "utf8",
      );
      await waitFor(() => rt.isTerminalAgentHooksEnabled(), "re-enabled hooks");
      hookActions.length = 0;
      expect(
        await rt.prepareAgentHookViewIfEnabled({
          sessionId: "cfg-watch-1",
          terminalId: "term-cfg-2",
          uid: 1000,
          remoteHomeDir: "/home/ubuntu",
        }),
      ).not.toBeNull();
      await unlink(configPath);
      await waitFor(
        hooksDisabledAndCleaned,
        "deleted config.json reverts hooks to false and cleans up view",
      );
    },
  );

  it("ignores .config.json.* temp files, preserves config on transient EPERM/EBUSY with retry, and watches delayed home creation (MF-7)", async () => {
    const waitFor = async (predicate: () => Promise<boolean> | boolean, label: string) => {
      const deadline = Date.now() + 2500;
      while (Date.now() < deadline) {
        if (await predicate()) return;
        await new Promise((resolve) => setTimeout(resolve, 25));
      }
      throw new Error(`Timed out waiting for: ${label}`);
    };

    const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-provider-mf7-"));
    cleanups.push(() => rm(home, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }));
    const configPath = path.join(home, "config.json");
    await writeFile(
      configPath,
      JSON.stringify({ daemon: { enableTerminalAgentHooks: true } }),
      "utf8",
    );

    let statCalls = 0;
    let forceFailStat = false;
    let forceFailRead = false;
    const provider = new SshConnectedHostsProvider({
      home,
      configFsOps: {
        stat: async (p: string) => {
          statCalls += 1;
          if (forceFailStat) {
            throw Object.assign(new Error("transient EPERM"), { code: "EPERM" });
          }
          return stat(p);
        },
        readFile: async (p: string, enc: BufferEncoding) => {
          if (forceFailRead) {
            throw Object.assign(new Error("transient EBUSY"), { code: "EBUSY" });
          }
          return readFile(p, enc);
        },
      },
    } as ConstructorParameters<typeof SshConnectedHostsProvider>[0]);
    cleanups.push(() => provider.close());

    await waitFor(() => provider.isTerminalAgentHooksEnabled(), "initial hooks enabled");
    await new Promise((r) => setTimeout(r, 200));

    // 1. Temp file .config.json.1234.tmp must NOT trigger a reload
    const callsBeforeTemp = statCalls;
    await writeFile(path.join(home, ".config.json.1234.tmp"), "{}", "utf8");
    await new Promise((r) => setTimeout(r, 120));
    expect(statCalls).toBe(callsBeforeTemp);

    // 2. Transient EPERM on stat keeps previous config true and retries to load new false
    forceFailStat = true;
    await writeFile(
      configPath,
      JSON.stringify({ daemon: { enableTerminalAgentHooks: false } }),
      "utf8",
    );
    await provider.notifyHostConfigChanged();
    expect(provider.isTerminalAgentHooksEnabled()).toBe(true);
    forceFailStat = false;
    await waitFor(() => !provider.isTerminalAgentHooksEnabled(), "retry recovers after EPERM");

    // 3. Transient EBUSY on readFile keeps previous config false and retries to load new true
    await new Promise((r) => setTimeout(r, 15));
    forceFailRead = true;
    await writeFile(
      configPath,
      JSON.stringify({ daemon: { enableTerminalAgentHooks: true } }),
      "utf8",
    );
    await provider.notifyHostConfigChanged();
    expect(provider.isTerminalAgentHooksEnabled()).toBe(false);
    forceFailRead = false;
    await waitFor(() => provider.isTerminalAgentHooksEnabled(), "retry recovers after EBUSY");

    // 4. Delayed home directory creation: construct before home exists, create later, list() attaches watcher
    const parent = await mkdtemp(path.join(os.tmpdir(), "rtmux-provider-delayed-"));
    cleanups.push(() =>
      rm(parent, { recursive: true, force: true, maxRetries: 5, retryDelay: 100 }),
    );
    const delayedHome = path.join(parent, "future-home");
    const delayedProvider = new SshConnectedHostsProvider({ home: delayedHome });
    cleanups.push(() => delayedProvider.close());
    expect(delayedProvider.isTerminalAgentHooksEnabled()).toBe(false);

    await mkdir(delayedHome, { recursive: true });
    await writeFile(
      path.join(delayedHome, "config.json"),
      JSON.stringify({ daemon: { enableTerminalAgentHooks: true } }),
      "utf8",
    );
    await delayedProvider.list();
    expect(delayedProvider.isTerminalAgentHooksEnabled()).toBe(true);

    // Watcher should now be attached so subsequent update hot-reloads without notifyHostConfigChanged
    await new Promise((r) => setTimeout(r, 15));
    await writeFile(
      path.join(delayedHome, "config.json"),
      JSON.stringify({ daemon: { enableTerminalAgentHooks: false } }),
      "utf8",
    );
    await waitFor(
      () => !delayedProvider.isTerminalAgentHooksEnabled(),
      "delayed home watcher hot-reloads config.json",
    );
  });

  it("auto-resolves default localBinaryPath from RTMUXD_LOCAL_BIN or dist/ without overriding explicit options", async () => {
    const resolveFn = (providerMod as Record<string, unknown>).resolveDefaultLocalBinaryPath as
      | ((env?: NodeJS.ProcessEnv) => string | undefined)
      | undefined;
    expect(typeof resolveFn).toBe("function");

    const customDir = await mkdtemp(path.join(os.tmpdir(), "rtmux-bin-env-"));
    cleanups.push(() => rm(customDir, { recursive: true, force: true }));
    const customBin = path.join(customDir, "custom-rtmuxd");
    await writeFile(customBin, "bin", "utf8");

    expect(resolveFn!({ RTMUXD_LOCAL_BIN: customBin })).toBe(customBin);
    expect(resolveFn!({ RTMUXD_LOCAL_BIN: path.join(customDir, "missing-bin") })).toBe(
      path.join(EXT_ROOT, "dist", "rtmuxd-x86_64-unknown-linux-musl"),
    );
    expect(resolveFn!({})).toBe(path.join(EXT_ROOT, "dist", "rtmuxd-x86_64-unknown-linux-musl"));
  });

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "defaults autoConnect=false on constructor and autoConnect=true on createExtSshVirtualHostProvider with on-demand openRoute",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const waitFor = async (predicate: () => Promise<boolean> | boolean, label: string) => {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          if (await predicate()) return;
          await new Promise((resolve) => setTimeout(resolve, 25));
        }
        throw new Error(`Timed out waiting for: ${label}`);
      };

      const sshServer = await startMockSshServer();
      cleanups.push(() => sshServer.close());
      const target = `test@127.0.0.1:${sshServer.port}`;
      const expectedServerId = deriveSshVirtualServerId("auto1", { target });

      // 1. Direct constructor defaults autoConnect to false.
      const manualHome = await mkdtemp(path.join(os.tmpdir(), "rtmux-manual-conn-"));
      cleanups.push(() => rm(manualHome, { recursive: true, force: true }));
      const manualStore = new SshCredentialStore(path.join(manualHome, "ssh-hosts"));
      await manualStore.upsertHost({
        id: "manual1",
        label: "Manual Host",
        target,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
      });
      const manualProvider = new SshConnectedHostsProvider({
        home: manualHome,
        store: manualStore,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => manualProvider.close());
      expect((await manualProvider.list())[0]?.status).toBe("offline");
      await new Promise((resolve) => setTimeout(resolve, 120));
      expect((await manualProvider.list())[0]?.status).toBe("offline");
      expect(sshServer.getTotalConnectionCount()).toBe(0);

      // 2. Production entry createExtSshVirtualHostProvider defaults autoConnect to true.
      const autoHome = await mkdtemp(path.join(os.tmpdir(), "rtmux-auto-conn-"));
      cleanups.push(() => rm(autoHome, { recursive: true, force: true }));
      const autoProvider = createExtSshVirtualHostProvider({
        home: autoHome,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
        retryDelaysMs: [40, 80, 160],
      });
      cleanups.push(() => autoProvider.close());

      const externalStore = new SshCredentialStore(path.join(autoHome, "ssh-hosts"));
      await externalStore.upsertHost({
        id: "auto1",
        label: "Auto Host",
        target,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
      });

      await waitFor(
        async () => (await autoProvider.list())[0]?.status === "online",
        "external upsert auto-connects host online",
      );

      // Disable -> disabled, re-enable -> auto-reconnects online.
      await autoProvider.setHostEnabled("auto1", false);
      expect((await autoProvider.list())[0]?.status).toBe("disabled");
      await autoProvider.setHostEnabled("auto1", true);
      await waitFor(
        async () => (await autoProvider.list())[0]?.status === "online",
        "re-enable auto-reconnects host online",
      );

      // Disconnect manually, then openRoute triggers on-demand connectHost.
      await autoProvider.disconnectHost("auto1");
      expect((await autoProvider.list())[0]?.status).toBe("offline");
      const frames: Array<string | Uint8Array> = [];
      const route = await autoProvider.openRoute({
        serverId: expectedServerId,
        scopeId: "sc-ondemand",
        sourceId: "owner",
        originSessionId: "sess-ondemand",
        permissions: [],
        signal: new AbortController().signal,
        frame: (data) => {
          frames.push(data);
        },
        ended: () => {},
      });
      expect(route).not.toBeNull();
      route!.send(JSON.stringify({ type: "hello", clientId: "c-od" }));
      expect(frames).toHaveLength(1);
      const info = JSON.parse(String(frames[0])) as {
        message: { payload: { status: string; serverId: string } };
      };
      expect(info.message.payload.status).toBe("server_info");
      expect(info.message.payload.serverId).toBe(expectedServerId);
      route!.close();
    },
  );

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "retries failed auto-connects with bounded backoff, exposes nextRetryAt, and clears timers on disconnect/disable/remove/close",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const waitFor = async (predicate: () => Promise<boolean> | boolean, label: string) => {
        const deadline = Date.now() + 3000;
        while (Date.now() < deadline) {
          if (await predicate()) return;
          await new Promise((resolve) => setTimeout(resolve, 15));
        }
        throw new Error(`Timed out waiting for: ${label}`);
      };

      const flakyState = { rejectRemaining: 2, totalAttempts: 0 };
      const flakyServer = await startFlakyRetryMockSsh(flakyState);
      cleanups.push(() => flakyServer.close());

      const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-retry-"));
      cleanups.push(() => rm(home, { recursive: true, force: true }));
      const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
      await store.upsertHost({
        id: "flaky1",
        label: "Flaky Host",
        target: `test@127.0.0.1:${flakyServer.port}`,
        hostKeyFingerprintSha256: flakyServer.hostKeyFingerprintSha256,
        privateKeyOriginal: flakyServer.clientPrivateKey,
      });

      const provider = new SshConnectedHostsProvider({
        home,
        store,
        autoConnect: true,
        retryDelaysMs: [40, 80, 160],
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => provider.close());

      await waitFor(async () => {
        const s = (await provider.list())[0];
        return s?.status === "error" && typeof s.nextRetryAt === "string";
      }, "initial failure exposes error + nextRetryAt");

      await waitFor(
        async () => (await provider.list())[0]?.status === "online",
        "backoff retries reach online",
      );
      const onlineSummary = (await provider.list())[0]!;
      expect(onlineSummary.nextRetryAt).toBeNull();
      expect(onlineSummary.error).toBeNull();
      expect(flakyState.totalAttempts).toBeGreaterThanOrEqual(3);

      // Trigger perpetual failure and confirm disconnectHost / disable / remove / close clear timers.
      flakyState.rejectRemaining = 999;
      await provider.disconnectHost("flaky1");
      await expect(provider.connectHost("flaky1")).rejects.toThrow();
      expect((await provider.list())[0]?.nextRetryAt).not.toBeNull();

      await provider.setHostEnabled("flaky1", false);
      expect((await provider.list())[0]?.nextRetryAt).toBeNull();
      const attemptsAfterDisable = flakyState.totalAttempts;
      await new Promise((resolve) => setTimeout(resolve, 180));
      expect(flakyState.totalAttempts).toBe(attemptsAfterDisable);

      // Re-enable -> fails -> disconnectHost clears retry timer.
      await provider.setHostEnabled("flaky1", true);
      await waitFor(
        async () => (await provider.list())[0]?.nextRetryAt !== null,
        "retry scheduled after re-enable failure",
      );
      await provider.disconnectHost("flaky1");
      expect((await provider.list())[0]?.nextRetryAt).toBeNull();
      const attemptsAfterDisconnect = flakyState.totalAttempts;
      await new Promise((resolve) => setTimeout(resolve, 180));
      expect(flakyState.totalAttempts).toBe(attemptsAfterDisconnect);

      // Remove host while retry timer is pending clears timer cleanly.
      await expect(provider.connectHost("flaky1")).rejects.toThrow();
      expect((await provider.list())[0]?.nextRetryAt).not.toBeNull();
      await store.removeHost("flaky1");
      await provider.notifyVaultChanged();
      const attemptsAfterRemove = flakyState.totalAttempts;
      await new Promise((resolve) => setTimeout(resolve, 180));
      expect(flakyState.totalAttempts).toBe(attemptsAfterRemove);
    },
  );

  it("auto-starts FUSE workspace when vfs is enabled and falls back gracefully without dropping SSH", async () => {
    const fuseState = { probeSupported: true, fuseChannelOpens: 0 };
    const fuseServer = await startAutoFuseMockSsh(fuseState);
    cleanups.push(() => fuseServer.close());

    const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-autofuse-"));
    const localWs = await mkdtemp(path.join(os.tmpdir(), "rtmux-autofuse-ws-"));
    cleanups.push(() => rm(home, { recursive: true, force: true }));
    cleanups.push(() => rm(localWs, { recursive: true, force: true }));

    const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
    await store.upsertHost({
      id: "fuse1",
      label: "FUSE Auto Host",
      target: `test@127.0.0.1:${fuseServer.port}`,
      hostKeyFingerprintSha256: fuseServer.hostKeyFingerprintSha256,
      privateKeyOriginal: fuseServer.clientPrivateKey,
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        localWorkspaceBaseDir: localWs,
      },
    });

    const provider = new SshConnectedHostsProvider({
      home,
      store,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => provider.close());

    // Supported /dev/fuse -> fuse_mounted
    const rt1 = await provider.connectHost("fuse1");
    expect(rt1.isConnected()).toBe(true);
    expect(rt1.getWorkspaceMode()).toBe("fuse_mounted");
    expect(fuseState.fuseChannelOpens).toBe(1);
    expect((await provider.list())[0]?.metadata.workspaceMode).toBe("fuse_mounted");

    // Missing /dev/fuse -> remote_disk_fallback while SSH stays online
    await provider.disconnectHost("fuse1");
    fuseState.probeSupported = false;
    const rt2 = await provider.connectHost("fuse1");
    expect(rt2.isConnected()).toBe(true);
    expect(rt2.getWorkspaceMode()).toBe("remote_disk_fallback");
    const fallbackSummary = (await provider.list())[0]!;
    expect(fallbackSummary.status).toBe("online");
    expect(fallbackSummary.metadata.workspaceMode).toBe("remote_disk_fallback");
  });

  it("auto-starts virtual_sandbox/real_parent FUSE with sanitized flags, multi-patch :hide, sidecar root, and same-ms vfsDigest invalidation (MF-1 + SBD-1)", async () => {
    const brand = ["pa", "seo"].join("");
    const parent = await mkdtemp(path.join(os.tmpdir(), "rtmux-prov-mf1-"));
    const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-prov-mf1-home-"));
    cleanups.push(() => rm(parent, { recursive: true, force: true }));
    cleanups.push(() => rm(home, { recursive: true, force: true }));

    const repoDir = path.join(parent, "my-repo");
    const sharedDir = path.join(parent, "shared-lib");
    const secretSibDir = path.join(parent, "secret-sibling");
    const brandedRepoDir = path.join(parent, brand);
    await mkdir(path.join(repoDir, "src"), { recursive: true });
    await mkdir(sharedDir, { recursive: true });
    await mkdir(secretSibDir, { recursive: true });
    await mkdir(path.join(brandedRepoDir, "src"), { recursive: true });
    await writeFile(path.join(repoDir, "src", "app.ts"), "export const a = 1;\n", "utf8");
    await writeFile(path.join(repoDir, "a.secret"), "HIDDEN", "utf8");
    await writeFile(path.join(sharedDir, "util.ts"), "export const u = 2;\n", "utf8");
    await writeFile(path.join(secretSibDir, "no.txt"), "NOPE", "utf8");
    await writeFile(path.join(brandedRepoDir, "src", "app.ts"), "export const b = 3;\n", "utf8");

    const fuseState: AutoFuseMockState = {
      probeSupported: true,
      fuseChannelOpens: 0,
      seenFuseCmds: [],
      nextDaemonReqId: 0x8000_0001,
      pendingVfs: new Map(),
      fuseStream: null,
    };
    const fuseServer = await startAutoFuseMockSsh(fuseState);
    cleanups.push(() => fuseServer.close());

    const callFuseVfs = <T>(op: number, req: unknown): Promise<T> => {
      if (!fuseState.fuseStream) {
        return Promise.reject(new Error("no active fuse stream"));
      }
      const reqId = fuseState.nextDaemonReqId!;
      fuseState.nextDaemonReqId = reqId + 1;
      return new Promise<T>((resolve, reject) => {
        fuseState.pendingVfs!.set(reqId, {
          resolve: (val) => resolve(val as T),
          reject,
        });
        writeProviderMuxFrame(fuseState.fuseStream!, op, reqId, JSON.stringify(req));
      });
    };

    const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
    const origResolveSync = store.resolveEffectiveSyncEvalOptions.bind(store);
    store.resolveEffectiveSyncEvalOptions = async (params) => {
      if (params.hostId === "mf1_virt") {
        return {
          patches: [
            { localPrivate: ["*.secret"] },
            { orderedRules: [{ mode: "serverOnly", pattern: "dist/" }] },
          ],
        };
      }
      return origResolveSync(params);
    };

    await store.upsertHost({
      id: "mf1_virt",
      label: "MF1 Virtual",
      target: `test@127.0.0.1:${fuseServer.port}`,
      hostKeyFingerprintSha256: fuseServer.hostKeyFingerprintSha256,
      privateKeyOriginal: fuseServer.clientPrivateKey,
      vfs: {
        enabled: true,
        parentMode: "virtual_sandbox",
        localWorkspaceBaseDir: repoDir,
        siblingWhitelist: ["shared-lib"],
        dynamicSiblingPolicy: "local_sidecar",
      },
    });

    const provider = new SshConnectedHostsProvider({
      home,
      store,
      remoteMuxCommand: "/opt/bin/rtmuxd mux",
      hydrateLoginPath: false,
    });
    cleanups.push(() => provider.close());

    const rtVirt = await provider.connectHost("mf1_virt");
    expect(rtVirt.getWorkspaceMode()).toBe("fuse_mounted");
    const virtCmd = fuseState.seenFuseCmds!.at(-1) ?? "";
    expect(virtCmd).toContain("--parent-mode 'virtual_parent'");
    expect(virtCmd).toContain("--sibling 'shared-lib'");
    expect(virtCmd).toContain("--dynamic-sibling-policy 'local_sidecar'");

    const rootDir = await callFuseVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "" },
    );
    expect(rootDir.ok).toBe(true);
    expect(rootDir.entries.map((e) => e.name).sort()).toEqual(["my-repo", "shared-lib"]);
    expect(
      (await callFuseVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, { path: "my-repo/src/app.ts" })).ok,
    ).toBe(true);
    expect(
      (await callFuseVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, { path: "shared-lib/util.ts" })).ok,
    ).toBe(true);
    expect(
      await callFuseVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.LOOKUP, {
        path: "secret-sibling",
      }),
    ).toMatchObject({ ok: false, errno: 2 });
    // SBD-1: multi-patch :hide preserved alongside orderedRules
    expect(
      await callFuseVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.LOOKUP, {
        path: "my-repo/a.secret",
      }),
    ).toMatchObject({ ok: false, errno: 2 });
    const repoListing = await callFuseVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "my-repo" },
    );
    expect(repoListing.entries.map((e) => e.name)).toEqual(["src"]);
    // Sidecar dynamic sibling write hits <parent>/my-repo.ws/dyn-tool/out.txt
    const sidecarWr = await callFuseVfs<{ ok: boolean }>(RTMUX_OP.WRITE_CHUNK, {
      path: "dyn-tool/out.txt",
      offset: 0,
      dataBase64: Buffer.from("sidecar-ok", "utf8").toString("base64"),
      flush: true,
    });
    expect(sidecarWr.ok).toBe(true);
    expect(await readFile(path.join(parent, "my-repo.ws", "dyn-tool", "out.txt"), "utf8")).toBe(
      "sidecar-ok",
    );

    // Same-ms vfsDigest invalidation: identical updatedAt with changed vfs closes runtime & remounts.
    const sameUpdatedAt = (await store.listHosts()).find((h) => h.id === "mf1_virt")!.updatedAt;
    let fakeVfs = {
      enabled: true,
      parentMode: "virtual_sandbox" as "virtual_sandbox" | "real_parent",
      localWorkspaceBaseDir: repoDir,
      siblingWhitelist: ["shared-lib"],
      dynamicSiblingPolicy: "local_sidecar" as const,
    };
    const origListHosts = store.listHosts.bind(store);
    store.listHosts = async () => {
      const list = await origListHosts();
      return list.map((item) => {
        if (item.id !== "mf1_virt") return item;
        return Object.assign({}, item, { updatedAt: sameUpdatedAt, vfs: fakeVfs });
      });
    };
    fakeVfs = {
      ...fakeVfs,
      parentMode: "real_parent",
      siblingWhitelist: [],
    };
    await provider.notifyVaultChanged();
    expect(rtVirt.isConnected()).toBe(false);
    expect(provider.getRuntime("mf1_virt")).toBeUndefined();

    // Auto-started real_parent with local folder named after brand sanitizes repoName to "workspace".
    await store.upsertHost({
      id: "mf1_real",
      label: "MF1 Real Branded",
      target: `test@127.0.0.1:${fuseServer.port}`,
      hostKeyFingerprintSha256: fuseServer.hostKeyFingerprintSha256,
      privateKeyOriginal: fuseServer.clientPrivateKey,
      vfs: {
        enabled: true,
        parentMode: "real_parent",
        localWorkspaceBaseDir: brandedRepoDir,
      },
    });
    const rtReal = await provider.connectHost("mf1_real");
    expect(rtReal.getWorkspaceMode()).toBe("fuse_mounted");
    const realCmd = fuseState.seenFuseCmds!.at(-1) ?? "";
    expect(realCmd).toContain("--repo-name 'workspace'");
    expect(realCmd).toContain("--parent-mode 'real_parent'");
    expect(realCmd.toLowerCase()).not.toContain(brand);

    const realRoot = await callFuseVfs<{ ok: boolean; entries: Array<{ name: string }> }>(
      RTMUX_OP.READ_DIR,
      { path: "" },
    );
    expect(realRoot.ok).toBe(true);
    const realNames = realRoot.entries.map((e) => e.name);
    expect(realNames).toContain("workspace");
    expect(realNames).not.toContain(brand);
    expect(
      (await callFuseVfs<{ ok: boolean }>(RTMUX_OP.LOOKUP, { path: "workspace/src/app.ts" })).ok,
    ).toBe(true);
    expect(
      await callFuseVfs<{ ok: boolean; errno?: number }>(RTMUX_OP.LOOKUP, {
        path: `${brand}/src/app.ts`,
      }),
    ).toMatchObject({ ok: false, errno: 2 });
  });

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "cancels in-flight connects on mid-decrypt disconnectHost, mid-decrypt upsertHost invalidation, and mid-SSH disconnectHost (MF-3)",
    async () => {
      const sshServer = await startMockSshServer({ authDelayMs: 120 });
      cleanups.push(() => sshServer.close());

      const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-prov-mf3-"));
      cleanups.push(() => rm(home, { recursive: true, force: true }));

      const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
      await store.upsertHost({
        id: "race1",
        label: "Race Host",
        target: `test@127.0.0.1:${sshServer.port}`,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
      });

      const origGetCreds = store.getHostRuntimeCredentials.bind(store);
      const decryptGate: { release: (() => void) | null } = { release: null };
      let gateDecrypt = true;
      store.getHostRuntimeCredentials = async (hostId) => {
        const creds = await origGetCreds(hostId);
        if (gateDecrypt) {
          await new Promise<void>((resolve) => {
            decryptGate.release = resolve;
          });
        }
        return creds;
      };

      const provider = new SshConnectedHostsProvider({
        home,
        store,
        autoConnect: true,
        retryDelaysMs: [40, 80],
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => provider.close());

      // 1. Mid-decrypt disconnectHost()
      const waitForDecrypt = async (): Promise<() => void> => {
        const deadline = Date.now() + 2000;
        while (Date.now() < deadline) {
          if (decryptGate.release) {
            const fn = decryptGate.release;
            decryptGate.release = null;
            return fn;
          }
          await new Promise((r) => setTimeout(r, 10));
        }
        throw new Error("timed out waiting for decrypt gate");
      };
      const p1 = provider.connectHost("race1");
      const release1 = await waitForDecrypt();
      await provider.disconnectHost("race1");
      release1();
      await expect(p1).rejects.toMatchObject({ code: "host_offline" });
      expect(sshServer.getTotalConnectionCount()).toBe(0);
      expect(provider.getRuntime("race1")).toBeUndefined();
      expect((await provider.list())[0]?.status).toBe("offline");
      await new Promise((r) => setTimeout(r, 120));
      expect(sshServer.getTotalConnectionCount()).toBe(0);

      // 2. Mid-decrypt upsertHost() invalidation
      gateDecrypt = true;
      const p2 = provider.connectHost("race1");
      const release2 = await waitForDecrypt();
      await new Promise((r) => setTimeout(r, 15));
      gateDecrypt = false;
      await store.upsertHost({
        id: "race1",
        label: "Race Host v2",
        target: `test@127.0.0.1:${sshServer.port}`,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
      });
      await provider.notifyVaultChanged();
      release2();
      await expect(p2).rejects.toMatchObject({ code: "host_offline" });
      const deadlineOnline = Date.now() + 2500;
      while ((await provider.list())[0]?.status !== "online" && Date.now() < deadlineOnline) {
        await new Promise((r) => setTimeout(r, 20));
      }
      const v2Rt = provider.getRuntime("race1");
      expect(v2Rt?.isConnected()).toBe(true);

      // 3. Mid-SSH-connect disconnectHost()
      await provider.disconnectHost("race1");
      const connsBefore = sshServer.getTotalConnectionCount();
      const p3 = provider.connectHost("race1");
      await new Promise((r) => setTimeout(r, 25));
      await provider.disconnectHost("race1");
      await expect(p3).rejects.toMatchObject({ code: "host_offline" });
      expect(sshServer.getTotalConnectionCount()).toBeGreaterThan(connsBefore);
      expect(provider.getRuntime("race1")).toBeUndefined();
      expect((await provider.list())[0]?.status).toBe("offline");
      await new Promise((r) => setTimeout(r, 150));
      expect(provider.getRuntime("race1")).toBeUndefined();
      expect((await provider.list())[0]?.status).toBe("offline");
    },
  );

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "allows connectHost immediately after store.upsertHost update before watcher debounce while still rejecting explicit pre-sync disconnect (MF-R2-3)",
    async () => {
      const sshServer = await startMockSshServer();
      cleanups.push(() => sshServer.close());

      const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-prov-mf-r2-3-"));
      cleanups.push(() => rm(home, { recursive: true, force: true }));

      const target = `test@127.0.0.1:${sshServer.port}`;
      const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
      await store.upsertHost({
        id: "upd1",
        label: "v1",
        target,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
        vfs: { parentMode: "virtual_sandbox" },
      });

      const provider = new SshConnectedHostsProvider({
        home,
        store,
        autoConnect: false,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => provider.close());

      expect((await provider.list())[0]?.label).toBe("v1");

      await new Promise((r) => setTimeout(r, 15));
      await store.upsertHost({
        id: "upd1",
        label: "v2",
        target,
        hostKeyFingerprintSha256: sshServer.hostKeyFingerprintSha256,
        privateKeyOriginal: sshServer.clientPrivateKey,
        vfs: { parentMode: "real_parent" },
      });

      // Call connectHost immediately before any watcher debounce fires.
      const rt = await provider.connectHost("upd1");
      expect(rt.isConnected()).toBe(true);
      expect(provider.getRuntime("upd1")).toBe(rt);
      const updatedSummary = (await provider.list())[0];
      expect(updatedSummary).toMatchObject({
        status: "online",
        label: "v2",
        metadata: { parentMode: "real_parent" },
      });

      // Explicit disconnect racing during pre-sync still rejects connectHost.
      await provider.disconnectHost("upd1");
      const origListHosts = store.listHosts.bind(store);
      let injectedDisconnect = false;
      store.listHosts = async () => {
        const list = await origListHosts();
        if (!injectedDisconnect) {
          injectedDisconnect = true;
          void provider.disconnectHost("upd1");
        }
        return list;
      };
      await expect(provider.connectHost("upd1")).rejects.toMatchObject({ code: "host_offline" });
      expect(provider.getRuntime("upd1")).toBeUndefined();
    },
  );

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "caches TotpDispenser per hostId across reconnects for anti-replay and clears it on TOTP change, host removal, or close() (DEC-018)",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const initialUri =
        "otpauth://totp/Bastion:ops?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=2";
      const rotatedUri =
        "otpauth://totp/Bastion:ops?secret=MFRGGZDFMZTWQ2LK&algorithm=SHA1&digits=6&period=2";
      const totpState: AntiReplayTotpMockState = {
        activeTotpCfg: parseTotpInput(initialUri),
        usedCounters: new Set<number>(),
        acceptedCodes: [],
        replayRejections: 0,
      };
      const mockTotp = await startAntiReplayTotpMockSsh(totpState);
      cleanups.push(() => mockTotp.close());

      const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-prov-totp-cache-"));
      cleanups.push(() => rm(home, { recursive: true, force: true }));
      const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
      const target = `test@127.0.0.1:${mockTotp.port}`;
      await store.upsertHost({
        id: "totp1",
        label: "TOTP Host",
        target,
        hostKeyFingerprintSha256: mockTotp.hostKeyFingerprintSha256,
        privateKeyOriginal: mockTotp.clientPrivateKey,
        totpInput: initialUri,
      });

      const provider = new SshConnectedHostsProvider({
        home,
        store,
        autoConnect: false,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => provider.close());

      await provider.connectHost("totp1");
      expect(totpState.acceptedCodes).toHaveLength(1);
      expect(totpState.replayRejections).toBe(0);

      await provider.disconnectHost("totp1");
      await provider.connectHost("totp1");
      expect(totpState.acceptedCodes).toHaveLength(2);
      expect(totpState.acceptedCodes[1]).not.toBe(totpState.acceptedCodes[0]);
      expect(totpState.replayRejections).toBe(0);

      await new Promise((r) => setTimeout(r, 15));
      totpState.activeTotpCfg = parseTotpInput(rotatedUri);
      totpState.usedCounters.clear();
      await store.upsertHost({
        id: "totp1",
        label: "TOTP Host",
        target,
        hostKeyFingerprintSha256: mockTotp.hostKeyFingerprintSha256,
        privateKeyOriginal: mockTotp.clientPrivateKey,
        totpInput: rotatedUri,
      });
      await provider.notifyVaultChanged();
      await provider.connectHost("totp1");
      expect(totpState.acceptedCodes).toHaveLength(3);
      expect(totpState.replayRejections).toBe(0);

      await store.removeHost("totp1");
      await provider.notifyVaultChanged();
      await provider.close();
    },
  );

  it.skipIf(SKIP_PUBLIC_NON_LINUX_RTMUXD)(
    "shares one TotpDispenser across concurrent hosts with identical TOTP fingerprint and prunes safely (MF-3)",
    async () => {
      await access(NATIVE_RTMUXD_BIN);
      const sharedUri =
        "otpauth://totp/Bastion:shared?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&algorithm=SHA1&digits=6&period=2";
      const rotatedUri =
        "otpauth://totp/Bastion:shared?secret=MFRGGZDFMZTWQ2LK&algorithm=SHA1&digits=6&period=2";
      const totpState: AntiReplayTotpMockState = {
        activeTotpCfg: parseTotpInput(sharedUri),
        usedCounters: new Set<number>(),
        acceptedCodes: [],
        replayRejections: 0,
      };
      const mockTotp = await startAntiReplayTotpMockSsh(totpState);
      cleanups.push(() => mockTotp.close());

      const home = await mkdtemp(path.join(os.tmpdir(), "rtmux-prov-totp-shared-"));
      cleanups.push(() => rm(home, { recursive: true, force: true }));
      const store = new SshCredentialStore(path.join(home, "ssh-hosts"));
      const target = `test@127.0.0.1:${mockTotp.port}`;
      await store.upsertHost({
        id: "shared1",
        label: "Shared 1",
        target,
        hostKeyFingerprintSha256: mockTotp.hostKeyFingerprintSha256,
        privateKeyOriginal: mockTotp.clientPrivateKey,
        totpInput: sharedUri,
      });
      await store.upsertHost({
        id: "shared2",
        label: "Shared 2",
        target,
        hostKeyFingerprintSha256: mockTotp.hostKeyFingerprintSha256,
        privateKeyOriginal: mockTotp.clientPrivateKey,
        totpInput: sharedUri,
      });

      const provider = new SshConnectedHostsProvider({
        home,
        store,
        autoConnect: false,
        remoteMuxCommand: "rtmuxd mux",
        hydrateLoginPath: false,
      });
      cleanups.push(() => provider.close());

      await Promise.all([provider.connectHost("shared1"), provider.connectHost("shared2")]);
      expect(totpState.acceptedCodes).toHaveLength(2);
      expect(totpState.acceptedCodes[0]).not.toBe(totpState.acceptedCodes[1]);
      expect(totpState.replayRejections).toBe(0);

      const countFn = (provider as unknown as { activeTotpDispenserCount?: () => number })
        .activeTotpDispenserCount;
      expect(typeof countFn).toBe("function");
      expect(countFn!.call(provider)).toBe(1);

      // Removing one host retains the shared dispenser for the remaining host.
      await store.removeHost("shared1");
      await provider.notifyVaultChanged();
      expect(countFn!.call(provider)).toBe(1);

      // Rotating remaining host's TOTP prunes the old unreferenced fingerprint.
      totpState.activeTotpCfg = parseTotpInput(rotatedUri);
      totpState.usedCounters.clear();
      await store.upsertHost({
        id: "shared2",
        label: "Shared 2",
        target,
        hostKeyFingerprintSha256: mockTotp.hostKeyFingerprintSha256,
        privateKeyOriginal: mockTotp.clientPrivateKey,
        totpInput: rotatedUri,
      });
      await provider.notifyVaultChanged();
      await provider.connectHost("shared2");
      expect(countFn!.call(provider)).toBe(1);

      await store.removeHost("shared2");
      await provider.notifyVaultChanged();
      expect(countFn!.call(provider)).toBe(0);
    },
  );
});

interface AntiReplayTotpMockState {
  activeTotpCfg: TotpConfig;
  readonly usedCounters: Set<number>;
  readonly acceptedCodes: string[];
  replayRejections: number;
}

function matchTotpWindowCode(totpCfg: TotpConfig, code: string) {
  const nowSnap = computeTotpAt(totpCfg, Date.now());
  if (code === nowSnap.code) return nowSnap;
  const prevSnap = computeTotpAt(totpCfg, Date.now() - 2000);
  if (code === prevSnap.code) return prevSnap;
  return null;
}

function handleAntiReplayTotpPrompt(
  ctx: import("ssh2").AuthContext,
  answers: readonly string[],
  state: AntiReplayTotpMockState,
): void {
  const code = (answers[0] ?? "").trim();
  const matched = matchTotpWindowCode(state.activeTotpCfg, code);
  if (!matched) {
    ctx.reject(["keyboard-interactive"]);
    return;
  }
  if (state.usedCounters.has(matched.counter)) {
    state.replayRejections += 1;
    ctx.reject(["keyboard-interactive"]);
    return;
  }
  state.usedCounters.add(matched.counter);
  state.acceptedCodes.push(code);
  ctx.accept();
}

function attachAntiReplayTotpAuth(
  client: Connection,
  parsedClient: Exclude<ReturnType<typeof sshUtils.parseKey>, Error>,
  state: AntiReplayTotpMockState,
): void {
  let pubKeyAccepted = false;
  client.on("authentication", (ctx) => {
    if (ctx.method === "publickey") {
      if (!ctx.signature) {
        ctx.accept();
        return;
      }
      if (parsedClient.verify(ctx.blob!, ctx.signature, ctx.hashAlgo)) {
        pubKeyAccepted = true;
        ctx.reject(["keyboard-interactive"], true);
        return;
      }
      ctx.reject(["publickey"]);
      return;
    }
    if (ctx.method === "keyboard-interactive" && pubKeyAccepted && ctx.prompt) {
      ctx.prompt([{ prompt: "OTP Code: ", echo: false }], (answers) => {
        handleAntiReplayTotpPrompt(ctx, answers, state);
      });
      return;
    }
    ctx.reject(pubKeyAccepted ? ["keyboard-interactive"] : ["publickey"]);
  });
}

async function startAntiReplayTotpMockSsh(state: AntiReplayTotpMockState): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const sockets = new Set<Connection>();
  const children = new Set<ChildProcess>();

  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    sockets.add(client);
    client.on("error", () => {});
    client.on("close", () => sockets.delete(client));
    attachAntiReplayTotpAuth(client, parsedClient, state);
    client.on("ready", () => {
      attachFlakySession(client, children);
    });
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as AddressInfo).port,
    hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
    clientPrivateKey: clientKeys.private,
    close: async () => {
      await closeSshServerAndSockets(server, sockets);
      await Promise.all([...children].map(terminateChildProcess));
    },
  };
}

interface FlakyRetryState {
  rejectRemaining: number;
  totalAttempts: number;
}

function closeSshServerAndSockets(
  server: InstanceType<typeof SshServer>,
  sockets: Set<Connection>,
): Promise<void> {
  for (const s of sockets) s.end();
  return new Promise<void>((done) => {
    server.close(() => done());
  });
}

function attachFlakySession(client: Connection, spawnedChildren: Set<ChildProcess>): void {
  client.on("session", (accept) => {
    attachMockRtmuxdExec(accept(), spawnedChildren);
  });
}

async function startFlakyRetryMockSsh(state: FlakyRetryState): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const sockets = new Set<Connection>();
  const children = new Set<ChildProcess>();

  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    state.totalAttempts += 1;
    sockets.add(client);
    client.on("error", () => {});
    client.on("close", () => sockets.delete(client));
    client.on("authentication", (ctx) => {
      if (state.rejectRemaining > 0) {
        state.rejectRemaining -= 1;
        ctx.reject([]);
        return;
      }
      if (
        ctx.method === "publickey" &&
        (!ctx.signature || parsedClient.verify(ctx.blob!, ctx.signature, ctx.hashAlgo))
      ) {
        ctx.accept();
        return;
      }
      ctx.reject(["publickey"]);
    });
    client.on("ready", () => {
      attachFlakySession(client, children);
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as AddressInfo).port,
    hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
    clientPrivateKey: clientKeys.private,
    close: async () => {
      await closeSshServerAndSockets(server, sockets);
      await Promise.all([...children].map(terminateChildProcess));
    },
  };
}

interface AutoFuseMockState {
  probeSupported: boolean;
  fuseChannelOpens: number;
  seenFuseCmds?: string[];
  nextDaemonReqId?: number;
  pendingVfs?: Map<number, { resolve: (val: unknown) => void; reject: (err: Error) => void }>;
  fuseStream?: import("ssh2").ServerChannel | null;
}

function writeProviderMuxFrame(
  stream: import("ssh2").ServerChannel,
  op: number,
  reqId: number,
  body: string,
): void {
  const payload = Buffer.from(body, "utf8");
  const header = Buffer.alloc(12);
  header[0] = 1;
  header[2] = op;
  header.writeUInt32BE(reqId, 4);
  header.writeUInt32BE(payload.length, 8);
  stream.write(Buffer.concat([header, payload]));
}

function handleAutoFuseFrame(
  stream: import("ssh2").ServerChannel,
  op: number,
  reqId: number,
  payload: Buffer,
  state: AutoFuseMockState,
  isFuseChannel = false,
): void {
  if (isFuseChannel && reqId >= 0x8000_0001 && state.pendingVfs) {
    const waiter = state.pendingVfs.get(reqId);
    if (waiter) {
      state.pendingVfs.delete(reqId);
      waiter.resolve(JSON.parse(payload.toString("utf8")));
      return;
    }
  }
  if (op === 0x01) {
    writeProviderMuxFrame(stream, 0x02, reqId, payload.toString("utf8"));
    return;
  }
  if (isFuseChannel && op === 0x34) {
    const req = JSON.parse(payload.toString("utf8")) as { op?: string };
    if (req.op === "configureSyncPolicy") {
      writeProviderMuxFrame(stream, 0x35, reqId, JSON.stringify({ ok: true }));
      return;
    }
  }
  if (op === 0x30) {
    writeProviderMuxFrame(
      stream,
      0x31,
      reqId,
      JSON.stringify({
        daemonVersion: "0.1.0",
        protocolVersion: 1,
        os: "linux",
        arch: "x86_64",
        uid: 1000,
        homeDir: "/home/ubuntu",
        hydratedPath: "/usr/bin",
        cipherSelected: "aegis-128l",
      }),
    );
    return;
  }
  if (op === 0x32) {
    const req = JSON.parse(payload.toString("utf8")) as { args: string[] };
    if (req.args[0] === "fuse-probe") {
      writeProviderMuxFrame(
        stream,
        0x33,
        reqId,
        JSON.stringify({
          exitCode: state.probeSupported ? 0 : 1,
          stdoutBase64: Buffer.from(
            JSON.stringify({
              ok: state.probeSupported,
              platform: "linux",
              devFuse: state.probeSupported,
              fusermount3: state.probeSupported,
            }),
          ).toString("base64"),
          stderrBase64: Buffer.from(state.probeSupported ? "" : "no /dev/fuse").toString("base64"),
          timedOut: false,
          error: null,
        }),
      );
    }
  }
}

function attachAutoFuseExec(session: import("ssh2").Session, state: AutoFuseMockState): void {
  session.on("exec", (acceptExec, _rejectExec, info) => {
    const stream = acceptExec();
    stream.on("error", () => {});
    const isFuseChannel = info.command.includes(" fuse ");
    if (isFuseChannel) {
      state.fuseChannelOpens += 1;
      state.seenFuseCmds?.push(info.command);
      state.fuseStream = stream;
      stream.once("close", () => {
        if (state.fuseStream === stream) state.fuseStream = null;
      });
    }
    let rx = Buffer.alloc(0);
    stream.on("data", (chunk: Buffer) => {
      rx = Buffer.concat([rx, chunk]);
      while (rx.length >= 12) {
        const op = rx[2]!;
        const reqId = rx.readUInt32BE(4);
        const len = rx.readUInt32BE(8);
        if (rx.length < 12 + len) return;
        const payload = rx.subarray(12, 12 + len);
        rx = rx.subarray(12 + len);
        handleAutoFuseFrame(stream, op, reqId, payload, state, isFuseChannel);
      }
    });
  });
}

function attachAutoFuseSession(client: Connection, state: AutoFuseMockState): void {
  client.on("session", (accept) => {
    attachAutoFuseExec(accept(), state);
  });
}

async function startAutoFuseMockSsh(state: AutoFuseMockState): Promise<{
  port: number;
  hostKeyFingerprintSha256: string;
  clientPrivateKey: string;
  close(): Promise<void>;
}> {
  const hostKeys = sshUtils.generateKeyPairSync("ed25519");
  const clientKeys = sshUtils.generateKeyPairSync("ed25519");
  const parsedClient = sshUtils.parseKey(clientKeys.public);
  if (parsedClient instanceof Error) throw parsedClient;
  const sockets = new Set<Connection>();

  const server = new SshServer({ hostKeys: [hostKeys.private] }, (client) => {
    sockets.add(client);
    client.on("error", () => {});
    client.on("close", () => sockets.delete(client));
    client.on("authentication", (ctx) => {
      if (
        ctx.method === "publickey" &&
        (!ctx.signature || parsedClient.verify(ctx.blob!, ctx.signature, ctx.hashAlgo))
      ) {
        ctx.accept();
        return;
      }
      ctx.reject(["publickey"]);
    });
    client.on("ready", () => {
      attachAutoFuseSession(client, state);
    });
  });

  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return {
    port: (server.address() as AddressInfo).port,
    hostKeyFingerprintSha256: fingerprintFromPublicKey(hostKeys.public),
    clientPrivateKey: clientKeys.private,
    close: () => closeSshServerAndSockets(server, sockets),
  };
}
