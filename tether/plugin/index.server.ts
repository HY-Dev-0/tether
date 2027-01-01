import path from "node:path";
import type { PluginServerContext } from "@getpaseo/plugin/server";
import { createSshPluginHandlers } from "./server/handlers.js";
import {
  deleteHost,
  evaluateSyncPath,
  exportBackup,
  exportTotpUri,
  getProjectSyncPatch,
  importBackup,
  listHosts,
  planDirectoryMigration,
  previewTotp,
  upsertHost,
  upsertProjectSyncPatch,
} from "./shared/contracts.js";

function deriveHomeDirFromServerDataDir(server: PluginServerContext): string | undefined {
  const dataDir = (server as { readonly dataDir?: string }).dataDir?.trim();
  if (!dataDir) return undefined;
  const resolved = path.resolve(dataDir);
  if (path.basename(resolved) === "plugin-data") {
    return path.dirname(resolved);
  }
  if (path.basename(path.dirname(resolved)) === "plugin-data") {
    return path.dirname(path.dirname(resolved));
  }
  return undefined;
}

export default function contribute(server: PluginServerContext) {
  const homeDir = deriveHomeDirFromServerDataDir(server);
  const handlers = createSshPluginHandlers(homeDir ? { homeDir } : undefined);

  server.handle(listHosts, () => handlers.listHosts({}));
  server.handle(upsertHost, (input) => handlers.upsertHost(input));
  server.handle(deleteHost, (input) => handlers.deleteHost(input));
  server.handle(previewTotp, (input) => handlers.previewTotp(input));
  server.handle(exportTotpUri, (input) => handlers.exportTotpUri(input));
  server.handle(exportBackup, (input) => handlers.exportBackup(input));
  server.handle(importBackup, (input) => handlers.importBackup(input));
  server.handle(getProjectSyncPatch, (input) => handlers.getProjectSyncPatch(input));
  server.handle(upsertProjectSyncPatch, (input) => handlers.upsertProjectSyncPatch(input));
  server.handle(evaluateSyncPath, (input) => handlers.evaluateSyncPath(input));
  server.handle(planDirectoryMigration, (input) => handlers.planDirectoryMigration(input));

  return () => {
    handlers.dispose();
  };
}
