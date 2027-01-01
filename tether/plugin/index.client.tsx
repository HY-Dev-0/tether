import type { PluginClientContext } from "@getpaseo/plugin/client";
import { HostSettingsScreen } from "./client/host-settings-screen.js";
import { tetherPluginTranslations } from "./client/i18n.js";
import { SandboxPanel } from "./client/sandbox-panel.js";

export default function contribute(client: PluginClientContext) {
  const removeSettings = client.addSettingsScreen({
    id: "ssh-hosts",
    title: tetherPluginTranslations.message("plugin.settingsTitle"),
    icon: "Server",
    Component: HostSettingsScreen,
  });
  const removePanel = client.addWorkspacePanel({
    id: "ssh-sandbox",
    title: tetherPluginTranslations.message("plugin.sandboxTitle"),
    icon: "FolderSync",
    locations: ["workspace", "explorer"],
    minWidth: 320,
    Component: SandboxPanel,
  });
  const removeGlobalCommand = client.addCommandCenterItem({
    id: "open-ssh-hosts",
    title: tetherPluginTranslations.message("plugin.openHostsCommand"),
    icon: "Server",
    context: "global",
    onSelect({ openSettings }) {
      openSettings("ssh-hosts");
    },
  });
  const removeWorkspaceCommand = client.addCommandCenterItem({
    id: "open-ssh-sandbox",
    title: tetherPluginTranslations.message("plugin.openSandboxCommand"),
    icon: "FolderSync",
    context: "workspace",
    onSelect({ workspaceLayout, openPanel }) {
      if (workspaceLayout?.open) {
        workspaceLayout.open({ panelId: "ssh-sandbox" });
      } else {
        openPanel("ssh-sandbox");
      }
    },
  });

  return () => {
    removeSettings();
    removePanel();
    removeGlobalCommand();
    removeWorkspaceCommand();
  };
}
