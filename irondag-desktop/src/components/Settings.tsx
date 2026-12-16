import React, { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useKeystore } from "../hooks/useKeystore";
import { ConfirmDialog } from "./common/ConfirmDialog";
import { KeystorePanel } from "./KeystorePanel";

interface SettingsProps {
  setError: (error: string | null) => void;
}

interface AppSettings {
  rpc_url: string;
  active_tab: string;
  window_width: number;
  window_height: number;
  auto_start_node: boolean;
  log_level: string;
  theme: string;
}

export const Settings: React.FC<SettingsProps> = ({ setError }) => {
  const [rpcUrl, setRpcUrl] = useState<string>("http://127.0.0.1:8546");
  const [loading, setLoading] = useState(false);
  const [showResetConfirm, setShowResetConfirm] = useState(false);
  const [apiKey, setApiKey] = useState("");
  const [settings, setSettings] = useState<AppSettings | null>(null);
  const [dataDir] = useState<string>("");

  const keystore = useKeystore();

  // Load settings on mount
  useEffect(() => {
    invoke<AppSettings>("get_settings")
      .then((s) => {
        setSettings(s);
      })
      .catch(() => {});

    // The endpoint in use, which the Dashboard can change without saving it
    invoke<string>("get_rpc_url").then(setRpcUrl).catch(() => {});
  }, []);

  const updateRpcUrl = async (newUrl: string) => {
    setRpcUrl(newUrl);
  };

  const saveRpcUrl = async () => {
    setLoading(true);
    try {
      await invoke("set_rpc_url", { newUrl: rpcUrl });
      await invoke("update_setting", { key: "rpc_url", value: rpcUrl });
      setError(null);
      alert("RPC URL saved!");
    } catch (e: any) {
      setError(e?.toString?.() ?? "Failed to save RPC URL");
    } finally {
      setLoading(false);
    }
  };

  const handleTestConnection = async () => {
    setLoading(true);
    try {
      await invoke("set_rpc_url", { newUrl: rpcUrl });
      await invoke("get_node_status");
      setError(null);
      alert("Connection successful!");
    } catch (e: any) {
      setError(e?.toString?.() ?? "Connection failed");
    } finally {
      setLoading(false);
    }
  };

  const handleSetApiKey = async () => {
    try {
      await invoke("set_rpc_api_key", { url: rpcUrl, apiKey });
      setApiKey("");
      setError(null);
      alert(apiKey.trim() ? `API key set for ${rpcUrl} until the app closes.` : "API key cleared.");
    } catch (e: any) {
      setError(e?.toString?.() ?? "Failed to set the API key");
    }
  };

  const handleSettingChange = async (key: string, value: string) => {
    try {
      const updated = await invoke<AppSettings>("update_setting", { key, value });
      setSettings(updated);
      setError(null);
    } catch (e: any) {
      setError(e?.toString?.() ?? `Failed to update ${key}`);
    }
  };

  const handleResetSettings = async () => {
    setLoading(true);
    try {
      const defaults = await invoke<AppSettings>("reset_settings");
      setSettings(defaults);
      setRpcUrl(defaults.rpc_url);
      await invoke("set_rpc_url", { newUrl: defaults.rpc_url });
      setShowResetConfirm(false);
      setError(null);
      alert("Settings reset to defaults!");
    } catch (e: any) {
      setError(e?.toString?.() ?? "Failed to reset settings");
    } finally {
      setLoading(false);
    }
  };

  return (
    <section
      style={{
        padding: "1.5rem",
        borderRadius: 16,
        background: "rgba(30, 41, 59, 0.7)",
        backdropFilter: "blur(12px)",
        border: "1px solid rgba(99, 102, 241, 0.2)",
        boxShadow: "0 8px 32px rgba(0, 0, 0, 0.3)",
      }}
    >
      <h2
        style={{
          fontSize: "1.4rem",
          marginBottom: "1rem",
          fontWeight: "600",
          color: "#f8fafc",
        }}
      >
        ⚙️ Settings
      </h2>

      {/* Connection Section */}
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 12,
          background: "rgba(2, 6, 23, 0.4)",
        }}
      >
        <h3
          style={{
            fontSize: "1.1rem",
            marginBottom: "0.75rem",
            color: "#e2e8f0",
          }}
        >
          🔗 Connection
        </h3>
        <label
          style={{
            display: "block",
            marginBottom: "0.5rem",
            color: "#94a3b8",
            fontWeight: "500",
          }}
        >
          RPC Endpoint
        </label>
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          <input
            type="text"
            value={rpcUrl}
            onChange={(e) => updateRpcUrl(e.target.value)}
            placeholder="http://127.0.0.1:8546"
            aria-label="RPC endpoint URL"
            style={{
              flex: 1,
              minWidth: "200px",
              padding: "0.6rem 0.8rem",
              borderRadius: 8,
              border: "1px solid rgba(99, 102, 241, 0.3)",
              background: "rgba(2, 6, 23, 0.6)",
              color: "#e5e7eb",
              fontSize: "0.95rem",
            }}
          />
          <button
            onClick={saveRpcUrl}
            disabled={loading}
            aria-label="Save RPC URL"
            style={{
              padding: "0.6rem 1rem",
              borderRadius: 8,
              border: "none",
              background: loading
                ? "rgba(99, 102, 241, 0.5)"
                : "linear-gradient(135deg, #10b981, #059669)",
              color: "white",
              cursor: loading ? "not-allowed" : "pointer",
              fontWeight: "600",
            }}
          >
            Save
          </button>
          <button
            onClick={handleTestConnection}
            disabled={loading}
            aria-label="Test RPC connection"
            style={{
              padding: "0.6rem 1rem",
              borderRadius: 8,
              border: "none",
              background: loading
                ? "rgba(99, 102, 241, 0.5)"
                : "linear-gradient(135deg, #6366f1, #4f46e5)",
              color: "white",
              cursor: loading ? "not-allowed" : "pointer",
              fontWeight: "600",
            }}
          >
            {loading ? "⏳ Testing..." : "Test Connection"}
          </button>
        </div>
        <label
          htmlFor="rpc-api-key"
          style={{ display: "block", margin: "1rem 0 0.5rem", color: "#94a3b8", fontWeight: "500" }}
        >
          API Key
        </label>
        <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap" }}>
          <input
            id="rpc-api-key"
            type="password"
            value={apiKey}
            onChange={(e) => setApiKey(e.target.value)}
            autoComplete="off"
            style={{
              flex: 1,
              minWidth: "200px",
              padding: "0.6rem 0.8rem",
              borderRadius: 8,
              border: "1px solid rgba(99, 102, 241, 0.3)",
              background: "rgba(2, 6, 23, 0.6)",
              color: "#e5e7eb",
              fontSize: "0.95rem",
            }}
          />
          <button
            onClick={handleSetApiKey}
            style={{
              padding: "0.6rem 1rem",
              borderRadius: 8,
              border: "none",
              background: "linear-gradient(135deg, #6366f1, #4f46e5)",
              color: "white",
              cursor: "pointer",
              fontWeight: "600",
            }}
          >
            Set
          </button>
        </div>
        <p style={{ color: "#94a3b8", fontSize: "0.85rem", marginTop: "0.5rem" }}>
          For the endpoint above. The node prints its key at startup; a node started from this app
          needs none here. The key is not saved, and changing the endpoint clears it.
        </p>
      </div>

      {/* Startup Section */}
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 12,
          background: "rgba(2, 6, 23, 0.4)",
        }}
      >
        <h3
          style={{
            fontSize: "1.1rem",
            marginBottom: "0.75rem",
            color: "#e2e8f0",
          }}
        >
          🚀 Startup
        </h3>
        
        <div style={{ marginBottom: "1rem" }}>
          <label
            style={{
              display: "flex",
              alignItems: "center",
              gap: "0.75rem",
              cursor: "pointer",
            }}
          >
            <input
              type="checkbox"
              checked={settings?.auto_start_node ?? false}
              onChange={(e) =>
                handleSettingChange("auto_start_node", String(e.target.checked))
              }
              aria-label="Auto-start node on app launch"
              style={{ width: 18, height: 18, cursor: "pointer" }}
            />
            <span style={{ color: "#e2e8f0" }}>
              Auto-start node on app launch
            </span>
          </label>
        </div>

        <div>
          <label
            style={{
              display: "block",
              marginBottom: "0.5rem",
              color: "#94a3b8",
              fontWeight: "500",
            }}
          >
            Log Level
          </label>
          <select
            value={settings?.log_level ?? "info"}
            onChange={(e) => handleSettingChange("log_level", e.target.value)}
            aria-label="Log level"
            style={{
              padding: "0.6rem 0.8rem",
              borderRadius: 8,
              border: "1px solid rgba(99, 102, 241, 0.3)",
              background: "rgba(2, 6, 23, 0.6)",
              color: "#e5e7eb",
              fontSize: "0.95rem",
              minWidth: "150px",
              cursor: "pointer",
            }}
          >
            <option value="debug">Debug</option>
            <option value="info">Info</option>
            <option value="warn">Warn</option>
            <option value="error">Error</option>
          </select>
        </div>
      </div>

      {/* Appearance Section */}
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 12,
          background: "rgba(2, 6, 23, 0.4)",
        }}
      >
        <h3
          style={{
            fontSize: "1.1rem",
            marginBottom: "0.75rem",
            color: "#e2e8f0",
          }}
        >
          🎨 Appearance
        </h3>
        
        <label
          style={{
            display: "block",
            marginBottom: "0.5rem",
            color: "#94a3b8",
            fontWeight: "500",
          }}
        >
          Theme
        </label>
        <div style={{ display: "flex", gap: "0.5rem" }}>
          <button
            disabled
            style={{
              padding: "0.6rem 1rem",
              borderRadius: 8,
              border: "2px solid rgba(99, 102, 241, 0.5)",
              background: "rgba(99, 102, 241, 0.2)",
              color: "#e2e8f0",
              fontWeight: "600",
              cursor: "default",
            }}
          >
            🌙 Dark (Active)
          </button>
          <button
            disabled
            style={{
              padding: "0.6rem 1rem",
              borderRadius: 8,
              border: "1px solid rgba(148, 163, 184, 0.3)",
              background: "transparent",
              color: "#64748b",
              fontWeight: "600",
              cursor: "not-allowed",
              opacity: 0.5,
            }}
          >
            ☀️ Light (Coming Soon)
          </button>
        </div>
      </div>

      {/* Keystore Section */}
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 12,
          background: "rgba(2, 6, 23, 0.4)",
        }}
      >
        <h3
          style={{
            fontSize: "1.1rem",
            marginBottom: "0.75rem",
            color: "#e2e8f0",
          }}
        >
          🔐 Keystore
        </h3>

        <KeystorePanel keystore={keystore} />
      </div>

      {/* Data Section */}
      <div
        style={{
          marginBottom: "1.5rem",
          padding: "1rem",
          borderRadius: 12,
          background: "rgba(2, 6, 23, 0.4)",
        }}
      >
        <h3
          style={{
            fontSize: "1.1rem",
            marginBottom: "0.75rem",
            color: "#e2e8f0",
          }}
        >
          📁 Data
        </h3>
        
        <div
          style={{
            marginBottom: "1rem",
            padding: "0.75rem",
            borderRadius: 8,
            background: "rgba(30, 41, 59, 0.5)",
          }}
        >
          <strong style={{ color: "#94a3b8", display: "block", marginBottom: "0.25rem" }}>
            Data Directory:
          </strong>
          <code
            style={{
              color: "#64748b",
              fontSize: "0.85rem",
              wordBreak: "break-all",
            }}
          >
            {dataDir || "%APPDATA%\\irondag"}
          </code>
        </div>

        <div style={{ marginBottom: "0.5rem", color: "#94a3b8", fontSize: "0.9rem" }}>
          <strong>Window Size:</strong>{" "}
          {settings?.window_width ?? 1200} × {settings?.window_height ?? 800}
        </div>

        <button
          onClick={() => setShowResetConfirm(true)}
          aria-label="Reset all settings to defaults"
          style={{
            padding: "0.6rem 1rem",
            borderRadius: 8,
            border: "none",
            background: "linear-gradient(135deg, #f59e0b, #d97706)",
            color: "white",
            cursor: "pointer",
            fontWeight: "600",
          }}
        >
          🔄 Reset All Settings
        </button>
      </div>

      {/* App Info */}
      <div
        style={{
          padding: "1rem",
          borderRadius: 12,
          background: "rgba(2, 6, 23, 0.4)",
        }}
      >
        <h3
          style={{
            fontSize: "1.1rem",
            marginBottom: "0.75rem",
            color: "#e2e8f0",
          }}
        >
          ℹ️ About
        </h3>
        <p style={{ color: "#94a3b8", fontSize: "0.9rem" }}>
          IronDAG Desktop Wallet
        </p>
        <p style={{ color: "#64748b", fontSize: "0.85rem", marginTop: "0.5rem" }}>
          A secure desktop wallet for the IronDAG blockchain network.
        </p>
      </div>

      {/* Reset Settings Confirmation Dialog */}
      <ConfirmDialog
        isOpen={showResetConfirm}
        title="Reset All Settings"
        message="Are you sure you want to reset all settings to their defaults? This will reset your RPC URL, startup preferences, and other settings. Your keystore will not be affected."
        onConfirm={handleResetSettings}
        onCancel={() => setShowResetConfirm(false)}
      />
    </section>
  );
};
