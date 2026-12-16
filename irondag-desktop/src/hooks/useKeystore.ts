import { useState, useEffect, useCallback } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { WalletStatus } from "../types";

export function useKeystore() {
  const [status, setStatus] = useState<WalletStatus>({
    has_keystore: false,
    address: null,
    saved: false,
  });
  const [loading, setLoading] = useState(false);

  const refresh = useCallback(async () => {
    try {
      setStatus(await invoke<WalletStatus>("wallet_status"));
    } catch (e) {
      console.error("Failed to check keystore status:", e);
    }
  }, []);

  useEffect(() => {
    refresh();
  }, [refresh]);

  /** Run a key or keystore command, then read the new status. Throws the command's error. */
  const run = useCallback(
    async <T = void>(command: string, args?: Record<string, unknown>): Promise<T> => {
      setLoading(true);
      try {
        return await invoke<T>(command, args);
      } finally {
        await refresh();
        setLoading(false);
      }
    },
    [refresh]
  );

  return {
    hasKeystore: status.has_keystore,
    walletAddress: status.address ?? "",
    /** The loaded key is in the keystore file. Only a saved key can send. */
    saved: status.saved,
    loading,
    run,
  };
}
