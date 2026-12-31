import React, { useEffect, useState } from "react";
import { invoke } from "@tauri-apps/api/core";
import { useKeystore } from "../hooks/useKeystore";
import { formatIdag, isValidAmount } from "../format";
import { KeystorePanel } from "./KeystorePanel";
import type { SendResult, WaitingTransfer } from "../types";
import type { ToastType } from "./common/Toast";

interface SendTransactionProps {
  setError: (error: string | null) => void;
  setConfirmDialog: (dialog: { title: string; message: string; onConfirm: () => void } | null) => void;
  addToast?: (message: string, type: ToastType) => void;
}

const isValidAddress = (addr: string): boolean => {
  return /^(0x)?[0-9a-fA-F]{40}$/.test(addr);
};

export const SendTransaction: React.FC<SendTransactionProps> = ({ setError, setConfirmDialog, addToast }) => {
  const keystore = useKeystore();
  const { walletAddress, saved } = keystore;

  const [sendTo, setSendTo] = useState<string>("");
  const [sendValue, setSendValue] = useState<string>("");
  /** What the user typed as the fee. Null: the suggested fee is used. */
  const [typedFee, setTypedFee] = useState<string | null>(null);
  const [suggestedFee, setSuggestedFee] = useState<string | null>(null);
  const [feeError, setFeeError] = useState(false);
  const sendFee = typedFee ?? suggestedFee ?? "";
  const [result, setResult] = useState<SendResult | null>(null);
  const [loading, setLoading] = useState(false);

  const [password, setPassword] = useState<string>("");

  const readyForFee = saved && isValidAddress(sendTo) && isValidAmount(sendValue);
  useEffect(() => {
    setSuggestedFee(null);
    setFeeError(false);
    if (!readyForFee) return;
    let current = true;
    const timer = setTimeout(async () => {
      try {
        const units = await invoke<string>("suggest_fee", { toAddress: sendTo, value: sendValue });
        if (current) setSuggestedFee(formatIdag(BigInt(units)));
      } catch (e) {
        console.error("No suggested fee:", e);
        if (current) setFeeError(true);
      }
    }, 400);
    return () => {
      current = false;
      clearTimeout(timer);
    };
  }, [readyForFee, sendTo, sendValue, walletAddress]);

  /** `replaces`: hash of the waiting transfer the user agreed to replace. */
  const handleSendTx = async (replaces: string | null) => {
    setLoading(true);
    setError(null);
    setResult(null);
    try {
      const sent = await invoke<SendResult>("send_transaction", {
        toAddress: sendTo,
        value: sendValue,
        fee: sendFee,
        password,
        replaces,
      });
      setResult(sent);
      if (sent.confirmed) {
        addToast?.("Transaction sent successfully", "success");
      } else {
        addToast?.("The node did not answer. Check History before you send again.", "warning");
      }
    } catch (e: any) {
      const message = e?.toString?.() ?? "Failed to send transaction";
      setError(message);
      addToast?.(`Not sent: ${message}`, "error");
    } finally {
      setPassword("");
      setLoading(false);
    }
  };

  const sendTx = async () => {
    if (!sendTo || !sendValue) {
      setError("Fill in recipient and value");
      return;
    }
    if (!sendFee) {
      setError("Fill in fee");
      return;
    }
    setError(null);
    let waiting: WaitingTransfer | null;
    try {
      waiting = await invoke<WaitingTransfer | null>("waiting_transfer");
    } catch (e: any) {
      setError(e?.toString?.() ?? "Could not ask the node about your last transfer");
      return;
    }
    if (waiting) {
      const { hash, to, value } = waiting;
      setConfirmDialog({
        title: "Replace Your Last Transfer?",
        message:
          `Your last transfer, ${formatIdag(BigInt(value))} IDAG to ${to}, is not in a block yet. ` +
          `Only one of the two can go through. To make both, cancel and wait for the last one. ` +
          `Confirm to try to replace it with ${sendValue} IDAG to ${sendTo}, with a fee of ` +
          `${sendFee} IDAG. The fee must be more than 10% higher than the last one's.`,
        onConfirm: () => handleSendTx(hash),
      });
      return;
    }
    setConfirmDialog({
      title: "Confirm Transaction",
      message: `Send ${sendValue} IDAG to ${sendTo}, with a fee of ${sendFee} IDAG?`,
      onConfirm: () => handleSendTx(null),
    });
  };

  const canSend = !loading &&
    sendTo &&
    sendValue &&
    isValidAddress(sendTo) &&
    isValidAmount(sendValue) &&
    sendFee &&
    isValidAmount(sendFee) &&
    password;

  return (
    <section
      style={{
        padding: "1.5rem",
        borderRadius: 16,
        background: "rgba(30, 41, 59, 0.7)",
        backdropFilter: "blur(12px)",
        border: "1px solid rgba(16, 185, 129, 0.2)",
        boxShadow: "0 8px 32px rgba(0, 0, 0, 0.3)",
      }}
    >
      <h2 style={{ fontSize: "1.4rem", marginBottom: "1rem", fontWeight: "600", color: "#f8fafc" }}>
        Send Transaction
      </h2>

      {!saved && <KeystorePanel keystore={keystore} />}

      {saved && (
        <>
          <div style={{
            padding: "1rem",
            background: "rgba(99, 102, 241, 0.1)",
            border: "1px solid rgba(99, 102, 241, 0.2)",
            borderRadius: 10,
            marginBottom: "1.5rem",
          }}>
            <strong style={{ color: "#94a3b8", fontSize: "0.9rem" }}>Your Address</strong>
            <p style={{
              color: "#6366f1",
              fontFamily: "'JetBrains Mono', 'Courier New', monospace",
              fontSize: "0.95rem",
              marginTop: "0.5rem",
              wordBreak: "break-all",
              fontWeight: "600"
            }}>{walletAddress}</p>
          </div>

          <div style={{ marginBottom: "1rem" }}>
            <label style={{ display: "block", marginBottom: "0.5rem", color: "#94a3b8", fontWeight: "500" }}>
              To Address (0x...)
            </label>
            <input
              type="text"
              value={sendTo}
              onChange={(e) => setSendTo(e.target.value.trim())}
              placeholder="0x..."
              aria-label="Recipient address"
              aria-invalid={sendTo ? !isValidAddress(sendTo) : undefined}
              style={{
                width: "100%",
                padding: "0.75rem",
                borderRadius: 8,
                border: sendTo && !isValidAddress(sendTo)
                  ? "1px solid rgba(239, 68, 68, 0.5)"
                  : "1px solid rgba(99, 102, 241, 0.3)",
                background: "rgba(2, 6, 23, 0.6)",
                color: "#e5e7eb",
                fontSize: "0.95rem",
                fontFamily: "'JetBrains Mono', 'Courier New', monospace",
              }}
            />
            {sendTo && !isValidAddress(sendTo) && (
              <p style={{ color: "#ef4444", fontSize: "0.85rem", marginTop: "0.25rem" }} role="alert">
                Invalid address: must be 40 hex characters (with optional 0x prefix)
              </p>
            )}
          </div>

          <div style={{ marginBottom: "1rem" }}>
            <label style={{ display: "block", marginBottom: "0.5rem", color: "#94a3b8", fontWeight: "500" }}>
              Value (IDAG)
            </label>
            <input
              type="text"
              value={sendValue}
              onChange={(e) => setSendValue(e.target.value)}
              placeholder="0.1"
              aria-label="Transaction amount"
              aria-invalid={sendValue ? !isValidAmount(sendValue) : undefined}
              style={{
                width: "100%",
                padding: "0.75rem",
                borderRadius: 8,
                border: sendValue && !isValidAmount(sendValue)
                  ? "1px solid rgba(239, 68, 68, 0.5)"
                  : "1px solid rgba(16, 185, 129, 0.3)",
                background: "rgba(2, 6, 23, 0.6)",
                color: "#e5e7eb",
                fontSize: "0.95rem",
              }}
            />
            {sendValue && !isValidAmount(sendValue) && (
              <p style={{ color: "#ef4444", fontSize: "0.85rem", marginTop: "0.25rem" }} role="alert">
                Invalid amount: use a number like 1.5, with up to 18 decimals
              </p>
            )}
          </div>

          <div style={{ marginBottom: "1.25rem" }}>
            <label style={{ display: "block", marginBottom: "0.5rem", color: "#94a3b8", fontWeight: "500" }}>
              Fee (IDAG)
            </label>
            <input
              type="text"
              value={sendFee}
              onChange={(e) => setTypedFee(e.target.value)}
              placeholder="Filled in from the node"
              aria-label="Transaction fee"
              aria-describedby="fee-hint"
              style={{
                width: "100%",
                padding: "0.75rem",
                borderRadius: 8,
                border: "1px solid rgba(139, 92, 246, 0.3)",
                background: "rgba(2, 6, 23, 0.6)",
                color: "#e5e7eb",
                fontSize: "0.95rem",
              }}
            />
            <p id="fee-hint" role="status" style={{ color: "#94a3b8", fontSize: "0.85rem", marginTop: "0.25rem" }}>
              {feeError
                ? "The node gave no usable fee. Enter one yourself."
                : suggestedFee === null
                  ? readyForFee
                    ? "Asking the node for a fee..."
                    : "Enter the address and value to get a suggested fee."
                  : typedFee === null
                    ? "Suggested from the node's gas price and your key type. You can change it."
                    : `Suggested: ${suggestedFee} IDAG. A lower fee may not go through.`}
              {suggestedFee !== null && typedFee !== null && (
                <button
                  type="button"
                  onClick={() => setTypedFee(null)}
                  style={{
                    marginLeft: "0.5rem",
                    padding: 0,
                    border: "none",
                    background: "none",
                    color: "#818cf8",
                    cursor: "pointer",
                    fontSize: "0.85rem",
                    textDecoration: "underline",
                  }}
                >
                  Use suggested fee
                </button>
              )}
            </p>
          </div>

          <div style={{ marginBottom: "1.25rem" }}>
            <label style={{ display: "block", marginBottom: "0.5rem", color: "#94a3b8", fontWeight: "500" }}>
              Keystore Password
            </label>
            <input
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              autoComplete="current-password"
              aria-label="Keystore password"
              style={{
                width: "100%",
                padding: "0.75rem",
                borderRadius: 8,
                border: "1px solid rgba(99, 102, 241, 0.3)",
                background: "rgba(2, 6, 23, 0.6)",
                color: "#e5e7eb",
                fontSize: "0.95rem",
              }}
            />
            <p style={{ color: "#64748b", fontSize: "0.85rem", marginTop: "0.25rem" }}>
              Needed for every send.
            </p>
          </div>

          <button
            onClick={sendTx}
            disabled={!canSend}
            aria-label="Send transaction"
            style={{
              padding: "0.75rem 2rem",
              borderRadius: 8,
              border: "none",
              background: !canSend
                ? "rgba(16, 185, 129, 0.5)"
                : "linear-gradient(135deg, #10b981, #059669)",
              color: "white",
              cursor: !canSend ? "not-allowed" : "pointer",
              fontWeight: "600",
              fontSize: "1rem",
              boxShadow: !canSend ? "none" : "0 4px 12px rgba(16, 185, 129, 0.4)",
              transition: "all 0.3s ease",
              opacity: !canSend ? 0.6 : 1,
              width: "100%",
            }}
          >
            {loading ? "⏳ Sending..." : "🚀 Send Transaction"}
          </button>

          {result && (
            <div
              style={{
                marginTop: "1.5rem",
                padding: "1.25rem",
                borderRadius: 12,
                background: result.confirmed ? "rgba(16, 185, 129, 0.1)" : "rgba(245, 158, 11, 0.1)",
                border: `1px solid ${result.confirmed ? "rgba(16, 185, 129, 0.3)" : "rgba(245, 158, 11, 0.4)"}`,
              }}
            >
              {result.confirmed ? (
                <strong style={{ color: "#10b981", fontSize: "1.1rem" }}>✅ Transaction Sent!</strong>
              ) : (
                <p role="alert" style={{ color: "#fbbf24", margin: 0 }}>
                  The node did not answer, so this may or may not have been sent. Look for the hash in
                  History before you send again, or you could pay twice.
                </p>
              )}
              <p style={{ color: "#94a3b8", fontSize: "0.9rem", marginTop: "0.5rem", marginBottom: "0.5rem" }}>Transaction Hash</p>
              <p style={{
                color: "#06b6d4",
                fontFamily: "'JetBrains Mono', 'Courier New', monospace",
                fontSize: "0.9rem",
                wordBreak: "break-all",
                background: "rgba(2, 6, 23, 0.8)",
                padding: "0.75rem",
                borderRadius: 8,
              }}>{result.hash}</p>
            </div>
          )}
        </>
      )}
    </section>
  );
};
