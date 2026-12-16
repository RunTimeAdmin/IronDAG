import React, { useState } from "react";
import type { useKeystore } from "../hooks/useKeystore";

const MIN_PASSWORD_CHARS = 12;

const SCHEMES = [
  { name: "ml-dsa-87", label: "ML-DSA-87 (recommended)", note: "" },
  {
    name: "slh-dsa-sha2-192s",
    label: "SLH-DSA-SHA2-192s, hash-based",
    note: "Security rests only on hash functions. Larger, slower signatures; suited to cold storage.",
  },
  {
    name: "sqisign-iii",
    label: "SQIsign level III, compact (experimental)",
    note: "About 435 bytes per transaction instead of about 7.4 KB. Testnet only: not a NIST standard yet and not audited. Each send costs more gas (811,000 for a transfer).",
  },
];

type Form = "unlock" | "create" | "import" | "save" | "discard" | "backup" | "password" | "delete";

const inputStyle: React.CSSProperties = {
  display: "block",
  width: "100%",
  boxSizing: "border-box",
  marginTop: "0.35rem",
  padding: "0.6rem 0.8rem",
  borderRadius: 8,
  border: "1px solid rgba(99, 102, 241, 0.3)",
  background: "rgba(2, 6, 23, 0.6)",
  color: "#e5e7eb",
  fontSize: "0.95rem",
};

const buttonStyle = (background: string, disabled: boolean): React.CSSProperties => ({
  padding: "0.6rem 1rem",
  borderRadius: 8,
  border: "1px solid rgba(148, 163, 184, 0.3)",
  background,
  color: "white",
  fontWeight: 600,
  cursor: disabled ? "not-allowed" : "pointer",
  opacity: disabled ? 0.6 : 1,
});

const textStyle: React.CSSProperties = { color: "#94a3b8", fontSize: "0.9rem", margin: "0 0 0.75rem" };

/** Create, import, save, unlock, lock, back up and delete the wallet's key. */
export const KeystorePanel: React.FC<{ keystore: ReturnType<typeof useKeystore> }> = ({ keystore }) => {
  const { hasKeystore, walletAddress, saved, loading, run } = keystore;
  const [chosen, setChosen] = useState<Form | null>(null);
  const [password, setPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [repeated, setRepeated] = useState("");
  const [scheme, setScheme] = useState(SCHEMES[0].name);
  const [importText, setImportText] = useState("");
  const [backup, setBackup] = useState("");
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");

  // The forms each state of the wallet offers; the first one is open at the start.
  const forms: [Form, string][] = !walletAddress
    ? [
        ...(hasKeystore ? ([["unlock", "Unlock"]] as [Form, string][]) : []),
        ["create", "Create a key"],
        ["import", "Import a backup"],
      ]
    : saved
      ? [
          ["backup", "Show backup"],
          ["password", "Change password"],
          ["delete", "Delete keystore"],
        ]
      : [
          ["save", "Save to keystore"],
          ["discard", "Discard key"],
        ];
  const offered = forms.some(([form]) => form === chosen);
  const form = offered ? chosen : walletAddress && saved ? null : forms[0][0];

  const open = (next: Form | null) => {
    setChosen(next);
    setPassword("");
    setNewPassword("");
    setRepeated("");
    setImportText("");
    setBackup("");
    setError("");
    setNotice("");
  };

  const submit = async (event: React.FormEvent) => {
    event.preventDefault();
    setError("");
    setNotice("");
    if (form === "save" || form === "password") {
      if (newPassword.length < MIN_PASSWORD_CHARS) {
        return setError(`Use a password of at least ${MIN_PASSWORD_CHARS} characters`);
      }
      if (newPassword !== repeated) {
        return setError("The two passwords differ");
      }
    }
    try {
      switch (form) {
        case "unlock":
          await run("unlock_keystore", { password });
          break;
        case "create":
          await run("create_new_key", { scheme });
          break;
        case "import":
          await run("import_key", { privateKeyHex: importText, scheme: null });
          break;
        case "save":
          await run("create_keystore", { password: newPassword });
          break;
        case "discard":
          await run("lock_keystore");
          break;
        case "backup": {
          const text = await run<string>("export_private_key", { password });
          setPassword("");
          return setBackup(text);
        }
        case "password":
          await run("change_keystore_password", { currentPassword: password, newPassword });
          open(null);
          return setNotice("Password changed.");
        case "delete":
          await run("delete_keystore", { password });
          break;
      }
      open(null);
    } catch (e) {
      setError(String(e));
    }
  };

  const passwordInput = (
    label: string,
    value: string,
    set: (value: string) => void,
    autoComplete: "current-password" | "new-password"
  ) => (
    <label style={{ ...textStyle, display: "block" }}>
      {label}
      <input
        type="password"
        value={value}
        onChange={(e) => set(e.target.value)}
        autoComplete={autoComplete}
        required
        style={inputStyle}
      />
    </label>
  );

  const explain: Record<Form, string> = {
    unlock: "The password opens the key saved on this computer.",
    create: hasKeystore
      ? "Saving the new key keeps the current keystore, contacts and accounts files as backups beside the new ones, in the app's data folder."
      : "The key stays in memory until you save it.",
    import: "Paste a backup, such as ml-dsa-87:0x followed by hex digits.",
    save: "This key is only in memory. Save it before you use the address, or it is lost when the app closes.",
    discard: "This key was never saved. Discarding it loses access to its address for good, unless you have a backup.",
    backup: "Shows the private key as text. Anyone who sees it controls the account.",
    password: "There is no way to recover a forgotten password. Keep a backup of the key.",
    delete: "Deletes the keystore file. Without a backup, access to the address is lost for good. Contacts and accounts stay as plain text. Backup files from earlier keystores are not deleted.",
  };
  const action: Record<Form, string> = {
    unlock: "Unlock",
    create: "Create key",
    import: "Import",
    save: "Save to keystore",
    discard: "Discard key",
    backup: "Show backup",
    password: "Change password",
    delete: "Delete keystore",
  };
  const danger = form === "discard" || form === "delete";

  return (
    <div>
      <p style={{ ...textStyle, color: "#e2e8f0" }}>
        {walletAddress
          ? saved
            ? "Unlocked"
            : "Not saved"
          : hasKeystore
            ? "Locked"
            : "No key on this computer"}
      </p>
      {walletAddress && (
        <p style={{ fontFamily: "monospace", color: "#e2e8f0", wordBreak: "break-all", margin: "0 0 0.75rem" }}>
          {walletAddress}
        </p>
      )}

      <div style={{ display: "flex", gap: "0.5rem", flexWrap: "wrap", marginBottom: "1rem" }}>
        {walletAddress && saved && (
          <button
            type="button"
            disabled={loading}
            onClick={() => {
              open(null);
              run("lock_keystore").catch((e) => setError(String(e)));
            }}
            style={buttonStyle("#4f46e5", loading)}
          >
            Lock
          </button>
        )}
        {forms.map(([name, label]) => (
          <button
            key={name}
            type="button"
            disabled={loading}
            aria-pressed={form === name}
            onClick={() => open(name)}
            style={buttonStyle(form === name ? "rgba(99, 102, 241, 0.5)" : "transparent", loading)}
          >
            {label}
          </button>
        ))}
      </div>

      {form && (
        <form onSubmit={submit} style={{ maxWidth: 520 }}>
          <p style={{ ...textStyle, color: danger || form === "save" ? "#fbbf24" : "#94a3b8" }}>{explain[form]}</p>
          {form === "create" && (
            <label style={{ ...textStyle, display: "block" }}>
              Signature scheme
              <select value={scheme} onChange={(e) => setScheme(e.target.value)} style={inputStyle}>
                {SCHEMES.map((s) => (
                  <option key={s.name} value={s.name}>
                    {s.label}
                  </option>
                ))}
              </select>
              <span style={{ display: "block", marginTop: "0.35rem" }}>
                {SCHEMES.find((s) => s.name === scheme)?.note}
              </span>
            </label>
          )}
          {form === "import" && (
            <label style={{ ...textStyle, display: "block" }}>
              Backup
              <textarea
                value={importText}
                onChange={(e) => setImportText(e.target.value)}
                rows={3}
                required
                spellCheck={false}
                autoComplete="off"
                style={{ ...inputStyle, fontFamily: "monospace" }}
              />
            </label>
          )}
          {(form === "unlock" || form === "backup" || form === "password" || form === "delete") &&
            !backup &&
            passwordInput("Keystore password", password, setPassword, "current-password")}
          {(form === "save" || form === "password") && (
            <>
              {passwordInput(
                `New password (at least ${MIN_PASSWORD_CHARS} characters)`,
                newPassword,
                setNewPassword,
                "new-password"
              )}
              {passwordInput("Repeat the new password", repeated, setRepeated, "new-password")}
            </>
          )}
          {backup ? (
            <>
              <code
                style={{
                  ...inputStyle,
                  wordBreak: "break-all",
                  userSelect: "all",
                  maxHeight: 160,
                  overflowY: "auto",
                  marginBottom: "0.75rem",
                }}
              >
                {backup}
              </code>
              <button type="button" onClick={() => open(null)} style={buttonStyle("#4f46e5", false)}>
                Hide
              </button>
            </>
          ) : (
            <button type="submit" disabled={loading} style={buttonStyle(danger ? "#dc2626" : "#059669", loading)}>
              {loading ? "Working..." : action[form]}
            </button>
          )}
        </form>
      )}

      {error && (
        <p role="alert" style={{ color: "#f87171", fontSize: "0.9rem", marginTop: "0.75rem" }}>
          {error}
        </p>
      )}
      {notice && (
        <p role="status" style={{ color: "#10b981", fontSize: "0.9rem", marginTop: "0.75rem" }}>
          {notice}
        </p>
      )}
    </div>
  );
};
