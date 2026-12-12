import React, { useState, useEffect } from "react";
import { invoke } from "@tauri-apps/api/core";
import type { DagStats, MiningDashboard } from "../types";
import { LoadingSkeleton } from "./common";

interface MetricsProps {
  setError: (error: string | null) => void;
}

export const Metrics: React.FC<MetricsProps> = ({ setError }) => {
  const [tps, setTps] = useState<string | null>(null);
  const [, setDagStats] = useState<DagStats | null>(null);
  const [, setMiningDashboard] = useState<MiningDashboard | null>(null);
  const [loading, setLoading] = useState(false);

  const refreshMetrics = async () => {
    setLoading(true);
    setError(null);
    try {
      const [tpsData, dagData, miningData] = await Promise.all([
        invoke<any>("get_tps"),
        invoke<DagStats>("get_dag_stats"),
        invoke<MiningDashboard>("get_mining_dashboard"),
      ]);
      setTps(tpsData);
      setDagStats(dagData);
      setMiningDashboard(miningData);
    } catch (e: any) {
      setError(e?.toString?.() ?? "Failed to fetch metrics");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    refreshMetrics();
    const interval = setInterval(refreshMetrics, 5000);
    return () => clearInterval(interval);
  }, []);

  return (
    <>
      {/* Network Performance */}
      <section
        style={{
          marginBottom: "1.5rem",
          padding: "1.5rem",
          borderRadius: 16,
          background: "rgba(30, 41, 59, 0.7)",
          backdropFilter: "blur(12px)",
          border: "1px solid rgba(16, 185, 129, 0.2)",
          boxShadow: "0 8px 32px rgba(0, 0, 0, 0.3)",
        }}
      >
        <h2 style={{ fontSize: "1.4rem", marginBottom: "1rem", fontWeight: "600", color: "#f8fafc" }}>
          ⚡ Network Performance
        </h2>
        {loading && !tps ? (
          <div style={{
            marginBottom: "1.5rem",
            padding: "1.5rem",
            background: "rgba(16, 185, 129, 0.15)",
            border: "2px solid rgba(16, 185, 129, 0.3)",
            borderRadius: 12,
          }}>
            <LoadingSkeleton lines={2} width={["medium", "short"]} />
          </div>
        ) : (
          <div style={{
            marginBottom: "1.5rem",
            padding: "1.5rem",
            background: "rgba(16, 185, 129, 0.15)",
            border: "2px solid rgba(16, 185, 129, 0.3)",
            borderRadius: 12,
            textAlign: "center"
          }}>
            <div style={{
              fontSize: "3.5rem",
              fontWeight: "800",
              color: "#10b981",
              textShadow: "0 0 20px rgba(16, 185, 129, 0.5)",
              marginBottom: "0.5rem"
            }}>
              {tps ? `${tps}` : "--"}
            </div>
            <div style={{
              color: "#94a3b8",
              fontSize: "1rem",
              fontWeight: "500",
            }}>
              🚀 TRANSACTIONS PER SECOND
            </div>
          </div>
        )}
        <button
          onClick={refreshMetrics}
          disabled={loading}
          style={{
            padding: "0.65rem 1.5rem",
            borderRadius: 8,
            border: "none",
            background: loading ? "rgba(99, 102, 241, 0.5)" : "linear-gradient(135deg, #6366f1, #4f46e5)",
            color: "white",
            cursor: loading ? "not-allowed" : "pointer",
            fontWeight: "600",
            fontSize: "0.95rem",
          }}
        >
          {loading ? "⏳ Refreshing..." : "🔄 Refresh"}
        </button>
      </section>

    </>
  );
};
