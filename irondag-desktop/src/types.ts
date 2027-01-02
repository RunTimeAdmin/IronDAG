// Type definitions for IronDAG Desktop

export type NodeStatus = {
  height: number;
  tx_count: number;
  peer_count: number;
  is_mining: boolean;
};

export type MiningStatus = {
  is_mining: boolean;
  pending_txs: number;
  streams: {
    streamA: { block_time_ms: number; max_txs: number; reward: string };
    streamB: { block_time_ms: number; max_txs: number; reward: string };
    streamC: { block_time_ms: number; max_txs: number; reward: string };
  };
};

export type Block = {
  number: string;
  hash: string;
  timestamp: string;
  transactions: any[];
  stream_type?: string;
  streamType?: string;
  parentHashes?: string[];
  parentHash?: string;
};

export type DagStats = {
  total_blocks: number;
  blue_blocks: number;
  red_blocks: number;
  total_transactions: number;
  avg_txs_per_block: number;
};

export type NodeProcessInfo = {
  id: string;
  pid: number;
  p2p_port: number;
  rpc_port: number;
  data_dir?: string | null;
  enable_mining: boolean;
  peers: string[];
  log_streaming: boolean;
  exit_code?: number | null;
  /** The end of its log, once it has exited */
  last_log: string[] | null;
};

export type WalletStatus = {
  has_keystore: boolean;
  address: string | null;
  saved: boolean;
};

export type SendResult = {
  hash: string;
  /** False if the node did not answer: it may still have the transaction. */
  confirmed: boolean;
};

export type Contact = {
  name: string;
  address: string;
  notes?: string;
};

export type Account = {
  name: string;
  address: string;
};

export type Transaction = {
  hash: string;
  from: string;
  to: string;
  value: string;
  block_number: string;
  timestamp: string;
  /** "0x0": it failed, so `value` did not move. Older nodes leave this out. */
  status?: "0x1" | "0x0";
  /** "self": to the sender's own address. The node calls that "outgoing". */
  direction?: "incoming" | "outgoing" | "self";
};

export type MiningDashboard = {
  total_earnings_recent: string;
  recent_sample_size: number;
  total_blocks: number;
  streams: {
    stream_a: {
      blocks_mined: number;
      hashrate_estimate_blocks_per_hour: number;
      earnings: string;
    };
    stream_b: {
      blocks_mined: number;
      hashrate_estimate_blocks_per_hour: number;
      earnings: string;
    };
    stream_c: {
      blocks_mined: number;
      hashrate_estimate_blocks_per_hour: number;
      fees_collected: string;
    };
  };
};

/** A sent transfer that no block has taken yet. `value` is in base units. */
export interface WaitingTransfer {
  hash: string;
  to: string;
  value: string;
}

export type ConfirmDialogState = {
  title: string;
  message: string;
  onConfirm: () => void;
} | null;

export type TabType = 
  | "dashboard" 
  | "wallet" 
  | "send" 
  | "history" 
  | "explorer" 
  | "metrics" 
  | "settings";

