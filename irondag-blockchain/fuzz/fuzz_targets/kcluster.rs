//! GHOSTDAG k-cluster colouring on DAGs the fuzzer builds. Each 4 bytes add a
//! block: three bytes pick parents among the blocks so far, the fourth picks the
//! stream and difficulty. Checks that nothing panics and that `classify` gives
//! the colouring `insert` then stores.
#![no_main]

use irondag::consensus::kcluster::KCluster;
use irondag::consensus::order::DagNode;
use irondag::types::{Hash, StreamType};
use libfuzzer_sys::fuzz_target;

fn hash(n: usize) -> Hash {
    let mut h = [0u8; 32];
    h[..8].copy_from_slice(&(n as u64).to_be_bytes());
    h[31] = 1;
    Hash(h)
}

fuzz_target!(|data: &[u8]| {
    let Some((head, body)) = data.split_first_chunk::<2>() else {
        return;
    };
    let k = 1 + (head[0] % 16) as usize;
    let depth = 1 + (head[1] % 64) as u64;
    let mut dag = KCluster::new(k, depth);
    let mut hashes = vec![hash(0)];
    dag.insert(
        hashes[0],
        DagNode {
            parents: Vec::new(),
            stream: StreamType::StreamA,
            difficulty: 1,
            timestamp: 0,
            hash_version: 1,
        },
    );
    for (i, chunk) in body.chunks_exact(4).take(512).enumerate() {
        let mut parents = Vec::new();
        for pick in &chunk[..3] {
            // Bias towards recent blocks, as real tips are.
            let back = (*pick as usize) % hashes.len().min(64);
            let parent = hashes[hashes.len() - 1 - back];
            if !parents.contains(&parent) {
                parents.push(parent);
            }
        }
        let node = DagNode {
            parents,
            stream: if chunk[3] & 1 == 0 {
                StreamType::StreamA
            } else {
                StreamType::StreamB
            },
            difficulty: 1 + (chunk[3] >> 1) as u64,
            timestamp: i as u64 + 1,
            hash_version: 1,
        };
        let (predicted, _) = dag.classify(&node);
        let h = hash(i + 1);
        dag.insert(h, node);
        let stored = dag.data(&h).expect("just inserted");
        assert_eq!(stored.blue_work, predicted.blue_work);
        assert_eq!(stored.blue_count, predicted.blue_count);
        hashes.push(h);
    }
    if let Some(tip) = dag.best_tip() {
        let chain = dag.selected_chain(&tip);
        assert_eq!(chain.first(), Some(&tip));
        let _ = dag.reds(&tip);
    }
});
