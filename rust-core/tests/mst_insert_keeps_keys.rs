//! Regression tests for #39: repo writes that only add records dropped
//! existing records from the MST.
//!
//! The repo writer builds every commit with atrium-repo's `mst::Tree`, so these
//! tests drive that tree directly, through the version the workspace resolves.
//! atrium-repo 0.1.8's `split_subtree` discarded the parent's entries on one
//! side whenever the child split half on that side was empty; 0.3.0 fixed it.
//!
//! The fixtures in `tests/fixtures/mst_split_subtree/` are real: for each, a
//! CAR of the MST nodes of an account's tree just before a create-only commit
//! that lost keys on a production PDS built on this crate, and a JSON of that
//! commit's ops, both rebuilt from the firehose. They hold record paths and
//! CIDs only: no DIDs and no record blocks (the tree only holds their CIDs).

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::str::FromStr;

use atrium_repo::blockstore::{AsyncBlockStoreWrite, MemoryBlockStore, DAG_CBOR, SHA2_256};
use atrium_repo::mst::Tree;
use cid::Cid;
use futures_util::TryStreamExt;

fn fixture_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/mst_split_subtree")
}

fn varint(buf: &[u8], off: &mut usize) -> u64 {
    let (mut n, mut shift) = (0u64, 0u32);
    loop {
        let b = buf[*off];
        *off += 1;
        n |= u64::from(b & 0x7f) << shift;
        if b & 0x80 == 0 {
            return n;
        }
        shift += 7;
    }
}

/// Loads a CARv1 into a fresh store and returns it with the CAR's root, after
/// checking that every block hashes to the CID it was stored under.
async fn load_car(bytes: &[u8]) -> (MemoryBlockStore, Cid) {
    #[derive(serde::Deserialize)]
    struct Header {
        roots: Vec<Cid>,
    }

    let mut off = 0;
    let header_len = varint(bytes, &mut off) as usize;
    let header: Header =
        serde_ipld_dagcbor::from_slice(&bytes[off..off + header_len]).expect("CAR header");
    off += header_len;

    let mut store = MemoryBlockStore::new();
    while off < bytes.len() {
        let len = varint(bytes, &mut off) as usize;
        let section = &bytes[off..off + len];
        off += len;
        let mut cursor = std::io::Cursor::new(section);
        let cid = Cid::read_bytes(&mut cursor).expect("block CID");
        let data = &section[cursor.position() as usize..];
        let written = store
            .write_block(DAG_CBOR, SHA2_256, data)
            .await
            .expect("write block");
        assert_eq!(written, cid, "CAR block does not hash to its CID");
    }
    (store, header.roots[0])
}

async fn entries(tree: &mut Tree<&mut MemoryBlockStore>) -> BTreeMap<String, Cid> {
    tree.entries()
        .try_collect::<Vec<_>>()
        .await
        .expect("walk tree")
        .into_iter()
        .collect()
}

#[derive(serde::Deserialize)]
struct Op {
    action: String,
    path: String,
    cid: String,
}

#[derive(serde::Deserialize)]
struct Fixture {
    seq: u64,
    before_root: String,
    after_root_prod: String,
    ops: Vec<Op>,
    before_keys: usize,
    lost: Vec<String>,
}

/// Replays each production commit that lost keys on the tree it started from.
/// Every key that was there before, and every key the commit added, must be
/// in the tree afterwards, each with its own value.
#[tokio::test]
async fn production_commits_that_lost_keys_now_keep_them() {
    let mut names: Vec<_> = std::fs::read_dir(fixture_dir())
        .expect("fixture dir")
        .filter_map(|e| {
            let p = e.ok()?.path();
            (p.extension()? == "json").then(|| p.file_stem()?.to_str().map(str::to_owned))?
        })
        .collect();
    names.sort();
    assert!(!names.is_empty(), "no fixtures found");

    for name in names {
        let dir = fixture_dir();
        let fx: Fixture = serde_json::from_slice(
            &std::fs::read(dir.join(format!("{name}.json"))).expect("read fixture json"),
        )
        .expect("parse fixture json");
        let car = std::fs::read(dir.join(format!("{name}.car"))).expect("read fixture car");

        let (mut store, root) = load_car(&car).await;
        assert_eq!(root.to_string(), fx.before_root, "{name}: CAR root");

        let mut tree = Tree::open(&mut store, root);
        let mut expected = entries(&mut tree).await;
        assert_eq!(expected.len(), fx.before_keys, "{name}: keys before");
        for k in &fx.lost {
            assert!(
                expected.contains_key(k),
                "{name}: lost key {k} not in the tree before"
            );
        }

        for op in &fx.ops {
            assert_eq!(op.action, "create", "{name}: fixtures are create-only");
            let cid = Cid::from_str(&op.cid).expect("op cid");
            tree.add(&op.path, cid).await.expect("add");
            expected.insert(op.path.clone(), cid);
        }

        let after = entries(&mut tree).await;
        let missing: Vec<_> = expected
            .keys()
            .filter(|k| !after.contains_key(*k))
            .collect();
        assert!(
            missing.is_empty(),
            "{name} (seq {}): {} of {} keys dropped by a create-only write, e.g. {:?}",
            fx.seq,
            missing.len(),
            expected.len(),
            missing.iter().take(3).collect::<Vec<_>>()
        );
        assert_eq!(after, expected, "{name}: tree contents after the write");
        assert_ne!(
            tree.root().to_string(),
            fx.after_root_prod,
            "{name}: produced the same lossy root production committed"
        );
    }
}

/// Deterministic xorshift, so the test needs no RNG crate and never flakes.
struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// A TID-shaped record key: 13 chars of base32-sortable.
fn tid(rng: &mut XorShift) -> String {
    const ALPHABET: &[u8] = b"234567abcdefghijklmnopqrstuvwxyz";
    let mut v = rng.next();
    (0..13)
        .map(|_| {
            let c = ALPHABET[(v & 31) as usize] as char;
            v >>= 5;
            c
        })
        .collect()
}

fn value(i: usize) -> Cid {
    let digest = <sha2::Sha256 as sha2::Digest>::digest(i.to_le_bytes());
    Cid::new_v1(
        DAG_CBOR,
        cid::multihash::Multihash::wrap(SHA2_256, &digest).unwrap(),
    )
}

/// Inserts keys one at a time across several collections, checking as it goes
/// that no earlier key went missing, then checks the MST is canonical: the same
/// keys inserted in reverse order give the same root.
#[tokio::test]
async fn random_inserts_never_drop_keys_and_root_is_order_independent() {
    const COLLECTIONS: &[&str] = &[
        "app.bsky.actor.profile",
        "app.bsky.feed.like",
        "app.bsky.feed.post",
        "app.bsky.feed.repost",
        "app.bsky.graph.block",
        "app.bsky.graph.follow",
        "app.bsky.graph.listitem",
        "chat.bsky.actor.declaration",
    ];
    let mut rng = XorShift(0x0039_0039_0039_0039);
    let keys: Vec<String> = (0..1500)
        .map(|_| {
            let c = COLLECTIONS[(rng.next() % COLLECTIONS.len() as u64) as usize];
            format!("{c}/{}", tid(&mut rng))
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    // Shuffle so inserts land all over the tree, not only on its right edge.
    let mut order: Vec<usize> = (0..keys.len()).collect();
    for i in (1..order.len()).rev() {
        order.swap(i, (rng.next() % (i as u64 + 1)) as usize);
    }

    let mut store = MemoryBlockStore::new();
    let mut tree = Tree::create(&mut store).await.expect("create tree");
    let mut expected = BTreeMap::new();
    for (n, &i) in order.iter().enumerate() {
        tree.add(&keys[i], value(i)).await.expect("add");
        expected.insert(keys[i].clone(), value(i));
        // Checking every step is quadratic; every 25th plus the last is enough
        // to pin a drop to a small window and keeps the test fast.
        if n % 25 == 0 || n + 1 == order.len() {
            let got = entries(&mut tree).await;
            let missing = expected.keys().filter(|k| !got.contains_key(*k)).count();
            assert_eq!(
                missing, 0,
                "after insert #{n} ({}), {missing} keys missing",
                keys[i]
            );
        }
    }
    let forward_root = tree.root();

    let mut store2 = MemoryBlockStore::new();
    let mut tree2 = Tree::create(&mut store2).await.expect("create tree");
    for &i in order.iter().rev() {
        tree2.add(&keys[i], value(i)).await.expect("add");
    }
    assert_eq!(
        entries(&mut tree2).await,
        expected,
        "reverse-order contents"
    );
    assert_eq!(
        tree2.root(),
        forward_root,
        "MST root depends on insert order"
    );
}
