//! The period tree: built by the oracle, verified in the guest.
//!
//! `leaf(cm) = SHA256(0x00 ‖ cm)`, `node(l, r) = SHA256(0x01 ‖ l ‖ r)`. A tree of `leaf_count`
//! leaves has depth `max(1, ceil(log2(leaf_count)))` and is padded with `leaf([0; 32])` to
//! `2^depth` leaves.

use crate::{MerkleIndex, MerkleNode, MerklePath, VoucherCm, sha256};

const LEAF_PREFIX: u8 = 0x00;
const NODE_PREFIX: u8 = 0x01;
const PADDING: VoucherCm = VoucherCm([0; 32]);

/// A whole period's tree, for the oracle and for tests.
#[derive(Clone, Debug)]
pub struct MerkleTree {
    leaf_count: MerkleIndex,
    /// Level 0 is the padded leaves; the last level is the root alone.
    levels: Vec<Vec<MerkleNode>>,
}

impl MerkleTree {
    /// Builds the tree of `cms`, in the order given (the oracle sorts them by slot). A tree of no
    /// vouchers has a root but no paths.
    #[must_use]
    pub fn build(cms: &[VoucherCm]) -> Self {
        let leaf_count =
            MerkleIndex::try_from(cms.len()).expect("leaf count fits in a MerkleIndex");
        let width = 1_usize << depth(leaf_count);
        let mut leaves: Vec<MerkleNode> = cms.iter().map(leaf_hash).collect();
        leaves.resize(width, leaf_hash(&PADDING));

        let mut levels = vec![leaves];
        while levels.last().is_some_and(|level| level.len() > 1) {
            let next = levels
                .last()
                .expect("levels is never empty")
                .as_chunks::<2>()
                .0
                .iter()
                .map(|[left, right]| node_hash(left, right))
                .collect();
            levels.push(next);
        }
        Self { leaf_count, levels }
    }

    #[must_use]
    pub const fn leaf_count(&self) -> MerkleIndex {
        self.leaf_count
    }

    #[must_use]
    pub fn root(&self) -> MerkleNode {
        self.levels.last().expect("levels is never empty")[0]
    }

    #[must_use]
    pub fn path(&self, index: MerkleIndex) -> MerklePath {
        assert!(
            index < self.leaf_count,
            "index {index} is past the last voucher"
        );
        let mut position = usize::try_from(index).expect("an index fits in usize");
        let (_, below_root) = self.levels.split_last().expect("levels is never empty");
        let siblings = below_root
            .iter()
            .map(|level| {
                let sibling = level[position ^ 1];
                position >>= 1;
                sibling
            })
            .collect();
        MerklePath { index, siblings }
    }
}

#[must_use]
pub fn leaf_hash(cm: &VoucherCm) -> MerkleNode {
    sha256(&[&[LEAF_PREFIX][..], &cm.0].concat())
}

#[must_use]
pub fn node_hash(left: &MerkleNode, right: &MerkleNode) -> MerkleNode {
    sha256(&[&[NODE_PREFIX][..], left, right].concat())
}

#[must_use]
pub fn depth(leaf_count: MerkleIndex) -> usize {
    let bits = if leaf_count <= 2 {
        1
    } else {
        leaf_count.saturating_sub(1).ilog2().saturating_add(1)
    };
    usize::try_from(bits).expect("a depth fits in usize")
}

#[must_use]
pub fn verify(
    root: &MerkleNode,
    leaf_count: MerkleIndex,
    cm: &VoucherCm,
    path: &MerklePath,
) -> bool {
    if path.index >= leaf_count || path.siblings.len() != depth(leaf_count) {
        return false;
    }
    let mut node = leaf_hash(cm);
    let mut index = path.index;
    for sibling in &path.siblings {
        node = if index & 1 == 0 {
            node_hash(&node, sibling)
        } else {
            node_hash(sibling, &node)
        };
        index >>= 1;
    }
    node == *root
}

#[cfg(test)]
#[expect(
    clippy::integer_division,
    clippy::integer_division_remainder_used,
    reason = "test fixtures use small, known values"
)]
mod tests {
    use super::*;

    fn cms(count: u32) -> Vec<VoucherCm> {
        (0..count)
            .map(|i| VoucherCm(sha256(&[b"cm".as_slice(), &i.to_le_bytes()].concat())))
            .collect()
    }

    fn flip(bytes: &mut [u8; 32], bit: usize) {
        bytes[bit / 8] ^= 1 << (bit % 8);
    }

    #[test]
    fn the_root_of_a_fixed_list_is_pinned() {
        let tree = MerkleTree::build(&[VoucherCm([1; 32]), VoucherCm([2; 32]), VoucherCm([3; 32])]);
        assert_eq!(
            tree.root(),
            [
                52, 231, 29, 125, 1, 20, 162, 83, 216, 51, 80, 78, 65, 222, 38, 133, 233, 93, 150,
                239, 219, 165, 163, 209, 234, 232, 237, 12, 214, 38, 166, 154,
            ]
        );
    }

    #[test]
    fn every_path_verifies_at_many_sizes() {
        for count in [1, 2, 3, 5, 8, 1000] {
            let cms = cms(count);
            let tree = MerkleTree::build(&cms);
            assert_eq!(tree.leaf_count(), count);
            for (index, cm) in (0..count).zip(&cms) {
                let path = tree.path(index);
                assert_eq!(path.siblings.len(), depth(count));
                assert!(
                    verify(&tree.root(), count, cm, &path),
                    "count {count}, index {index}"
                );
            }
        }
    }

    #[test]
    fn depth_is_the_ceiling_log_and_at_least_one() {
        let cases = [
            (1, 1),
            (2, 1),
            (3, 2),
            (4, 2),
            (5, 3),
            (8, 3),
            (9, 4),
            (1000, 10),
        ];
        for (count, expected) in cases {
            assert_eq!(depth(count), expected, "{count}");
        }
        assert_eq!(depth(MerkleIndex::MAX), 32);
    }

    #[test]
    fn a_wrong_commitment_sibling_index_or_depth_fails() {
        let cms = cms(5);
        let tree = MerkleTree::build(&cms);
        let root = tree.root();
        let path = tree.path(2);

        assert!(!verify(&root, 5, &cms[3], &path));
        let mut sibling = path.clone();
        sibling.siblings[1][0] ^= 1;
        assert!(!verify(&root, 5, &cms[2], &sibling));
        assert!(!verify(
            &root,
            5,
            &cms[2],
            &MerklePath {
                index: 3,
                ..path.clone()
            }
        ));
        let mut longer = path.clone();
        longer.siblings.push([0; 32]);
        assert!(!verify(&root, 5, &cms[2], &longer));
        let mut shorter = path;
        shorter.siblings.pop();
        assert!(!verify(&root, 5, &cms[2], &shorter));
    }

    #[test]
    fn padding_leaves_are_out_of_reach() {
        let cms = cms(5);
        let tree = MerkleTree::build(&cms);
        let padding_path = MerklePath {
            index: 5,
            siblings: tree.path(4).siblings,
        };
        assert!(!verify(&tree.root(), 5, &PADDING, &padding_path));
        // Even a genuine path fails once its leaf count leaves the index out.
        assert!(!verify(&tree.root(), 4, &cms[4], &tree.path(4)));
    }

    #[test]
    fn a_node_cannot_be_presented_as_a_leaf() {
        let cms = cms(4);
        let tree = MerkleTree::build(&cms);
        let left_node = node_hash(&leaf_hash(&cms[0]), &leaf_hash(&cms[1]));
        let path = MerklePath {
            index: 0,
            siblings: vec![node_hash(&leaf_hash(&cms[2]), &leaf_hash(&cms[3]))],
        };
        assert!(!verify(&tree.root(), 2, &VoucherCm(left_node), &path));
    }

    // Randomized: many trees and indices from a SHA-256 stream; every path verifies, and flipping
    // any one bit of the commitment, a sibling, the index or the root breaks it.
    #[test]
    fn any_single_bit_flip_breaks_a_path() {
        let mut stream = [0_u8; 32];
        let mut next = || {
            stream = sha256(&stream);
            u32::from_le_bytes(stream[..4].try_into().unwrap())
        };
        for _ in 0..20 {
            let count = next() % 300 + 1;
            let cms = cms(count);
            let tree = MerkleTree::build(&cms);
            let root = tree.root();
            let index = next() % count;
            let cm = cms[usize::try_from(index).unwrap()];
            let path = tree.path(index);
            assert!(verify(&root, count, &cm, &path));

            let bit = usize::try_from(next() % 256).unwrap();
            let mut bad_cm = cm;
            flip(&mut bad_cm.0, bit);
            assert!(!verify(&root, count, &bad_cm, &path));

            let mut bad_root = root;
            flip(&mut bad_root, bit);
            assert!(!verify(&bad_root, count, &cm, &path));

            let level = usize::try_from(next()).unwrap() % path.siblings.len();
            let mut bad_sibling = path.clone();
            flip(&mut bad_sibling.siblings[level], bit);
            assert!(!verify(&root, count, &cm, &bad_sibling));

            let bad_index = MerklePath {
                index: index ^ (1 << (next() % 9)),
                ..path.clone()
            };
            assert!(!verify(&root, count, &cm, &bad_index));
        }
    }

    #[test]
    fn an_empty_tree_has_a_root_and_no_paths() {
        let tree = MerkleTree::build(&[]);
        let padding = leaf_hash(&PADDING);
        assert_eq!(tree.leaf_count(), 0);
        assert_eq!(tree.root(), node_hash(&padding, &padding));
        let path = MerklePath {
            index: 0,
            siblings: vec![padding],
        };
        assert!(!verify(&tree.root(), 0, &PADDING, &path));
    }
}
