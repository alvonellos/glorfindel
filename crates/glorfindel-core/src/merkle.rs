//! A Merkle tree over everything a scan found.
//!
//! The 32-byte root stands for the exact set of files and their contents.
//! Changing, adding or removing any file changes the root, and a short proof
//! shows that one file belongs to a root without revealing the others.
//!
//! NOTE(2026-12-31, Claude): the owner wants a Merkle root of the drive as each
//! computer's origin point, and perhaps published on a chain later. Building it
//! as a stream keeps about 30 hashes in memory, however many files there are.
//! Leaves and branches are hashed differently (as in RFC 6962), so that a branch
//! can't be passed off as a file.

/// A node or root hash.
pub type Node = [u8; 32];

/// Hash one leaf.
pub fn leaf(data: &[u8]) -> Node {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[0]);
    hasher.update(data);
    *hasher.finalize().as_bytes()
}

fn branch(left: &Node, right: &Node) -> Node {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&[1]);
    hasher.update(left);
    hasher.update(right);
    *hasher.finalize().as_bytes()
}

/// Builds a root from leaves given in order.
///
/// ```
/// use glorfindel_core::merkle::{Builder, leaf};
/// let mut tree = Builder::default();
/// tree.push(leaf(b"only"));
/// assert_eq!(tree.root(), leaf(b"only"));
/// ```
#[derive(Debug, Default)]
pub struct Builder {
    /// Complete subtrees, largest first, with their heights.
    peaks: Vec<(u32, Node)>,
}

impl Builder {
    /// Add the next leaf.
    pub fn push(&mut self, node: Node) {
        let mut entry = (0, node);
        while let Some((_, left)) = self.peaks.pop_if(|(height, _)| *height == entry.0) {
            entry = (entry.0 + 1, branch(&left, &entry.1));
        }
        self.peaks.push(entry);
    }

    /// The root of everything pushed so far. An empty tree has a fixed root.
    pub fn root(&self) -> Node {
        let mut peaks = self.peaks.iter().rev().map(|(_, node)| *node);
        let Some(last) = peaks.next() else {
            return *blake3::hash(b"").as_bytes();
        };
        peaks.fold(last, |right, left| branch(&left, &right))
    }
}

/// One step of a proof: a neighbouring hash and the side it sits on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Step {
    /// The neighbour is on the left.
    Left(Node),
    /// The neighbour is on the right.
    Right(Node),
}

/// Prove that leaf number `index` belongs to the tree over `leaves`.
/// Returns `None` if there is no such leaf.
///
/// ```
/// use glorfindel_core::merkle::{Builder, leaf, prove, verify};
/// let leaves = [leaf(b"a"), leaf(b"b"), leaf(b"c")];
/// let mut tree = Builder::default();
/// leaves.iter().for_each(|l| tree.push(*l));
/// let proof = prove(&leaves, 1).unwrap();
/// assert!(verify(leaves[1], &proof, tree.root()));
/// assert!(!verify(leaves[0], &proof, tree.root()));
/// ```
pub fn prove(leaves: &[Node], index: usize) -> Option<Vec<Step>> {
    if index >= leaves.len() {
        return None;
    }
    let mut steps = Vec::new();
    let (mut part, mut index) = (leaves, index);
    while part.len() > 1 {
        // The left side is the largest power of two that leaves something over.
        let split = part.len().next_power_of_two() / 2;
        let (left, right) = part.split_at(split);
        if index < split {
            steps.push(Step::Right(root_of(right)));
            part = left;
        } else {
            steps.push(Step::Left(root_of(left)));
            part = right;
            index -= split;
        }
    }
    steps.reverse();
    Some(steps)
}

/// The root over a list of leaves.
pub fn root_of(leaves: &[Node]) -> Node {
    let mut tree = Builder::default();
    leaves.iter().for_each(|node| tree.push(*node));
    tree.root()
}

/// Check a proof made by [`prove`].
pub fn verify(leaf: Node, proof: &[Step], root: Node) -> bool {
    let top = proof.iter().fold(leaf, |node, step| match step {
        Step::Left(other) => branch(other, &node),
        Step::Right(other) => branch(&node, other),
    });
    top == root
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaves(n: usize) -> Vec<Node> {
        (0..n).map(|i| leaf(&i.to_le_bytes())).collect()
    }

    /// The textbook recursive definition, to check the streaming one against.
    fn reference(leaves: &[Node]) -> Node {
        match leaves {
            [] => *blake3::hash(b"").as_bytes(),
            [one] => *one,
            many => {
                let mut split = 1;
                while split * 2 < many.len() {
                    split *= 2;
                }
                branch(&reference(&many[..split]), &reference(&many[split..]))
            }
        }
    }

    #[test]
    fn streaming_matches_the_textbook_definition() {
        for n in 0..70 {
            assert_eq!(root_of(&leaves(n)), reference(&leaves(n)), "{n} leaves");
        }
    }

    #[test]
    fn every_leaf_of_every_size_can_be_proved() {
        for n in 1..35 {
            let leaves = leaves(n);
            let root = root_of(&leaves);
            for i in 0..n {
                let proof = prove(&leaves, i).unwrap();
                assert!(verify(leaves[i], &proof, root), "leaf {i} of {n}");
                assert!(!verify(leaf(b"forged"), &proof, root));
            }
            assert_eq!(prove(&leaves, n), None);
        }
    }

    #[test]
    fn order_additions_and_removals_change_the_root() {
        let all = leaves(9);
        let mut swapped = all.clone();
        swapped.swap(0, 8);
        assert_ne!(root_of(&all), root_of(&swapped));
        assert_ne!(root_of(&all), root_of(&all[..8]));
    }

    #[test]
    fn a_branch_cannot_pose_as_a_leaf() {
        let (a, b) = (leaf(b"a"), leaf(b"b"));
        assert_ne!(branch(&a, &b), leaf(&[a, b].concat()));
    }
}
