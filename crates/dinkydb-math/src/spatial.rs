//! Clean-room N-dimensional bounding-box R-Tree spatial index (`MAX_ENTRIES = 16`,
//! `MIN_ENTRIES = 6`) with quadratic node splits, overlap/containment queries, and
//! min-heap branch-and-bound k-nearest-neighbor (`nearest_k`) search (`#![forbid(unsafe_code)]`).

use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap};
use std::fmt;

/// Maximum fan-out per leaf or internal R-Tree node before a quadratic split triggers.
pub const MAX_ENTRIES: usize = 16;

/// Minimum occupancy target per non-root R-Tree node after split or deletion condense.
pub const MIN_ENTRIES: usize = 6;

/// Errors returned when validating spatial bounding boxes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SpatialError {
    InvalidDimensions { min_len: usize, max_len: usize },
    NonFiniteCoordinate(usize),
    InvertedBounds { dim: usize },
}

impl fmt::Display for SpatialError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidDimensions { min_len, max_len } => {
                write!(
                    f,
                    "invalid bounding box dimensions: min={min_len}, max={max_len}"
                )
            }
            Self::NonFiniteCoordinate(dim) => {
                write!(f, "bounding box coordinate must be finite on dim {dim}")
            }
            Self::InvertedBounds { dim } => {
                write!(f, "bounding box min exceeds max on dim {dim}")
            }
        }
    }
}

impl std::error::Error for SpatialError {}

/// N-dimensional axis-aligned minimum bounding rectangle (MBR).
#[derive(Debug, Clone, PartialEq)]
pub struct BBox {
    pub min: Vec<f64>,
    pub max: Vec<f64>,
}

impl BBox {
    /// Constructs a validated finite bounding box where `min[d] <= max[d]` for every dimension.
    pub fn new(min: Vec<f64>, max: Vec<f64>) -> Result<Self, SpatialError> {
        if min.is_empty() || min.len() != max.len() {
            return Err(SpatialError::InvalidDimensions {
                min_len: min.len(),
                max_len: max.len(),
            });
        }
        for d in 0..min.len() {
            if !min[d].is_finite() || !max[d].is_finite() {
                return Err(SpatialError::NonFiniteCoordinate(d));
            }
            if min[d] > max[d] {
                return Err(SpatialError::InvertedBounds { dim: d });
            }
        }
        Ok(Self { min, max })
    }

    /// Constructs a query bounding box that may have unbounded sides (`-inf` / `+inf`).
    pub fn new_query(min: Vec<f64>, max: Vec<f64>) -> Result<Self, SpatialError> {
        if min.is_empty() || min.len() != max.len() {
            return Err(SpatialError::InvalidDimensions {
                min_len: min.len(),
                max_len: max.len(),
            });
        }
        for d in 0..min.len() {
            if min[d].is_nan() || max[d].is_nan() {
                return Err(SpatialError::NonFiniteCoordinate(d));
            }
        }
        Ok(Self { min, max })
    }

    pub fn new_2d(min_x: f64, max_x: f64, min_y: f64, max_y: f64) -> Result<Self, SpatialError> {
        Self::new(vec![min_x, min_y], vec![max_x, max_y])
    }

    pub fn new_3d(
        min_x: f64,
        max_x: f64,
        min_y: f64,
        max_y: f64,
        min_z: f64,
        max_z: f64,
    ) -> Result<Self, SpatialError> {
        Self::new(vec![min_x, min_y, min_z], vec![max_x, max_y, max_z])
    }

    #[inline]
    pub fn dims(&self) -> usize {
        self.min.len()
    }

    #[inline]
    pub fn overlaps(&self, other: &Self) -> bool {
        debug_assert_eq!(self.min.len(), other.min.len());
        for d in 0..self.min.len() {
            if self.max[d] < other.min[d] || self.min[d] > other.max[d] {
                return false;
            }
        }
        true
    }

    #[inline]
    pub fn contains(&self, other: &Self) -> bool {
        debug_assert_eq!(self.min.len(), other.min.len());
        for d in 0..self.min.len() {
            if self.min[d] > other.min[d] || self.max[d] < other.max[d] {
                return false;
            }
        }
        true
    }

    pub fn union(&self, other: &Self) -> Self {
        debug_assert_eq!(self.min.len(), other.min.len());
        let mut min = Vec::with_capacity(self.min.len());
        let mut max = Vec::with_capacity(self.min.len());
        for d in 0..self.min.len() {
            min.push(self.min[d].min(other.min[d]));
            max.push(self.max[d].max(other.max[d]));
        }
        Self { min, max }
    }

    fn expand_to_include(&mut self, other: &Self) {
        debug_assert_eq!(self.min.len(), other.min.len());
        for d in 0..self.min.len() {
            if other.min[d] < self.min[d] {
                self.min[d] = other.min[d];
            }
            if other.max[d] > self.max[d] {
                self.max[d] = other.max[d];
            }
        }
    }

    #[inline]
    pub fn volume(&self) -> f64 {
        let mut vol = 1.0_f64;
        for d in 0..self.min.len() {
            vol *= (self.max[d] - self.min[d]).max(0.0);
        }
        vol
    }

    #[inline]
    pub fn enlargement_needed(&self, other: &Self) -> f64 {
        let base = self.volume();
        let mut expanded = 1.0_f64;
        for d in 0..self.min.len() {
            let lo = self.min[d].min(other.min[d]);
            let hi = self.max[d].max(other.max[d]);
            expanded *= (hi - lo).max(0.0);
        }
        (expanded - base).max(0.0)
    }

    #[inline]
    pub fn min_dist_sq(&self, point: &[f64]) -> f64 {
        debug_assert_eq!(self.min.len(), point.len());
        let mut sum = 0.0_f64;
        for d in 0..self.min.len() {
            let p = point[d];
            let delta = if p < self.min[d] {
                self.min[d] - p
            } else if p > self.max[d] {
                p - self.max[d]
            } else {
                0.0
            };
            sum += delta * delta;
        }
        sum
    }
}

#[derive(Debug, Clone)]
enum Node {
    Leaf(Vec<(i64, BBox)>),
    Internal(Vec<(BBox, Box<Node>)>),
}

impl Node {
    fn compute_mbr(&self) -> Option<BBox> {
        match self {
            Self::Leaf(entries) => {
                let mut iter = entries.iter();
                let mut mbr = iter.next()?.1.clone();
                for (_, b) in iter {
                    mbr.expand_to_include(b);
                }
                Some(mbr)
            }
            Self::Internal(children) => {
                let mut iter = children.iter();
                let mut mbr = iter.next()?.0.clone();
                for (b, _) in iter {
                    mbr.expand_to_include(b);
                }
                Some(mbr)
            }
        }
    }

    fn entry_count(&self) -> usize {
        match self {
            Self::Leaf(e) => e.len(),
            Self::Internal(c) => c.len(),
        }
    }

    fn collect_leaves(&self, out: &mut Vec<(i64, BBox)>) {
        match self {
            Self::Leaf(entries) => out.extend(entries.iter().cloned()),
            Self::Internal(children) => {
                for (_, child) in children {
                    child.collect_leaves(out);
                }
            }
        }
    }
}

/// N-dimensional spatial R-Tree index supporting 2D, 3D, and arbitrary-dimension `f64` MBRs.
#[derive(Debug, Clone)]
pub struct RTreeIndex {
    dims: usize,
    root: Node,
    id_to_bbox: HashMap<i64, BBox>,
}

impl RTreeIndex {
    pub fn new(dims: usize) -> Self {
        assert!(dims >= 1, "RTreeIndex requires at least 1 dimension");
        Self {
            dims,
            root: Node::Leaf(Vec::new()),
            id_to_bbox: HashMap::new(),
        }
    }

    #[inline]
    pub fn dims(&self) -> usize {
        self.dims
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.id_to_bbox.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.id_to_bbox.is_empty()
    }

    #[inline]
    pub fn get(&self, id: i64) -> Option<&BBox> {
        self.id_to_bbox.get(&id)
    }

    pub fn insert(&mut self, id: i64, bbox: BBox) {
        assert_eq!(bbox.dims(), self.dims, "bbox dimension mismatch");
        if self.id_to_bbox.contains_key(&id) {
            self.delete(id);
        }
        self.id_to_bbox.insert(id, bbox.clone());
        self.insert_entry(id, bbox);
    }

    fn insert_entry(&mut self, id: i64, bbox: BBox) {
        if let Some((split_mbr, split_node)) = insert_recursive(&mut self.root, id, bbox) {
            let old_root = std::mem::replace(&mut self.root, Node::Leaf(Vec::new()));
            let old_mbr = old_root
                .compute_mbr()
                .expect("split node always has a non-empty sibling root");
            self.root = Node::Internal(vec![
                (old_mbr, Box::new(old_root)),
                (split_mbr, Box::new(split_node)),
            ]);
        }
    }

    pub fn delete(&mut self, id: i64) -> bool {
        let Some(target_bbox) = self.id_to_bbox.remove(&id) else {
            return false;
        };
        let mut orphans = Vec::new();
        let removed = delete_recursive(&mut self.root, id, &target_bbox, &mut orphans);
        loop {
            match &mut self.root {
                Node::Internal(children) if children.is_empty() => {
                    self.root = Node::Leaf(Vec::new());
                    break;
                }
                Node::Internal(children) if children.len() == 1 => {
                    let (_, only_child) = children.pop().unwrap();
                    self.root = *only_child;
                }
                _ => break,
            }
        }
        for (oid, obbox) in orphans {
            self.insert_entry(oid, obbox);
        }
        removed
    }

    pub fn search_overlap(&self, query_bbox: &BBox) -> Vec<i64> {
        assert_eq!(
            query_bbox.dims(),
            self.dims,
            "query bbox dimension mismatch"
        );
        let mut out = Vec::new();
        search_overlap_rec(&self.root, query_bbox, &mut out);
        out.sort_unstable();
        out
    }

    pub fn search_contained(&self, query_bbox: &BBox) -> Vec<i64> {
        assert_eq!(
            query_bbox.dims(),
            self.dims,
            "query bbox dimension mismatch"
        );
        let mut out = Vec::new();
        search_contained_rec(&self.root, query_bbox, &mut out);
        out.sort_unstable();
        out
    }

    pub fn nearest_k(&self, point: &[f64], k: usize) -> Vec<(i64, f64)> {
        assert_eq!(point.len(), self.dims, "point dimension mismatch");
        if k == 0 || self.is_empty() {
            return Vec::new();
        }
        let mut heap: BinaryHeap<KnnHeapItem<'_>> = BinaryHeap::new();
        if let Some(root_mbr) = self.root.compute_mbr() {
            heap.push(KnnHeapItem {
                dist_sq: root_mbr.min_dist_sq(point),
                tie_id: i64::MIN,
                kind: KnnKind::Node(&self.root),
            });
        }
        let mut results = Vec::with_capacity(k.min(self.len()));
        while let Some(item) = heap.pop() {
            match item.kind {
                KnnKind::Leaf(id) => {
                    results.push((id, item.dist_sq.sqrt()));
                    if results.len() == k {
                        break;
                    }
                }
                KnnKind::Node(Node::Leaf(entries)) => {
                    for (id, bbox) in entries {
                        heap.push(KnnHeapItem {
                            dist_sq: bbox.min_dist_sq(point),
                            tie_id: *id,
                            kind: KnnKind::Leaf(*id),
                        });
                    }
                }
                KnnKind::Node(Node::Internal(children)) => {
                    for (mbr, child) in children {
                        heap.push(KnnHeapItem {
                            dist_sq: mbr.min_dist_sq(point),
                            tie_id: i64::MIN,
                            kind: KnnKind::Node(child),
                        });
                    }
                }
            }
        }
        results
    }
}

enum KnnKind<'a> {
    Node(&'a Node),
    Leaf(i64),
}

struct KnnHeapItem<'a> {
    dist_sq: f64,
    tie_id: i64,
    kind: KnnKind<'a>,
}

impl KnnHeapItem<'_> {
    fn is_leaf_rank(&self) -> u8 {
        match self.kind {
            KnnKind::Node(_) => 0,
            KnnKind::Leaf(_) => 1,
        }
    }
}

impl PartialEq for KnnHeapItem<'_> {
    fn eq(&self, other: &Self) -> bool {
        self.dist_sq.total_cmp(&other.dist_sq) == Ordering::Equal
            && self.is_leaf_rank() == other.is_leaf_rank()
            && self.tie_id == other.tie_id
    }
}

impl Eq for KnnHeapItem<'_> {}

impl PartialOrd for KnnHeapItem<'_> {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for KnnHeapItem<'_> {
    fn cmp(&self, other: &Self) -> Ordering {
        other
            .dist_sq
            .total_cmp(&self.dist_sq)
            .then_with(|| other.is_leaf_rank().cmp(&self.is_leaf_rank()))
            .then_with(|| other.tie_id.cmp(&self.tie_id))
    }
}

fn insert_recursive(node: &mut Node, id: i64, bbox: BBox) -> Option<(BBox, Node)> {
    match node {
        Node::Leaf(entries) => {
            entries.push((id, bbox));
            if entries.len() > MAX_ENTRIES {
                let all = std::mem::take(entries);
                let (left, right) = quadratic_split(all, |(_, b)| b);
                let right_node = Node::Leaf(right);
                let right_mbr = right_node.compute_mbr().expect("split group non-empty");
                *entries = left;
                Some((right_mbr, right_node))
            } else {
                None
            }
        }
        Node::Internal(children) => {
            let mut best_idx = 0usize;
            let mut best_enlarge = f64::INFINITY;
            let mut best_vol = f64::INFINITY;
            for (i, (mbr, _)) in children.iter().enumerate() {
                let enlarge = mbr.enlargement_needed(&bbox);
                let vol = mbr.volume();
                let better = enlarge.total_cmp(&best_enlarge) == Ordering::Less
                    || (enlarge.total_cmp(&best_enlarge) == Ordering::Equal
                        && vol.total_cmp(&best_vol) == Ordering::Less);
                if better {
                    best_idx = i;
                    best_enlarge = enlarge;
                    best_vol = vol;
                }
            }
            children[best_idx].0.expand_to_include(&bbox);
            let split = insert_recursive(&mut children[best_idx].1, id, bbox);
            if let Some(updated_mbr) = children[best_idx].1.compute_mbr() {
                children[best_idx].0 = updated_mbr;
            }
            if let Some((new_mbr, new_child)) = split {
                children.push((new_mbr, Box::new(new_child)));
                if children.len() > MAX_ENTRIES {
                    let all = std::mem::take(children);
                    let (left, right) = quadratic_split(all, |(b, _)| b);
                    let right_node = Node::Internal(right);
                    let right_mbr = right_node.compute_mbr().expect("split group non-empty");
                    *children = left;
                    return Some((right_mbr, right_node));
                }
            }
            None
        }
    }
}

fn delete_recursive(
    node: &mut Node,
    id: i64,
    target_bbox: &BBox,
    orphans: &mut Vec<(i64, BBox)>,
) -> bool {
    match node {
        Node::Leaf(entries) => {
            if let Some(pos) = entries.iter().position(|(eid, _)| *eid == id) {
                entries.swap_remove(pos);
                true
            } else {
                false
            }
        }
        Node::Internal(children) => {
            let mut removed_idx = None;
            for (i, (mbr, child)) in children.iter_mut().enumerate() {
                if !mbr.overlaps(target_bbox) {
                    continue;
                }
                if delete_recursive(child, id, target_bbox, orphans) {
                    removed_idx = Some(i);
                    break;
                }
            }
            let Some(i) = removed_idx else {
                return false;
            };
            let child_count = children[i].1.entry_count();
            if child_count == 0 {
                children.swap_remove(i);
            } else if child_count < MIN_ENTRIES {
                let (_, underfilled) = children.swap_remove(i);
                underfilled.collect_leaves(orphans);
            } else if let Some(new_mbr) = children[i].1.compute_mbr() {
                children[i].0 = new_mbr;
            }
            true
        }
    }
}

fn search_overlap_rec(node: &Node, query: &BBox, out: &mut Vec<i64>) {
    match node {
        Node::Leaf(entries) => {
            for (id, bbox) in entries {
                if bbox.overlaps(query) {
                    out.push(*id);
                }
            }
        }
        Node::Internal(children) => {
            for (mbr, child) in children {
                if mbr.overlaps(query) {
                    search_overlap_rec(child, query, out);
                }
            }
        }
    }
}

fn search_contained_rec(node: &Node, query: &BBox, out: &mut Vec<i64>) {
    match node {
        Node::Leaf(entries) => {
            for (id, bbox) in entries {
                if query.contains(bbox) {
                    out.push(*id);
                }
            }
        }
        Node::Internal(children) => {
            for (mbr, child) in children {
                if mbr.overlaps(query) {
                    search_contained_rec(child, query, out);
                }
            }
        }
    }
}

fn quadratic_split<T>(mut entries: Vec<T>, bbox_of: impl Fn(&T) -> &BBox) -> (Vec<T>, Vec<T>) {
    debug_assert!(entries.len() >= 2);
    let n = entries.len();
    let mut seed_a = 0usize;
    let mut seed_b = 1usize;
    let mut worst_waste = f64::NEG_INFINITY;
    for i in 0..n {
        let bi = bbox_of(&entries[i]);
        let vi = bi.volume();
        for (j, ej) in entries.iter().enumerate().skip(i + 1) {
            let bj = bbox_of(ej);
            let waste = bi.union(bj).volume() - vi - bj.volume();
            if waste.total_cmp(&worst_waste) == Ordering::Greater {
                worst_waste = waste;
                seed_a = i;
                seed_b = j;
            }
        }
    }
    let entry_b = entries.swap_remove(seed_b);
    let entry_a = entries.swap_remove(seed_a);
    let mut mbr_a = bbox_of(&entry_a).clone();
    let mut mbr_b = bbox_of(&entry_b).clone();
    let mut group_a = vec![entry_a];
    let mut group_b = vec![entry_b];

    while !entries.is_empty() {
        let rem = entries.len();
        if group_a.len() + rem == MIN_ENTRIES {
            group_a.extend(entries);
            break;
        }
        if group_b.len() + rem == MIN_ENTRIES {
            group_b.extend(entries);
            break;
        }
        let mut pick_idx = 0usize;
        let mut best_diff = f64::NEG_INFINITY;
        let mut pick_to_a = true;
        for (i, item) in entries.iter().enumerate() {
            let b = bbox_of(item);
            let d_a = mbr_a.enlargement_needed(b);
            let d_b = mbr_b.enlargement_needed(b);
            let diff = (d_a - d_b).abs();
            if diff.total_cmp(&best_diff) == Ordering::Greater {
                best_diff = diff;
                pick_idx = i;
                pick_to_a = match d_a.total_cmp(&d_b) {
                    Ordering::Less => true,
                    Ordering::Greater => false,
                    Ordering::Equal => match mbr_a.volume().total_cmp(&mbr_b.volume()) {
                        Ordering::Less => true,
                        Ordering::Greater => false,
                        Ordering::Equal => group_a.len() <= group_b.len(),
                    },
                };
            }
        }
        let chosen = entries.swap_remove(pick_idx);
        if pick_to_a {
            mbr_a.expand_to_include(bbox_of(&chosen));
            group_a.push(chosen);
        } else {
            mbr_b.expand_to_include(bbox_of(&chosen));
            group_b.push(chosen);
        }
    }
    (group_a, group_b)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rtree_insert_overlap_knn_and_delete() {
        let mut rt = RTreeIndex::new(2);
        for i in 0..64i64 {
            let x = (i % 8) as f64 * 10.0;
            let y = (i / 8) as f64 * 10.0;
            rt.insert(i, BBox::new_2d(x, x + 5.0, y, y + 5.0).unwrap());
        }
        assert_eq!(rt.len(), 64);
        let q = BBox::new_2d(0.0, 12.0, 0.0, 12.0).unwrap();
        assert_eq!(rt.search_overlap(&q), vec![0, 1, 8, 9]);
        let knn = rt.nearest_k(&[0.0, 0.0], 3);
        assert_eq!(knn[0].0, 0);
        assert!(rt.delete(0));
        assert_eq!(rt.len(), 63);
        assert_eq!(rt.search_overlap(&q), vec![1, 8, 9]);
    }
}
