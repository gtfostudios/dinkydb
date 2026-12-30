//! 1024-row columnar [`VectorBatch`] representation and schema column-binding metadata.

use dinkydb_core::Value;

use crate::error::ExecError;

/// Canonical vectorized batch size aligned with PAX 1024-row blocks.
pub const VECTOR_BATCH_SIZE: usize = 1024;

/// Named column binding carrying optional table/alias qualifier and collation metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ColumnBinding {
    pub table: Option<String>,
    pub name: String,
    pub collation: Option<String>,
}

impl ColumnBinding {
    pub fn new(table: Option<String>, name: impl Into<String>) -> Self {
        Self {
            table,
            name: name.into(),
            collation: None,
        }
    }

    pub fn unqualified(name: impl Into<String>) -> Self {
        Self {
            table: None,
            name: name.into(),
            collation: None,
        }
    }

    pub fn with_collation(mut self, collation: Option<String>) -> Self {
        self.collation = collation;
        self
    }
}

/// Ordered column bindings describing the layout of a [`VectorBatch`] or row slice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RowSchema {
    pub columns: Vec<ColumnBinding>,
}

impl RowSchema {
    pub fn new(columns: Vec<ColumnBinding>) -> Self {
        Self { columns }
    }

    pub fn from_table(table_alias: &str, names: &[String]) -> Self {
        Self {
            columns: names
                .iter()
                .map(|n| ColumnBinding::new(Some(table_alias.to_string()), n.clone()))
                .collect(),
        }
    }

    pub fn from_names(names: &[String]) -> Self {
        Self {
            columns: names
                .iter()
                .map(|n| ColumnBinding::unqualified(n.clone()))
                .collect(),
        }
    }

    #[inline]
    pub fn len(&self) -> usize {
        self.columns.len()
    }

    #[inline]
    pub fn is_empty(&self) -> bool {
        self.columns.is_empty()
    }

    pub fn output_names(&self) -> Vec<String> {
        self.columns.iter().map(|c| c.name.clone()).collect()
    }

    /// Returns the default collation name for column `idx`, if one was declared.
    #[inline]
    pub fn collation_at(&self, idx: usize) -> Option<&str> {
        self.columns.get(idx).and_then(|c| c.collation.as_deref())
    }

    /// Concatenates two schemas (used by joins).
    pub fn concat(&self, other: &Self) -> Self {
        let mut cols = Vec::with_capacity(self.columns.len() + other.columns.len());
        cols.extend(self.columns.iter().cloned());
        cols.extend(other.columns.iter().cloned());
        Self { columns: cols }
    }

    /// Resolves a `(optional_table, column_name)` reference case-insensitively.
    pub fn resolve(&self, table: Option<&str>, column: &str) -> Result<usize, ExecError> {
        let mut found: Option<usize> = None;
        for (idx, col) in self.columns.iter().enumerate() {
            if !col.name.eq_ignore_ascii_case(column) {
                continue;
            }
            if let Some(req_tbl) = table {
                if !col
                    .table
                    .as_deref()
                    .is_some_and(|t| t.eq_ignore_ascii_case(req_tbl))
                {
                    continue;
                }
            }
            if found.is_some() {
                let display = match table {
                    Some(t) => format!("{t}.{column}"),
                    None => column.to_string(),
                };
                return Err(ExecError::AmbiguousColumn(display));
            }
            found = Some(idx);
        }
        found.ok_or_else(|| {
            let display = match table {
                Some(t) => format!("{t}.{column}"),
                None => column.to_string(),
            };
            ExecError::ColumnNotFound(display)
        })
    }

    /// Checks whether this schema can resolve `(table, column)` unambiguously.
    pub fn has_column(&self, table: Option<&str>, column: &str) -> bool {
        self.resolve(table, column).is_ok()
    }
}

/// Column-major batch of up to [`VECTOR_BATCH_SIZE`] (1024) rows for vectorized execution.
#[derive(Debug, Clone, PartialEq)]
pub struct VectorBatch {
    pub columns: Vec<Vec<Value>>,
    pub row_count: usize,
}

impl VectorBatch {
    /// Creates an empty batch with `num_cols` column vectors.
    pub fn empty(num_cols: usize) -> Self {
        Self {
            columns: (0..num_cols).map(|_| Vec::new()).collect(),
            row_count: 0,
        }
    }

    /// Creates a batch with pre-allocated column capacity for `cap` rows.
    pub fn with_capacity(num_cols: usize, cap: usize) -> Self {
        Self {
            columns: (0..num_cols).map(|_| Vec::with_capacity(cap)).collect(),
            row_count: 0,
        }
    }

    /// Appends one row to the batch.
    pub fn push_row(&mut self, row: Vec<Value>) {
        debug_assert_eq!(row.len(), self.columns.len());
        for (col_vec, val) in self.columns.iter_mut().zip(row) {
            col_vec.push(val);
        }
        self.row_count += 1;
    }

    /// Returns `true` if the batch contains zero rows.
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.row_count == 0
    }

    /// Extracts row `row_idx` into a materialized `Vec<Value>`.
    pub fn get_row(&self, row_idx: usize) -> Vec<Value> {
        let mut row = Vec::with_capacity(self.columns.len());
        for col in &self.columns {
            row.push(col[row_idx].clone());
        }
        row
    }

    /// Packs row-major tuples into 1024-row [`VectorBatch`] chunks.
    pub fn from_rows(num_cols: usize, rows: Vec<Vec<Value>>) -> Vec<Self> {
        if rows.is_empty() {
            return Vec::new();
        }
        let mut batches = Vec::with_capacity(rows.len().div_ceil(VECTOR_BATCH_SIZE));
        let mut iter = rows.into_iter();
        loop {
            let mut batch = Self::with_capacity(num_cols, VECTOR_BATCH_SIZE);
            for _ in 0..VECTOR_BATCH_SIZE {
                let Some(row) = iter.next() else {
                    break;
                };
                batch.push_row(row);
            }
            if batch.is_empty() {
                break;
            }
            batches.push(batch);
        }
        batches
    }

    /// Converts this columnar batch back into row-major tuples.
    pub fn to_rows(&self) -> Vec<Vec<Value>> {
        let mut out = Vec::with_capacity(self.row_count);
        for r in 0..self.row_count {
            out.push(self.get_row(r));
        }
        out
    }

    /// Converts a stream of batches into flat row-major tuples.
    pub fn batches_to_rows(batches: &[Self]) -> Vec<Vec<Value>> {
        let total: usize = batches.iter().map(|b| b.row_count).sum();
        let mut out = Vec::with_capacity(total);
        for batch in batches {
            for r in 0..batch.row_count {
                out.push(batch.get_row(r));
            }
        }
        out
    }

    /// Filters rows in-place using a boolean selection vector of length `self.row_count`.
    pub fn filter_by_mask(&self, mask: &[bool]) -> Self {
        let keep = mask.iter().filter(|&&b| b).count();
        let mut out = Self::with_capacity(self.columns.len(), keep);
        for (dst_col, src_col) in out.columns.iter_mut().zip(self.columns.iter()) {
            for (val, &sel) in src_col.iter().zip(mask.iter()) {
                if sel {
                    dst_col.push(val.clone());
                }
            }
        }
        out.row_count = keep;
        out
    }

    /// Projects a subset of column indices without touching unreferenced columns.
    pub fn project_columns(&self, indices: &[usize]) -> Self {
        let columns = indices
            .iter()
            .map(|&idx| self.columns[idx].clone())
            .collect();
        Self {
            columns,
            row_count: self.row_count,
        }
    }
}
