//! RaBitQ 1-bit binary vector quantization with deterministic fast Walsh-Hadamard
//! orthogonal rotation (`dinkydb_math::SplitMix64`) and `u64::count_ones()` estimation.

use dinkydb_math::SplitMix64;

use crate::SearchError;

/// Number of sign-flip + Walsh-Hadamard butterfly rounds for orthogonal mixing.
const FWHT_ROUNDS: usize = 3;

/// Number of query bit-planes used for popcount inner-product evaluation.
const QUERY_BIT_PLANES: usize = 4;

/// 1-bit binary RaBitQ code for a single rotated vector.
#[derive(Debug, Clone, PartialEq)]
pub struct RaBitQCode {
    /// Sign bits of the rotated vector (`1` for `>= 0.0`, `0` for `< 0.0`), packed in `u64` words.
    pub bits: Vec<u64>,
    /// Original L2 norm of the input vector.
    pub norm: f32,
    /// Exact dot product between the normalized rotated vector and its binary sign vector.
    pub dot_q_bar: f32,
    /// Precomputed population count of `bits` (avoids recomputing invariant `pop_b` per candidate).
    pub pop_b: u32,
}

impl RaBitQCode {
    /// Encoded byte footprint of the packed bit payload plus metadata scalars.
    #[inline]
    pub fn byte_size(&self) -> usize {
        self.bits.len() * std::mem::size_of::<u64>() + 2 * std::mem::size_of::<f32>()
    }
}

/// Pre-rotated and bit-plane quantized query vector for fast `count_ones()` scoring.
#[derive(Debug, Clone)]
pub struct RotatedQuery {
    /// Orthogonal-rotated padded query vector (length `padded_dim`).
    pub rotated: Vec<f32>,
    /// Original L2 norm of the query vector.
    pub norm: f32,
    /// Bit-planes of the uniformly quantized query coordinates (`QUERY_BIT_PLANES` x `words`).
    bit_planes: [Vec<u64>; QUERY_BIT_PLANES],
    q_min: f32,
    q_step: f32,
    sum_q_hat: f32,
    inv_sqrt_p: f32,
}

impl RotatedQuery {
    /// L2 norm of the original query vector.
    #[inline]
    pub fn norm(&self) -> f32 {
        self.norm
    }
}

/// Deterministic orthogonal projection codebook for RaBitQ 1-bit quantization.
///
/// Uses `FWHT_ROUNDS` rounds of independent Rademacher sign flips followed by a
/// normalized Fast Walsh-Hadamard Transform padded to the next power of two.
/// This preserves Euclidean norms and inner products exactly in `O(d log d)` time
/// and reconstructs identically from `(dim, seed)`.
#[derive(Debug, Clone)]
pub struct RaBitQCodebook {
    dim: usize,
    padded_dim: usize,
    words: usize,
    seed: u64,
    inv_sqrt_p: f32,
    /// Per-round Rademacher sign masks (`+1.0` or `-1.0`) of length `padded_dim`.
    signs: [Vec<f32>; FWHT_ROUNDS],
}

impl RaBitQCodebook {
    /// Constructs a deterministic orthogonal projection codebook for `dim`-dimensional vectors.
    pub fn new(dim: usize, seed: u64) -> Self {
        assert!(dim > 0, "RaBitQCodebook dimension must be > 0");
        let padded_dim = dim.next_power_of_two();
        let words = padded_dim.div_ceil(64);
        let inv_sqrt_p = 1.0 / (padded_dim as f32).sqrt();

        let mut rng = SplitMix64::new(seed);
        let signs = std::array::from_fn(|_| {
            let mut layer = Vec::with_capacity(padded_dim);
            let mut word = 0u64;
            for i in 0..padded_dim {
                if i & 63 == 0 {
                    word = rng.next_u64();
                }
                let sign = if (word >> (i & 63)) & 1 == 1 {
                    1.0_f32
                } else {
                    -1.0_f32
                };
                layer.push(sign);
            }
            layer
        });

        Self {
            dim,
            padded_dim,
            words,
            seed,
            inv_sqrt_p,
            signs,
        }
    }

    /// Original unpadded vector dimension.
    #[inline]
    pub fn dim(&self) -> usize {
        self.dim
    }

    /// Power-of-two padded transform dimension.
    #[inline]
    pub fn padded_dim(&self) -> usize {
        self.padded_dim
    }

    /// Number of `u64` words per packed 1-bit code.
    #[inline]
    pub fn word_count(&self) -> usize {
        self.words
    }

    /// Seed used to generate the deterministic Rademacher sign layers.
    #[inline]
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Applies the orthogonal randomized Walsh-Hadamard transform into a length-`padded_dim` buffer.
    pub fn rotate(&self, vec: &[f32]) -> Vec<f32> {
        assert_eq!(
            vec.len(),
            self.dim,
            "vector dimension mismatch: expected {}, got {}",
            self.dim,
            vec.len()
        );
        let mut buf = vec![0.0_f32; self.padded_dim];
        buf[..self.dim].copy_from_slice(vec);
        self.rotate_in_place(&mut buf);
        buf
    }

    /// Quantizes `vec` into a 1-bit [`RaBitQCode`].
    ///
    /// # Panics
    /// Panics if `vec.len() != self.dim()`. Use [`Self::try_quantize`] for fallible validation.
    pub fn quantize(&self, vec: &[f32]) -> RaBitQCode {
        assert_eq!(
            vec.len(),
            self.dim,
            "vector dimension mismatch: expected {}, got {}",
            self.dim,
            vec.len()
        );
        let rot = self.rotate(vec);
        let mut norm_sq = 0.0_f32;
        let mut sum_abs = 0.0_f32;
        let mut bits = vec![0u64; self.words];
        let mut pop_b = 0u32;

        for (i, &v) in rot.iter().enumerate() {
            norm_sq += v * v;
            sum_abs += v.abs();
            if v >= 0.0 {
                bits[i >> 6] |= 1u64 << (i & 63);
                pop_b += 1;
            }
        }

        let norm = norm_sq.sqrt();
        if norm <= f32::EPSILON {
            return RaBitQCode {
                bits: vec![0u64; self.words],
                norm: 0.0,
                dot_q_bar: 0.0,
                pop_b: 0,
            };
        }

        // Exact inner product between unit rotated vector o_bar and binary unit vector x_b.
        let dot_q_bar = (sum_abs * self.inv_sqrt_p / norm).clamp(f32::EPSILON, 1.0);
        RaBitQCode {
            bits,
            norm,
            dot_q_bar,
            pop_b,
        }
    }

    /// Fallible version of [`Self::quantize`] returning [`SearchError::DimensionMismatch`].
    pub fn try_quantize(&self, vec: &[f32]) -> Result<RaBitQCode, SearchError> {
        if vec.len() != self.dim {
            return Err(SearchError::DimensionMismatch {
                expected: self.dim,
                got: vec.len(),
            });
        }
        Ok(self.quantize(vec))
    }

    /// Rotates and bit-plane quantizes a query vector for repeated popcount scoring.
    pub fn prepare_query(&self, query: &[f32]) -> Result<RotatedQuery, SearchError> {
        if query.len() != self.dim {
            return Err(SearchError::DimensionMismatch {
                expected: self.dim,
                got: query.len(),
            });
        }
        let rotated = self.rotate(query);
        let mut norm_sq = 0.0_f32;
        let mut q_min = f32::INFINITY;
        let mut q_max = f32::NEG_INFINITY;
        for &v in &rotated {
            norm_sq += v * v;
            q_min = q_min.min(v);
            q_max = q_max.max(v);
        }
        let norm = norm_sq.sqrt();
        let levels = ((1u32 << QUERY_BIT_PLANES) - 1) as f32;
        let span = q_max - q_min;
        let q_step = if span > f32::EPSILON {
            span / levels
        } else {
            0.0
        };
        let inv_step = if q_step > 0.0 { 1.0 / q_step } else { 0.0 };

        let mut bit_planes: [Vec<u64>; QUERY_BIT_PLANES] =
            std::array::from_fn(|_| vec![0u64; self.words]);
        let mut sum_q_hat = 0.0_f32;

        if q_step > 0.0 {
            for (i, &v) in rotated.iter().enumerate() {
                let q_u = ((v - q_min) * inv_step).round().clamp(0.0, levels) as u32;
                sum_q_hat += q_min + q_step * (q_u as f32);
                let w = i >> 6;
                let shift = i & 63;
                for (plane, plane_words) in bit_planes.iter_mut().enumerate() {
                    if (q_u >> plane) & 1 == 1 {
                        plane_words[w] |= 1u64 << shift;
                    }
                }
            }
        } else {
            sum_q_hat = q_min * (self.padded_dim as f32);
        }

        Ok(RotatedQuery {
            rotated,
            norm,
            bit_planes,
            q_min,
            q_step,
            sum_q_hat,
            inv_sqrt_p: self.inv_sqrt_p,
        })
    }

    /// Estimates `dot(q, x_bar)` where `x_bar = x / ||x||` using runtime-dispatched hardware
    /// `POPCNT` (x86_64) / `NEON vcntq_u8` (aarch64) via `gtfo-hw` + precomputed `pop_b`.
    #[inline]
    pub fn approx_dot_unit(&self, query_rot: &RotatedQuery, code: &RaBitQCode) -> f32 {
        if code.dot_q_bar <= 0.0 || code.norm <= f32::EPSILON || query_rot.norm <= f32::EPSILON {
            return 0.0;
        }
        let ip_u = dinkydb_hw::rabitq_dot_4plane(
            &code.bits,
            &query_rot.bit_planes[0],
            &query_rot.bit_planes[1],
            &query_rot.bit_planes[2],
            &query_rot.bit_planes[3],
        );

        let dot_q_xb = (2.0
            * (query_rot.q_min * (code.pop_b as f32) + query_rot.q_step * (ip_u as f32))
            - query_rot.sum_q_hat)
            * query_rot.inv_sqrt_p;
        dot_q_xb / code.dot_q_bar
    }

    /// Unbiased RaBitQ estimator for the raw inner product `<query, vector>`.
    #[inline]
    pub fn approx_dot(&self, query_rot: &RotatedQuery, code: &RaBitQCode) -> f32 {
        code.norm * self.approx_dot_unit(query_rot, code)
    }

    /// Unbiased RaBitQ estimator for cosine similarity in `[-1.0, 1.0]`.
    #[inline]
    pub fn approx_cosine(&self, query_rot: &RotatedQuery, code: &RaBitQCode) -> f32 {
        if query_rot.norm <= f32::EPSILON || code.norm <= f32::EPSILON || code.dot_q_bar <= 0.0 {
            return 0.0;
        }
        (self.approx_dot_unit(query_rot, code) / query_rot.norm).clamp(-1.0, 1.0)
    }

    /// Unbiased RaBitQ estimator for squared Euclidean distance `||query - vector||^2`.
    #[inline]
    pub fn approx_l2_sq(&self, query_rot: &RotatedQuery, code: &RaBitQCode) -> f32 {
        let dot_est = self.approx_dot(query_rot, code);
        let q_sq = query_rot.norm * query_rot.norm;
        let x_sq = code.norm * code.norm;
        (q_sq + x_sq - 2.0 * dot_est).max(0.0)
    }

    /// In-place `FWHT_ROUNDS` Rademacher sign flips + normalized Walsh-Hadamard butterflies.
    fn rotate_in_place(&self, buf: &mut [f32]) {
        let n = self.padded_dim;
        for layer in &self.signs {
            // 1. Diagonal Rademacher sign flip.
            for (v, &s) in buf.iter_mut().zip(layer.iter()) {
                *v *= s;
            }
            // 2. Iterative in-place butterfly Walsh-Hadamard transform.
            let mut half = 1usize;
            while half < n {
                let step = half << 1;
                let mut i = 0usize;
                while i < n {
                    for j in 0..half {
                        let a = buf[i + j];
                        let b = buf[i + j + half];
                        buf[i + j] = a + b;
                        buf[i + j + half] = a - b;
                    }
                    i += step;
                }
                half = step;
            }
            // 3. Orthogonal scale factor 1 / sqrt(P).
            for v in buf.iter_mut() {
                *v *= self.inv_sqrt_p;
            }
        }
    }
}

/// Exact squared Euclidean distance between two equal-length `f32` slices (runtime SIMD via `gtfo-hw`).
#[inline]
pub fn exact_l2_sq(a: &[f32], b: &[f32]) -> f32 {
    debug_assert_eq!(a.len(), b.len());
    dinkydb_hw::l2_sq_f32(a, b)
}

/// Exact cosine similarity between two equal-length `f32` slices (runtime SIMD via `gtfo-hw`).
#[inline]
pub fn exact_cosine(a: &[f32], b: &[f32]) -> f32 {
    debug_assert_eq!(a.len(), b.len());
    dinkydb_hw::cosine_f32(a, b)
}
