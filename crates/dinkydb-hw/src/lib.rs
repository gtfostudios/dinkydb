//! # `gtfo-hw` — Portable Runtime-Dispatched CPU SIMD & Intelligent GPU Crossover Router
//!
//! Zero-dependency leaf crate that lets every application compile a single portable binary
//! per architecture (`x86_64`, `aarch64`, or generic fallback) that automatically accelerates
//! on whatever CPU/GPU hardware it runs on — **without ever crashing with `SIGILL`** on older
//! or low-power CPUs (e.g. Celeron J4105 SSE4.2-only, Skylake AVX2, Raptor Lake AVX-VNNI,
//! ARM64 Cortex-A76 NEON+DotProd, or headless servers without GPUs).
//!
//! ## Architectural Rules
//! 1. **Quarantined Leaf Safety**: Keep all `unsafe` SIMD intrinsics inside this audited leaf
//!    crate behind safe slice APIs so every upper application crate keeps `#![forbid(unsafe_code)]`.
//! 2. **Never compile distributed binaries with `-C target-cpu=native`**: Compile for baseline
//!    `x86_64` / `aarch64` and let [`cpu_caps()`] + `#[target_feature(enable = "...")]` select
//!    the fastest supported kernel at runtime via a `OnceLock` cache.
//! 3. **Headless GPU Cold-Start Crossover Law**: Initializing a headless GPU compute device
//!    costs ~20–100 ms and ~50–120 MiB RAM. [`WorkloadRouter`] keeps short CLI runs, single
//!    frames, and small batches on CPU SIMD, escalating to a GPU backend only for persistent
//!    daemons or heavy batch workloads that cross the transfer + init break-even threshold.
//!
//! ## Modules
//! - [`caps`]: Cached `OnceLock<CpuCaps>` ISA detection (`Avx512`, `AvxVnni`, `Avx2`, `Sse42`,
//!   `Ssse3`, `Sse2`, `NeonDotProd`, `Neon`, `ScalarSwar`).
//! - [`router`]: Lightweight GPU device probe (`/dev/dri/renderD*`, `/dev/nvidia*`, Vulkan ICDs)
//!   and [`WorkloadRouter`] crossover decision engine.
//! - [`bytes`]: SIMD byte scanning (`scan_byte`, `rscan_byte`, `scan_next_lt`, `scan_any2`,
//!   `find_subslice`), `byte_hist_4way_sum_sq`, and `ascii_to_lowercase_in_place`.
//! - [`db`]: Hardware `crc32_ieee`/`crc32c`, `popcnt_u64_slice`, fused Roaring `bitmap_and`/`or`,
//!   `search_u16_sorted`, `intersect_sorted_u16`, `search_u32_16`, `rabitq_dot_4plane`, and `prefetch_read`.
//! - [`columnar`]: Branchless SIMD range filters (`filter_range_u64_indices`/`u32`), contiguous
//!   FastLanes v2 (`fl_v2_*`), FMA `leco_decode_linear_u64`, and bit-exact `alp_encode`/`decode_decimal_f64`.
//! - [`pixels`]: SIMD RGBA fill (`fill_rgba_slice`), PNG Type-1 Sub filter (`png_filter_sub_rgba`),
//!   coverage-mask alpha blending (`blend_alpha_mask_rgba`), and bit-exact 8×8 BT.601 luma
//!   SSIM moment accumulation (`ssim_8x8_luma_moments`).
//! - [`vec`]: SIMD `f32` vector kernels (`dot_f32`, `l2_sq_f32`) for ANN / hybrid search.

pub mod bytes;
pub mod caps;
pub mod columnar;
pub mod crypto;
pub mod db;
pub mod desktop;
pub mod pixels;
pub mod router;
pub mod vec;
pub mod vision;

pub use bytes::{
    ascii_to_lowercase_in_place, ascii_to_lowercase_into, base64_decode_clean_prefix,
    base64_decode_clean_prefix_scalar, base64_encode_bytes, base64_encode_scalar,
    byte_hist_4way_sum_sq, classify_text_control_bytes, classify_text_control_bytes_scalar,
    count_byte, count_byte_scalar, count_utf8_chars, count_utf8_chars_swar,
    decode_utf16_ascii_prefix, decode_utf16_ascii_prefix_scalar, find_header_split, find_non_ascii,
    find_non_ascii_swar, find_subslice, find_subslice_ci, find_subslice_ci_scalar,
    find_subslice_scalar, has_http_invalid_bytes, has_http_invalid_bytes_scalar, hex_encode_lower,
    hex_encode_scalar, hex_encode_upper, is_all_ascii, is_printable_ascii,
    is_printable_ascii_scalar, merge_hist_sum_sq_scalar, rscan_byte, rscan_byte_scalar, scan_any2,
    scan_any2_scalar, scan_any2_swar, scan_any3, scan_any3_scalar, scan_any3_swar, scan_any4,
    scan_any4_scalar, scan_any4_swar, scan_byte, scan_byte_swar, scan_clean_ascii_text,
    scan_clean_ascii_text_scalar, scan_codec_candidate, scan_codec_candidate_scalar,
    scan_html_escape5, scan_html_escape5_scalar, scan_next_lt, scan_nibble_lut,
    scan_nibble_lut_scalar, scan_non_ascii_or_byte, scan_non_ascii_or_byte_swar, scan_unsafe_href,
};
pub use caps::{cpu_caps, CpuCaps, CpuTier};
pub use columnar::{
    alp_decode_decimal_f64, alp_encode_decimal_f64, filter_range_u32_indices,
    filter_range_u64_indices, fl_v2_pack_tile_u64, fl_v2_unpack_tile_u64_add,
    leco_decode_linear_u64, FL_TILE_LEN,
};
pub use crypto::{sha256_compress, sha256_compress_scalar};
pub use db::{
    bitmap_and_inplace_u64_1024, bitmap_and_u64_1024, bitmap_or_inplace_u64_1024,
    bitmap_or_u64_1024, crc32_ieee, crc32_ieee_update, crc32c, crc32c_update, intersect_sorted_u16,
    popcnt_u64_slice, prefetch_read, rabitq_dot_4plane, rabitq_dot_4plane_scalar,
    search_u16_sorted, search_u32_16, search_u32_16_scalar,
};
pub use desktop::{
    f32_to_i16_pcm_le, f32_to_i16_pcm_le_scalar, hash_row_simd_u64, is_all_zero_bytes,
    is_all_zero_bytes_swar, rgba_frame_delta_row, rgba_frame_delta_row_scalar, rgba_to_luma_bt601,
    rgba_to_luma_bt601_scalar, sobel_3x3_row_mask, sobel_3x3_row_mask_scalar,
    swizzle_bgra_to_rgba_opaque, swizzle_bgra_to_rgba_opaque_scalar, swizzle_rgba_to_bgra,
    swizzle_rgba_to_bgra_scalar, SimdTileHasher,
};
pub use pixels::{
    blend_alpha_mask_rgb, blend_alpha_mask_rgba, f32_to_u8_clamped, f32_to_u8_clamped_scalar,
    fast_cbrt_f32, fill_rgba_scalar, fill_rgba_slice, flatten_rgba_to_white_rgb,
    flatten_rgba_to_white_rgb_scalar, oklab_nearest_soa, oklab_nearest_soa_scalar,
    oklab_reinhard_rgb_inplace, oklab_reinhard_rgb_inplace_scalar, png_filter_sub_rgb,
    png_filter_sub_rgb_scalar, png_filter_sub_rgba, png_filter_sub_rgba_scalar,
    ssim_8x8_luma_moments, ssim_8x8_luma_moments_scalar, OklabReinhardParams,
};
pub use router::{
    probe_gpu_availability, ExecutionBackend, GpuAvailability, LifecycleMode, RouteDecision,
    WorkloadProfile, WorkloadRouter,
};
pub use vec::{
    cosine_f32, cosine_f32_scalar, dot_f32, dot_f32_scalar, l2_sq_f32, l2_sq_f32_scalar,
};
pub use vision::{
    argmax_f32, argmax_f32_scalar, rgb_u8_to_bgr_nchw_f32, rgb_u8_to_bgr_nchw_f32_scalar,
    threshold_f32_gt_bitmask, threshold_f32_gt_bitmask_scalar,
};
