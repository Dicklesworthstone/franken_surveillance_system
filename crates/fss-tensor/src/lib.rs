#![forbid(unsafe_code)]
//! Deterministic reference tensor core for Franken Surveillance System.
//!
//! Provides fundamental data types, bounded shapes, checked strides, immutable
//! generation-pinned storage buffers, non-aliasing views, and generation-isolated tensors.
//!
//! Conforms to Frankentorch semantics:
//! - Separation of dtype, shape, stride, storage, view, and version/generation.
//! - Views cannot outlive or reinterpret backing generation.
//! - Checked arithmetic prevents panics and overflows on hostile metadata.
//! - Out-of-bounds aliasing is strictly prohibited.

/// Deterministic decoded-frame and tensor buffer accounting (FSS-058).
pub mod accounting;
/// Canonical tensor byte encoding and digests (FSS-138).
pub mod canonical;
pub mod dtype;
pub mod error;
/// Generation-leased immutable frame pools backed by FSS-058 accounting (FSS-119).
pub mod frame_pool;
/// Cryptographic and replay-verifiable source-to-tensor span/transform lineage (FSS-120).
pub mod lineage;
/// Integrated mechanical-sympathy, operation-cost witness, and benchmark proof doctrine (DOC-039).
pub mod mechanical_sympathy;
/// Registered proof family `TEST-MODEL-HOST-001` (OOM, hang, crash, malformed output, cleanup, privacy) and `GATE-050` verifier.
pub mod model_host_proof;
/// Shared generation-leased frame pyramids, cache-shaped tiling, and isolated accelerator host mediation (DOC-054).
pub mod pyramid_accel;
/// Hard 8-axis model resource envelopes and atomic reservation enforcement (`MODEL-INV-008`).
pub mod resource_envelope;
pub mod shape;
/// Bounded-shutdown quiescence qualification (`SLO-QUIESCENCE-001`) and standalone `GATE-010` verifier.
pub mod slo_quiescence_001;
pub mod storage;
pub mod stride;
pub mod tensor;
pub mod view;

pub use dtype::{BF16, DType, F16, TensorScalar};
pub use error::TensorError;
pub use shape::{MAX_TENSOR_RANK, Shape};
pub use storage::{MAX_STORAGE_BYTES, StorageId, TensorStorage};
pub use stride::Strides;
pub use tensor::Tensor;
pub use view::TensorView;
