//! A collection of utility functions and helpers to facilitate the implementation of the [`Engine`] trait.
//!
//! [`Engine`]: crate::engine::Engine

use crate::engine::{fwht, tables, Engine, GfElement, ShardsRefMut, GF_BITS, GF_ORDER};
use core::iter::zip;

// ======================================================================
// FUNCTIONS - PUBLIC

/// Evaluate Polynomial using Fast Walsh-Hadamard Transform (FWHT).
///
/// This function is designed to be inlined and be compiled with SIMD
/// features enabled within an Engine's implementation of `eval_poly`.
///
/// See [`Avx2`] for an example on how to do this.
///
/// [`Avx2`]: crate::engine::Avx2
#[inline(always)]
pub fn eval_poly(erasures: &mut [GfElement; GF_ORDER], truncated_size: usize) {
    let log_walsh = tables::get_log_walsh();

    fwht::fwht(erasures, truncated_size);

    for (e, factor) in zip(erasures.iter_mut(), log_walsh.iter()) {
        let product = u32::from(*e) * u32::from(*factor);
        *e = add_mod(product as GfElement, (product >> GF_BITS) as GfElement);
    }

    fwht::fwht(erasures, GF_ORDER);
}

/// `x[] ^= y[]`
#[inline(always)]
pub fn xor(xs: &mut [[u8; 64]], ys: &[[u8; 64]]) {
    debug_assert_eq!(xs.len(), ys.len());

    for (x_chunk, y_chunk) in zip(xs.iter_mut(), ys.iter()) {
        for (x, y) in zip(x_chunk.iter_mut(), y_chunk.iter()) {
            *x ^= y;
        }
    }
}

/// `data[x .. x + count] ^= data[y .. y + count]`
///
/// Ranges must not overlap.
#[inline(always)]
pub fn xor_within(data: &mut ShardsRefMut, x: usize, y: usize, count: usize) {
    let (xs, ys) = data.flat2_mut(x, y, count);
    xor(xs, ys);
}

// ======================================================================
// FUNCTIONS - CRATE - Galois field operations

/// Some kind of addition.
#[inline(always)]
pub(crate) fn add_mod(x: GfElement, y: GfElement) -> GfElement {
    let sum = u32::from(x) + u32::from(y);
    (sum + (sum >> GF_BITS)) as GfElement
}

/// Some kind of subtraction.
#[inline(always)]
pub(crate) fn sub_mod(x: GfElement, y: GfElement) -> GfElement {
    let dif = u32::from(x).wrapping_sub(u32::from(y));
    dif.wrapping_add(dif >> GF_BITS) as GfElement
}

// ======================================================================
// FUNCTIONS - CRATE

/// FFT with `skew_delta = pos + size`.
#[inline(always)]
pub(crate) fn fft_skew_end(
    engine: &impl Engine,
    data: &mut ShardsRefMut,
    pos: usize,
    size: usize,
    truncated_size: usize,
) {
    engine.fft(data, pos, size, truncated_size, pos + size);
}

/// IFFT with `skew_delta = pos + size`.
#[inline(always)]
pub(crate) fn ifft_skew_end(
    engine: &impl Engine,
    data: &mut ShardsRefMut,
    pos: usize,
    size: usize,
    truncated_size: usize,
) {
    engine.ifft(data, pos, size, truncated_size, pos + size);
}

// Formal derivative.
pub(crate) fn formal_derivative(data: &mut ShardsRefMut) {
    for i in 1..data.len() {
        let width: usize = 1 << i.trailing_zeros();
        xor_within(data, i - width, i, width);
    }
}

// ======================================================================
// FUNCTIONS - CRATE - CPU FEATURE CHECK

/// Panics unless `detected` is `true`.
///
/// The SIMD engines call this with the result of runtime CPU feature
/// detection before they hand out an engine and before `eval_poly`, so that
/// safe code can't reach `#[target_feature]` code on a CPU without the feature.
#[cfg(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64"))]
#[track_caller]
pub(crate) fn assert_cpu_feature(detected: bool, engine: &str, feature: &str) {
    assert!(
        detected,
        "reed-solomon-simd: the {engine} engine requires the `{feature}` CPU feature, which this CPU does not support"
    );
}

#[cfg(all(
    test,
    any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")
))]
mod cpu_feature_tests {
    use super::assert_cpu_feature;

    #[test]
    #[should_panic(expected = "the Avx2 engine requires the `avx2` CPU feature")]
    fn unsupported_feature_panics() {
        assert_cpu_feature(false, "Avx2", "avx2");
    }

    #[test]
    fn supported_feature_passes() {
        assert_cpu_feature(true, "Avx2", "avx2");
    }

    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    #[test]
    fn x86_constructors_work_when_supported() {
        use crate::engine::{Avx2, Engine, Ssse3, GF_ORDER};
        cpufeatures::new!(has_avx2, "avx2");
        cpufeatures::new!(has_ssse3, "ssse3");
        let mut erasures = alloc::vec![0; GF_ORDER];
        let erasures: &mut [crate::engine::GfElement; GF_ORDER] =
            (&mut erasures[..]).try_into().unwrap();
        if has_avx2::get() {
            let _ = Avx2::new();
            let _ = Avx2::default();
            Avx2::eval_poly(erasures, 1024);
        }
        if has_ssse3::get() {
            let _ = Ssse3::new();
            let _ = Ssse3::default();
            Ssse3::eval_poly(erasures, 1024);
        }
    }
}
