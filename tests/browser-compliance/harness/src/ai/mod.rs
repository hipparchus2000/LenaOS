//! LenaAI edge for the host harness (1.1, mirrored=no).
//!
//! The real pure policy module (caps/gate/rate limiter)
//! compiles as-is; only the inference backend is stubbed,
//! honestly as no-model — the harness disk has no GGUF, so
//! `LenaAI.chat` rejects with "no-model" exactly as an
//! airgapped guest without a model. This lives in a real
//! directory because `#[path]` traversal through a
//! non-existent inline-module directory fails on host.

#[path = "../../../../../kernel/src/common/ai/lenaai.rs"]
pub mod lenaai;

pub mod ask {
    pub fn chat_once(
        _model_path: &str,
        _table_path: &str,
        _system: &str,
        _prompt: &str,
        _max_chars: usize,
    ) -> Result<String, super::lenaai::LenaAiError> {
        Err(super::lenaai::LenaAiError::NoModel)
    }
}
