use std::collections::HashMap;

use super::api::{Context, Operations, PrepareEncryptedStreamArgs, SeekSegmentArgs};

#[derive(Default)]
pub struct Provider {
    streams: HashMap<String, (usize, u64)>,
}

impl Operations for Provider {
    fn prepare_encrypted_stream(
        &mut self,
        _: &Context,
        args: PrepareEncryptedStreamArgs,
    ) -> Result<String, String> {
        let segments = (args.total_segments as usize).max(1);
        let duration_ms = args.duration_ms.max(0.0) as u64;
        self.streams
            .insert(args.object_key.clone(), (segments, duration_ms));
        Ok(format!(
            "desktop-fmp4-ready:{}:segments={segments}:durationMs={duration_ms}",
            args.object_key
        ))
    }

    fn seek_segment(&mut self, _: &Context, args: SeekSegmentArgs) -> Result<String, String> {
        let total = self
            .streams
            .get(&args.object_key)
            .map(|(s, _)| *s)
            .unwrap_or(1);
        let idx = (args.segment_index.max(0.0) as usize).min(total.saturating_sub(1));
        Ok(format!("desktop-fmp4-seek:{}:seg={idx}/{total}", args.object_key))
    }

    fn playback_capabilities(&mut self, _: &Context) -> Result<String, String> {
        Ok("desktop-rust-fmp4-pipeline:xchacha20:zero-disk-plaintext".into())
    }
}
