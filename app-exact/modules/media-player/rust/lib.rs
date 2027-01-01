use std::collections::{BTreeMap, HashMap};

use super::api::{
    AppendDecryptedSegmentArgs, Context, Operations, PrepareEncryptedStreamArgs, ReleaseStreamArgs,
    SeekSegmentArgs,
};

struct StreamBuffer {
    total_segments: usize,
    duration_ms: u64,
    segments: BTreeMap<usize, Vec<u8>>,
}

#[derive(Default)]
pub struct Provider {
    streams: HashMap<String, StreamBuffer>,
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
            .entry(args.object_key.clone())
            .and_modify(|s| {
                s.total_segments = segments;
                s.duration_ms = duration_ms;
            })
            .or_insert_with(|| StreamBuffer {
                total_segments: segments,
                duration_ms,
                segments: BTreeMap::new(),
            });
        Ok(format!(
            "desktop-fmp4-ready:{}:segments={segments}:durationMs={duration_ms}",
            args.object_key
        ))
    }

    fn append_decrypted_segment(
        &mut self,
        _: &Context,
        args: AppendDecryptedSegmentArgs,
    ) -> Result<String, String> {
        let idx = args.segment_index.max(0.0) as usize;
        let bytes = args.bytes_b64.into_bytes();
        let len = bytes.len();
        let entry = self
            .streams
            .entry(args.object_key.clone())
            .or_insert_with(|| StreamBuffer {
                total_segments: idx + 1,
                duration_ms: 0,
                segments: BTreeMap::new(),
            });
        entry.segments.insert(idx, bytes);
        Ok(format!(
            "desktop-fmp4-appended:{}:seg={idx}:bytes={len}",
            args.object_key
        ))
    }

    fn seek_segment(&mut self, _: &Context, args: SeekSegmentArgs) -> Result<String, String> {
        let requested = args.segment_index.max(0.0) as usize;
        let total = self
            .streams
            .get(&args.object_key)
            .map(|s| s.total_segments)
            .unwrap_or_else(|| requested + 1)
            .max(1);
        let idx = requested.min(total - 1);
        Ok(format!("desktop-fmp4-seek:{}:seg={idx}/{total}", args.object_key))
    }

    fn release_stream(&mut self, _: &Context, args: ReleaseStreamArgs) -> Result<String, String> {
        if let Some(mut buf) = self.streams.remove(&args.object_key) {
            for seg in buf.segments.values_mut() {
                for b in seg.iter_mut() {
                    *b = 0;
                }
            }
        }
        Ok(format!("desktop-fmp4-released:{}", args.object_key))
    }

    fn playback_capabilities(&mut self, _: &Context) -> Result<String, String> {
        Ok("desktop-rust-fmp4-pipeline:xchacha20:zero-disk-plaintext".into())
    }
}
