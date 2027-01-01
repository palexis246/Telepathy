//! Single-object encrypted fragmented MP4 (fMP4 / CMAF) pipeline for direct
//! Cloudflare R2 storage and instant random-access decrypted playback.
//!
//! Design:
//! 1. Parse ISO BMFF boxes (`ftyp`, `moov`, `moof`, `mdat`) into an initialization
//!    segment and independent keyframe-aligned media fragments.
//! 2. Derive unique per-segment XChaCha20-Poly1305 key + 192-bit nonce via
//!    `HKDF-SHA256(media_key, "telepathy-fmp4-v1" || object_id || segment_index)`.
//! 3. Bind `object_id || segment_index || total_segments || segment_kind` into AEAD AAD
//!    so segments cannot be reordered, truncated, or spliced across videos.
//! 4. Pack all encrypted segments sequentially into one R2 object and emit a compact
//!    `EncryptedMediaManifest` carried inside the E2EE MLS message.

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as B64;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use telepathy_protocol::{EncryptedMediaManifest, MediaSegmentKind, MediaSegmentRange};
use thiserror::Error;
use zeroize::Zeroize;

#[derive(Debug, Error)]
pub enum MediaCryptoError {
    #[error("invalid ISO BMFF box layout at offset {0}")]
    InvalidMp4Box(usize),
    #[error("fMP4 stream missing initialization boxes (ftyp/moov)")]
    MissingInitSegment,
    #[error("fMP4 stream contains no media fragments (moof/mdat)")]
    MissingMediaSegments,
    #[error("invalid media key encoding")]
    InvalidKey,
    #[error("segment index {0} out of range")]
    SegmentOutOfRange(u32),
    #[error("segment encryption failed")]
    EncryptFailed,
    #[error("segment decryption or authentication failed")]
    DecryptFailed,
    #[error("encrypted slice length mismatch: expected {expected}, got {actual}")]
    LengthMismatch { expected: usize, actual: usize },
}

/// Parsed raw ISO BMFF top-level box.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Mp4Box {
    pub box_type: [u8; 4],
    pub offset: usize,
    pub size: usize,
}

/// Parses top-level ISO BMFF boxes (`ftyp`, `moov`, `moof`, `mdat`, `styp`, `sidx`, `mfra`, etc.).
pub fn parse_isobmff_boxes(data: &[u8]) -> Result<Vec<Mp4Box>, MediaCryptoError> {
    let mut boxes = Vec::new();
    let mut offset = 0usize;

    while offset < data.len() {
        if data.len() - offset < 8 {
            return Err(MediaCryptoError::InvalidMp4Box(offset));
        }
        let size32 = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]) as usize;
        let box_type = [
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        ];
        let size = match size32 {
            0 => data.len() - offset,
            1 => {
                if data.len() - offset < 16 {
                    return Err(MediaCryptoError::InvalidMp4Box(offset));
                }
                let size64 = u64::from_be_bytes([
                    data[offset + 8],
                    data[offset + 9],
                    data[offset + 10],
                    data[offset + 11],
                    data[offset + 12],
                    data[offset + 13],
                    data[offset + 14],
                    data[offset + 15],
                ]);
                usize::try_from(size64).map_err(|_| MediaCryptoError::InvalidMp4Box(offset))?
            }
            n if n < 8 => return Err(MediaCryptoError::InvalidMp4Box(offset)),
            n => n,
        };
        if size == 0 || offset.checked_add(size).is_none_or(|end| end > data.len()) {
            return Err(MediaCryptoError::InvalidMp4Box(offset));
        }
        boxes.push(Mp4Box {
            box_type,
            offset,
            size,
        });
        offset += size;
    }

    Ok(boxes)
}

/// Splits a fragmented MP4 byte buffer into `(init_segment, Vec<media_fragment>)`.
pub fn split_fmp4_segments(data: &[u8]) -> Result<(Vec<u8>, Vec<Vec<u8>>), MediaCryptoError> {
    let boxes = parse_isobmff_boxes(data)?;
    let mut init = Vec::new();
    let mut segments: Vec<Vec<u8>> = Vec::new();
    let mut current_frag: Option<Vec<u8>> = None;
    let mut saw_moov = false;

    for b in boxes {
        let slice = &data[b.offset..b.offset + b.size];
        match &b.box_type {
            b"ftyp" | b"moov" => {
                if &b.box_type == b"moov" {
                    saw_moov = true;
                }
                init.extend_from_slice(slice);
            }
            b"styp" | b"sidx" => {
                if let Some(frag) = current_frag.as_mut() {
                    frag.extend_from_slice(slice);
                } else if !saw_moov {
                    init.extend_from_slice(slice);
                } else {
                    current_frag = Some(slice.to_vec());
                }
            }
            b"moof" => {
                if let Some(prev) = current_frag.take() {
                    if !prev.is_empty() {
                        segments.push(prev);
                    }
                }
                current_frag = Some(slice.to_vec());
            }
            b"mdat" => {
                let frag = current_frag
                    .as_mut()
                    .ok_or(MediaCryptoError::InvalidMp4Box(b.offset))?;
                frag.extend_from_slice(slice);
                if let Some(done) = current_frag.take() {
                    segments.push(done);
                }
            }
            _ => {
                // Attach ancillary boxes (e.g., `free`, `udta`, `emsg`) cleanly to the active section.
                if let Some(frag) = current_frag.as_mut() {
                    frag.extend_from_slice(slice);
                } else if !saw_moov {
                    init.extend_from_slice(slice);
                } else if let Some(last) = segments.last_mut() {
                    last.extend_from_slice(slice);
                }
            }
        }
    }

    if let Some(tail) = current_frag {
        if !tail.is_empty() {
            segments.push(tail);
        }
    }

    if !saw_moov || init.is_empty() {
        return Err(MediaCryptoError::MissingInitSegment);
    }
    if segments.is_empty() {
        return Err(MediaCryptoError::MissingMediaSegments);
    }

    Ok((init, segments))
}

fn derive_segment_key_and_nonce(
    media_key: &[u8; 32],
    object_id: &[u8; 16],
    segment_index: u32,
) -> Result<([u8; 32], [u8; 24]), MediaCryptoError> {
    let hk = Hkdf::<Sha256>::new(Some(object_id), media_key);
    let mut info = [0u8; 21];
    info[..17].copy_from_slice(b"telepathy-fmp4-v1");
    info[17..21].copy_from_slice(&segment_index.to_be_bytes());

    let mut okm = [0u8; 56];
    hk.expand(&info, &mut okm)
        .map_err(|_| MediaCryptoError::InvalidKey)?;

    let mut key = [0u8; 32];
    let mut nonce = [0u8; 24];
    key.copy_from_slice(&okm[..32]);
    nonce.copy_from_slice(&okm[32..56]);
    okm.zeroize();
    Ok((key, nonce))
}

fn build_segment_aad(
    object_id: &[u8; 16],
    segment_index: u32,
    total_segments: u32,
    kind: MediaSegmentKind,
) -> [u8; 25] {
    let mut aad = [0u8; 25];
    aad[..16].copy_from_slice(object_id);
    aad[16..20].copy_from_slice(&segment_index.to_be_bytes());
    aad[20..24].copy_from_slice(&total_segments.to_be_bytes());
    aad[24] = match kind {
        MediaSegmentKind::Init => 0,
        MediaSegmentKind::Media => 1,
        MediaSegmentKind::AudioBlob => 2,
    };
    aad
}

/// Output of packing an encrypted video or voice note ready for direct upload to Cloudflare R2.
#[derive(Debug, Clone)]
pub struct PackedEncryptedMedia {
    pub r2_blob: Vec<u8>,
    pub manifest: EncryptedMediaManifest,
}

/// Parameters describing an async video clip being encrypted for R2 upload.
#[derive(Debug, Clone)]
pub struct VideoPackParams {
    pub object_key: String,
    pub object_id: [u8; 16],
    pub media_key: [u8; 32],
    pub mime_type: String,
    pub duration_ms: u32,
    pub width: Option<u32>,
    pub height: Option<u32>,
    pub inline_thumbnail_b64: Option<String>,
}

/// Splits an fMP4 stream, encrypts init + each media fragment with per-segment XChaCha20-Poly1305,
/// and packs them into a single seekable R2 object with an `EncryptedMediaManifest`.
pub fn pack_encrypted_fmp4(
    fmp4_bytes: &[u8],
    params: VideoPackParams,
) -> Result<PackedEncryptedMedia, MediaCryptoError> {
    let (init_seg, media_segs) = split_fmp4_segments(fmp4_bytes)?;
    let total_segments = (1 + media_segs.len()) as u32;
    let avg_seg_ms = params
        .duration_ms
        .checked_div(media_segs.len() as u32)
        .unwrap_or(0);

    let mut r2_blob = Vec::with_capacity(fmp4_bytes.len() + (total_segments as usize) * 16);
    let mut ranges = Vec::with_capacity(total_segments as usize);

    // Segment 0: Init (`ftyp` + `moov`)
    encrypt_and_append(
        &mut r2_blob,
        &mut ranges,
        &init_seg,
        0,
        total_segments,
        MediaSegmentKind::Init,
        0,
        &params.media_key,
        &params.object_id,
    )?;

    // Segments 1..N: Independent `moof` + `mdat` fragments
    for (idx, seg) in media_segs.iter().enumerate() {
        let seg_index = (idx as u32) + 1;
        encrypt_and_append(
            &mut r2_blob,
            &mut ranges,
            seg,
            seg_index,
            total_segments,
            MediaSegmentKind::Media,
            avg_seg_ms,
            &params.media_key,
            &params.object_id,
        )?;
    }

    let digest = Sha256::digest(&r2_blob);
    let manifest = EncryptedMediaManifest {
        version: 1,
        object_key: params.object_key,
        object_id_hex: hex::encode(params.object_id),
        media_key_b64: B64.encode(params.media_key),
        mime_type: params.mime_type,
        total_ciphertext_bytes: r2_blob.len() as u64,
        sha256_hex: hex::encode(digest),
        duration_ms: params.duration_ms,
        width: params.width,
        height: params.height,
        inline_thumbnail_b64: params.inline_thumbnail_b64,
        waveform_peaks: Vec::new(),
        segments: ranges,
    };

    Ok(PackedEncryptedMedia { r2_blob, manifest })
}

/// Encrypts a voice note audio blob (e.g., Opus/M4A) into a single-segment R2 object
/// alongside precomputed waveform bars for instant offline UI rendering.
pub fn pack_encrypted_voice_note(
    audio_bytes: &[u8],
    object_key: String,
    object_id: [u8; 16],
    media_key: [u8; 32],
    mime_type: String,
    duration_ms: u32,
    waveform_peaks: Vec<u8>,
) -> Result<PackedEncryptedMedia, MediaCryptoError> {
    let mut r2_blob = Vec::with_capacity(audio_bytes.len() + 16);
    let mut ranges = Vec::with_capacity(1);
    encrypt_and_append(
        &mut r2_blob,
        &mut ranges,
        audio_bytes,
        0,
        1,
        MediaSegmentKind::AudioBlob,
        duration_ms,
        &media_key,
        &object_id,
    )?;

    let digest = Sha256::digest(&r2_blob);
    let manifest = EncryptedMediaManifest {
        version: 1,
        object_key,
        object_id_hex: hex::encode(object_id),
        media_key_b64: B64.encode(media_key),
        mime_type,
        total_ciphertext_bytes: r2_blob.len() as u64,
        sha256_hex: hex::encode(digest),
        duration_ms,
        width: None,
        height: None,
        inline_thumbnail_b64: None,
        waveform_peaks,
        segments: ranges,
    };

    Ok(PackedEncryptedMedia { r2_blob, manifest })
}

#[allow(clippy::too_many_arguments)]
fn encrypt_and_append(
    r2_blob: &mut Vec<u8>,
    ranges: &mut Vec<MediaSegmentRange>,
    plaintext: &[u8],
    segment_index: u32,
    total_segments: u32,
    kind: MediaSegmentKind,
    duration_ms: u32,
    media_key: &[u8; 32],
    object_id: &[u8; 16],
) -> Result<(), MediaCryptoError> {
    let (mut key, mut nonce_bytes) =
        derive_segment_key_and_nonce(media_key, object_id, segment_index)?;
    let aad = build_segment_aad(object_id, segment_index, total_segments, kind);

    let cipher = XChaCha20Poly1305::new((&key).into());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext,
                aad: &aad,
            },
        )
        .map_err(|_| MediaCryptoError::EncryptFailed)?;

    key.zeroize();
    nonce_bytes.zeroize();

    let byte_offset = r2_blob.len() as u64;
    let ciphertext_len = ciphertext.len() as u32;
    r2_blob.extend_from_slice(&ciphertext);

    ranges.push(MediaSegmentRange {
        index: segment_index,
        kind,
        byte_offset,
        ciphertext_len,
        plaintext_len: plaintext.len() as u32,
        duration_ms,
    });
    Ok(())
}

/// Computes the exact HTTP `Range: bytes=start-end` header value for a single segment,
/// enabling instant startup and O(1) scrubbing directly against Cloudflare R2.
pub fn segment_http_range(
    manifest: &EncryptedMediaManifest,
    segment_index: u32,
) -> Result<(u64, u64), MediaCryptoError> {
    let seg = manifest
        .segments
        .get(segment_index as usize)
        .ok_or(MediaCryptoError::SegmentOutOfRange(segment_index))?;
    let start = seg.byte_offset;
    let end = start + u64::from(seg.ciphertext_len).saturating_sub(1);
    Ok((start, end))
}

/// Decrypts a single fetched ciphertext segment on the fly in memory (zero plaintext disk writes).
pub fn decrypt_media_segment(
    manifest: &EncryptedMediaManifest,
    segment_index: u32,
    ciphertext_slice: &[u8],
) -> Result<Vec<u8>, MediaCryptoError> {
    let seg = manifest
        .segments
        .get(segment_index as usize)
        .ok_or(MediaCryptoError::SegmentOutOfRange(segment_index))?;
    if ciphertext_slice.len() != seg.ciphertext_len as usize {
        return Err(MediaCryptoError::LengthMismatch {
            expected: seg.ciphertext_len as usize,
            actual: ciphertext_slice.len(),
        });
    }

    let mut media_key_vec = B64
        .decode(manifest.media_key_b64.trim())
        .map_err(|_| MediaCryptoError::InvalidKey)?;
    if media_key_vec.len() != 32 {
        media_key_vec.zeroize();
        return Err(MediaCryptoError::InvalidKey);
    }
    let mut media_key = [0u8; 32];
    media_key.copy_from_slice(&media_key_vec);
    media_key_vec.zeroize();

    let obj_vec = hex::decode(manifest.object_id_hex.trim())
        .map_err(|_| MediaCryptoError::InvalidKey)?;
    let object_id: [u8; 16] = obj_vec
        .try_into()
        .map_err(|_| MediaCryptoError::InvalidKey)?;

    let (mut key, mut nonce_bytes) =
        derive_segment_key_and_nonce(&media_key, &object_id, segment_index)?;
    media_key.zeroize();

    let aad = build_segment_aad(
        &object_id,
        segment_index,
        manifest.segments.len() as u32,
        seg.kind,
    );

    let cipher = XChaCha20Poly1305::new((&key).into());
    let nonce = XNonce::from_slice(&nonce_bytes);
    let plaintext = cipher
        .decrypt(
            nonce,
            Payload {
                msg: ciphertext_slice,
                aad: &aad,
            },
        )
        .map_err(|_| MediaCryptoError::DecryptFailed)?;

    key.zeroize();
    nonce_bytes.zeroize();
    Ok(plaintext)
}

/// Quantizes raw PCM samples (f32 in -1.0..=1.0) into `bars` waveform peaks (0..=100).
pub fn compute_waveform_peaks(samples: &[f32], bars: usize) -> Vec<u8> {
    if samples.is_empty() || bars == 0 {
        return vec![0; bars];
    }
    let chunk_size = (samples.len() / bars).max(1);
    (0..bars)
        .map(|i| {
            let start = i * chunk_size;
            let end = ((i + 1) * chunk_size).min(samples.len());
            if start >= samples.len() {
                return 0;
            }
            let peak = samples[start..end]
                .iter()
                .map(|s| s.abs().clamp(0.0, 1.0))
                .fold(0.0f32, f32::max);
            (peak * 100.0).round() as u8
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_box(tag: &[u8; 4], payload: &[u8]) -> Vec<u8> {
        let len = (8 + payload.len()) as u32;
        let mut out = Vec::with_capacity(len as usize);
        out.extend_from_slice(&len.to_be_bytes());
        out.extend_from_slice(tag);
        out.extend_from_slice(payload);
        out
    }

    fn sample_fmp4() -> Vec<u8> {
        let mut stream = Vec::new();
        stream.extend_from_slice(&make_box(b"ftyp", b"isom\x00\x00\x02\x00isomiso6mp41"));
        stream.extend_from_slice(&make_box(b"moov", b"mock-moov-track-headers-h264-aac"));
        stream.extend_from_slice(&make_box(b"moof", b"frag-0-hdr"));
        stream.extend_from_slice(&make_box(b"mdat", b"frag-0-keyframe-video-data"));
        stream.extend_from_slice(&make_box(b"moof", b"frag-1-hdr"));
        stream.extend_from_slice(&make_box(b"mdat", b"frag-1-keyframe-video-data"));
        stream
    }

    #[test]
    fn pack_and_random_access_decrypt_fmp4_segments() {
        let raw = sample_fmp4();
        let packed = pack_encrypted_fmp4(
            &raw,
            VideoPackParams {
                object_key: "blobs/01JTESTVIDEO".into(),
                object_id: [0x11u8; 16],
                media_key: [0xABu8; 32],
                mime_type: "video/mp4".into(),
                duration_ms: 4000,
                width: Some(1280),
                height: Some(720),
                inline_thumbnail_b64: Some("thumb".into()),
            },
        )
        .unwrap();

        assert_eq!(packed.manifest.segments.len(), 3); // init + 2 media segments
        assert_eq!(packed.manifest.segments[0].kind, MediaSegmentKind::Init);
        assert_eq!(packed.manifest.segments[1].kind, MediaSegmentKind::Media);
        assert_eq!(packed.manifest.segments[2].kind, MediaSegmentKind::Media);

        // Random-access seek directly to segment 2 via HTTP Range calculation
        let (start, end) = segment_http_range(&packed.manifest, 2).unwrap();
        let slice = &packed.r2_blob[start as usize..=end as usize];
        let decrypted_seg2 = decrypt_media_segment(&packed.manifest, 2, slice).unwrap();
        assert!(decrypted_seg2.windows(10).any(|w| w == b"frag-1-hdr"));

        // Splicing segment 2 bytes as segment 1 must fail AAD check
        let mut fake_manifest = packed.manifest.clone();
        fake_manifest.segments[1].ciphertext_len = fake_manifest.segments[2].ciphertext_len;
        assert!(matches!(
            decrypt_media_segment(&fake_manifest, 1, slice),
            Err(MediaCryptoError::DecryptFailed)
        ));

        // Full reassembly matches original fMP4 byte-for-byte
        let mut rebuilt = Vec::new();
        for seg in &packed.manifest.segments {
            let (s, e) = segment_http_range(&packed.manifest, seg.index).unwrap();
            let pt = decrypt_media_segment(
                &packed.manifest,
                seg.index,
                &packed.r2_blob[s as usize..=e as usize],
            )
            .unwrap();
            rebuilt.extend_from_slice(&pt);
        }
        assert_eq!(rebuilt, raw);
    }

    #[test]
    fn voice_note_pack_and_waveform_quantization() {
        let peaks = compute_waveform_peaks(&[0.0, 0.5, -1.0, 0.25], 4);
        assert_eq!(peaks, vec![0, 50, 100, 25]);

        let packed = pack_encrypted_voice_note(
            b"ogg-opus-voice-bytes",
            "blobs/01JVOICE".into(),
            [0x22u8; 16],
            [0xCDu8; 32],
            "audio/ogg".into(),
            3200,
            peaks.clone(),
        )
        .unwrap();
        assert_eq!(packed.manifest.waveform_peaks, peaks);
        let pt = decrypt_media_segment(&packed.manifest, 0, &packed.r2_blob).unwrap();
        assert_eq!(pt, b"ogg-opus-voice-bytes");
    }
}
