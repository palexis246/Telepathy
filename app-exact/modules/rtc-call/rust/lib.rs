use super::api::{
    Context, EndCallSessionArgs, Operations, RotateSFrameKeyArgs, SetCallControlsArgs,
    StartCallSessionArgs,
};

#[derive(Default)]
pub struct Provider {
    active_call: Option<String>,
}

impl Operations for Provider {
    fn start_call_session(
        &mut self,
        _: &Context,
        args: StartCallSessionArgs,
    ) -> Result<String, String> {
        self.active_call = Some(args.call_id.clone());
        let mode = if args.with_video { "video" } else { "audio" };
        Ok(format!(
            "desktop-rtc-active:{}:{}:{mode}:sframe={}",
            args.call_id, args.provider, args.sframe_key_fingerprint
        ))
    }

    fn rotate_s_frame_key(
        &mut self,
        _: &Context,
        args: RotateSFrameKeyArgs,
    ) -> Result<String, String> {
        let epoch = args.next_epoch.max(0.0) as u64;
        Ok(format!(
            "desktop-sframe-rotated:{}:ep={epoch}:fp={}",
            args.call_id, args.sframe_key_fingerprint
        ))
    }

    fn set_call_controls(
        &mut self,
        _: &Context,
        args: SetCallControlsArgs,
    ) -> Result<String, String> {
        Ok(format!(
            "desktop-rtc-controls:{}:muted={}:cam={}",
            args.call_id, args.muted, args.camera_on
        ))
    }

    fn end_call_session(
        &mut self,
        _: &Context,
        args: EndCallSessionArgs,
    ) -> Result<String, String> {
        self.active_call = None;
        Ok(format!("desktop-rtc-ended:{}", args.call_id))
    }
}
