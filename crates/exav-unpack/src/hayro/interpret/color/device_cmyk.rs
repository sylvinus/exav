use super::ToRgb;
use super::icc::ICCProfile;
use std::sync::LazyLock;

#[derive(Debug, Clone)]
pub(crate) struct DeviceCmyk;

impl ToRgb for DeviceCmyk {
    fn convert(&self, input: &[u8], output: &mut [u8]) -> Option<()> {
        CMYK_TRANSFORM.convert(input, output)
    }
}

/// The profile DeviceCMYK is shown with.
pub(super) const DEVICE_CMYK_PROFILE: &[u8] =
    include_bytes!("../assets/CGATS001Compat-v2-micro.icc");

static CMYK_TRANSFORM: LazyLock<ICCProfile> =
    LazyLock::new(|| ICCProfile::new(DEVICE_CMYK_PROFILE, 4).unwrap());
