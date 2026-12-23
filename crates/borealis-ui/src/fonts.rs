//! Fonts, logo and Dear ImGui style. Fonts are read from Windows, so none are shipped.
use crate::gfx::Gfx;
use crate::ui::{Fonts, ICON_RANGES};
use anyhow::{Context as _, Result, bail};
use imgui::{Context, FontConfig, FontGlyphRanges, FontId, FontSource, StyleColor};

static TEXT: &[u32] = &[0x20, 0x17F, 0x370, 0x3FF, 0x400, 0x52F, 0x2010, 0x205E, 0x20A0, 0x20BF, 0x2190, 0x2199, 0];
static LATIN: &[u32] = &[0x20, 0xFF, 0];

fn font_file(names: &[&str]) -> Result<Vec<u8>> {
    let dir = std::path::PathBuf::from(std::env::var_os("WINDIR").context("WINDIR is not set")?).join("Fonts");
    for n in names { if let Ok(b) = std::fs::read(dir.join(n)) { return Ok(b) } }
    bail!("Windows font not found: {}", names.join(", "))
}

/// Builds every font at the monitor's scale `s` and uploads the texture.
pub fn load(ctx: &mut Context, gfx: &mut Gfx, s: f32) -> Result<Fonts> {
    let regular = font_file(&["SegUIVar.ttf", "segoeui.ttf"])?;
    let semibold = font_file(&["seguisb.ttf", "segoeuib.ttf", "segoeui.ttf"])?;
    let mono = font_file(&["consola.ttf", "cour.ttf"])?;
    let icons = font_file(&["SegoeIcons.ttf", "segmdl2.ttf"])?;
    let atlas = ctx.fonts();
    atlas.clear();
    let mut add = |data: &[u8], px: f32, ranges: &'static [u32]| -> FontId {
        let config = FontConfig { oversample_h: 2, oversample_v: 1, glyph_ranges: FontGlyphRanges::from_slice(ranges), ..Default::default() };
        atlas.add_font(&[FontSource::TtfData { data, size_pixels: (px * s).round(), config: Some(config) }])
    };
    let fonts = Fonts {
        body: add(&regular, 18.0, TEXT), bold: add(&semibold, 18.0, TEXT), title: add(&semibold, 28.0, LATIN), huge: add(&semibold, 40.0, LATIN),
        small: add(&regular, 15.0, TEXT), mono: add(&mono, 15.0, TEXT), icon: add(&icons, 17.0, ICON_RANGES), icon_big: add(&icons, 34.0, ICON_RANGES),
    };
    let t = atlas.build_rgba32_texture();
    gfx.set_font(t.width, t.height, t.data)?;
    Ok(fonts)
}

pub fn logo(gfx: &mut Gfx) -> Result<()> {
    let mut d = png::Decoder::new(std::io::Cursor::new(include_bytes!("../../../assets/logo-atlas.png")));
    d.set_transformations(png::Transformations::EXPAND | png::Transformations::STRIP_16 | png::Transformations::ALPHA);
    let mut r = d.read_info()?;
    let mut buf = vec![0; r.output_buffer_size().context("logo is too large")?];
    let i = r.next_frame(&mut buf)?;
    if i.color_type != png::ColorType::Rgba { bail!("logo is not RGBA") }
    gfx.set_logo(i.width, i.height, &buf)
}

pub fn style(ctx: &mut Context, s: f32, light: bool) {
    let st = ctx.style_mut();
    let ink = if light { [0.08, 0.13, 0.20] } else { [0.94, 0.96, 1.0] };
    let c = |a: f32| [ink[0], ink[1], ink[2], a];
    st.frame_rounding = 10.0 * s;
    st.popup_rounding = 14.0 * s;
    st.scrollbar_rounding = 8.0 * s;
    st.grab_rounding = 8.0 * s;
    st.scrollbar_size = 9.0 * s;
    st.frame_padding = [12.0 * s, 7.0 * s];
    st.item_spacing = [0.0; 2];
    st.frame_border_size = 1.0;
    st.child_border_size = 0.0;
    st.popup_border_size = 1.0;
    for (k, v) in [
        (StyleColor::Text, c(1.0)), (StyleColor::TextDisabled, c(0.45)), (StyleColor::ChildBg, [0.0; 4]), (StyleColor::Border, c(0.13)),
        (StyleColor::PopupBg, if light { [0.96, 0.98, 1.0, 0.98] } else { [0.075, 0.115, 0.17, 0.98] }),
        (StyleColor::FrameBg, c(0.06)), (StyleColor::FrameBgHovered, c(0.10)), (StyleColor::FrameBgActive, c(0.13)),
        (StyleColor::ScrollbarBg, [0.0; 4]), (StyleColor::ScrollbarGrab, c(0.18)), (StyleColor::ScrollbarGrabHovered, c(0.30)), (StyleColor::ScrollbarGrabActive, c(0.42)),
        (StyleColor::TextSelectedBg, [0.26, 0.75, 1.0, 0.35]), (StyleColor::NavHighlight, [0.26, 0.92, 0.69, 0.9]),
        (StyleColor::ModalWindowDimBg, [0.0, 0.02, 0.05, 0.55]),
    ] { st[k] = v }
}
