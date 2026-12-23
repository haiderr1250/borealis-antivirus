//! DirectX 11 renderer: aurora background, Gaussian blur for the glass, and Dear ImGui drawing.
use anyhow::{Context, Result, bail};
use imgui::{DrawCmd, DrawCmdParams, DrawData, TextureId};
use windows::Win32::Foundation::{HMODULE, HWND, RECT};
use windows::Win32::Graphics::Direct3D::Fxc::D3DCompile;
use windows::Win32::Graphics::Direct3D::*;
use windows::Win32::Graphics::Direct3D11::*;
use windows::Win32::Graphics::Dxgi::Common::*;
use windows::Win32::Graphics::Dxgi::*;
use windows::core::{Interface, PCSTR, s};

const HLSL: &str = include_str!("shaders.hlsl");
pub const TEX_BLUR: TextureId = TextureId::new(1);
pub const TEX_LOGO: TextureId = TextureId::new(2);

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Params { size: [f32; 2], time: f32, light: f32, dir: [f32; 2], pad: [f32; 2] }

struct Target { rtv: ID3D11RenderTargetView, srv: ID3D11ShaderResourceView, w: u32, h: u32 }

pub struct Gfx {
    dev: ID3D11Device,
    ctx: ID3D11DeviceContext,
    swap: IDXGISwapChain,
    back: Option<ID3D11RenderTargetView>,
    pub size: (u32, u32),
    pub want: bool,
    pub shot: Option<(u32, u32, Vec<u8>)>,
    scene: Option<Target>,
    blur: Option<(Target, Target)>,
    vs_full: ID3D11VertexShader,
    vs_ui: ID3D11VertexShader,
    ps: [ID3D11PixelShader; 4],
    layout: ID3D11InputLayout,
    cb: ID3D11Buffer,
    sampler: ID3D11SamplerState,
    blend: ID3D11BlendState,
    raster: ID3D11RasterizerState,
    font: Option<ID3D11ShaderResourceView>,
    logo: Option<ID3D11ShaderResourceView>,
    vb: Option<(ID3D11Buffer, usize)>,
    ib: Option<(ID3D11Buffer, usize)>,
    bg_ready: bool,
}

fn compile(entry: PCSTR, target: PCSTR) -> Result<Vec<u8>> {
    let (mut blob, mut err) = (None, None);
    // SAFETY: the source pointer and length describe the same static string; blobs outlive their reads.
    unsafe {
        let r = D3DCompile(HLSL.as_ptr().cast(), HLSL.len(), None, None, None, entry, target, 0, 0, &mut blob, Some(&mut err));
        let bytes = |b: &ID3DBlob| std::slice::from_raw_parts(b.GetBufferPointer() as *const u8, b.GetBufferSize()).to_vec();
        if r.is_err() { bail!("shader: {}", err.map(|e| String::from_utf8_lossy(&bytes(&e)).into_owned()).unwrap_or_default()) }
        Ok(bytes(&blob.context("no shader output")?))
    }
}

// SAFETY for every `unsafe` block below: these are plain Direct3D calls. All pointers refer to
// locals that outlive the call, and COM objects are reference-counted by `windows`.
impl Gfx {
    pub fn new(hwnd: HWND) -> Result<Self> {
        let desc = DXGI_SWAP_CHAIN_DESC {
            BufferDesc: DXGI_MODE_DESC { Format: DXGI_FORMAT_R8G8B8A8_UNORM, ..Default::default() },
            SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
            BufferUsage: DXGI_USAGE_RENDER_TARGET_OUTPUT,
            BufferCount: 2,
            OutputWindow: hwnd,
            Windowed: true.into(),
            SwapEffect: DXGI_SWAP_EFFECT_FLIP_DISCARD,
            ..Default::default()
        };
        let mut made = None;
        // WARP is Windows' software renderer: it keeps the app usable without a graphics driver.
        for kind in [D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP] {
            let (mut swap, mut dev, mut ctx) = (None, None, None);
            let r = unsafe {
                D3D11CreateDeviceAndSwapChain(None, kind, HMODULE::default(), D3D11_CREATE_DEVICE_BGRA_SUPPORT, Some(&[D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0]),
                    D3D11_SDK_VERSION, Some(&desc), Some(&mut swap), Some(&mut dev), None, Some(&mut ctx))
            };
            if r.is_ok() { made = Some((swap.unwrap(), dev.unwrap(), ctx.unwrap())); break }
        }
        let (swap, dev, ctx) = made.context("DirectX 11 is not available")?;
        unsafe {
            let (vf, vu) = (compile(s!("vs_full"), s!("vs_4_0"))?, compile(s!("vs_ui"), s!("vs_4_0"))?);
            let (mut vs_full, mut vs_ui, mut layout) = (None, None, None);
            dev.CreateVertexShader(&vf, None, Some(&mut vs_full))?;
            dev.CreateVertexShader(&vu, None, Some(&mut vs_ui))?;
            let el = |name, format, offset| D3D11_INPUT_ELEMENT_DESC { SemanticName: name, Format: format, AlignedByteOffset: offset, InputSlotClass: D3D11_INPUT_PER_VERTEX_DATA, ..Default::default() };
            dev.CreateInputLayout(&[el(s!("POSITION"), DXGI_FORMAT_R32G32_FLOAT, 0), el(s!("TEXCOORD"), DXGI_FORMAT_R32G32_FLOAT, 8), el(s!("COLOR"), DXGI_FORMAT_R8G8B8A8_UNORM, 16)], &vu, Some(&mut layout))?;
            let mut ps = vec![];
            for e in [s!("ps_aurora"), s!("ps_blur"), s!("ps_copy"), s!("ps_ui")] {
                let mut p = None;
                dev.CreatePixelShader(&compile(e, s!("ps_4_0"))?, None, Some(&mut p))?;
                ps.push(p.unwrap());
            }
            let mut cb = None;
            dev.CreateBuffer(&D3D11_BUFFER_DESC { ByteWidth: size_of::<Params>() as u32, Usage: D3D11_USAGE_DEFAULT, BindFlags: D3D11_BIND_CONSTANT_BUFFER.0 as u32, ..Default::default() }, None, Some(&mut cb))?;
            let mut sampler = None;
            dev.CreateSamplerState(&D3D11_SAMPLER_DESC { Filter: D3D11_FILTER_MIN_MAG_MIP_LINEAR, AddressU: D3D11_TEXTURE_ADDRESS_CLAMP, AddressV: D3D11_TEXTURE_ADDRESS_CLAMP, AddressW: D3D11_TEXTURE_ADDRESS_CLAMP, MaxLOD: f32::MAX, ComparisonFunc: D3D11_COMPARISON_ALWAYS, ..Default::default() }, Some(&mut sampler))?;
            let mut bd = D3D11_BLEND_DESC::default();
            bd.RenderTarget[0] = D3D11_RENDER_TARGET_BLEND_DESC {
                BlendEnable: true.into(), SrcBlend: D3D11_BLEND_SRC_ALPHA, DestBlend: D3D11_BLEND_INV_SRC_ALPHA, BlendOp: D3D11_BLEND_OP_ADD,
                SrcBlendAlpha: D3D11_BLEND_ONE, DestBlendAlpha: D3D11_BLEND_INV_SRC_ALPHA, BlendOpAlpha: D3D11_BLEND_OP_ADD, RenderTargetWriteMask: D3D11_COLOR_WRITE_ENABLE_ALL.0 as u8,
            };
            let (mut blend, mut raster) = (None, None);
            dev.CreateBlendState(&bd, Some(&mut blend))?;
            dev.CreateRasterizerState(&D3D11_RASTERIZER_DESC { FillMode: D3D11_FILL_SOLID, CullMode: D3D11_CULL_NONE, ScissorEnable: true.into(), DepthClipEnable: true.into(), ..Default::default() }, Some(&mut raster))?;
            let mut g = Self {
                dev, ctx, swap, back: None, size: (0, 0), scene: None, blur: None,
                vs_full: vs_full.unwrap(), vs_ui: vs_ui.unwrap(), ps: ps.try_into().ok().unwrap(), layout: layout.unwrap(),
                cb: cb.unwrap(), sampler: sampler.unwrap(), blend: blend.unwrap(), raster: raster.unwrap(),
                font: None, logo: None, vb: None, ib: None, bg_ready: false, want: false, shot: None,
            };
            let d = g.swap.GetDesc()?;
            g.resize(d.BufferDesc.Width, d.BufferDesc.Height)?;
            Ok(g)
        }
    }

    fn target(&self, w: u32, h: u32) -> Result<Target> {
        let (w, h) = (w.max(1), h.max(1));
        let (mut t, mut rtv, mut srv) = (None, None, None);
        unsafe {
            self.dev.CreateTexture2D(&tex_desc(w, h, D3D11_USAGE_DEFAULT, (D3D11_BIND_RENDER_TARGET.0 | D3D11_BIND_SHADER_RESOURCE.0) as u32, 0), None, Some(&mut t))?;
            let t = t.unwrap();
            self.dev.CreateRenderTargetView(&t, None, Some(&mut rtv))?;
            self.dev.CreateShaderResourceView(&t, None, Some(&mut srv))?;
        }
        Ok(Target { rtv: rtv.unwrap(), srv: srv.unwrap(), w, h })
    }

    pub fn resize(&mut self, w: u32, h: u32) -> Result<()> {
        if w == 0 || h == 0 || (self.size == (w, h) && self.back.is_some()) { return Ok(()) }
        self.back = None;
        unsafe {
            self.ctx.OMSetRenderTargets(None, None);
            self.swap.ResizeBuffers(0, w, h, DXGI_FORMAT_UNKNOWN, DXGI_SWAP_CHAIN_FLAG(0))?;
            let b: ID3D11Texture2D = self.swap.GetBuffer(0)?;
            let mut rtv = None;
            self.dev.CreateRenderTargetView(&b, None, Some(&mut rtv))?;
            self.back = rtv;
        }
        self.size = (w, h);
        self.scene = Some(self.target(w / 2, h / 2)?);
        self.blur = Some((self.target(w / 6, h / 6)?, self.target(w / 6, h / 6)?));
        self.bg_ready = false;
        Ok(())
    }

    fn texture(&self, w: u32, h: u32, rgba: &[u8]) -> Result<ID3D11ShaderResourceView> {
        anyhow::ensure!(rgba.len() >= w as usize * h as usize * 4, "texture data is too short");
        let (mut t, mut srv) = (None, None);
        unsafe {
            let data = D3D11_SUBRESOURCE_DATA { pSysMem: rgba.as_ptr().cast(), SysMemPitch: w * 4, SysMemSlicePitch: 0 };
            self.dev.CreateTexture2D(&tex_desc(w, h, D3D11_USAGE_IMMUTABLE, D3D11_BIND_SHADER_RESOURCE.0 as u32, 0), Some(&data), Some(&mut t))?;
            self.dev.CreateShaderResourceView(&t.unwrap(), None, Some(&mut srv))?;
        }
        srv.context("no texture view")
    }
    pub fn set_font(&mut self, w: u32, h: u32, rgba: &[u8]) -> Result<()> { self.font = Some(self.texture(w, h, rgba)?); Ok(()) }
    pub fn set_logo(&mut self, w: u32, h: u32, rgba: &[u8]) -> Result<()> { self.logo = Some(self.texture(w, h, rgba)?); Ok(()) }

    fn pass(&self, to: &ID3D11RenderTargetView, w: u32, h: u32, from: Option<&ID3D11ShaderResourceView>, ps: usize, mut p: Params) {
        p.size = [w as f32, h as f32];
        unsafe {
            let c = &self.ctx;
            c.PSSetShaderResources(0, Some(&[None]));
            c.OMSetRenderTargets(Some(&[Some(to.clone())]), None);
            c.RSSetViewports(Some(&[D3D11_VIEWPORT { Width: w as f32, Height: h as f32, MaxDepth: 1.0, ..Default::default() }]));
            c.RSSetState(None);
            c.OMSetBlendState(None, None, u32::MAX);
            c.UpdateSubresource(&self.cb, 0, None, (&raw const p).cast(), 0, 0);
            c.IASetInputLayout(None);
            c.IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_TRIANGLELIST);
            c.VSSetShader(&self.vs_full, None);
            c.PSSetShader(&self.ps[ps], None);
            c.PSSetConstantBuffers(0, Some(&[Some(self.cb.clone())]));
            c.PSSetSamplers(0, Some(&[Some(self.sampler.clone())]));
            c.PSSetShaderResources(0, Some(&[from.cloned()]));
            c.Draw(3, 0);
        }
    }

    /// `animate` false reuses the last background, which costs almost no GPU time.
    pub fn render(&mut self, draw: &DrawData, time: f32, light: f32, animate: bool, vsync: u32) -> Result<()> {
        let (Some(back), Some(scene), Some((a, b))) = (self.back.clone(), &self.scene, &self.blur) else { return Ok(()) };
        let base = Params { time, light, ..Default::default() };
        if animate || !self.bg_ready {
            self.pass(&scene.rtv, scene.w, scene.h, None, 0, base);
            let mut src = &scene.srv;
            for r in [1.0, 2.0] {
                self.pass(&a.rtv, a.w, a.h, Some(src), 1, Params { dir: [r, 0.0], ..base });
                self.pass(&b.rtv, b.w, b.h, Some(&a.srv), 1, Params { dir: [0.0, r], ..base });
                src = &b.srv;
            }
        }
        let (w, h) = self.size;
        self.pass(&back, w, h, Some(&scene.srv), 2, base);
        self.bg_ready = true;
        self.draw_ui(draw)?;
        // The back buffer is undefined after Present, so a wanted picture is taken first.
        if std::mem::take(&mut self.want) { self.shot = Some(self.capture()?) }
        unsafe { self.swap.Present(vsync, DXGI_PRESENT(0)).ok()? };
        Ok(())
    }
    pub fn invalidate(&mut self) { self.bg_ready = false }

    fn dynamic(&self, slot: &Option<(ID3D11Buffer, usize)>, need: usize, bind: D3D11_BIND_FLAG) -> Result<(ID3D11Buffer, usize)> {
        if let Some((b, n)) = slot && *n >= need { return Ok((b.clone(), *n)) }
        let n = (need * 3 / 2).max(65536);
        let mut b = None;
        unsafe { self.dev.CreateBuffer(&D3D11_BUFFER_DESC { ByteWidth: n as u32, Usage: D3D11_USAGE_DYNAMIC, BindFlags: bind.0 as u32, CPUAccessFlags: D3D11_CPU_ACCESS_WRITE.0 as u32, ..Default::default() }, None, Some(&mut b))? };
        Ok((b.unwrap(), n))
    }

    fn draw_ui(&mut self, d: &DrawData) -> Result<()> {
        if d.total_vtx_count <= 0 || d.total_idx_count <= 0 { return Ok(()) }
        let vb = self.dynamic(&self.vb, d.total_vtx_count as usize * size_of::<imgui::DrawVert>(), D3D11_BIND_VERTEX_BUFFER)?;
        let ib = self.dynamic(&self.ib, d.total_idx_count as usize * size_of::<imgui::DrawIdx>(), D3D11_BIND_INDEX_BUFFER)?;
        self.vb = Some(vb.clone());
        self.ib = Some(ib.clone());
        unsafe {
            let c = &self.ctx;
            let (mut mv, mut mi) = (D3D11_MAPPED_SUBRESOURCE::default(), D3D11_MAPPED_SUBRESOURCE::default());
            c.Map(&vb.0, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mv))?;
            if let Err(e) = c.Map(&ib.0, 0, D3D11_MAP_WRITE_DISCARD, 0, Some(&mut mi)) { c.Unmap(&vb.0, 0); return Err(e.into()) }
            let (mut v, mut i) = (mv.pData as *mut imgui::DrawVert, mi.pData as *mut imgui::DrawIdx);
            for l in d.draw_lists() {
                // Both buffers were sized from the totals of these same lists.
                std::ptr::copy_nonoverlapping(l.vtx_buffer().as_ptr(), v, l.vtx_buffer().len());
                std::ptr::copy_nonoverlapping(l.idx_buffer().as_ptr(), i, l.idx_buffer().len());
                v = v.add(l.vtx_buffer().len());
                i = i.add(l.idx_buffer().len());
            }
            c.Unmap(&vb.0, 0);
            c.Unmap(&ib.0, 0);
            let p = Params { size: d.display_size, ..Default::default() };
            c.UpdateSubresource(&self.cb, 0, None, (&raw const p).cast(), 0, 0);
            c.IASetInputLayout(&self.layout);
            c.IASetVertexBuffers(0, 1, Some(&Some(vb.0.clone())), Some(&(size_of::<imgui::DrawVert>() as u32)), Some(&0));
            c.IASetIndexBuffer(&ib.0, if size_of::<imgui::DrawIdx>() == 2 { DXGI_FORMAT_R16_UINT } else { DXGI_FORMAT_R32_UINT }, 0);
            c.VSSetShader(&self.vs_ui, None);
            c.VSSetConstantBuffers(0, Some(&[Some(self.cb.clone())]));
            c.PSSetShader(&self.ps[3], None);
            c.OMSetBlendState(&self.blend, None, u32::MAX);
            c.RSSetState(&self.raster);
            let blur = self.blur.as_ref().map(|b| b.1.srv.clone());
            let (mut vo, mut io) = (0, 0);
            for l in d.draw_lists() {
                for cmd in l.commands() {
                    let DrawCmd::Elements { count, cmd_params: DrawCmdParams { clip_rect: r, texture_id, vtx_offset, idx_offset, .. } } = cmd else { continue };
                    if r[2] <= r[0] || r[3] <= r[1] { continue }
                    c.RSSetScissorRects(Some(&[RECT { left: r[0] as i32, top: r[1] as i32, right: r[2].ceil() as i32, bottom: r[3].ceil() as i32 }]));
                    let srv = match texture_id { TEX_BLUR => blur.clone(), TEX_LOGO => self.logo.clone(), _ => self.font.clone() };
                    c.PSSetShaderResources(0, Some(&[srv]));
                    c.DrawIndexed(count as u32, (io + idx_offset) as u32, (vo + vtx_offset) as i32);
                }
                vo += l.vtx_buffer().len();
                io += l.idx_buffer().len();
            }
        }
        Ok(())
    }

    /// Copies Borealis' own window contents (never the desktop) for the automated self-test.
    fn capture(&self) -> Result<(u32, u32, Vec<u8>)> {
        let (w, h) = self.size;
        let mut t = None;
        unsafe {
            let back: ID3D11Texture2D = self.swap.GetBuffer(0)?;
            self.dev.CreateTexture2D(&tex_desc(w, h, D3D11_USAGE_STAGING, 0, D3D11_CPU_ACCESS_READ.0 as u32), None, Some(&mut t))?;
            let t = t.unwrap();
            self.ctx.CopyResource(&t.cast::<ID3D11Resource>()?, &back.cast::<ID3D11Resource>()?);
            let mut m = D3D11_MAPPED_SUBRESOURCE::default();
            self.ctx.Map(&t, 0, D3D11_MAP_READ, 0, Some(&mut m))?;
            let mut out = Vec::with_capacity((w * h * 4) as usize);
            for y in 0..h as usize {
                out.extend_from_slice(std::slice::from_raw_parts((m.pData as *const u8).add(y * m.RowPitch as usize), w as usize * 4));
            }
            self.ctx.Unmap(&t, 0);
            out.chunks_exact_mut(4).for_each(|p| p[3] = 255);
            Ok((w, h, out))
        }
    }
}

fn tex_desc(w: u32, h: u32, usage: D3D11_USAGE, bind: u32, cpu: u32) -> D3D11_TEXTURE2D_DESC {
    D3D11_TEXTURE2D_DESC {
        Width: w, Height: h, MipLevels: 1, ArraySize: 1, Format: DXGI_FORMAT_R8G8B8A8_UNORM,
        SampleDesc: DXGI_SAMPLE_DESC { Count: 1, Quality: 0 }, Usage: usage, BindFlags: bind, CPUAccessFlags: cpu, MiscFlags: 0,
    }
}

