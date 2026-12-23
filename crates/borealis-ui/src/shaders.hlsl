cbuffer Params : register(b0) { float2 size; float time; float light; float2 dir; float2 pad; };
Texture2D tex0 : register(t0);
SamplerState smp : register(s0);

struct FS { float4 pos : SV_POSITION; float2 uv : TEXCOORD0; };

FS vs_full(uint id : SV_VertexID) {
    FS o;
    o.uv = float2((id << 1) & 2, id & 2);
    o.pos = float4(o.uv * float2(2, -2) + float2(-1, 1), 0, 1);
    return o;
}

float hash(float2 p) { return frac(sin(dot(p, float2(127.1, 311.7))) * 43758.5453); }
float noise(float2 p) {
    float2 i = floor(p), f = frac(p);
    f = f * f * (3 - 2 * f);
    return lerp(lerp(hash(i), hash(i + float2(1, 0)), f.x), lerp(hash(i + float2(0, 1)), hash(i + float2(1, 1)), f.x), f.y);
}
float fbm(float2 p) { return noise(p) * .55 + noise(p * 2.1 + 7) * .3 + noise(p * 4.3 + 19) * .15; }

float curtain(float2 uv, float base, float seed, float t) {
    float wave = base + (fbm(float2(uv.x * 1.7 + seed, t * .10 + seed)) - .5) * .42;
    float d = uv.y - wave;
    // Sharp lower edge and a long upward fade, like real northern lights.
    float band = d > 0 ? exp(-d * 15) : exp(d * 4.2);
    float rays = .55 + .45 * noise(float2(uv.x * 22 + seed * 9 + t * .12, uv.y * 1.3));
    return band * rays;
}

float4 ps_aurora(FS i) : SV_TARGET {
    float2 uv = i.uv;
    float t = time;
    float3 dark = lerp(float3(.031, .051, .090), float3(.063, .094, .153), uv.y);
    float3 pale = lerp(float3(.90, .94, .98), float3(.96, .97, .99), uv.y);
    float3 c = lerp(dark, pale, light);
    float3 green = float3(.263, .918, .690), blue = float3(.259, .749, 1), purple = float3(.569, .424, 1);
    float a = curtain(uv, .30, 1.3, t), b = curtain(uv, .46, 5.1, t * 1.2), p = curtain(uv, .18, 9.7, t * .8);
    float3 glow = green * a * .42 + blue * b * .28 + purple * p * .40;
    c = lerp(c + glow * .75, c * (1 - .30 * saturate(a + b + p)) + glow * .30, light);
    float2 cell = floor(uv * size / 3);
    float star = step(.9985, hash(cell)) * (.4 + .3 * sin(t + hash(cell + 3) * 40));
    c += star * (1 - light) * saturate(1 - uv.y * 1.3);
    c += (hash(uv * size + t) - .5) / 255;
    return float4(c, 1);
}

float4 ps_blur(FS i) : SV_TARGET {
    static const float w[5] = { .227027, .194595, .121622, .054054, .016216 };
    float2 px = dir / size;
    float3 c = tex0.Sample(smp, i.uv).rgb * w[0];
    [unroll] for (int k = 1; k < 5; k++)
        c += (tex0.Sample(smp, i.uv + px * k * 1.6).rgb + tex0.Sample(smp, i.uv - px * k * 1.6).rgb) * w[k];
    return float4(c, 1);
}

float4 ps_copy(FS i) : SV_TARGET { return float4(tex0.Sample(smp, i.uv).rgb, 1); }

struct UV { float4 pos : SV_POSITION; float4 col : COLOR0; float2 uv : TEXCOORD0; };
UV vs_ui(float2 pos : POSITION, float2 uv : TEXCOORD0, float4 col : COLOR0) {
    UV o;
    o.pos = float4(pos.x / size.x * 2 - 1, 1 - pos.y / size.y * 2, 0, 1);
    o.col = col; o.uv = uv;
    return o;
}
float4 ps_ui(UV i) : SV_TARGET { return i.col * tex0.Sample(smp, i.uv); }
