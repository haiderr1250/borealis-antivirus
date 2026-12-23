# Makes the app icon, installer pictures and animated in-app logo from assets\welcome.gif.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$out = Join-Path (Split-Path $PSScriptRoot) 'assets'
$gif = [Drawing.Image]::FromFile("$out\welcome.gif")
$time = [Drawing.Imaging.FrameDimension]::Time
$count = $gif.GetFrameCount($time)
$size = $gif.Width
$cols = 8
$rows = [int][Math]::Ceiling($count / $cols)
$atlas = New-Object Drawing.Bitmap ($cols * $size), ($rows * $size)
$ag = [Drawing.Graphics]::FromImage($atlas)
$best = $null; $bestScore = -1
for ($i = 0; $i -lt $count; $i++) {
    [void]$gif.SelectActiveFrame($time, $i)
    $f = New-Object Drawing.Bitmap $size, $size
    $g = [Drawing.Graphics]::FromImage($f); $g.DrawImage($gif, 0, 0, $size, $size); $g.Dispose()
    $ag.DrawImage($f, ($i % $cols) * $size, [int][Math]::Floor($i / $cols) * $size, $size, $size)
    $bg = $f.GetPixel(0, 0); $score = 0; $x0 = $size; $y0 = $size; $x1 = 0; $y1 = 0
    for ($y = 0; $y -lt $size; $y += 2) { for ($x = 0; $x -lt $size; $x += 2) {
        $p = $f.GetPixel($x, $y)
        $d = [Math]::Abs($p.R - $bg.R) + [Math]::Abs($p.G - $bg.G) + [Math]::Abs($p.B - $bg.B)
        if ($d -gt 60) {
            $score += $d
            $x0 = [Math]::Min($x0, $x); $y0 = [Math]::Min($y0, $y); $x1 = [Math]::Max($x1, $x); $y1 = [Math]::Max($y1, $y)
        }
    } }
    if ($score -gt $bestScore) { $bestScore = $score; $best = $f; $box = @($x0, $y0, $x1, $y1); $bestIndex = $i }
}
$atlas.Save("$out\logo-atlas.png", [Drawing.Imaging.ImageFormat]::Png)

# Square crop around the artwork with a small margin, so it stays readable at 16 px.
$side = [Math]::Min($size, [Math]::Max($box[2] - $box[0], $box[3] - $box[1]) + 14)
$cx = ($box[0] + $box[2]) / 2; $cy = ($box[1] + $box[3]) / 2
$sx = [int][Math]::Max(0, [Math]::Min($size - $side, $cx - $side / 2))
$sy = [int][Math]::Max(0, [Math]::Min($size - $side, $cy - $side / 2))
$src = New-Object Drawing.Rectangle $sx, $sy, ([int]$side), ([int]$side)

function Draw-Logo($g, [int]$x, [int]$y, [int]$n) {
    $g.SmoothingMode = 'AntiAlias'; $g.InterpolationMode = 'HighQualityBicubic'; $g.PixelOffsetMode = 'HighQuality'
    $t = New-Object Drawing.Bitmap $n, $n
    $tg = [Drawing.Graphics]::FromImage($t); $tg.InterpolationMode = 'HighQualityBicubic'; $tg.PixelOffsetMode = 'HighQuality'
    $tg.DrawImage($best, (New-Object Drawing.Rectangle 0, 0, $n, $n), $src, 'Pixel'); $tg.Dispose()
    $r = [Math]::Max(4, [int]($n * .44))
    $p = New-Object Drawing.Drawing2D.GraphicsPath
    $p.AddArc($x, $y, $r, $r, 180, 90); $p.AddArc($x + $n - $r, $y, $r, $r, 270, 90)
    $p.AddArc($x + $n - $r, $y + $n - $r, $r, $r, 0, 90); $p.AddArc($x, $y + $n - $r, $r, $r, 90, 90); $p.CloseFigure()
    $brush = New-Object Drawing.TextureBrush $t
    $brush.TranslateTransform($x, $y)
    $g.FillPath($brush, $p)
}

$sizes = 16, 24, 32, 48, 64, 256
$images = foreach ($n in $sizes) {
    $b = New-Object Drawing.Bitmap $n, $n
    $g = [Drawing.Graphics]::FromImage($b); Draw-Logo $g 0 0 $n
    $m = New-Object IO.MemoryStream; $b.Save($m, [Drawing.Imaging.ImageFormat]::Png)
    , $m.ToArray()
}
$w = New-Object IO.BinaryWriter ([IO.File]::Create("$out\borealis.ico"))
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $dim = [byte]($sizes[$i] % 256)
    $w.Write($dim); $w.Write($dim); $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$images[$i].Length); $w.Write([uint32]$offset); $offset += $images[$i].Length
}
foreach ($d in $images) { $w.Write([byte[]]$d) }
$w.Close()

function New-Picture($width, $height, $color) {
    $b = New-Object Drawing.Bitmap $width, $height, ([Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $g = [Drawing.Graphics]::FromImage($b); $g.Clear($color); $g.SmoothingMode = 'AntiAlias'
    $b, $g
}
$b, $g = New-Picture 328 628 ([Drawing.ColorTranslator]::FromHtml('#080D17'))
$i = 0
foreach ($c in '#916CFF', '#42BFFF', '#43EAB0') {
    foreach ($width in 90, 55, 25) {
        $o = 90 + 55 * $i
        $pen = New-Object Drawing.Pen ([Drawing.Color]::FromArgb(28, [Drawing.ColorTranslator]::FromHtml($c))), ([single]$width)
        $g.DrawBezier($pen, -40, ($o + 60), 110, ($o - 80), 200, ($o + 120), 370, ($o - 20))
    }
    $i++
}
Draw-Logo $g 74 230 180
$b.Save("$out\wizard-large.bmp", [Drawing.Imaging.ImageFormat]::Bmp)
$b, $g = New-Picture 116 116 ([Drawing.Color]::White)
Draw-Logo $g 6 6 104
$b.Save("$out\wizard-small.bmp", [Drawing.Imaging.ImageFormat]::Bmp)
"Icon from frame $bestIndex, crop $src; atlas ${cols}x$rows, $count frames"
