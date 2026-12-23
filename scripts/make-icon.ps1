# Draws the shield icon with the B, the installer pictures and the in-app logo sheet.
# The animated logo on the Updates page comes from assets\welcome.gif.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$out = Join-Path (Split-Path $PSScriptRoot) 'assets'

function New-Shield([single]$x, [single]$y, [single]$n, [single]$inset) {
    # Points are on a 100 x 100 grid; inset shrinks the shield towards its middle.
    $k = (100 - 2 * $inset) / 100
    $q = foreach ($a in @(50,3), @(62,12), @(77,16), @(91,17), @(92,52), @(80,82), @(50,97), @(20,82), @(8,52), @(9,17), @(23,16), @(38,12), @(50,3)) {
        New-Object Drawing.PointF ([single]($x + (50 + ($a[0] - 50) * $k) * $n / 100)), ([single]($y + (50 + ($a[1] - 50) * $k) * $n / 100))
    }
    $path = New-Object Drawing.Drawing2D.GraphicsPath
    $path.AddBezier($q[0], $q[1], $q[2], $q[3])
    $path.AddBezier($q[3], $q[4], $q[5], $q[6])
    $path.AddBezier($q[6], $q[7], $q[8], $q[9])
    $path.AddBezier($q[9], $q[10], $q[11], $q[12])
    $path.CloseFigure()
    , $path
}

function Draw-Logo($g, [single]$x, [single]$y, [single]$n) {
    $g.SmoothingMode = 'AntiAlias'; $g.PixelOffsetMode = 'HighQuality'
    $box = New-Object Drawing.RectangleF ($x - 1), ($y - 1), ($n + 2), ($n + 2)
    $aurora = New-Object Drawing.Drawing2D.LinearGradientBrush $box, ([Drawing.Color]::Black), ([Drawing.Color]::Black), ([single]60)
    $mix = New-Object Drawing.Drawing2D.ColorBlend 3
    $mix.Colors = [Drawing.Color[]]('#43EAB0', '#2FA8F5', '#7D4DFF' | ForEach-Object { [Drawing.ColorTranslator]::FromHtml($_) })
    $mix.Positions = [single[]](0, .5, 1)
    $aurora.InterpolationColors = $mix
    $g.FillPath($aurora, (New-Shield $x $y $n 0))
    # Small sizes get a thinner rim and a bigger letter, so the B stays readable.
    $small = $n -le 24
    $navy = New-Object Drawing.SolidBrush ([Drawing.ColorTranslator]::FromHtml('#0B1430'))
    $g.FillPath($navy, (New-Shield $x $y $n $(if ($small) { 7 } else { 8 })))
    $b = New-Object Drawing.Drawing2D.GraphicsPath
    $b.AddString('B', (New-Object Drawing.FontFamily 'Segoe UI'), 1, 100, (New-Object Drawing.PointF 0, 0), [Drawing.StringFormat]::GenericTypographic)
    $r = $b.GetBounds()
    $h = $n * $(if ($small) { .56 } else { .5 }); $k = $h / $r.Height
    $m = New-Object Drawing.Drawing2D.Matrix
    $m.Translate([single]($x + $n / 2 - $r.Width * $k / 2), [single]($y + $n * .485 - $h / 2))
    $m.Scale([single]$k, [single]$k); $m.Translate(-$r.X, -$r.Y)
    $b.Transform($m)
    $g.FillPath([Drawing.Brushes]::White, $b)
}

$gif = [Drawing.Image]::FromFile("$out\welcome.gif")
$time = [Drawing.Imaging.FrameDimension]::Time
$count = $gif.GetFrameCount($time)
$size = $gif.Width
$cols = 8
$rows = [int][Math]::Ceiling($count / $cols)
$atlas = New-Object Drawing.Bitmap ($cols * $size), ($rows * $size)
$ag = [Drawing.Graphics]::FromImage($atlas)
for ($i = 0; $i -lt $count; $i++) {
    [void]$gif.SelectActiveFrame($time, $i)
    $ag.DrawImage($gif, ($i % $cols) * $size, [int][Math]::Floor($i / $cols) * $size, $size, $size)
}
# The last, unused cell holds the shield for the title bar, 64 px wide.
if ($count -ge $cols * $rows) { throw 'No free cell for the shield' }
Draw-Logo $ag (($cols - 1) * $size) (($rows - 1) * $size) 64
$atlas.Save("$out\logo-atlas.png", [Drawing.Imaging.ImageFormat]::Png)
$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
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
"Icon sizes: $sizes; atlas ${cols}x$rows, $count frames"
