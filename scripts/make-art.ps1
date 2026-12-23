# Draws the Borealis shield icon and the installer pictures into assets\.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$out = Join-Path (Split-Path $PSScriptRoot) 'assets'
New-Item -ItemType Directory -Force $out | Out-Null
function Color($hex, $a = 255) { [Drawing.Color]::FromArgb($a, [Drawing.ColorTranslator]::FromHtml($hex)) }

function Draw-Shield($g, [single]$x, [single]$y, [single]$s) {
    $p = New-Object Drawing.Drawing2D.GraphicsPath
    $p.AddBezier($x + .5*$s, $y + .04*$s, $x + .62*$s, $y + .14*$s, $x + .76*$s, $y + .18*$s, $x + .88*$s, $y + .18*$s)
    $p.AddBezier($x + .88*$s, $y + .18*$s, $x + .9*$s, $y + .6*$s, $x + .74*$s, $y + .84*$s, $x + .5*$s, $y + .96*$s)
    $p.AddBezier($x + .5*$s, $y + .96*$s, $x + .26*$s, $y + .84*$s, $x + .1*$s, $y + .6*$s, $x + .12*$s, $y + .18*$s)
    $p.AddBezier($x + .12*$s, $y + .18*$s, $x + .24*$s, $y + .18*$s, $x + .38*$s, $y + .14*$s, $x + .5*$s, $y + .04*$s)
    $p.CloseFigure()
    $g.FillPath((New-Object Drawing.SolidBrush (Color '#101827')), $p)
    $state = $g.Save()
    $g.SetClip($p)
    $i = 0
    foreach ($c in '#916CFF', '#42BFFF', '#38F5AD') {
        $o = $y + (.34 + .17 * $i) * $s
        $pen = New-Object Drawing.Pen (Color $c 215), ([single](.12 * $s))
        $g.DrawBezier($pen, [single]$x, [single]($o + .1*$s), [single]($x + .35*$s), [single]($o - .2*$s), [single]($x + .6*$s), [single]($o + .25*$s), [single]($x + $s), [single]($o - .08*$s))
        $i++
    }
    $g.Restore($state)
    $rect = New-Object Drawing.RectangleF $x, $y, $s, $s
    $edge = New-Object Drawing.Drawing2D.LinearGradientBrush $rect, (Color '#38F5AD'), (Color '#916CFF'), 45
    $g.DrawPath((New-Object Drawing.Pen $edge, ([single]([Math]::Max(1, .045 * $s)))), $p)
}

function New-Canvas($w, $h) {
    $b = New-Object Drawing.Bitmap $w, $h
    $g = [Drawing.Graphics]::FromImage($b)
    $g.SmoothingMode = 'AntiAlias'
    $b, $g
}

# Icon: PNG images inside an ICO container
$sizes = 16, 24, 32, 48, 64, 256
$images = foreach ($n in $sizes) {
    $b, $g = New-Canvas $n $n
    Draw-Shield $g 0 0 $n
    $m = New-Object IO.MemoryStream
    $b.Save($m, [Drawing.Imaging.ImageFormat]::Png)
    , $m.ToArray()
}
$w = New-Object IO.BinaryWriter ([IO.File]::Create("$out\borealis.ico"))
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $dim = [byte]($sizes[$i] % 256)
    $w.Write($dim); $w.Write($dim); $w.Write([uint16]0)
    $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$images[$i].Length); $w.Write([uint32]$offset)
    $offset += $images[$i].Length
}
foreach ($d in $images) { $w.Write([byte[]]$d) }
$w.Close()

function Save-Bmp($b, $path) {
    $flat = $b.Clone((New-Object Drawing.Rectangle 0, 0, $b.Width, $b.Height), [Drawing.Imaging.PixelFormat]::Format24bppRgb)
    $flat.Save($path, [Drawing.Imaging.ImageFormat]::Bmp)
}

$b, $g = New-Canvas 328 628
$g.Clear((Color '#080B14'))
$i = 0
foreach ($c in '#916CFF', '#42BFFF', '#38F5AD') {
    foreach ($width in 90, 55, 25) {
        $o = 90 + 55 * $i
        $pen = New-Object Drawing.Pen (Color $c 28), ([single]$width)
        $g.DrawBezier($pen, -40, ($o + 60), 110, ($o - 80), 200, ($o + 120), 370, ($o - 20))
    }
    $i++
}
Draw-Shield $g 74 220 180
Save-Bmp $b "$out\wizard-large.bmp"

$b, $g = New-Canvas 116 116
$g.Clear([Drawing.Color]::White)
Draw-Shield $g 4 4 108
Save-Bmp $b "$out\wizard-small.bmp"
"Art written to $out"
