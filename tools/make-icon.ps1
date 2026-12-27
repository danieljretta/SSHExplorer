# Draws src\App\app.ico (a folder with a ">_" prompt) at several sizes.
Add-Type -AssemblyName System.Drawing
$sizes = 16, 20, 24, 32, 48, 64, 256
$images = foreach ($s in $sizes) {
    $bmp = New-Object Drawing.Bitmap $s, $s
    $g = [Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $u = $s / 32.0
    $back = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, 0, 95, 184))
    $front = New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(255, 30, 136, 229))
    $g.FillRectangle($back, 2 * $u, 5 * $u, 12 * $u, 5 * $u)
    $g.FillRectangle($back, 2 * $u, 8 * $u, 28 * $u, 19 * $u)
    $g.FillRectangle($front, 2 * $u, 11 * $u, 28 * $u, 16 * $u)
    $pen = New-Object Drawing.Pen ([Drawing.Color]::White), (2.4 * $u)
    $points = [Drawing.PointF[]]@((New-Object Drawing.PointF (8 * $u), (15 * $u)), (New-Object Drawing.PointF (13 * $u), (19 * $u)), (New-Object Drawing.PointF (8 * $u), (23 * $u)))
    $g.DrawLines($pen, $points)
    $g.DrawLine($pen, 15 * $u, 23 * $u, 23 * $u, 23 * $u)
    $g.Dispose()
    $ms = New-Object IO.MemoryStream
    $bmp.Save($ms, [Drawing.Imaging.ImageFormat]::Png)
    $bmp.Dispose()
    , $ms.ToArray()
}
$out = New-Object IO.MemoryStream
$w = New-Object IO.BinaryWriter $out
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $dim = [byte]($sizes[$i] % 256)
    $w.Write($dim); $w.Write($dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$images[$i].Length); $w.Write([uint32]$offset)
    $offset += $images[$i].Length
}
foreach ($img in $images) { $w.Write($img) }
[IO.File]::WriteAllBytes((Join-Path $PSScriptRoot '..\src\App\app.ico'), $out.ToArray())
