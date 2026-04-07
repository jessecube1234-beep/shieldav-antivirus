Add-Type -AssemblyName System.Drawing

$projectRoot = Split-Path -Parent $MyInvocation.MyCommand.Path
$size = 64
$bmp = New-Object System.Drawing.Bitmap($size, $size)
$g = [System.Drawing.Graphics]::FromImage($bmp)
$g.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
$g.Clear([System.Drawing.Color]::FromArgb(7, 7, 15))

$pts = [System.Drawing.PointF[]]@(
  [System.Drawing.PointF]::new(32, 6),
  [System.Drawing.PointF]::new(56, 16),
  [System.Drawing.PointF]::new(56, 34),
  [System.Drawing.PointF]::new(32, 58),
  [System.Drawing.PointF]::new(8, 34),
  [System.Drawing.PointF]::new(8, 16)
)

$path = New-Object System.Drawing.Drawing2D.GraphicsPath
$path.AddPolygon($pts)

$fillBrush = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(60, 139, 92, 246))
$g.FillPath($fillBrush, $path)

$outlinePen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(139, 92, 246), 2.5)
$g.DrawPath($outlinePen, $path)

$checkPen = New-Object System.Drawing.Pen([System.Drawing.Color]::FromArgb(52, 211, 153), 4)
$checkPen.StartCap = [System.Drawing.Drawing2D.LineCap]::Round
$checkPen.EndCap   = [System.Drawing.Drawing2D.LineCap]::Round
$checkPen.LineJoin = [System.Drawing.Drawing2D.LineJoin]::Round
$g.DrawLine($checkPen, 20, 33, 28, 43)
$g.DrawLine($checkPen, 28, 43, 46, 23)

$g.Dispose()

$pngPath = Join-Path $projectRoot 'icon.png'
$icoPath = Join-Path $projectRoot 'icon.ico'
$bmp.Save($pngPath, [System.Drawing.Imaging.ImageFormat]::Png)
$bmp.Dispose()

$pngBytes = [System.IO.File]::ReadAllBytes($pngPath)
$pngLen   = $pngBytes.Length
$offset   = 22

$ico = New-Object System.IO.MemoryStream
$w   = New-Object System.IO.BinaryWriter($ico)

$w.Write([uint16]0)
$w.Write([uint16]1)
$w.Write([uint16]1)

$w.Write([byte]0)
$w.Write([byte]0)
$w.Write([byte]0)
$w.Write([byte]0)
$w.Write([uint16]1)
$w.Write([uint16]32)
$w.Write([uint32]$pngLen)
$w.Write([uint32]$offset)

$w.Write($pngBytes)
$w.Flush()

[System.IO.File]::WriteAllBytes($icoPath, $ico.ToArray())
$w.Dispose()

Write-Host "Icon created at $icoPath"
