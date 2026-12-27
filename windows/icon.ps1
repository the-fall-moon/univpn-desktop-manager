param([Parameter(Mandatory)][string]$File)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
$frames = foreach ($size in 16,24,32,48,64,128,256) {
    $bitmap = [Drawing.Bitmap]::new($size,$size)
    $g = [Drawing.Graphics]::FromImage($bitmap)
    $g.SmoothingMode = [Drawing.Drawing2D.SmoothingMode]::AntiAlias
    $g.ScaleTransform(($size/128.0),($size/128.0))
    $path = [Drawing.Drawing2D.GraphicsPath]::new()
    $path.AddArc(4,4,52,52,180,90)
    $path.AddArc(72,4,52,52,270,90)
    $path.AddArc(72,72,52,52,0,90)
    $path.AddArc(4,72,52,52,90,90)
    $path.CloseFigure()
    $gradient = [Drawing.Drawing2D.LinearGradientBrush]::new([Drawing.Rectangle]::new(4,4,120,120),
        [Drawing.Color]::FromArgb(55,118,231),[Drawing.Color]::FromArgb(19,49,123),55.0)
    $g.FillPath($gradient,$path)
    $pen = [Drawing.Pen]::new([Drawing.Color]::White,13)
    $pen.StartCap = $pen.EndCap = [Drawing.Drawing2D.LineCap]::Round
    $g.DrawLine($pen,35,38,35,67)
    $g.DrawArc($pen,35,38,58,58,0,180)
    $g.DrawLine($pen,93,50,93,67)
    $accent=[Drawing.SolidBrush]::new([Drawing.Color]::FromArgb(100,247,213))
    $g.FillEllipse($accent,81,23,24,24)
    $stream=[IO.MemoryStream]::new()
    $bitmap.Save($stream,[Drawing.Imaging.ImageFormat]::Png)
    [pscustomobject]@{Dimension=$size%256;Bytes=$stream.ToArray()}
    foreach($obj in $stream,$accent,$gradient,$pen,$path,$g,$bitmap){$obj.Dispose()}
}
$writer=[IO.BinaryWriter]::new([IO.File]::Create($File))
try{
    $writer.Write([uint16]0); $writer.Write([uint16]1); $writer.Write([uint16]$frames.Count)
    $offset=6+16*$frames.Count
    foreach($frame in $frames){
        $writer.Write([byte]$frame.Dimension);$writer.Write([byte]$frame.Dimension)
        $writer.Write([uint16]0); $writer.Write([uint16]1);$writer.Write([uint16]32)
        $writer.Write([int]$frame.Bytes.Length);$writer.Write([int]$offset)
        $offset+=$frame.Bytes.Length
    }
    foreach($frame in $frames){$writer.Write([byte[]]$frame.Bytes)}
}finally{$writer.Dispose()}
