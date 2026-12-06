#Requires -Version 5.1
<#
.SYNOPSIS
    从高质量主图标母版生成 OwnCore.RDP 透明圆角 PNG 与多分辨率 Windows ICO 资产。
.DESCRIPTION
    使用纯 .NET / C# 管线（零第三方外部工具与 Cargo 依赖）：
    1. 按拟合圆角矩形几何边界精准去除外围纯白背景与外阴影白边；
    2. 对蒙版外像素做沿法向内采样的色彩去污染，杜绝缩放时出现任何白边光晕；
    3. 采用 Lanczos-3 高质量重采样 + 4x4 超采样解析 SDF 抗锯齿圆角 Alpha 蒙版；
    4. 采用自适应扫描线滤波 + Optimal Zlib 压缩导出紧凑无损 32-bit RGBA PNG；
    5. 生成 assets/icon-512.png、assets/icon-64.png 与 7 档位（16..=256）assets/icon.ico。
#>
param(
    [string]$SourcePath = '',
    [string]$OutDir = ''
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$repoRoot = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
if ([string]::IsNullOrWhiteSpace($SourcePath)) {
    $SourcePath = Join-Path $repoRoot 'target\icon-master.jpg'
}
if ([string]::IsNullOrWhiteSpace($OutDir)) {
    $OutDir = Join-Path $repoRoot 'assets'
}

if (-not (Test-Path -LiteralPath $SourcePath)) {
    throw "找不到主图标母版文件: $SourcePath"
}

New-Item -ItemType Directory -Force -Path $OutDir | Out-Null

$csharpSource = @'
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Imaging;
using System.IO;
using System.IO.Compression;
using System.Runtime.InteropServices;

public static class OwnCoreIconBuilder
{
    private const double CenterX = 511.5;
    private const double CenterY = 511.5;
    private const double HalfSizeSrc = 363.0;
    private const double RadiusSrc = 152.5;
    private const double CanvasFillRatio = 0.95;

    private static double RoundedRectSdf(double ax, double ay, double halfSize, double radius)
    {
        double inner = halfSize - radius;
        double qx = Math.Max(0.0, ax - inner);
        double qy = Math.Max(0.0, ay - inner);
        double outside = Math.Sqrt(qx * qx + qy * qy);
        double inside = Math.Min(Math.Max(ax - inner, ay - inner), 0.0);
        return outside + inside - radius;
    }

    private static double Lanczos3(double x)
    {
        double ax = Math.Abs(x);
        if (ax < 1e-8) return 1.0;
        if (ax >= 3.0) return 0.0;
        double pix = Math.PI * ax;
        double pix3 = pix / 3.0;
        return (Math.Sin(pix) / pix) * (Math.Sin(pix3) / pix3);
    }

    private static byte ClampByte(double v)
    {
        if (v <= 0.0) return 0;
        if (v >= 255.0) return 255;
        return (byte)Math.Round(v);
    }

    private static byte[] LoadDecontaminatedSource(string sourcePath, out int width, out int height)
    {
        using (var bmp = new Bitmap(sourcePath))
        {
            width = bmp.Width;
            height = bmp.Height;
            var rect = new Rectangle(0, 0, width, height);
            var raw = new byte[width * height * 3];

            using (var rgbBmp = new Bitmap(width, height, PixelFormat.Format24bppRgb))
            {
                using (var g = Graphics.FromImage(rgbBmp))
                {
                    g.DrawImage(bmp, 0, 0, width, height);
                }
                BitmapData bd = rgbBmp.LockBits(rect, ImageLockMode.ReadOnly, PixelFormat.Format24bppRgb);
                try
                {
                    int stride = bd.Stride;
                    byte[] buf = new byte[stride * height];
                    Marshal.Copy(bd.Scan0, buf, 0, buf.Length);
                    for (int y = 0; y < height; y++)
                    {
                        int srcRow = y * stride;
                        int dstRow = y * width * 3;
                        for (int x = 0; x < width; x++)
                        {
                            // BGR -> RGB
                            raw[dstRow + x * 3 + 0] = buf[srcRow + x * 3 + 2];
                            raw[dstRow + x * 3 + 1] = buf[srcRow + x * 3 + 1];
                            raw[dstRow + x * 3 + 2] = buf[srcRow + x * 3 + 0];
                        }
                    }
                }
                finally
                {
                    rgbBmp.UnlockBits(bd);
                }
            }

            // 将蒙版边界外及边缘 0.5px 的像素沿法向映射回纯深蓝内缘，彻底消除白边光晕渗透
            double scaleX = width / 1024.0;
            double scaleY = height / 1024.0;
            double cx = CenterX * scaleX;
            double cy = CenterY * scaleY;
            double hs = HalfSizeSrc * Math.Min(scaleX, scaleY);
            double rad = RadiusSrc * Math.Min(scaleX, scaleY);
            double inner = hs - rad;

            var clean = (byte[])raw.Clone();
            for (int y = 0; y < height; y++)
            {
                double dy = y - cy;
                double ay = Math.Abs(dy);
                double sy = dy >= 0 ? 1.0 : -1.0;

                for (int x = 0; x < width; x++)
                {
                    double dx = x - cx;
                    double ax = Math.Abs(dx);
                    double sx = dx >= 0 ? 1.0 : -1.0;

                    double sdf = RoundedRectSdf(ax, ay, hs, rad);
                    if (sdf > -0.6)
                    {
                        // 计算沿 SDF 梯度向内推进至 sdf = -1.6 处的洁净采样点
                        double nx, ny;
                        if (ax > inner && ay > inner)
                        {
                            double qx = ax - inner;
                            double qy = ay - inner;
                            double len = Math.Sqrt(qx * qx + qy * qy);
                            if (len > 1e-6)
                            {
                                nx = (qx / len) * sx;
                                ny = (qy / len) * sy;
                            }
                            else
                            {
                                nx = sx * 0.70710678;
                                ny = sy * 0.70710678;
                            }
                        }
                        else if (ax >= ay)
                        {
                            nx = sx;
                            ny = 0.0;
                        }
                        else
                        {
                            nx = 0.0;
                            ny = sy;
                        }

                        double push = sdf + 1.6;
                        int sampleX = (int)Math.Round(x - nx * push);
                        int sampleY = (int)Math.Round(y - ny * push);
                        if (sampleX < 0) sampleX = 0;
                        if (sampleX >= width) sampleX = width - 1;
                        if (sampleY < 0) sampleY = 0;
                        if (sampleY >= height) sampleY = height - 1;

                        int dstIdx = (y * width + x) * 3;
                        int srcIdx = (sampleY * width + sampleX) * 3;
                        clean[dstIdx + 0] = raw[srcIdx + 0];
                        clean[dstIdx + 1] = raw[srcIdx + 1];
                        clean[dstIdx + 2] = raw[srcIdx + 2];
                    }
                }
            }
            return clean;
        }
    }

    private static byte[] RenderIconRgba(byte[] srcRgb, int srcW, int srcH, int targetSize)
    {
        double scaleSrc = Math.Min(srcW, srcH) / 1024.0;
        double cxSrc = CenterX * (srcW / 1024.0);
        double cySrc = CenterY * (srcH / 1024.0);
        double hsSrc = HalfSizeSrc * scaleSrc;
        double radRatio = RadiusSrc / HalfSizeSrc;

        double halfDst = targetSize * (CanvasFillRatio * 0.5);
        double radDst = halfDst * radRatio;
        double centerDst = (targetSize - 1) * 0.5;
        double srcPerDst = hsSrc / halfDst;

        // Lanczos-3 滤波器半径按降采样倍率自适应扩展，防止锯齿与振铃
        double support = 3.0 * Math.Max(1.0, srcPerDst);
        int tapRadius = (int)Math.Ceiling(support);

        // 先做水平重采样，再做垂直重采样（可分离 Lanczos-3，兼顾质量与性能）
        double[] tempRgb = new double[srcH * targetSize * 3];
        for (int tx = 0; tx < targetSize; tx++)
        {
            double sxCenter = cxSrc + (tx - centerDst) * srcPerDst;
            int xMin = Math.Max(0, (int)Math.Floor(sxCenter - tapRadius));
            int xMax = Math.Min(srcW - 1, (int)Math.Ceiling(sxCenter + tapRadius));

            double[] weights = new double[xMax - xMin + 1];
            double wSum = 0.0;
            for (int sx = xMin; sx <= xMax; sx++)
            {
                double w = Lanczos3((sx - sxCenter) / Math.Max(1.0, srcPerDst));
                weights[sx - xMin] = w;
                wSum += w;
            }
            if (Math.Abs(wSum) < 1e-8) wSum = 1.0;

            for (int sy = 0; sy < srcH; sy++)
            {
                double r = 0.0, g = 0.0, b = 0.0;
                int rowOff = sy * srcW * 3;
                for (int sx = xMin; sx <= xMax; sx++)
                {
                    double w = weights[sx - xMin];
                    int idx = rowOff + sx * 3;
                    r += srcRgb[idx + 0] * w;
                    g += srcRgb[idx + 1] * w;
                    b += srcRgb[idx + 2] * w;
                }
                int tIdx = (sy * targetSize + tx) * 3;
                tempRgb[tIdx + 0] = r / wSum;
                tempRgb[tIdx + 1] = g / wSum;
                tempRgb[tIdx + 2] = b / wSum;
            }
        }

        byte[] rgba = new byte[targetSize * targetSize * 4];
        for (int ty = 0; ty < targetSize; ty++)
        {
            double syCenter = cySrc + (ty - centerDst) * srcPerDst;
            int yMin = Math.Max(0, (int)Math.Floor(syCenter - tapRadius));
            int yMax = Math.Min(srcH - 1, (int)Math.Ceiling(syCenter + tapRadius));

            double[] weights = new double[yMax - yMin + 1];
            double wSum = 0.0;
            for (int sy = yMin; sy <= yMax; sy++)
            {
                double w = Lanczos3((sy - syCenter) / Math.Max(1.0, srcPerDst));
                weights[sy - yMin] = w;
                wSum += w;
            }
            if (Math.Abs(wSum) < 1e-8) wSum = 1.0;

            for (int tx = 0; tx < targetSize; tx++)
            {
                // 4x4 超采样解析圆角矩形覆盖率
                int covered = 0;
                for (int subY = 0; subY < 4; subY++)
                {
                    double py = (ty - 0.5 + (subY + 0.5) / 4.0) - centerDst;
                    double ay = Math.Abs(py);
                    for (int subX = 0; subX < 4; subX++)
                    {
                        double px = (tx - 0.5 + (subX + 0.5) / 4.0) - centerDst;
                        double ax = Math.Abs(px);
                        if (RoundedRectSdf(ax, ay, halfDst, radDst) <= 0.0)
                        {
                            covered++;
                        }
                    }
                }

                int outIdx = (ty * targetSize + tx) * 4;
                if (covered == 0)
                {
                    rgba[outIdx + 0] = 0;
                    rgba[outIdx + 1] = 0;
                    rgba[outIdx + 2] = 0;
                    rgba[outIdx + 3] = 0;
                    continue;
                }

                double r = 0.0, g = 0.0, b = 0.0;
                for (int sy = yMin; sy <= yMax; sy++)
                {
                    double w = weights[sy - yMin];
                    int tIdx = (sy * targetSize + tx) * 3;
                    r += tempRgb[tIdx + 0] * w;
                    g += tempRgb[tIdx + 1] * w;
                    b += tempRgb[tIdx + 2] * w;
                }

                rgba[outIdx + 0] = ClampByte(r / wSum);
                rgba[outIdx + 1] = ClampByte(g / wSum);
                rgba[outIdx + 2] = ClampByte(b / wSum);
                rgba[outIdx + 3] = ClampByte((covered / 16.0) * 255.0);
            }
        }
        return rgba;
    }

    private static readonly uint[] CrcTable = BuildCrcTable();

    private static uint[] BuildCrcTable()
    {
        uint[] table = new uint[256];
        for (uint n = 0; n < 256; n++)
        {
            uint c = n;
            for (int k = 0; k < 8; k++)
            {
                c = (c & 1) != 0 ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
            }
            table[n] = c;
        }
        return table;
    }

    private static uint Crc32(byte[] data, int offset, int count)
    {
        uint c = 0xFFFFFFFFu;
        for (int i = 0; i < count; i++)
        {
            c = CrcTable[(c ^ data[offset + i]) & 0xFF] ^ (c >> 8);
        }
        return c ^ 0xFFFFFFFFu;
    }

    private static uint Adler32(byte[] data)
    {
        uint a = 1;
        uint b = 0;
        const uint mod = 65521;
        for (int i = 0; i < data.Length; i++)
        {
            a = (a + data[i]) % mod;
            b = (b + a) % mod;
        }
        return (b << 16) | a;
    }

    private static byte PaethPredictor(byte a, byte b, byte c)
    {
        int p = a + b - c;
        int pa = Math.Abs(p - a);
        int pb = Math.Abs(p - b);
        int pc = Math.Abs(p - c);
        if (pa <= pb && pa <= pc) return a;
        if (pb <= pc) return b;
        return c;
    }

    private static void WriteBigEndianUInt32(Stream s, uint val)
    {
        s.WriteByte((byte)((val >> 24) & 0xFF));
        s.WriteByte((byte)((val >> 16) & 0xFF));
        s.WriteByte((byte)((val >> 8) & 0xFF));
        s.WriteByte((byte)(val & 0xFF));
    }

    private static void WriteChunk(Stream s, string type, byte[] payload)
    {
        WriteBigEndianUInt32(s, (uint)payload.Length);
        byte[] typeAndData = new byte[4 + payload.Length];
        typeAndData[0] = (byte)type[0];
        typeAndData[1] = (byte)type[1];
        typeAndData[2] = (byte)type[2];
        typeAndData[3] = (byte)type[3];
        Buffer.BlockCopy(payload, 0, typeAndData, 4, payload.Length);
        s.Write(typeAndData, 0, typeAndData.Length);
        WriteBigEndianUInt32(s, Crc32(typeAndData, 0, typeAndData.Length));
    }

    private static byte[] EncodeOptimalRgbaPng(byte[] rgba, int size)
    {
        int stride = size * 4;
        byte[] filtered = new byte[size * (1 + stride)];
        byte[] prevRow = new byte[stride];
        byte[] curRow = new byte[stride];
        byte[] cand = new byte[stride];
        byte[] best = new byte[stride];

        for (int y = 0; y < size; y++)
        {
            Buffer.BlockCopy(rgba, y * stride, curRow, 0, stride);
            int bestType = 0;
            long bestScore = long.MaxValue;

            for (int f = 0; f <= 4; f++)
            {
                long score = 0;
                for (int x = 0; x < stride; x++)
                {
                    byte raw = curRow[x];
                    byte a = x >= 4 ? curRow[x - 4] : (byte)0;
                    byte b = prevRow[x];
                    byte c = x >= 4 ? prevRow[x - 4] : (byte)0;
                    byte val;
                    switch (f)
                    {
                        case 0: val = raw; break;
                        case 1: val = (byte)(raw - a); break;
                        case 2: val = (byte)(raw - b); break;
                        case 3: val = (byte)(raw - ((a + b) >> 1)); break;
                        default: val = (byte)(raw - PaethPredictor(a, b, c)); break;
                    }
                    cand[x] = val;
                    int signed = val < 128 ? val : 256 - val;
                    score += signed;
                }
                if (score < bestScore)
                {
                    bestScore = score;
                    bestType = f;
                    Buffer.BlockCopy(cand, 0, best, 0, stride);
                }
            }

            int dstOff = y * (1 + stride);
            filtered[dstOff] = (byte)bestType;
            Buffer.BlockCopy(best, 0, filtered, dstOff + 1, stride);
            Buffer.BlockCopy(curRow, 0, prevRow, 0, stride);
        }

        byte[] zlibData;
        using (var zms = new MemoryStream())
        {
            // Standard Zlib header (CMF=0x78, FLG=0xDA -> max compression, checksum valid)
            zms.WriteByte(0x78);
            zms.WriteByte(0xDA);
            using (var ds = new DeflateStream(zms, CompressionLevel.Optimal, true))
            {
                ds.Write(filtered, 0, filtered.Length);
            }
            WriteBigEndianUInt32(zms, Adler32(filtered));
            zlibData = zms.ToArray();
        }

        using (var png = new MemoryStream())
        {
            byte[] sig = new byte[] { 137, 80, 78, 71, 13, 10, 26, 10 };
            png.Write(sig, 0, sig.Length);

            using (var ihdr = new MemoryStream())
            {
                WriteBigEndianUInt32(ihdr, (uint)size);
                WriteBigEndianUInt32(ihdr, (uint)size);
                ihdr.WriteByte(8); // bit depth
                ihdr.WriteByte(6); // color type RGBA
                ihdr.WriteByte(0); // compression
                ihdr.WriteByte(0); // filter
                ihdr.WriteByte(0); // interlace
                WriteChunk(png, "IHDR", ihdr.ToArray());
            }

            WriteChunk(png, "IDAT", zlibData);
            WriteChunk(png, "IEND", new byte[0]);
            return png.ToArray();
        }
    }

    private static byte[] BuildIco(int[] sizes, List<byte[]> pngFrames)
    {
        using (var ms = new MemoryStream())
        using (var bw = new BinaryWriter(ms))
        {
            bw.Write((ushort)0); // reserved
            bw.Write((ushort)1); // type = ICO
            bw.Write((ushort)sizes.Length);

            uint offset = (uint)(6 + 16 * sizes.Length);
            for (int i = 0; i < sizes.Length; i++)
            {
                byte dim = sizes[i] >= 256 ? (byte)0 : (byte)sizes[i];
                byte[] data = pngFrames[i];
                bw.Write(dim); // width
                bw.Write(dim); // height
                bw.Write((byte)0); // color count
                bw.Write((byte)0); // reserved
                bw.Write((ushort)1); // planes
                bw.Write((ushort)32); // bit count
                bw.Write((uint)data.Length); // bytes in res
                bw.Write(offset); // image offset
                offset += (uint)data.Length;
            }

            for (int i = 0; i < pngFrames.Count; i++)
            {
                bw.Write(pngFrames[i]);
            }
            bw.Flush();
            return ms.ToArray();
        }
    }

    private static byte[] DenoiseRgbForCompactIco(byte[] rgba, int step)
    {
        if (step <= 1) return rgba;
        byte[] outBuf = (byte[])rgba.Clone();
        int half = step / 2;
        for (int i = 0; i < outBuf.Length; i += 4)
        {
            if (outBuf[i + 3] == 0) continue;
            for (int c = 0; c < 3; c++)
            {
                int q = ((outBuf[i + c] + half) / step) * step;
                if (q > 255) q = 255;
                outBuf[i + c] = (byte)q;
            }
        }
        return outBuf;
    }

    public static string BuildAll(string sourcePath, string outDir)
    {
        int srcW, srcH;
        byte[] cleanSrc = LoadDecontaminatedSource(sourcePath, out srcW, out srcH);

        byte[] rgba512 = RenderIconRgba(cleanSrc, srcW, srcH, 512);
        byte[] png512 = EncodeOptimalRgbaPng(rgba512, 512);
        File.WriteAllBytes(Path.Combine(outDir, "icon-512.png"), png512);

        int[] icoSizes = new int[] { 16, 24, 32, 48, 64, 128, 256 };
        var icoFrames = new List<byte[]>();
        byte[] png64 = null;
        var lines = new List<string>();
        lines.Add(string.Format("Source: {0}x{1}", srcW, srcH));
        lines.Add(string.Format("icon-512.png: 512x512, {0} bytes ({1:F2} KB)", png512.Length, png512.Length / 1024.0));

        // 边缘白晕自检（统计 512x512 全部半透明边缘像素最大亮度）
        int edgeCount = 0;
        int whiteEdgeCount = 0;
        for (int i = 0; i < rgba512.Length; i += 4)
        {
            byte a = rgba512[i + 3];
            if (a > 0 && a < 255)
            {
                edgeCount++;
                if (rgba512[i] > 210 && rgba512[i + 1] > 210 && rgba512[i + 2] > 210)
                {
                    whiteEdgeCount++;
                }
            }
        }
        lines.Add(string.Format("icon-512.png alpha edge check: semi-transparent={0}, bright-white-halo={1}", edgeCount, whiteEdgeCount));

        foreach (int sz in icoSizes)
        {
            byte[] rgba = RenderIconRgba(cleanSrc, srcW, srcH, sz);
            // 仅对大尺寸 ICO 帧（128/256）对 RGB 低位 JPEG 微噪做轻度步进收敛，保持完整 32-bit RGBA 与 8-bit 抗锯齿 Alpha，
            // 使 7 档多分辨率 .ico 总体积稳定紧凑于 80 KB 以内。
            byte[] icoRgba = sz >= 128 ? DenoiseRgbForCompactIco(rgba, 6) : rgba;
            byte[] png = EncodeOptimalRgbaPng(icoRgba, sz);
            icoFrames.Add(png);
            lines.Add(string.Format("ICO frame {0}x{0}: {1} bytes ({2:F2} KB)", sz, png.Length, png.Length / 1024.0));
            if (sz == 64)
            {
                png64 = png;
            }
        }

        File.WriteAllBytes(Path.Combine(outDir, "icon-64.png"), png64);
        lines.Add(string.Format("icon-64.png: 64x64, {0} bytes ({1:F2} KB)", png64.Length, png64.Length / 1024.0));

        byte[] icoBytes = BuildIco(icoSizes, icoFrames);
        File.WriteAllBytes(Path.Combine(outDir, "icon.ico"), icoBytes);
        lines.Add(string.Format("icon.ico: 7 frames, {0} bytes ({1:F2} KB)", icoBytes.Length, icoBytes.Length / 1024.0));

        return string.Join(Environment.NewLine, lines);
    }
}
'@

if (-not ('OwnCoreIconBuilder' -as [type])) {
    Add-Type -TypeDefinition $csharpSource -ReferencedAssemblies @('System.Drawing', 'System.IO.Compression')
}

$summary = [OwnCoreIconBuilder]::BuildAll($SourcePath, $OutDir)
Write-Output $summary
