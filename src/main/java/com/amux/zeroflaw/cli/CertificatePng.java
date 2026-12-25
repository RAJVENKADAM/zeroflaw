package com.amux.zeroflaw.cli;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.zip.CRC32;
import java.util.zip.Deflater;
import java.util.zip.InflaterInputStream;

/**
 * Renders the 1920x1080 ZeroFlaw verification certificate as a PNG.
 *
 * <p>
 * This renderer uses bundled raster glyphs so the CLI stays usable in headless
 * and native-image builds. All layout constants below follow the AMUX
 * white-theme reference design: symmetric outer margins, a subtle grid canvas,
 * rounded white card, and semantic colour reserved for security status.</p>
 */
public final class CertificatePng {

    private CertificatePng() {
    }

    public static final int WIDTH = 1920;
    public static final int HEIGHT = 1080;

    // ---- Reference design palette ---------------------------------------
    private static final int CANVAS = 0xFFF8FAFC;
    private static final int GRID = 0xFFEAF0F6;
    private static final int WHITE = 0xFFFFFFFF;
    private static final int SURFACE = 0xFFF8FAFC;
    private static final int BORDER = 0xFFDCE3EB;
    private static final int BRAND = 0xFF065FF0;
    private static final int INK = 0xFF111214;
    private static final int SLATE = 0xFF4B5563;
    private static final int MUTED = 0xFF6B7280;
    private static final int GREEN = 0xFF10B981;
    private static final int RED = 0xFFE5484D;
    private static final int GREEN_TINT = 0xFFECFDF5;
    private static final int RED_TINT = 0xFFFEF2F2;
    private static final DateTimeFormatter CERTIFICATE_TIME_FORMAT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss 'UTC'", Locale.ROOT)
                    .withZone(ZoneOffset.UTC);

    private static final int CARD_X = 48;
    private static final int CARD_W = WIDTH - CARD_X * 2;
    private static final int CARD_H = 912;
    private static final int CARD_Y = (HEIGHT - CARD_H) / 2;
    private static final int INNER_X = CARD_X + 64;
    private static final int INNER_RIGHT = CARD_X + CARD_W - 64;

    public static byte[] generate(ZeroFlawCli.ScanResult result, String sha256Hex) {
        Canvas canvas = new Canvas(WIDTH, HEIGHT);
        canvas.background(CANVAS);
        drawGrid(canvas);
        canvas.roundedRect(CARD_X, CARD_Y, CARD_W, CARD_H, 34, WHITE, BORDER, 2);

        Instant issuedAt = Instant.now();
        boolean clean = result.findings().isEmpty();
        int score = ZeroFlawCli.score(result.findings().size());
        String grade = ZeroFlawCli.grade(score);

        drawHeader(canvas, clean, grade);
        canvas.line(CARD_X, CARD_Y + 166, CARD_X + CARD_W, CARD_Y + 166, BORDER, 2);
        drawTitle(canvas, result, clean);
        drawRepositoryCard(canvas, result, score);
        drawFooter(canvas, result, sha256Hex, issuedAt);

        return canvas.png();
    }

    private static void drawGrid(Canvas canvas) {
        for (int x = 0; x < WIDTH; x += 96) {
            canvas.line(x, 0, x, HEIGHT, GRID, 1);
        }
        for (int y = 0; y < HEIGHT; y += 96) {
            canvas.line(0, y, WIDTH, y, GRID, 1);
        }
    }

    private static void drawHeader(Canvas canvas, boolean clean, String grade) {
        int iconX = CARD_X + 70;
        int iconY = CARD_Y + 30;
        int iconSize = 70;
        drawShield(canvas, iconX, iconY, iconSize, BRAND);

        int brandTextX = iconX + iconSize + 28;
        canvas.text("space-grotesk", 64, brandTextX, CARD_Y + 84, INK, "ZeroFlaw");
        int byAmuxX = brandTextX + (int) Math.ceil(canvas.measureText(
                "space-grotesk", 64, "ZeroFlaw")) + 16;
        canvas.text("plus-jakarta-sans", 38, byAmuxX, CARD_Y + 84, SLATE, "by AMUX");

        String status = clean ? "PASSED · GRADE " + grade : "FAILED · GRADE " + grade;
        int statusColor = clean ? GREEN : RED;
        int statusTint = clean ? GREEN_TINT : RED_TINT;
        int badgeW = 408;
        int badgeH = 72;
        int badgeX = INNER_RIGHT - badgeW;
        int badgeY = CARD_Y + 30;
        canvas.roundedRect(badgeX, badgeY, badgeW, badgeH, badgeH / 2,
                statusTint, clean ? 0xFFA8E2CD : 0xFFF2B9BB, 2);
        canvas.strokeCircle(badgeX + 32, badgeY + badgeH / 2, 7, statusColor, 14);
        canvas.textFitted("space-grotesk", 40, badgeX + 58, badgeY + 51,
                statusColor, status, badgeW - 82);
    }

    private static void drawTitle(Canvas canvas, ZeroFlawCli.ScanResult result, boolean clean) {
        String title = clean
                ? "Zero SQL Injection Vulnerabilities"
                : "SQL Injection Vulnerabilities Detected";
        String subtitle = clean
                ? "Verified 100% SQLi-free via 7-Language AST & Taint Analysis."
                : result.findings().size() + " SQL injection finding(s) require remediation.";
        canvas.textFitted("space-grotesk", 108, INNER_X, CARD_Y + 338, INK,
                title, INNER_RIGHT - INNER_X);
        canvas.textFitted("plus-jakarta-sans", 55, INNER_X, CARD_Y + 423, SLATE,
                subtitle, INNER_RIGHT - INNER_X);
    }

    private static void drawRepositoryCard(Canvas canvas, ZeroFlawCli.ScanResult result, int score) {
        int x = INNER_X;
        int y = CARD_Y + 506;
        int w = INNER_RIGHT - INNER_X;
        int h = 182;
        canvas.roundedRect(x, y, w, h, 26, SURFACE, BORDER, 1, 0.5f);

        drawBranch(canvas, x + 48, y + 56, SLATE);
        String repoName = repoLabel(result);
        canvas.textFitted("space-grotesk", 52, x + 112, y + 76, INK,
                repoName, w - 160);

        String branch = result.branch() == null || result.branch().isBlank()
                ? "unknown" : result.branch();
        String details = "Branch: " + branch + "  ·  " + result.scannedFilesCount()
                + " Files Scanned  ·  Score: " + score + "/100";
        canvas.textFitted("plus-jakarta-sans", 40, x + 112, y + 128, MUTED,
                details, w - 160);
    }

    private static void drawFooter(Canvas canvas, ZeroFlawCli.ScanResult result,
                                   String sha256Hex, Instant issuedAt) {
        int dividerY = CARD_Y + CARD_H - 148;
        canvas.line(CARD_X, dividerY, CARD_X + CARD_W, dividerY, BORDER, 2);

        int lockX = INNER_X + 3;
        int lockY = dividerY + 42;
        drawLock(canvas, lockX, lockY, SLATE);
        canvas.textFitted("plus-jakarta-sans", 38, lockX + 36, lockY + 22,
                MUTED, "100% Local Analysis · Zero Code Retention", 680);

        String reportAndTime = "REPORT ID: " + ZeroFlawCli.auditId(result)
                + "  ·  CERTIFICATE TIME (UTC): " + formatCertificateTime(issuedAt);
        canvas.textFittedRight("plus-jakarta-sans", 26, INNER_RIGHT, dividerY + 48,
                MUTED, reportAndTime, 900);
        String hash = "SHA-256: " + (sha256Hex == null ? "" : sha256Hex);
        canvas.textFittedRight("space-grotesk", 28, INNER_RIGHT, dividerY + 81,
                MUTED, hash, 1250);
    }

    private static void drawShield(Canvas canvas, int x, int y, int size, int color) {
        float s = size / 38f;
        float cx = x + size / 2f;
        float top = y + 2 * s;
        float bottom = y + size;
        List<float[]> left = new ArrayList<>();
        List<float[]> right = new ArrayList<>();
        left.add(new float[]{cx - 16 * s, top});
        left.add(new float[]{cx - 18 * s, y + 12 * s});
        left.add(new float[]{cx - 12 * s, y + 27 * s});
        left.add(new float[]{cx, bottom});
        right.add(new float[]{cx + 16 * s, top});
        right.add(new float[]{cx + 18 * s, y + 12 * s});
        right.add(new float[]{cx + 12 * s, y + 27 * s});
        right.add(new float[]{cx, bottom});
        List<float[]> poly = new ArrayList<>();
        poly.addAll(left);
        for (int i = right.size() - 1; i >= 0; i--) {
            poly.add(right.get(i));
        }
        canvas.fillPolygon(poly, color);
        // Checkmark.
        canvas.line((int) (cx - 8 * s), (int) (y + 19 * s), (int) (cx - 2 * s), (int) (y + 25 * s), WHITE, 3);
        canvas.line((int) (cx - 2 * s), (int) (y + 25 * s), (int) (cx + 9 * s), (int) (y + 13 * s), WHITE, 3);
    }

    private static void drawLock(Canvas canvas, int x, int y, int color) {
        canvas.roundedRect(x, y + 10, 22, 18, 4, color, null, 0);
        canvas.strokeArc(x + 4, y, 14, 16, color, 3);
        canvas.roundedRect(x + 9, y + 17, 4, 6, 2, WHITE, null, 0);
    }

    private static void drawBranch(Canvas canvas, int x, int y, int color) {
        canvas.line(x + 7, y + 6, x + 7, y + 42, color, 3);
        canvas.line(x + 7, y + 19, x + 34, y + 19, color, 3);
        canvas.line(x + 34, y + 19, x + 34, y + 6, color, 3);
        canvas.strokeCircle(x + 7, y + 6, 6, color, 3);
        canvas.strokeCircle(x + 7, y + 42, 6, color, 3);
        canvas.strokeCircle(x + 34, y + 6, 6, color, 3);
    }

    static String formatCertificateTime(Instant instant) {
        return CERTIFICATE_TIME_FORMAT.format(instant);
    }

    private static String repoLabel(ZeroFlawCli.ScanResult result) {
        String name = result.repoName();
        if (name == null || name.isBlank()) {
            return "local-project";
        }
        int separator = name.indexOf('/');
        return separator < 0 ? name : name.substring(0, separator)
                + " / " + name.substring(separator + 1);
    }

    // =====================================================================
    // Pixel canvas and bundled bitmap fonts
    // =====================================================================
    private static final class Canvas {

        private final int width;
        private final int height;
        private final int[] pixels;

        Canvas(int width, int height) {
            this.width = width;
            this.height = height;
            this.pixels = new int[width * height];
        }

        void background(int color) {
            java.util.Arrays.fill(pixels, color);
        }

        void rectangle(int x, int y, int w, int h, int color) {
            int x0 = Math.max(0, x);
            int y0 = Math.max(0, y);
            int x1 = Math.min(width, x + w);
            int y1 = Math.min(height, y + h);
            for (int py = y0; py < y1; py++) {
                int row = py * width;
                for (int px = x0; px < x1; px++) {
                    pixels[row + px] = color;
                }
            }
        }

        private static final class BitmapFont {
            private static final int GLYPH_SIZE = 36;
            private static final int BASELINE = 32;
            private static final int GLYPH_COUNT = 95;
            private static final int GLYPH_BYTES = 2 + GLYPH_SIZE * GLYPH_SIZE;
            private static final BitmapFont SPACE_GROTESK = load("space-grotesk.deflate");
            private static final BitmapFont PLUS_JAKARTA_SANS = load("plus-jakarta-sans.deflate");

            private final byte[] glyphs;

            private BitmapFont(byte[] glyphs) {
                this.glyphs = glyphs;
            }

            static BitmapFont forFont(String name) {
                return "space-grotesk".equals(name) ? SPACE_GROTESK : PLUS_JAKARTA_SANS;
            }

            float measure(String value, float size) {
                float scale = size / GLYPH_SIZE;
                float width = 0;
                String text = value == null ? "" : value;
                for (int index = 0; index < text.length(); index++) {
                    int glyphOffset = glyphOffset(text.charAt(index));
                    width += advance(glyphOffset) * scale;
                }
                return width;
            }

            float capHeight(float size) {
                return size * (20f / GLYPH_SIZE);
            }

            void draw(Canvas canvas, String value, int x, int baseline, float size, int color) {
                if (size <= 0) {
                    return;
                }
                float scale = size / GLYPH_SIZE;
                float penX = x;
                int destinationSize = Math.max(1, (int) Math.ceil(GLYPH_SIZE * scale));
                String text = value == null ? "" : value;
                for (int index = 0; index < text.length(); index++) {
                    int glyphOffset = glyphOffset(text.charAt(index));
                    boolean middleDot = text.charAt(index) == '\u00B7';
                    float glyphTop = baseline - BASELINE * scale - (middleDot ? 8 * scale : 0);
                    for (int dy = 0; dy < destinationSize; dy++) {
                        float sourceY = (dy + 0.5f) / scale - 0.5f;
                        int py = Math.round(glyphTop + dy);
                        if (py < 0 || py >= canvas.height) {
                            continue;
                        }
                        for (int dx = 0; dx < destinationSize; dx++) {
                            float sourceX = (dx + 0.5f) / scale - 0.5f;
                            int alpha = sampleAlpha(glyphOffset, sourceX, sourceY);
                            int px = Math.round(penX + dx);
                            if (alpha != 0 && px >= 0 && px < canvas.width) {
                                canvas.blend(px, py, color, alpha / 255f);
                            }
                        }
                    }
                    penX += advance(glyphOffset) * scale;
                }
            }

            private int sampleAlpha(int glyphOffset, float x, float y) {
                int baseX = (int) Math.floor(x);
                int baseY = (int) Math.floor(y);
                float xWeight = x - baseX;
                float yWeight = y - baseY;
                float alpha = cubic(
                        sampleRow(glyphOffset, baseX, baseY - 1, xWeight),
                        sampleRow(glyphOffset, baseX, baseY, xWeight),
                        sampleRow(glyphOffset, baseX, baseY + 1, xWeight),
                        sampleRow(glyphOffset, baseX, baseY + 2, xWeight),
                        yWeight);
                return Math.round(Math.max(0, Math.min(255, alpha)));
            }

            private float sampleRow(int glyphOffset, int x, int y, float weight) {
                return cubic(alphaAt(glyphOffset, x - 1, y),
                        alphaAt(glyphOffset, x, y),
                        alphaAt(glyphOffset, x + 1, y),
                        alphaAt(glyphOffset, x + 2, y), weight);
            }

            private int alphaAt(int glyphOffset, int x, int y) {
                int safeX = Math.max(0, Math.min(GLYPH_SIZE - 1, x));
                int safeY = Math.max(0, Math.min(GLYPH_SIZE - 1, y));
                return glyphs[glyphOffset + 2 + safeY * GLYPH_SIZE + safeX] & 0xFF;
            }

            private float cubic(float before, float start, float end, float after, float weight) {
                return start + 0.5f * weight * (end - before
                        + weight * (2 * before - 5 * start + 4 * end - after
                        + weight * (3 * (start - end) + after - before)));
            }

            private float advance(int glyphOffset) {
                int units = ((glyphs[glyphOffset] & 0xFF) << 8) | (glyphs[glyphOffset + 1] & 0xFF);
                return units / 16f;
            }

            private int glyphOffset(char character) {
                int code = character == '\u00B7' ? '.' : character >= 32 && character <= 126 ? character : '?';
                return (code - 32) * GLYPH_BYTES;
            }

            private static BitmapFont load(String fileName) {
                String resource = "/com/amux/zeroflaw/cli/fonts/" + fileName;
                try (InputStream compressed = CertificatePng.class.getResourceAsStream(resource)) {
                    if (compressed == null) {
                        throw new IllegalStateException("Missing certificate font resource: " + resource);
                    }
                    try (InflaterInputStream inflater = new InflaterInputStream(compressed);
                         ByteArrayOutputStream output = new ByteArrayOutputStream()) {
                        inflater.transferTo(output);
                        byte[] glyphs = output.toByteArray();
                        if (glyphs.length != GLYPH_COUNT * GLYPH_BYTES) {
                            throw new IllegalStateException("Invalid certificate font resource: " + resource);
                        }
                        return new BitmapFont(glyphs);
                    }
                } catch (IOException exception) {
                    throw new IllegalStateException("Unable to load certificate font resource: " + resource,
                            exception);
                }
            }
        }

        void roundedRect(int x, int y, int w, int h, int radius, Integer fill, Integer stroke, int strokeWidth) {
            roundedRect(x, y, w, h, radius, fill, stroke, strokeWidth, 1f);
        }

        void roundedRect(int x, int y, int w, int h, int radius, Integer fill,
                Integer stroke, int strokeWidth, float strokeOpacity) {
            int r = Math.min(radius, Math.min(w, h) / 2);
            for (int py = y; py < y + h; py++) {
                for (int px = x; px < x + w; px++) {
                    if (px < 0 || py < 0 || px >= width || py >= height) {
                        continue;
                    }
                    boolean inside = insideRounded(px, py, x, y, w, h, r);
                    if (inside && fill != null) {
                        blend(px, py, fill, 1f);
                    } else if (!inside && stroke != null) {
                        // Anti-aliased stroke just outside the fill boundary.
                        boolean near = insideRounded(px, py, x - strokeWidth, y - strokeWidth,
                                w + strokeWidth * 2, h + strokeWidth * 2, r + strokeWidth);
                        if (near) {
                            blend(px, py, stroke, strokeOpacity);
                        }
                    }
                }
            }
        }

        private boolean insideRounded(int px, int py, int x, int y, int w, int h, int r) {
            if (px < x || py < y || px >= x + w || py >= y + h) {
                return false;
            }
            int cx;
            int cy;
            int cxp = px;
            int cyp = py;
            if (cxp < x + r) {
                cx = x + r;
            } else if (cxp >= x + w - r) {
                cx = x + w - r - 1;
            } else {
                cx = cxp;
            }
            if (cyp < y + r) {
                cy = y + r;
            } else if (cyp >= y + h - r) {
                cy = y + h - r - 1;
            } else {
                cy = cyp;
            }
            int dx = cxp - cx;
            int dy = cyp - cy;
            return dx * dx + dy * dy <= r * r;
        }

        void line(int x1, int y1, int x2, int y2, int color, int thickness) {
            int dx = Math.abs(x2 - x1);
            int dy = Math.abs(y2 - y1);
            int steps = Math.max(dx, dy);
            if (steps == 0) {
                plotSquare(x1, y1, thickness, color);
                return;
            }
            for (int i = 0; i <= steps; i++) {
                float t = i / (float) steps;
                int px = Math.round(x1 + (x2 - x1) * t);
                int py = Math.round(y1 + (y2 - y1) * t);
                plotSquare(px, py, thickness, color);
            }
        }

        private void plotSquare(int cx, int cy, int thickness, int color) {
            int half = thickness / 2;
            int start = half;
            int end = thickness - half - 1;
            for (int dy = -start; dy <= end; dy++) {
                for (int dx = -start; dx <= end; dx++) {
                    int px = cx + dx;
                    int py = cy + dy;
                    if (px < 0 || py < 0 || px >= width || py >= height) {
                        continue;
                    }
                    pixels[py * width + px] = color;
                }
            }
        }

        void strokeCircle(int cx, int cy, int radius, int color, int thickness) {
            int outer = radius + thickness / 2;
            int inner = radius - thickness / 2;
            for (int py = cy - outer; py <= cy + outer; py++) {
                for (int px = cx - outer; px <= cx + outer; px++) {
                    if (px < 0 || py < 0 || px >= width || py >= height) {
                        continue;
                    }
                    double dist = Math.hypot(px - cx, py - cy);
                    if (dist <= outer && dist >= inner) {
                        blend(px, py, color, 1f);
                    }
                }
            }
        }

        void strokeArc(int x, int y, int w, int h, int color, int thickness) {
            // Draw the top half of an ellipse as a lock shackle.
            int cx = x + w / 2;
            int cy = y + h;
            int rx = w / 2;
            int ry = h;
            for (int angle = 0; angle <= 180; angle++) {
                double rad = Math.toRadians(angle);
                int px = cx + (int) Math.round(rx * Math.cos(rad));
                int py = cy - (int) Math.round(ry * Math.sin(rad));
                plotSquare(px, py, thickness, color);
            }
        }

        void fillPolygon(List<float[]> points, int color) {
            float minY = Float.MAX_VALUE;
            float maxY = -Float.MAX_VALUE;
            for (float[] p : points) {
                minY = Math.min(minY, p[1]);
                maxY = Math.max(maxY, p[1]);
            }
            int yStart = Math.max(0, (int) Math.floor(minY));
            int yEnd = Math.min(height - 1, (int) Math.ceil(maxY));
            for (int py = yStart; py <= yEnd; py++) {
                float scanY = py + 0.5f;
                List<Float> xs = new ArrayList<>();
                for (int i = 0; i < points.size(); i++) {
                    float[] a = points.get(i);
                    float[] b = points.get((i + 1) % points.size());
                    if ((a[1] <= scanY && b[1] > scanY) || (b[1] <= scanY && a[1] > scanY)) {
                        float t = (scanY - a[1]) / (b[1] - a[1]);
                        xs.add(a[0] + t * (b[0] - a[0]));
                    }
                }
                xs.sort(Float::compare);
                for (int i = 0; i + 1 < xs.size(); i += 2) {
                    int x0 = Math.max(0, (int) Math.ceil(xs.get(i)));
                    int x1 = Math.min(width - 1, (int) Math.floor(xs.get(i + 1)));
                    for (int px = x0; px <= x1; px++) {
                        pixels[py * width + px] = color;
                    }
                }
            }
        }

        private void blend(int px, int py, int color, float alpha) {
            if (alpha >= 1f) {
                pixels[py * width + px] = color;
                return;
            }
            int dst = pixels[py * width + px];
            int dr = (dst >> 16) & 0xFF;
            int dg = (dst >> 8) & 0xFF;
            int db = dst & 0xFF;
            int sr = (color >> 16) & 0xFF;
            int sg = (color >> 8) & 0xFF;
            int sb = color & 0xFF;
            int r = (int) (dr + (sr - dr) * alpha);
            int g = (int) (dg + (sg - dg) * alpha);
            int b = (int) (db + (sb - db) * alpha);
            pixels[py * width + px] = 0xFF000000 | (r << 16) | (g << 8) | b;
        }

        // ---- Text --------------------------------------------------------
        float measureText(String font, float size, String value) {
            return BitmapFont.forFont(font).measure(value, size);
        }

        void text(String font, float size, int x, int baseline, int color, String value) {
            BitmapFont draw = BitmapFont.forFont(font);
            draw.draw(this, value, x, baseline, size, color);
        }

        void textCentered(String font, float size, int x, int y, int w, int h, int color, String value) {
            BitmapFont draw = BitmapFont.forFont(font);
            float textWidth = draw.measure(value, size);
            int tx = x + (int) Math.round((w - textWidth) / 2f);
            int baseline = y + (int) Math.round((h + draw.capHeight(size)) / 2f);
            draw.draw(this, value, tx, baseline, size, color);
        }

        void textCenteredOffset(String font, float size, int cx, int y, int w, int h,
                int color, String value, int baselineOffset) {
            BitmapFont draw = BitmapFont.forFont(font);
            float textWidth = draw.measure(value, size);
            int tx = cx + (int) Math.round((w - textWidth) / 2f);
            int baseline = y + (int) Math.round((h + draw.capHeight(size)) / 2f) + baselineOffset;
            draw.draw(this, value, tx, baseline, size, color);
        }

        void textCenteredAt(String font, float size, int cx, int baseline, int color, String value) {
            BitmapFont draw = BitmapFont.forFont(font);
            float textWidth = draw.measure(value, size);
            draw.draw(this, value, cx - (int) Math.round(textWidth / 2f), baseline, size, color);
        }

        void textRight(String font, float size, int rightX, int baseline, int color, String value) {
            BitmapFont draw = BitmapFont.forFont(font);
            float textWidth = draw.measure(value, size);
            draw.draw(this, value, rightX - (int) Math.round(textWidth), baseline, size, color);
        }

        void textFitted(String font, float size, int x, int baseline, int color,
                String value, int maxWidth) {
            BitmapFont draw = BitmapFont.forFont(font);
            String safe = value == null ? "" : value;
            float measured = draw.measure(safe, size);
            float fitted = measured > maxWidth && measured > 0
                    ? Math.max(6, size * maxWidth / measured) : size;
            if (draw.measure(safe, fitted) > maxWidth) {
                String ellipsis = "...";
                int low = 0;
                int high = safe.length();
                while (low < high) {
                    int middle = (low + high + 1) / 2;
                    if (draw.measure(safe.substring(0, middle) + ellipsis, fitted) <= maxWidth) {
                        low = middle;
                    } else {
                        high = middle - 1;
                    }
                }
                safe = draw.measure(ellipsis, fitted) <= maxWidth
                        ? safe.substring(0, low) + ellipsis : "";
            }
            draw.draw(this, safe, x, baseline, fitted, color);
        }

        void textFittedRight(String font, float size, int rightX, int baseline, int color,
                String value, int maxWidth) {
            BitmapFont draw = BitmapFont.forFont(font);
            String safe = value == null ? "" : value;
            float measured = draw.measure(safe, size);
            float fitted = measured > maxWidth && measured > 0
                    ? Math.max(6, size * maxWidth / measured) : size;
            if (draw.measure(safe, fitted) > maxWidth) {
                String ellipsis = "...";
                int low = 0;
                int high = safe.length();
                while (low < high) {
                    int middle = (low + high + 1) / 2;
                    if (draw.measure(safe.substring(0, middle) + ellipsis, fitted) <= maxWidth) {
                        low = middle;
                    } else {
                        high = middle - 1;
                    }
                }
                safe = draw.measure(ellipsis, fitted) <= maxWidth
                        ? safe.substring(0, low) + ellipsis : "";
            }
            float textWidth = draw.measure(safe, fitted);
            draw.draw(this, safe, rightX - (int) Math.round(textWidth), baseline, fitted, color);
        }

        // ---- PNG encoding -------------------------------------------------
        byte[] png() {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            out.write(new byte[]{(byte) 0x89, 'P', 'N', 'G', '\r', '\n', 0x1A, '\n'}, 0, 8);

            byte[] ihdr = new byte[13];
            writeInt(ihdr, 0, width);
            writeInt(ihdr, 4, height);
            ihdr[8] = 8;   // bit depth
            ihdr[9] = 6;   // RGBA
            ihdr[10] = 0;  // deflate
            ihdr[11] = 0;  // adaptive filtering
            ihdr[12] = 0;  // no interlace
            chunk(out, "IHDR", ihdr);

            int rowBytes = width * 4;
            byte[] raw = new byte[(rowBytes + 1) * height];
            int cursor = 0;
            for (int py = 0; py < height; py++) {
                raw[cursor++] = 0; // filter type None
                int row = py * width;
                for (int px = 0; px < width; px++) {
                    int argb = pixels[row + px];
                    raw[cursor++] = (byte) ((argb >> 16) & 0xFF);
                    raw[cursor++] = (byte) ((argb >> 8) & 0xFF);
                    raw[cursor++] = (byte) (argb & 0xFF);
                    raw[cursor++] = (byte) ((argb >>> 24) & 0xFF);
                }
            }

            Deflater deflater = new Deflater(9);
            deflater.setInput(raw);
            deflater.finish();
            ByteArrayOutputStream compressed = new ByteArrayOutputStream();
            byte[] buffer = new byte[8192];
            while (!deflater.finished()) {
                int read = deflater.deflate(buffer);
                compressed.write(buffer, 0, read);
            }
            deflater.end();
            chunk(out, "IDAT", compressed.toByteArray());
            chunk(out, "IEND", new byte[0]);
            return out.toByteArray();
        }

        private static void writeInt(byte[] target, int offset, int value) {
            target[offset] = (byte) (value >>> 24);
            target[offset + 1] = (byte) (value >>> 16);
            target[offset + 2] = (byte) (value >>> 8);
            target[offset + 3] = (byte) value;
        }

        private static void chunk(ByteArrayOutputStream out, String type, byte[] data) {
            byte[] length = new byte[4];
            writeInt(length, 0, data.length);
            out.write(length, 0, 4);
            byte[] typeBytes = type.getBytes(StandardCharsets.US_ASCII);
            out.write(typeBytes, 0, 4);
            out.write(data, 0, data.length);
            CRC32 crc = new CRC32();
            crc.update(typeBytes);
            crc.update(data);
            byte[] crcBytes = new byte[4];
            writeInt(crcBytes, 0, (int) crc.getValue());
            out.write(crcBytes, 0, 4);
        }
    }

}
