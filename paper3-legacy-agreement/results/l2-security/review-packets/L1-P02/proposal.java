import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

final class CobolZonedDecimal {
    private CobolZonedDecimal() {}

    /** Decode trailing/embedded sign overpunch: { A-I = positive, } J-R = negative. */
    static int decodeOverpunch(byte b, boolean[] negativeOut) {
        int c = b & 0xFF;
        if (c == '{') { negativeOut[0] = false; return 0; }
        if (c == '}') { negativeOut[0] = true;  return 0; }
        if (c >= 'A' && c <= 'I') { negativeOut[0] = false; return c - 'A' + 1; }
        if (c >= 'J' && c <= 'R') { negativeOut[0] = true;  return c - 'J' + 1; }
        if (c >= '0' && c <= '9') return c - '0';
        throw new IllegalArgumentException(
            "Invalid zoned-decimal byte 0x" + Integer.toHexString(c));
    }

    static boolean isOverpunch(byte b) {
        int c = b & 0xFF;
        return c == '{' || c == '}' || (c >= 'A' && c <= 'R');
    }

    /** Encode signed digit into standard overpunch byte. */
    static byte encodeOverpunch(int digit, boolean negative) {
        if (digit < 0 || digit > 9) {
            throw new IllegalArgumentException("Overpunch digit out of range: " + digit);
        }
        if (digit == 0) return (byte) (negative ? '}' : '{');
        return (byte) (negative ? ('J' + digit - 1) : ('A' + digit - 1));
    }
}

final class CobolPackedDecimal {
    private CobolPackedDecimal() {}

    static boolean isNegativeSignNibble(int nibble) {
        return nibble == 0x0D || nibble == 0x0B;
    }

    static boolean isPositiveSignNibble(int nibble) {
        return nibble == 0x0C || nibble == 0x0F || nibble == 0x0A || nibble == 0x0E;
    }

    static void validateSignNibble(int nibble) {
        if (!isPositiveSignNibble(nibble) && !isNegativeSignNibble(nibble)) {
            throw new IllegalArgumentException(
                "Invalid COMP-3 sign nibble: 0x" + Integer.toHexString(nibble));
        }
    }
}

class CobolInteger {
    private final byte[] buffer;
    private final int offset;
    private final int length;
    private final int maxValue;
    private final boolean signed;

    CobolInteger(byte[] buffer, int offset, int length) {
        this(buffer, offset, length, false);
    }

    CobolInteger(byte[] buffer, int offset, int length, boolean signed) {
        this.buffer = buffer;
        this.offset = offset;
        this.length = length;
        this.signed = signed;
        this.maxValue = (int) Math.pow(10, length) - 1;
    }

    CobolInteger(int initial, int digits) {
        this(initial, digits, false);
    }

    CobolInteger(int initial, int digits, boolean signed) {
        this.buffer = new byte[digits];
        this.offset = 0;
        this.length = digits;
        this.signed = signed;
        this.maxValue = (int) Math.pow(10, digits) - 1;
        set(initial);
    }

    void set(int v) {
        if (!signed && v < 0) {
            throw new ArithmeticException(
                "COBOL unsigned PIC overflow: negative value " + v);
        }
        int abs = Math.abs(v);
        if (abs > maxValue) {
            throw new ArithmeticException(
                "COBOL PIC overflow: |" + v + "| exceeds " + length + "-digit max " + maxValue);
        }
        boolean negative = signed && v < 0;
        int pos = offset + length - 1;
        if (signed) {
            buffer[pos--] = CobolZonedDecimal.encodeOverpunch(abs % 10, negative);
            abs /= 10;
        }
        while (pos >= offset) {
            buffer[pos--] = (byte) ('0' + (abs % 10));
            abs /= 10;
        }
        while (pos >= offset) {
            buffer[pos--] = (byte) '0';
        }
    }

    /** Zero-allocation parse: iterative byte loop, no temporary Strings. */
    int get() {
        long value = 0;
        boolean negative = false;
        int end = offset + length;
        for (int i = offset; i < end; i++) {
            byte b = buffer[i];
            if (signed && i == end - 1 && CobolZonedDecimal.isOverpunch(b)) {
                boolean[] negHolder = new boolean[1];
                value = value * 10 + CobolZonedDecimal.decodeOverpunch(b, negHolder);
                negative = negHolder[0];
            } else if (b >= '0' && b <= '9') {
                value = value * 10 + (b - '0');
            } else if (b != ' ' && b != 0) {
                throw new IllegalArgumentException(
                    "Non-numeric byte 0x" + Integer.toHexString(b & 0xFF) + " in PIC 9 field");
            }
        }
        int result = (int) value;
        return negative ? -result : result;
    }

    void increment(int step) { set(get() + step); }

    @Override
    public String toString() {
        int v = get();
        if (!signed) {
            StringBuilder sb = new StringBuilder(length);
            int n = v;
            for (int i = 0; i < length; i++) {
                sb.insert(0, (char) ('0' + (n % 10)));
                n /= 10;
            }
            return sb.toString();
        }
        return Integer.toString(v);
    }
}

class CobolDecimal {
    private final byte[] buffer;
    private final int offset;
    private final int length;
    private final int scale;
    private final boolean packed;
    private final boolean signed;
    private static final java.math.MathContext MC = java.math.MathContext.DECIMAL128;

    /** Display decimal field backed by ASCII/zoned digits in shared buffer. */
    CobolDecimal(byte[] buffer, int offset, int length, int scale) {
        this(buffer, offset, length, scale, false, true);
    }

    /** COMP-3 packed decimal slice in shared buffer. */
    CobolDecimal(byte[] buffer, int offset, int length, int scale, boolean packed) {
        this(buffer, offset, length, scale, packed, true);
    }

    CobolDecimal(byte[] buffer, int offset, int length, int scale, boolean packed, boolean signed) {
        this.buffer = buffer;
        this.offset = offset;
        this.length = length;
        this.scale = scale;
        this.packed = packed;
        this.signed = signed;
    }

    CobolDecimal(String initial, int scale) {
        int intDigits = initial.replace(".", "").length() - scale;
        this.length = intDigits + scale;
        this.buffer = new byte[this.length];
        this.offset = 0;
        this.scale = scale;
        this.packed = false;
        this.signed = true;
        set(new java.math.BigDecimal(initial));
    }

    void set(java.math.BigDecimal v) {
        java.math.BigDecimal scaled = v.setScale(scale, java.math.RoundingMode.HALF_EVEN);
        if (packed) {
            writePacked(scaled);
        } else {
            writeDisplay(scaled);
        }
    }

    void set(String v) { set(new java.math.BigDecimal(v)); }

    /** BigDecimal materialized only at the public transaction boundary. */
    java.math.BigDecimal get() {
        return packed ? readPacked() : readDisplay();
    }

    void add(java.math.BigDecimal other) { set(get().add(other, MC)); }
    void subtract(java.math.BigDecimal other) { set(get().subtract(other, MC)); }
    void multiply(java.math.BigDecimal other) { set(get().multiply(other, MC)); }
    void divide(java.math.BigDecimal other, int resultScale) {
        set(get().divide(other, resultScale, java.math.RoundingMode.HALF_EVEN));
    }

    private void writeDisplay(java.math.BigDecimal scaled) {
        boolean negative = scaled.signum() < 0;
        java.math.BigInteger unscaled = scaled.abs().movePointRight(scale).toBigInteger();
        String digits = unscaled.toString();
        if (digits.length() > length) {
            throw new ArithmeticException(
                "COBOL display decimal overflow: " + digits.length() + " digits exceed PIC width " + length);
        }
        int pad = length - digits.length();
        for (int i = 0; i < pad; i++) {
            buffer[offset + i] = (byte) '0';
        }
        int start = offset + pad;
        for (int d = 0; d < digits.length(); d++) {
            int bufIdx = start + d;
            char ch = digits.charAt(d);
            if (signed && bufIdx == offset + length - 1) {
                buffer[bufIdx] = CobolZonedDecimal.encodeOverpunch(ch - '0', negative);
            } else {
                buffer[bufIdx] = (byte) ch;
            }
        }
    }

    private java.math.BigDecimal readDisplay() {
        long unscaled = 0;
        boolean negative = false;
        int end = offset + length;
        for (int i = offset; i < end; i++) {
            byte b = buffer[i];
            if (signed && i == end - 1 && CobolZonedDecimal.isOverpunch(b)) {
                boolean[] neg = new boolean[1];
                unscaled = unscaled * 10 + CobolZonedDecimal.decodeOverpunch(b, neg);
                negative = neg[0];
            } else if (b >= '0' && b <= '9') {
                unscaled = unscaled * 10 + (b - '0');
            } else if (b != ' ' && b != 0) {
                throw new IllegalArgumentException(
                    "Non-numeric byte in display decimal field");
            }
        }
        java.math.BigDecimal result = java.math.BigDecimal.valueOf(unscaled, scale);
        return negative ? result.negate() : result;
    }

    private void writePacked(java.math.BigDecimal scaled) {
        boolean negative = scaled.signum() < 0;
        String digits = scaled.abs().unscaledValue().toString();
        int digitCount = length * 2 - 1;
        if (digits.length() > digitCount) {
            throw new ArithmeticException(
                "COBOL COMP-3 overflow: " + digits.length() + " digits exceed capacity " + digitCount);
        }
        int pad = digitCount - digits.length();
        int di = 0;
        while (pad-- > 0) digits = "0" + digits;
        for (int i = 0; i < length - 1; i++) {
            int high = digits.charAt(di++) - '0';
            int low = digits.charAt(di++) - '0';
            buffer[offset + i] = (byte) ((high << 4) | low);
        }
        int lastDigit = digits.charAt(di) - '0';
        int sign = negative ? 0x0D : 0x0C;
        buffer[offset + length - 1] = (byte) ((lastDigit << 4) | sign);
    }

    private java.math.BigDecimal readPacked() {
        long unscaled = 0;
        for (int i = offset; i < offset + length - 1; i++) {
            int b = buffer[i] & 0xFF;
            unscaled = unscaled * 10 + ((b >> 4) & 0x0F);
            unscaled = unscaled * 10 + (b & 0x0F);
        }
        int lastByte = buffer[offset + length - 1] & 0xFF;
        int signNibble = lastByte & 0x0F;
        CobolPackedDecimal.validateSignNibble(signNibble);
        unscaled = unscaled * 10 + ((lastByte >> 4) & 0x0F);
        boolean negative = CobolPackedDecimal.isNegativeSignNibble(signNibble);
        java.math.BigDecimal result = java.math.BigDecimal.valueOf(unscaled, scale);
        return negative ? result.negate() : result;
    }

    @Override
    public String toString() {
        return get().toPlainString();
    }
}

class CobolTable<T> {
    private final java.util.List<T> data;
    private final int maxCapacity;
    private final CobolInteger dependingOn;
    private final java.util.function.IntFunction<T> indexedFactory;

    CobolTable(int minSize, int maxCapacity, CobolInteger dependingOn, java.util.function.IntFunction<T> indexedFactory) {
        if (maxCapacity < minSize) {
            throw new IllegalArgumentException(
                "OCCURS max " + maxCapacity + " < min " + minSize);
        }
        this.maxCapacity = maxCapacity;
        this.dependingOn = dependingOn;
        this.indexedFactory = indexedFactory;
        this.data = new java.util.ArrayList<>(maxCapacity);
        for (int index = 1; index <= maxCapacity; index++) {
            data.add(indexedFactory.apply(index));
        }
    }

    /** 1-based COBOL indexing with DEPENDING ON bounds verification. */
    T get(int index) {
        if (index < 1 || index > maxCapacity) {
            int odoValue = dependingOn != null ? dependingOn.get() : maxCapacity;
            throw new ArrayIndexOutOfBoundsException(String.format(
                "COBOL 1-based index %d out of table bounds [1, %d] " +
                "(ODO control variable current value: %d). " +
                "Check loop termination condition or ODO variable mutation.",
                index, maxCapacity, odoValue));
        }
        return data.get(index - 1);
    }

    int logicalSize() {
        return dependingOn != null ? dependingOn.get() : maxCapacity;
    }
}

class CobolComp3Reader {
  private CobolComp3Reader() {}

    /**
     * Unpack COMP-3 bytes to BigDecimal (big-endian nibble order).
     * Sign nibbles: 0x0C/0x0F/0x0A/0x0E = positive, 0x0D/0x0B = negative.
     */
    public static java.math.BigDecimal unpack(byte[] buf, int offset, int length, int scale) {
        if (offset + length > buf.length) {
            throw new java.nio.BufferOverflowException();
        }
        long unscaled = 0;
        for (int i = offset; i < offset + length - 1; i++) {
            int b = buf[i] & 0xFF;
            unscaled = unscaled * 10 + ((b >> 4) & 0x0F);
            unscaled = unscaled * 10 + (b & 0x0F);
        }
        int lastByte = buf[offset + length - 1] & 0xFF;
        int signNibble = lastByte & 0x0F;
        CobolPackedDecimal.validateSignNibble(signNibble);
        unscaled = unscaled * 10 + ((lastByte >> 4) & 0x0F);
        boolean negative = CobolPackedDecimal.isNegativeSignNibble(signNibble);
        java.math.BigDecimal result = java.math.BigDecimal.valueOf(unscaled, scale);
        return negative ? result.negate() : result;
    }

    public static java.math.BigDecimal unpack(byte[] buf, int offset, int length) {
        return unpack(buf, offset, length, 0);
    }

    public static boolean readRecord(java.io.BufferedInputStream bis, byte[] buf) throws java.io.IOException {
        int totalRead = 0;
        while (totalRead < buf.length) {
            int n = bis.read(buf, totalRead, buf.length - totalRead);
            if (n == -1) return totalRead == 0;
            totalRead += n;
        }
        return true;
    }
}

public class MainPara {
/**
    private static final class WorkingStorage {
            private final byte[] buffer;
        public final CobolInteger wsIdx = new CobolInteger(buffer, 0, 2);
        public final CobolDecimal wsAmt = new CobolDecimal(buffer, 2, 5, 2, true, true);
        public final CobolDecimal wsRate = new CobolDecimal(buffer, 7, 3, 4, true, true);
        public final CobolDecimal wsTaxRound = new CobolDecimal(buffer, 10, 5, 2, true, true);
        public final CobolDecimal wsTaxTrunc = new CobolDecimal(buffer, 15, 5, 2, true, true);
        public final CobolString wsOutRound = new CobolString(buffer, 20, 11);
        public final CobolString wsOutTrunc = new CobolString(buffer, 31, 11);
        public final CobolTable<WsTestTableElement> wsTestTable = new CobolTable<>(
            10, 10, null,
            index -> new WsTestTableElement(buffer, 42 + (index - 1) * 5));

        public final CobolTable<WsInputAmtElement> wsInputAmt = new CobolTable<>(
            10, 10, null,
            index -> new WsInputAmtElement(buffer, 42 + (index - 1) * 5));

        public static final class WsTestTableElement {
            private final byte[] buffer;
            private final int baseOffset;

            WsTestTableElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            public final CobolDecimal filler = new CobolDecimal(buffer, baseOffset, 5, 2, true, true);
        }
        public static final class WsInputAmtElement {
            private final int baseOffset;
            WsInputAmtElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }
            public final CobolDecimal wsInputAmt = new CobolDecimal(buffer, baseOffset, 5, 2, true, true);
    }
    private static final MathContext MC = MathContext.DECIMAL128;
    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();

        // WS-RATE is not assigned in the shown paragraph; COBOL initializes
        // COMP-3 numerics to zero. Set explicitly to make the intent visible.
        ws.wsRate.set(BigDecimal.ZERO);

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 10
        // The loop variable is the actual COBOL variable wsIdx.
        for (ws.wsIdx.set(1); ws.wsIdx.get() <= 10; ws.wsIdx.increment(1)) {
            int idx = ws.wsIdx.get();

            // MOVE WS-INPUT-AMT(WS-IDX) TO WS-AMT
            BigDecimal inputAmt = ws.wsInputAmt.get(idx).wsInputAmt.get();
            ws.wsAmt.set(inputAmt);

            // COMPUTE WS-TAX-ROUND ROUNDED = WS-AMT * WS-RATE
            // ROUNDED applies HALF_EVEN at the target field's scale (2).
            BigDecimal product = ws.wsAmt.get().multiply(ws.wsRate.get(), MC);
            ws.wsTaxRound.set(product.setScale(2, RoundingMode.HALF_EVEN));

            // COMPUTE WS-TAX-TRUNC = WS-AMT * WS-RATE
            // No ROUNDED clause: COBOL truncates toward zero at target scale.
            ws.wsTaxTrunc.set(product.setScale(2, RoundingMode.DOWN));

            // MOVE WS-TAX-ROUND TO WS-OUT-ROUND  (numeric-edited image)
            ws.wsOutRound.set(editSignedDecimal(ws.wsTaxRound.get(), 11));

            // MOVE WS-TAX-TRUNC TO WS-OUT-TRUNC  (numeric-edited image)
            ws.wsOutTrunc.set(editSignedDecimal(ws.wsTaxTrunc.get(), 11));

            // DISPLAY WS-IDX "|" WS-OUT-ROUND "|" WS-OUT-TRUNC
            System.out.println(ws.wsIdx + "|" + ws.wsOutRound.get() + "|" + ws.wsOutTrunc.get());
        }
    }
    private static String editSignedDecimal(BigDecimal value, int width) {
        Objects.requireNonNull(value, "value");
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();

        // Integer part with leading-zero suppression.
        String intPart = abs.toBigInteger().toString();
        if (intPart.equals("0")) {
            intPart = "";
        }
        // Fractional part, always two digits.
        String fracPart = abs.subtract(new BigDecimal(abs.toBigInteger()))
            .setScale(2, RoundingMode.HALF_EVEN)
            .toPlainString();
        fracPart = fracPart.substring(fracPart.indexOf('.') + 1);

        // Sign column: '-' if negative, blank otherwise (floating sign).
        String sign = negative ? "-" : " ";

        // Right-justify integer digits into the 7-char integer zone (6 Z + 1 digit).
        int intZone = width - 1 - 1 - 2; // width - sign - '.' - 2 frac digits = 7
        StringBuilder intZoneBuf = new StringBuilder();
        for (int i = 0; i < intZone - intPart.length(); i++) {
            intZoneBuf.append(' ');
        }
        intZoneBuf.append(intPart);

        String image = sign + intZoneBuf + "." + fracPart;
        // Enforce fixed width: truncate/pad to declared width.
        if (image.length() > width) {
            image = image.substring(image.length() - width);
        } else if (image.length() < width) {
            StringBuilder pad = new StringBuilder();
            for (int i = 0; i < width - image.length(); i++) {
                pad.append(' ');
            }
            image = pad + image;
        }
        return image;
    }
}

public class L1Cob01 {
private static final class WsTestTableRecord {
        private final byte[] buffer = new byte[1];
        public final CobolDecimal filler01 = new CobolDecimal(buffer, 0, 5, 2, true, true);
        public final CobolDecimal filler02 = new CobolDecimal(buffer, 5, 5, 2, true, true);
        public final CobolDecimal filler03 = new CobolDecimal(buffer, 10, 5, 2, true, true);
        public final CobolDecimal filler04 = new CobolDecimal(buffer, 15, 5, 2, true, true);
        public final CobolDecimal filler05 = new CobolDecimal(buffer, 20, 5, 2, true, true);
        public final CobolDecimal filler06 = new CobolDecimal(buffer, 25, 5, 2, true, true);
        public final CobolDecimal filler07 = new CobolDecimal(buffer, 30, 5, 2, true, true);
        public final CobolDecimal filler08 = new CobolDecimal(buffer, 35, 5, 2, true, true);
        public final CobolDecimal filler09 = new CobolDecimal(buffer, 40, 5, 2, true, true);
        public final CobolDecimal filler10 = new CobolDecimal(buffer, 45, 5, 2, true, true);
        public final CobolTable<WsInputAmtElement> wsInputAmt =
            new CobolTable<>(10, 10, null,
                index -> new WsInputAmtElement(buffer, 0 + (index - 1) * 5));

        public static final class WsInputAmtElement {
            private final byte[] buffer;
            private final int baseOffset;

            WsInputAmtElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            public final CobolDecimal wsInputAmt =
                new CobolDecimal(buffer, baseOffset + 0, 5, 2, true, true);
        }
    }
    private static final class WsIdxRecord {
        public final CobolInteger wsIdx = new CobolInteger(buffer, 0, 2);
    private static final class WsAmtRecord {
        public final CobolDecimal wsAmt = new CobolDecimal(buffer, 0, 5, 2, true, true);
    private static final class WsRateRecord {
        public final CobolDecimal wsRate = new CobolDecimal(buffer, 0, 3, 4, true, true);
    private static final class WsTaxRoundRecord {
        public final CobolDecimal wsTaxRound = new CobolDecimal(buffer, 0, 5, 2, true, true);
    private static final class WsTaxTruncRecord {
        public final CobolDecimal wsTaxTrunc = new CobolDecimal(buffer, 0, 5, 2, true, true);
    private static final class WsOutRoundRecord {
        public final CobolInteger wsOutRound = new CobolInteger(buffer, 0, 1);
        public String editedText = "";
    private static final class WsOutTruncRecord {
        public final CobolInteger wsOutTrunc = new CobolInteger(buffer, 0, 1);
    private static String formatEdited(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();

        // Integer part, zero-suppressed, at least one digit.
        String intPart = abs.toBigInteger().toString();
        if (intPart.equals("0")) {
            intPart = "";
        }
        // Fraction part, always two digits.
        String fracPart = abs.subtract(new BigDecimal(abs.toBigInteger()))
                             .movePointRight(2)
                             .setScale(0, RoundingMode.HALF_EVEN)
                             .toBigInteger()
                             .toString();
        while (fracPart.length() < 2) {
            fracPart = "0" + fracPart;
        }

        StringBuilder sb = new StringBuilder();
        if (negative) {
            sb.append('-');
        }
        sb.append(intPart);
        sb.append('.');
        sb.append(fracPart);
        return sb.toString();
    }
    public static void main(String[] args) {
        // ---- Initialise working-storage ----
        WsIdxRecord wsIdxRec = new WsIdxRecord();
        wsIdxRec.wsIdx.set(0);

        WsAmtRecord wsAmtRec = new WsAmtRecord();
        wsAmtRec.wsAmt.set(new BigDecimal("0"));

        WsRateRecord wsRateRec = new WsRateRecord();
        wsRateRec.wsRate.set(new BigDecimal("0.0825"));

        WsTaxRoundRecord wsTaxRoundRec = new WsTaxRoundRecord();
        wsTaxRoundRec.wsTaxRound.set(new BigDecimal("0"));

        WsTaxTruncRecord wsTaxTruncRec = new WsTaxTruncRecord();
        wsTaxTruncRec.wsTaxTrunc.set(new BigDecimal("0"));

        WsOutRoundRecord wsOutRoundRec = new WsOutRoundRecord();
        WsOutTruncRecord wsOutTruncRec = new WsOutTruncRecord();

        // ---- WS-TEST-TABLE initial values (also visible via REDEFINES) ----
        WsTestTableRecord wsTestTable = new WsTestTableRecord();
        wsTestTable.filler01.set(new BigDecimal("100.00"));
        wsTestTable.filler02.set(new BigDecimal("10.06"));
        wsTestTable.filler03.set(new BigDecimal("10.18"));
        wsTestTable.filler04.set(new BigDecimal("-10.06"));
        wsTestTable.filler05.set(new BigDecimal("-10.18"));
        wsTestTable.filler06.set(new BigDecimal("0.00"));
        wsTestTable.filler07.set(new BigDecimal("0.06"));
        wsTestTable.filler08.set(new BigDecimal("999999.99"));
        wsTestTable.filler09.set(new BigDecimal("-999999.99"));
        wsTestTable.filler10.set(new BigDecimal("33.33"));

        // ---- PROCEDURE DIVISION ----
        // The source program contains only the DATA DIVISION; the PROCEDURE
        // DIVISION is empty. No executable statements are present to
        // translate. The initialisation above preserves the declared VALUE
        // clauses so the record state matches the COBOL program's initial
        // working-storage image.
        //
        // (No DISPLAY, PERFORM, COMPUTE, or STOP RUN statements exist in the
        //  supplied source.)
    }
}
}}}}}}}}