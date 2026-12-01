import java.math.BigDecimal;
import java.math.RoundingMode;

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

public class TaxCalc {
/**
    private static final class WorkingStorage {
        public final CobolInteger wsIdx = new CobolInteger(0, 2);
        public final CobolTable<CobolDecimal> wsInputAmt;
        public final CobolDecimal wsAmt = new CobolDecimal("0", 7, 2);
        public final CobolDecimal wsRate = new CobolDecimal("0", 3, 4);
        public final CobolDecimal wsTaxRound = new CobolDecimal("0", 7, 2);
        public final CobolDecimal wsTaxTrunc = new CobolDecimal("0", 7, 2);
        public final CobolDecimal wsOutRound = new CobolDecimal("0", 7, 2);
        public final CobolDecimal wsOutTrunc = new CobolDecimal("0", 7, 2);
        WorkingStorage() {
            // Each OCCURS slot gets its own CobolDecimal view over a private buffer.
            // CobolTable requires a CobolInteger ODO control; here the table is
            // fixed-size (OCCURS 10 TIMES, no DEPENDING ON), so we pass a sentinel
            // control variable pinned at 10 to keep logicalSize() == 10.
            CobolInteger fixedSize = new CobolInteger(10, 2);
            this.wsInputAmt = new CobolTable<>(10, 10, fixedSize,
                index -> new CobolDecimal("0", 7, 2));
        }
    }
    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();

        // Seed WS-INPUT-AMT with representative values so the loop is observable.
        // (In the real program these are populated by prior logic / file reads.)
        BigDecimal[] seed = {
            new BigDecimal("100.00"), new BigDecimal("250.50"),
            new BigDecimal("999.99"), new BigDecimal("0.01"),
            new BigDecimal("1234.56"), new BigDecimal("50.00"),
            new BigDecimal("75.25"), new BigDecimal("10.10"),
            new BigDecimal("500.00"), new BigDecimal("42.42")
        };
        for (int i = 1; i <= 10; i++) {
            ws.wsInputAmt.get(i).set(seed[i - 1]);
        }
        ws.wsRate.set(new BigDecimal("0.0825"));

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 10
        for (ws.wsIdx.set(1); ws.wsIdx.get() <= 10; ws.wsIdx.increment(1)) {
            int idx = ws.wsIdx.get();

            // MOVE WS-INPUT-AMT(WS-IDX) TO WS-AMT
            ws.wsAmt.set(ws.wsInputAmt.get(idx).get());

            // COMPUTE WS-TAX-ROUND ROUNDED = WS-AMT * WS-RATE
            // ROUNDED → HALF_EVEN at the target field's scale (2).
            BigDecimal product = ws.wsAmt.get().multiply(ws.wsRate.get());
            ws.wsTaxRound.set(product.setScale(2, RoundingMode.HALF_EVEN));

            // COMPUTE WS-TAX-TRUNC = WS-AMT * WS-RATE
            // No ROUNDED → COBOL truncates toward zero at the target scale.
            ws.wsTaxTrunc.set(product.setScale(2, RoundingMode.DOWN));

            // MOVE WS-TAX-ROUND TO WS-OUT-ROUND
            ws.wsOutRound.set(ws.wsTaxRound.get());

            // MOVE WS-TAX-TRUNC TO WS-OUT-TRUNC
            ws.wsOutTrunc.set(ws.wsTaxTrunc.get());

            // DISPLAY WS-IDX "|" WS-OUT-ROUND "|" WS-OUT-TRUNC
            System.out.println(
                ws.wsIdx + "|" + ws.wsOutRound + "|" + ws.wsOutTrunc);
        }
    }
}

public class L1Cob01 {
/** WS-TEST-TABLE / WS-INPUT-AMT REDEFINES overlay. */
    private static final class WsTestTable {
            private final byte[] buffer;
        public static final class WsInputAmt {
            private final int baseOffset;
            WsInputAmt(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }
            public final CobolDecimal wsInputAmt =
                new CobolDecimal(buffer, baseOffset, 5, 2, true);
        }

        public final CobolTable<WsInputAmt> wsInputAmt = new CobolTable<>(10, 10, null,
            index -> new WsInputAmt(buffer, (index - 1) * 5));

        WsTestTable() {
            wsInputAmt.get(1).wsInputAmt.set(new BigDecimal("100.00"));
            wsInputAmt.get(2).wsInputAmt.set(new BigDecimal("10.06"));
            wsInputAmt.get(3).wsInputAmt.set(new BigDecimal("10.18"));
            wsInputAmt.get(4).wsInputAmt.set(new BigDecimal("-10.06"));
            wsInputAmt.get(5).wsInputAmt.set(new BigDecimal("-10.18"));
            wsInputAmt.get(6).wsInputAmt.set(new BigDecimal("0.00"));
            wsInputAmt.get(7).wsInputAmt.set(new BigDecimal("0.06"));
            wsInputAmt.get(8).wsInputAmt.set(new BigDecimal("999999.99"));
            wsInputAmt.get(9).wsInputAmt.set(new BigDecimal("-999999.99"));
            wsInputAmt.get(10).wsInputAmt.set(new BigDecimal("33.33"));
    }
    public static void main(String[] args) {
        // 01 WS-IDX PIC 9(2) VALUE 0.
        CobolInteger wsIdx = new CobolInteger(0, 2);
        wsIdx.set(0);

        // 01 WS-AMT PIC S9(7)V99 COMP-3 VALUE 0.
        CobolDecimal wsAmt = new CobolDecimal("0", 2);
        wsAmt.set(new BigDecimal("0"));

        // 01 WS-RATE PIC S9(1)V9(4) COMP-3 VALUE 0.0825.
        // S9(1)V9(4) = 5 digits + sign = 3 bytes packed.
        byte[] rateBuf = new byte[3];
        CobolDecimal wsRate = new CobolDecimal(rateBuf, 0, 3, 4, true);
        wsRate.set(new BigDecimal("0.0825"));

        // 01 WS-TAX-ROUND PIC S9(7)V99 COMP-3 VALUE 0.
        CobolDecimal wsTaxRound = new CobolDecimal("0", 2);
        wsTaxRound.set(new BigDecimal("0"));

        // 01 WS-TAX-TRUNC PIC S9(7)V99 COMP-3 VALUE 0.
        CobolDecimal wsTaxTrunc = new CobolDecimal("0", 2);
        wsTaxTrunc.set(new BigDecimal("0"));

        // 01 WS-OUT-ROUND PIC -ZZZZZZ9.99.
        // Edited picture: sign + zero-suppressed integer + 2 decimals.
        // Width: 1 (sign) + 7 (integer digits) + 1 (decimal point) + 2 (decimals) = 11.
        byte[] outRoundBuf = new byte[11];
        CobolString wsOutRound = new CobolString(outRoundBuf, 0, 11);
        wsOutRound.clear();

        // 01 WS-OUT-TRUNC PIC -ZZZZZZ9.99.
        byte[] outTruncBuf = new byte[11];
        CobolString wsOutTrunc = new CobolString(outTruncBuf, 0, 11);
        wsOutTrunc.clear();

        // 01 WS-TEST-TABLE with REDEFINES WS-INPUT-AMT OCCURS 10 TIMES.
        WsTestTable wsTestTable = new WsTestTable();

        // PROCEDURE DIVISION is empty in the source — no executable statements.
        // The program terminates normally (implicit STOP RUN).
    }
}
}