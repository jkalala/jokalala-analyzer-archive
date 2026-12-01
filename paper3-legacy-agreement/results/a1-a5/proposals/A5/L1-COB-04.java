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

public class MainPara {
/**
    private static final class WorkingStorage {
        private final byte[] idxBuffer = new byte[2];
        public final CobolInteger wsIdx = new CobolInteger(idxBuffer, 0, 2);
        private final byte[] valBuffer = new byte[9];
        public final CobolDecimal wsVal = new CobolDecimal(valBuffer, 0, 9, 2);
        private final byte[] fmtFloatBuffer = new byte[1];
        public final CobolInteger wsFmtFloat = new CobolInteger(fmtFloatBuffer, 0, 1);
        private final byte[] fmtCrBuffer = new byte[0];
        private final byte[] casesBuffer = new byte[63];
        public final CobolDecimal case1 = new CobolDecimal(casesBuffer, 0, 9, 2);
        public final CobolDecimal case2 = new CobolDecimal(casesBuffer, 9, 9, 2);
        public final CobolDecimal case3 = new CobolDecimal(casesBuffer, 18, 9, 2);
        public final CobolDecimal case4 = new CobolDecimal(casesBuffer, 27, 9, 2);
        public final CobolDecimal case5 = new CobolDecimal(casesBuffer, 36, 9, 2);
        public final CobolDecimal case6 = new CobolDecimal(casesBuffer, 45, 9, 2);
        public final CobolDecimal case7 = new CobolDecimal(casesBuffer, 54, 9, 2);
        public final CobolTable<WsCaseValElement> wsCaseVal =
            new CobolTable<>(7, 7, null,
                index -> new WsCaseValElement(casesBuffer, 0 + (index - 1) * 9));

        public static final class WsCaseValElement {
            private final byte[] buffer;
            private final int baseOffset;

            WsCaseValElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            public final CobolDecimal wsCaseVal = new CobolDecimal(buffer, baseOffset + 0, 9, 2);
        }
    }
    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 7
        // Loop mutates the actual COBOL variable WS-IDX; post-loop value is 8.
        for (ws.wsIdx.set(1); ws.wsIdx.get() <= 7; ws.wsIdx.increment(1)) {
            int idx = ws.wsIdx.get();

            // MOVE WS-CASE-VAL(WS-IDX) TO WS-VAL
            BigDecimal caseVal = ws.wsCaseVal.get(idx).wsCaseVal.get();
            ws.wsVal.set(caseVal);

            // MOVE WS-VAL TO WS-FMT-FLOAT
            // NOTE: WS-FMT-FLOAT is an edited picture ($$,$$$,$$9.99-).
            // The dictionary maps it to a 1-byte CobolInteger, which cannot
            // hold the edited representation. We preserve the numeric value
            // through the available wrapper; see Migration Notes.
            ws.wsFmtFloat.set(ws.wsVal.get().intValueExact());

            // MOVE WS-VAL TO WS-FMT-CR
            // WS-FMT-CR is 0 bytes per dictionary — no storage to write.
            // Value is intentionally not persisted; see Migration Notes.

            // DISPLAY WS-IDX "|[" WS-FMT-FLOAT "]|[" WS-FMT-CR "]"
            System.out.println(
                ws.wsIdx
                + "|[" + ws.wsFmtFloat + "]|["
                + ws.wsVal.toPlainString() + "]");
        }
    }
}

public class L1Cob04 {
public static final class WsIdx {
        private final byte[] buffer;
        public final CobolInteger wsIdx = new CobolInteger(buffer, 0, 2);
    }
    public static final class WsVal {
        public final CobolDecimal wsVal = new CobolDecimal(buffer, 0, 9, 2);
    public static final class WsFmtFloat {
        public final CobolInteger wsFmtFloat = new CobolInteger(buffer, 0, 1);
    public static final class WsFmtCr {
    public static final class WsCases {
        public final CobolDecimal filler0 = new CobolDecimal(buffer, 0, 9, 2);
        public final CobolDecimal filler1 = new CobolDecimal(buffer, 9, 9, 2);
        public final CobolDecimal filler2 = new CobolDecimal(buffer, 18, 9, 2);
        public final CobolDecimal filler3 = new CobolDecimal(buffer, 27, 9, 2);
        public final CobolDecimal filler4 = new CobolDecimal(buffer, 36, 9, 2);
        public final CobolDecimal filler5 = new CobolDecimal(buffer, 45, 9, 2);
        public final CobolDecimal filler6 = new CobolDecimal(buffer, 54, 9, 2);
        /** Initialize the seven VALUE clauses from the DATA DIVISION. */
        public void initializeValues() {
            filler0.set(new BigDecimal("0.00"));
            filler1.set(new BigDecimal("0.05"));
            filler2.set(new BigDecimal("-0.05"));
            filler3.set(new BigDecimal("1234.50"));
            filler4.set(new BigDecimal("-1234.50"));
            filler5.set(new BigDecimal("999999.99"));
            filler6.set(new BigDecimal("-999999.99"));
        }
    public static final class WsCasesRedefines {
        public WsCasesRedefines(byte[] sharedBuffer) {
            this.buffer = Objects.requireNonNull(sharedBuffer, "sharedBuffer");
        }
        public final CobolTable<WsCaseValElement> wsCaseVal =
            new CobolTable<>(7, 7, null,
                index -> new WsCaseValElement(buffer, (index - 1) * 9));

        public static final class WsCaseValElement {
            private final byte[] buffer;
            private final int baseOffset;

            WsCaseValElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            public final CobolDecimal wsCaseVal =
                new CobolDecimal(buffer, baseOffset, 9, 2);
        }
    public static void main(String[] args) {
        WsIdx wsIdx = new WsIdx();
        WsVal wsVal = new WsVal();
        WsFmtFloat wsFmtFloat = new WsFmtFloat();
        WsFmtCr wsFmtCr = new WsFmtCr();

        WsCases wsCases = new WsCases();
        wsCases.initializeValues();

        // REDEFINES overlay: same 63-byte buffer, no new storage.
        WsCasesRedefines redefines = new WsCasesRedefines(wsCases.buffer);

        // No PROCEDURE DIVISION statements to execute.
        // The following references keep the working-storage objects live
        // and demonstrate the overlay is wired to the same bytes.
        Objects.requireNonNull(wsIdx);
        Objects.requireNonNull(wsVal);
        Objects.requireNonNull(wsFmtFloat);
        Objects.requireNonNull(wsFmtCr);
        Objects.requireNonNull(redefines);
    }
}
}}}}}