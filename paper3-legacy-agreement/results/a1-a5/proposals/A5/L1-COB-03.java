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

class CobolBinary {
    private final byte[] buffer;
    private final int offset;
    private final int length;

    CobolBinary(byte[] buffer, int offset, int length) {
        if (length != 2 && length != 4 && length != 8) {
            throw new IllegalArgumentException(
                "COMP/COMP-5 field length must be 2, 4, or 8 bytes — got " + length);
        }
        this.buffer = buffer;
        this.offset = offset;
        this.length = length;
    }

    void set(long v) {
        long max = (1L << (length * 8 - 1)) - 1;
        long min = -(1L << (length * 8 - 1));
        if (v < min || v > max) {
            throw new ArithmeticException(
                "COBOL binary overflow: " + v + " outside [" + min + ", " + max + "]");
        }
        for (int i = 0; i < length; i++) {
            buffer[offset + i] = (byte) ((v >> (8 * (length - 1 - i))) & 0xFF);
        }
    }

    /** Big-endian read — zero intermediate objects. */
    long get() {
        long v = 0;
        for (int i = offset; i < offset + length; i++) {
            v = (v << 8) | (buffer[i] & 0xFFL);
        }
        int shift = 64 - length * 8;
        return (v << shift) >> shift;
    }

    void setInt(int v) { set(v); }
    int getInt() { return (int) get(); }

    @Override
    public String toString() { return Long.toString(get()); }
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

public class SumItemsProgram {
public static final class WsIdx {
        private final byte[] buffer = new byte[22];
        public final CobolInteger wsIdx = new CobolInteger(buffer, 0, 2);
    }
    public static final class WsSum {
        public final CobolInteger wsSum = new CobolInteger(buffer, 0, 6);
    public static final class WsDynamicRec {
        public final CobolInteger wsItemCount = new CobolInteger(buffer, 0, 2);
        public final CobolTable<WsItemsElement> wsItems = new CobolTable<>(
                1, 10, wsItemCount,
                index -> new WsItemsElement(buffer, 2 + (index - 1) * 2));

        public static final class WsItemsElement {
            private final byte[] buffer;
            private final int baseOffset;

            WsItemsElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            // PIC 9(4) COMP → 2-byte binary (short range 0..9999)
            public final CobolBinary wsItems = new CobolBinary(buffer, baseOffset, 2);
        }
    private static void sumItems(WsIdx wsIdx, WsSum wsSum, WsDynamicRec wsDynamicRec) {
        wsSum.wsSum.set(0);
        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > WS-ITEM-COUNT
        // Loop variable is the actual COBOL variable; ODO size re-evaluated each iteration.
        for (wsIdx.wsIdx.set(1);
             wsIdx.wsIdx.get() <= wsDynamicRec.wsItemCount.get();
             wsIdx.wsIdx.increment(1)) {
            int item = wsDynamicRec.wsItems.get(wsIdx.wsIdx.get()).wsItems.get();
            wsSum.wsSum.set(wsSum.wsSum.get() + item);
        }
    }
    public static void main(String[] args) {
        WsIdx wsIdx = new WsIdx();
        WsSum wsSum = new WsSum();
        WsDynamicRec wsDynamicRec = new WsDynamicRec();

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 5
        //   COMPUTE WS-ITEMS(WS-IDX) = WS-IDX * 100
        // END-PERFORM
        for (wsIdx.wsIdx.set(1);
             wsIdx.wsIdx.get() <= 5;
             wsIdx.wsIdx.increment(1)) {
            int idx = wsIdx.wsIdx.get();
            wsDynamicRec.wsItems.get(idx).wsItems.set(idx * 100);
        }

        // PERFORM SUM-ITEMS
        // DISPLAY "COUNT-5|" WS-SUM
        // NOTE: WS-ITEM-COUNT is uninitialized at this point (COBOL WORKING-STORAGE
        //       initializes numeric DISPLAY fields to zero). We explicitly set 0 to
        //       mirror that assumption — see Migration Notes.
        wsDynamicRec.wsItemCount.set(0);
        sumItems(wsIdx, wsSum, wsDynamicRec);
        System.out.println("COUNT-5|" + wsSum.wsSum);

        // MOVE 3 TO WS-ITEM-COUNT
        // PERFORM SUM-ITEMS
        // DISPLAY "COUNT-3|" WS-SUM
        wsDynamicRec.wsItemCount.set(3);
        sumItems(wsIdx, wsSum, wsDynamicRec);
        System.out.println("COUNT-3|" + wsSum.wsSum);

        // MOVE 6 TO WS-ITEM-COUNT
        // MOVE 999 TO WS-ITEMS(6)
        // PERFORM SUM-ITEMS
        // DISPLAY "COUNT-6|" WS-SUM
        wsDynamicRec.wsItemCount.set(6);
        wsDynamicRec.wsItems.get(6).wsItems.set(999);
        sumItems(wsIdx, wsSum, wsDynamicRec);
        System.out.println("COUNT-6|" + wsSum.wsSum);

        // MOVE 0 TO WS-SUM
        // PERFORM VARYING WS-IDX FROM 1 BY 1
        //   UNTIL WS-IDX > WS-ITEM-COUNT
        //   ADD WS-ITEMS(WS-IDX) TO WS-SUM
        // END-PERFORM
        wsSum.wsSum.set(0);
        for (wsIdx.wsIdx.set(1);
             wsIdx.wsIdx.get() <= wsDynamicRec.wsItemCount.get();
             wsIdx.wsIdx.increment(1)) {
            int item = wsDynamicRec.wsItems.get(wsIdx.wsIdx.get()).wsItems.get();
            wsSum.wsSum.set(wsSum.wsSum.get() + item);
        }
    }
}

public class L1Cob03 {
public static final class WsIdx {
            private final byte[] buffer;
        public final CobolInteger wsIdx = new CobolInteger(buffer, 0, 2);
        WsIdx() {
            wsIdx.set(0);
        }
    }
    public static final class WsSum {
        public final CobolInteger wsSum = new CobolInteger(buffer, 0, 6);
        WsSum() {
            wsSum.set(0);
        }
    public static final class WsDynamicRec {
        public final CobolInteger wsItemCount = new CobolInteger(buffer, 0, 2);
        public final CobolTable<WsItemsElement> wsItems = new CobolTable<>(
                1, 10, wsItemCount,
                index -> new WsItemsElement(buffer, 2 + (index - 1) * 2));

        WsDynamicRec() {
            wsItemCount.set(5);
        }
        public static final class WsItemsElement {
            private final int baseOffset;
            WsItemsElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }
    public static void main(String[] args) {
        WsIdx wsIdx = new WsIdx();
        WsSum wsSum = new WsSum();
        WsDynamicRec wsDynamicRec = new WsDynamicRec();

        // No procedural statements were supplied in the source.
        // Working-storage initial values are established above:
        //   WS-IDX        = 0
        //   WS-SUM        = 0
        //   WS-ITEM-COUNT = 5
        //   WS-ITEMS(1..5) = uninitialized (see Section C)
        Objects.requireNonNull(wsIdx);
        Objects.requireNonNull(wsSum);
        Objects.requireNonNull(wsDynamicRec);
    }
}
}}}}}