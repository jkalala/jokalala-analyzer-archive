import java.util.Locale;

class CobolString {
    private final byte[] buffer;
    private final int offset;
    private final int length;

    CobolString(byte[] buffer, int offset, int length) {
        this.buffer = buffer;
        this.offset = offset;
        this.length = length;
    }

    CobolString(int width) {
        this.buffer = new byte[width];
        this.offset = 0;
        this.length = width;
        clear();
    }

    void set(String s) {
        clear();
        if (s == null) return;
        int n = Math.min(s.length(), length);
        for (int i = 0; i < n; i++) {
            buffer[offset + i] = (byte) s.charAt(i);
        }
    }

    /** Returns a view String — allocation occurs at the Java String boundary only. */
    String get() {
        return new String(buffer, offset, length, java.nio.charset.StandardCharsets.US_ASCII);
    }

    String trimmed() { return get().trim(); }

    void clear() {
        java.util.Arrays.fill(buffer, offset, offset + length, (byte) ' ');
    }

    @Override
    public String toString() { return get(); }
}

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

public final class L1For01 {
/** Models COMMON /BLK1/ — shared between main and SUB1. */
    static final class Blk1 {
        static final float[] A = new float[4];
        private Blk1() {}
    }
    /** Models SUBROUTINE SUB1. */
    static void sub1() {
        float[] b = Blk1.A;                 // COMMON /BLK1/ B
        b[0] = b[0] + 2.5f;                 // B(1) = B(1) + 2.5
        b[3] = b[3] * 2.0f;                 // B(4) = B(4) * 2.0
    }
    public static void main(String[] args) {
        // Guard the aliasing assumption explicitly.
        if (Float.SIZE != 32) {
            throw new IllegalStateException(
                "Translation assumes 32-bit IEEE-754 float for EQUIVALENCE aliasing; "
                + "Float.SIZE=" + Float.SIZE);
        }

        float[] a = Blk1.A;                 // COMMON /BLK1/ A

        a[0] = 1.5f;                        // A(1) = 1.5
        a[1] = -2.25f;                      // A(2) = -2.25

        // I(3) = 1073741824  — EQUIVALENCE (A(1), I(1)) means I(3)
        // aliases A(3). Write the int's bit pattern into the shared slot.
        a[2] = Float.intBitsToFloat(1073741824);   // I(3) = 1073741824

        a[3] = 42.0f;                       // A(4) = 42.0

        sub1();                             // CALL SUB1

        // Read I(3) back through the aliased slot.
        int i3 = Float.floatToRawIntBits(a[2]);

        // WRITE(*,'(F6.2,1X,I12,1X,F6.2)') A(1), I(3), A(4)
        System.out.println(String.format(
            Locale.ROOT, "%6.2f %12d %6.2f", a[0], i3, a[3]));
    }
    private L1For01() {}
}