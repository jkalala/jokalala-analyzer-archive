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

public final class L1For04 {
private static final int LBL_100 = 100;
    private static final int LBL_200 = 200;
    private static final int LBL_300 = 300;
    private L1For04() {
    }
    public static void main(String[] args) {
        int lbl;
        int acc;

        acc = 1;
        lbl = LBL_100; // ASSIGN 100 TO LBL

        // DO 50 STEP = 1, 4  ->  for (step = 1; step <= 4; step++)
        // Fortran DO default step is +1; loop variable is 1-based inclusive.
        for (int step = 1; step <= 4; step++) {

            // GOTO LBL, (100, 200, 300)
            // Assigned GOTO: dispatch on the current label code.
            // Fortran assigned GOTO has no out-of-range case here because
            // LBL is only ever assigned one of the three listed labels.
            switch (lbl) {
                case LBL_100: {
                    // 100  ACC = ACC + 5
                    acc = acc + 5;
                    // ASSIGN 200 TO LBL
                    lbl = LBL_200;
                    // GOTO 40
                    // fall through to the shared WRITE below
                    break;
                }
                case LBL_200: {
                    // 200  ACC = ACC * 2
                    acc = acc * 2;
                    // ASSIGN 300 TO LBL
                    lbl = LBL_300;
                    // GOTO 40
                    break;
                }
                case LBL_300: {
                    // 300  ACC = ACC - 3
                    acc = acc - 3;
                    // ASSIGN 100 TO LBL
                    lbl = LBL_100;
                    // GOTO 40
                    break;
                }
                default: {
                    // Unreachable given the assignments above; retained so the
                    // switch is total. No Fortran behavior is defined here.
                    throw new IllegalStateException("Unexpected assigned-GOTO label: " + lbl);
                }
            }

            // 40  WRITE(*,'(F4.0,1X,I6)') STEP, ACC
            // Fortran format F4.0 -> integer-valued real, width 4, no decimals.
            // I6 -> integer, width 6, right-justified.
            // 1X -> single space separator.
            System.out.println(formatF40(step) + " " + formatI6(acc));

            // 50 CONTINUE  -> no-op; loop increment handled by for-loop header.
        }
    }
    /** Emulates Fortran F4.0: real formatted with 0 decimals, width 4, right-justified. */
    private static String formatF40(int value) {
        // F4.0 of an integer-valued real: no decimal point, width 4.
        return String.format("%4d", value);
    }
    /** Emulates Fortran I6: integer, width 6, right-justified, blank-padded. */
    private static String formatI6(int value) {
        return String.format("%6d", value);
    }
}