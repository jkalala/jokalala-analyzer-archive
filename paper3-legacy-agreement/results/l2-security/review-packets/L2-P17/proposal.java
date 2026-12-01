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

public class MainPara {
public static class WsBalance {
        private final byte[] buffer = new byte[5];
        public final CobolInteger wsBalance = new CobolInteger(buffer, 0, 12);
    }
    public static class WsLimit {
        public final CobolInteger wsLimit = new CobolInteger(buffer, 0, 12);
    public static class WsFlag {
        public final CobolString wsFlag = new CobolString(buffer, 0, 5);
    public static void main(String[] args) {
        WsBalance wsBalanceRec = new WsBalance();
        WsLimit wsLimitRec = new WsLimit();
        WsFlag wsFlagRec = new WsFlag();

        // IF WS-BALANCE > WS-LIMIT
        if (wsBalanceRec.wsBalance.get() > wsLimitRec.wsLimit.get()) {
            // MOVE "OVER" TO WS-FLAG
            wsFlagRec.wsFlag.set("OVER");
        } else {
            // MOVE "UNDER" TO WS-FLAG
            wsFlagRec.wsFlag.set("UNDER");
        }
        // END-IF

        // DISPLAY "BAL|" WS-BALANCE "|LIM|" WS-LIMIT "|" WS-FLAG
        System.out.println(
            "BAL|" + wsBalanceRec.wsBalance
            + "|LIM|" + wsLimitRec.wsLimit
            + "|" + wsFlagRec.wsFlag);
    }
}

public class L2Sec04 {
/**
    private static final class WorkingStorage {
        private final byte[] buffer = new byte[29];
        public final CobolInteger wsBalance = new CobolInteger(buffer, 0, 12);
        public final CobolInteger wsLimit = new CobolInteger(buffer, 12, 12);
        public final CobolString wsFlag = new CobolString(buffer, 24, 5);
    }
    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();

        // 01 WS-BALANCE PIC 9(12) VALUE 1000000000.
        ws.wsBalance.set(1000000000);

        // 01 WS-LIMIT PIC 9(12) VALUE 3000000000.
        // NOTE: 3000000000 exceeds Integer.MAX_VALUE (2147483647). The
        // CobolInteger runtime uses an int internally and will throw
        // ArithmeticException on this assignment. See Section C.
        ws.wsLimit.set(3000000000L > Integer.MAX_VALUE
                ? throwOverflow("WS-LIMIT", 3000000000L)
                : (int) 3000000000L);

        // 01 WS-FLAG PIC X(5).  (No VALUE clause — COBOL initializes to spaces.)
        ws.wsFlag.clear();

        // PROCEDURE DIVISION is empty — no executable statements.
        // STOP RUN implicit at end of main.
    }
    private static int throwOverflow(String field, long value) {
        throw new ArithmeticException(
                "COBOL PIC 9(12) overflow on " + field + ": value " + value
                        + " exceeds CobolInteger int capacity (2147483647). "
                        + "Runtime CobolInteger uses int; a long-backed variant is required.");
    }
}
}}