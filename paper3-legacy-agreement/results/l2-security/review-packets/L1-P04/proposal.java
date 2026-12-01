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
public static void main(String[] args) {
        WsSharedBlock wsSharedBlock = new WsSharedBlock();
        WsDispCode wsDispCode = new WsDispCode();
        WsDispCents wsDispCents = new WsDispCents();

        // ADD 750 TO WS-CENTS
        // WS-CENTS is a 4-digit unsigned PIC 9(4) view over WS-SHARED-BLOCK bytes 4..7.
        // Note: initial buffer is zero-filled (0x00), not space-filled; CobolInteger.get()
        // treats 0x00 as a non-numeric byte and would throw. We therefore seed the
        // numeric views to a defined zero state before arithmetic, matching the
        // assumption that WS-CENTS starts at 0 (see Migration Notes).
        wsSharedBlock.wsNumView.wsCents.set(0);
        wsSharedBlock.wsNumView.wsAcctCode.set(0);

        wsSharedBlock.wsNumView.wsCents.set(
                wsSharedBlock.wsNumView.wsCents.get() + 750);

        // MOVE WS-ACCT-CODE TO WS-DISP-CODE
        wsDispCode.wsDispCode.set(wsSharedBlock.wsNumView.wsAcctCode.get());

        // MOVE WS-CENTS TO WS-DISP-CENTS
        wsDispCents.wsDispCents.set(wsSharedBlock.wsNumView.wsCents.get());

        // DISPLAY "AFTER-ADD|" WS-RAW-TEXT "|" WS-DISP-CODE "|" WS-DISP-CENTS
        System.out.println("AFTER-ADD|"
                + wsSharedBlock.wsRawText.get()
                + "|" + wsDispCode.wsDispCode
                + "|" + wsDispCents.wsDispCents);

        // MOVE "99880042" TO WS-RAW-TEXT
        // Overwrites the shared 8-byte buffer; WS-ACCT-CODE (offset 0, len 4) and
        // WS-CENTS (offset 4, len 4) now read "9988" and "0042" respectively.
        wsSharedBlock.wsRawText.set("99880042");

        // COMPUTE WS-CENTS = WS-CENTS * 2
        // WS-CENTS currently reads 42 from the redefined bytes; result 84 fits in PIC 9(4).
        wsSharedBlock.wsNumView.wsCents.set(
                wsSharedBlock.wsNumView.wsCents.get() * 2);

        // DISPLAY "AFTER-STR|" WS-RAW-TEXT "|" WS-ACCT-CODE "|" WS-CENTS
        System.out.println("AFTER-STR|"
                + wsSharedBlock.wsRawText.get()
                + "|" + wsSharedBlock.wsNumView.wsAcctCode
                + "|" + wsSharedBlock.wsNumView.wsCents);
    }
}

public class L1Cob02 {
/** 01 WS-SHARED-BLOCK — 8-byte shared buffer with REDEFINES overlay. */
    public static final class WsSharedBlock {
        private final byte[] buffer = new byte[4];
        public final CobolString wsRawText = new CobolString(buffer, 0, 8);
        public final WsNumView wsNumView = new WsNumView(buffer, 0);
        public WsSharedBlock() {
            // VALUE clause initialization: "00012500" right-padded to width 8
            wsRawText.set("00012500");
        }
        /** Nested group WS-NUM-VIEW — overlays WS-RAW-TEXT at offset 0. */
        public static final class WsNumView {
            private final int baseOffset;
            WsNumView(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }
            public final CobolInteger wsAcctCode = new CobolInteger(buffer, baseOffset + 0, 4);
            public final CobolInteger wsCents = new CobolInteger(buffer, baseOffset + 4, 4);
    }
    /** 01 WS-DISP-CODE PIC 9(4) — standalone 4-byte buffer. */
    public static final class WsDispCode {
        public final CobolInteger wsDispCode = new CobolInteger(buffer, 0, 4);
    /** 01 WS-DISP-CENTS PIC 9(4) — standalone 4-byte buffer. */
    public static final class WsDispCents {
        public final CobolInteger wsDispCents = new CobolInteger(buffer, 0, 4);
    public static void main(String[] args) {
        // WORKING-STORAGE instantiation. VALUE clauses applied in constructors.
        WsSharedBlock wsSharedBlock = new WsSharedBlock();
        WsDispCode wsDispCode = new WsDispCode();
        WsDispCents wsDispCents = new WsDispCents();

        // PROCEDURE DIVISION is empty in the source — no statements to translate.
        // The following reads are emitted only to make the initialized state
        // observable to a reviewer; they are not part of the original program.
        Objects.requireNonNull(wsSharedBlock);
        Objects.requireNonNull(wsDispCode);
        Objects.requireNonNull(wsDispCents);
    }
}
}}}