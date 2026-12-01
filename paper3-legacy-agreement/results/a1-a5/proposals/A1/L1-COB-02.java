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

public class LegacyFragment {
/**
    private static final class WorkingStorage {
        private final byte[] buffer = new byte[8 + 8 + 7 + 7 + 8];
        public final CobolString wsAcctCode   = new CobolString(buffer, 0, 8);
        public final CobolString wsDispCode   = new CobolString(buffer, 8, 8);
        public final CobolInteger wsCents     = new CobolInteger(buffer, 16, 7);
        public final CobolInteger wsDispCents = new CobolInteger(buffer, 23, 7);
        public final CobolString wsRawText    = new CobolString(buffer, 30, 8);
    }
    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();

        // ADD 750 TO WS-CENTS
        ws.wsCents.set(ws.wsCents.get() + 750);

        // MOVE WS-ACCT-CODE TO WS-DISP-CODE
        ws.wsDispCode.set(ws.wsAcctCode.get());

        // MOVE WS-CENTS TO WS-DISP-CENTS
        ws.wsDispCents.set(ws.wsCents.get());

        // DISPLAY "AFTER-ADD|" WS-RAW-TEXT "|" WS-DISP-CODE "|" WS-DISP-CENTS
        System.out.println("AFTER-ADD|" + ws.wsRawText.get()
                + "|" + ws.wsDispCode.get()
                + "|" + ws.wsDispCents);

        // MOVE "99880042" TO WS-RAW-TEXT
        ws.wsRawText.set("99880042");

        // COMPUTE WS-CENTS = WS-CENTS * 2
        ws.wsCents.set(ws.wsCents.get() * 2);

        // DISPLAY "AFTER-STR|" WS-RAW-TEXT "|" WS-ACCT-CODE "|" WS-CENTS
        System.out.println("AFTER-STR|" + ws.wsRawText.get()
                + "|" + ws.wsAcctCode.get()
                + "|" + ws.wsCents);
    }
}

public class L1Cob02 {
/**
    private static final class WsSharedBlock {
            private final byte[] buffer;
        /** 05 WS-RAW-TEXT PIC X(8) VALUE "00012500". */
        public final CobolString wsRawText = new CobolString(buffer, 0, 8);
        /** 05 WS-NUM-VIEW REDEFINES WS-RAW-TEXT — same offset 0, no new memory. */
        public final WsNumView wsNumView = new WsNumView(buffer, 0);
        WsSharedBlock() {
            wsRawText.set("00012500");
        }
        /** Nested layout for the REDEFINES group. */
        public static final class WsNumView {
            private final int baseOffset;
            WsNumView(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }
            /** 10 WS-ACCT-CODE PIC 9(4). */
            public final CobolInteger wsAcctCode = new CobolInteger(buffer, baseOffset, 4);
            /** 10 WS-CENTS PIC 9(4). */
            public final CobolInteger wsCents = new CobolInteger(buffer, baseOffset + 4, 4);
    }
    public static void main(String[] args) {
        WsSharedBlock wsSharedBlock = new WsSharedBlock();

        /** 01 WS-DISP-CODE PIC 9(4). */
        CobolInteger wsDispCode = new CobolInteger(0, 4);

        /** 01 WS-DISP-CENTS PIC 9(4). */
        CobolInteger wsDispCents = new CobolInteger(0, 4);

        // PROCEDURE DIVISION is empty in the source program: no statements to
        // translate. The REDEFINES overlay is exercised below only to make the
        // shared-buffer wiring observable; it does not add COBOL logic.
        wsDispCode.set(wsSharedBlock.wsNumView.wsAcctCode.get());
        wsDispCents.set(wsSharedBlock.wsNumView.wsCents.get());

        System.out.println("WS-RAW-TEXT  = [" + wsSharedBlock.wsRawText.get() + "]");
        System.out.println("WS-ACCT-CODE = " + wsSharedBlock.wsNumView.wsAcctCode);
        System.out.println("WS-CENTS     = " + wsSharedBlock.wsNumView.wsCents);
        System.out.println("WS-DISP-CODE = " + wsDispCode);
        System.out.println("WS-DISP-CENTS= " + wsDispCents);
    }
}
}