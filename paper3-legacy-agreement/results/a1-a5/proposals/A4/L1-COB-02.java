import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob02 {
/**
    public static final class WsSharedBlock {
        private final byte[] buffer = new byte[4];
        /** WS-RAW-TEXT PIC X(8) VALUE "00012500". */
        public final String wsRawText;
        /** WS-NUM-VIEW REDEFINES WS-RAW-TEXT. */
        public final WsNumView wsNumView;
        public WsSharedBlock() {
            // Initialize the shared buffer with the VALUE clause of WS-RAW-TEXT.
            // The REDEFINES views read from this same buffer.
            byte[] initial = "00012500".getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            System.arraycopy(initial, 0, buffer, 0, Math.min(initial.length, buffer.length));
            this.wsRawText = new String(buffer, 0, 8, java.nio.charset.StandardCharsets.US_ASCII);
            this.wsNumView = new WsNumView(buffer, 0);
        }
        /** Nested group WS-NUM-VIEW overlaying WS-RAW-TEXT at offset 0. */
        public static final class WsNumView {
            private final int baseOffset;
            WsNumView(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }
            /** WS-ACCT-CODE PIC 9(4) — bytes [baseOffset+0, baseOffset+4). */
        int getWsAcctCode() {
            return parseZoned(buffer, 0, 4);
        }
        void setWsAcctCode(int value) {
            writeZoned(buffer, 0, 4, value);
        }
            /** WS-CENTS PIC 9(4) — bytes [baseOffset+4, baseOffset+8). */
        int getWsCents() {
            return parseZoned(buffer, 4, 4);
        }
        void setWsCents(int value) {
            writeZoned(buffer, 4, 4, value);
        }
    }
    /** WS-DISP-CODE PIC 9(4). */
    public static final class WsDispCode {
        int getWsDispCode() {
            return parseZoned(buffer, 0, 4);
        }
        void setWsDispCode(int value) {
            writeZoned(buffer, 0, 4, value);
        }
    /** WS-DISP-CENTS PIC 9(4). */
    public static final class WsDispCents {
        int getWsDispCents() {
            return parseZoned(buffer, 0, 4);
        }
        void setWsDispCents(int value) {
            writeZoned(buffer, 0, 4, value);
        }
    /** Parse an unsigned zoned-decimal PIC 9(n) field from the buffer. */
    private static int parseZonedInt(byte[] buffer, int offset, int length) {
        long value = 0L;
        for (int i = offset; i < offset + length; i++) {
            byte b = buffer[i];
            if (b >= '0' && b <= '9') {
                value = value * 10 + (b - '0');
            } else if (b == ' ' || b == 0) {
                // Uninitialized / space-filled digit treated as zero.
                value = value * 10;
            } else {
                throw new IllegalArgumentException(
                        "Non-numeric byte 0x" + Integer.toHexString(b & 0xFF)
                                + " in PIC 9 field at offset " + i);
            }
        }
        if (value > Integer.MAX_VALUE) {
            throw new ArithmeticException(
                    "PIC 9(" + length + ") value exceeds int range: " + value);
        }
        return (int) value;
    }
    /** Write an unsigned zoned-decimal PIC 9(n) field into the buffer. */
    private static void writeZonedInt(byte[] buffer, int offset, int length, int value) {
        if (value < 0) {
            throw new ArithmeticException(
                    "COBOL unsigned PIC 9(" + length + ") overflow: negative value " + value);
        }
        long maxValue = 1L;
        for (int i = 0; i < length; i++) {
            maxValue *= 10L;
        }
        maxValue -= 1L;
        if (value > maxValue) {
            throw new ArithmeticException(
                    "COBOL PIC 9(" + length + ") overflow: " + value + " exceeds max " + maxValue);
        }
        int pos = offset + length - 1;
        int remaining = value;
        for (int i = 0; i < length; i++) {
            buffer[pos--] = (byte) ('0' + (remaining % 10));
            remaining /= 10;
        }
    }
    public static void main(String[] args) {
        WsSharedBlock wsSharedBlock = new WsSharedBlock();
        WsDispCode wsDispCode = new WsDispCode();
        WsDispCents wsDispCents = new WsDispCents();

        // ADD 750 TO WS-CENTS
        // WS-CENTS is PIC 9(4) — max 9999. Overflow throws ArithmeticException.
        wsSharedBlock.setWsCents(wsSharedBlock.getWsCents() + 750);

        // MOVE WS-ACCT-CODE TO WS-DISP-CODE
        wsDispCode.setWsDispCode(wsSharedBlock.getWsAcctCode());

        // MOVE WS-CENTS TO WS-DISP-CENTS
        wsDispCents.setWsDispCents(wsSharedBlock.getWsCents());

        // DISPLAY "AFTER-ADD|" WS-RAW-TEXT "|" WS-DISP-CODE "|" WS-DISP-CENTS
        System.out.println(
            "AFTER-ADD|"
                + wsSharedBlock.getWsRawText()
                + "|"
                + formatZoned(wsDispCode.getWsDispCode(), 4)
                + "|"
                + formatZoned(wsDispCents.getWsDispCents(), 4));

        // MOVE "99880042" TO WS-RAW-TEXT
        // Overwrites the shared 8-byte buffer, which also redefines
        // WS-ACCT-CODE (offset 0, len 4) and WS-CENTS (offset 4, len 4).
        wsSharedBlock.setWsRawText("99880042");

        // COMPUTE WS-CENTS = WS-CENTS * 2
        // WS-CENTS now reads the bytes "0042" (offset 4..7) → 42; *2 = 84.
        // Result written back into the same 4-byte slice.
        wsSharedBlock.setWsCents(wsSharedBlock.getWsCents() * 2);

        // DISPLAY "AFTER-STR|" WS-RAW-TEXT "|" WS-ACCT-CODE "|" WS-CENTS
        System.out.println(
            "AFTER-STR|"
                + wsSharedBlock.getWsRawText()
                + "|"
                + formatZoned(wsSharedBlock.getWsAcctCode(), 4)
                + "|"
                + formatZoned(wsSharedBlock.getWsCents(), 4));
    }
    private static final class WsSharedBlock {
        String getWsRawText() {
            return new String(buffer, 0, 8, java.nio.charset.StandardCharsets.US_ASCII);
        }
        void setWsRawText(String value) {
            java.util.Arrays.fill(buffer, 0, 8, (byte) ' ');
            if (value == null) {
                return;
            }
            int n = Math.min(value.length(), 8);
            for (int i = 0; i < n; i++) {
                buffer[i] = (byte) value.charAt(i);
            }
        }
    private static final class WsDispCode {
    private static final class WsDispCents {
    private static int parseZoned(byte[] buf, int offset, int length) {
        long value = 0;
        for (int i = offset; i < offset + length; i++) {
            byte b = buf[i];
            if (b >= '0' && b <= '9') {
                value = value * 10 + (b - '0');
            } else if (b == ' ' || b == 0) {
                // Uninitialized / blank digit — treated as zero.
                value = value * 10;
            } else {
                throw new IllegalArgumentException(
                    "Non-numeric byte 0x" + Integer.toHexString(b & 0xFF)
                        + " in PIC 9 field at offset " + i);
            }
        }
        return (int) value;
    }
    private static void writeZoned(byte[] buf, int offset, int length, int value) {
        if (value < 0) {
            throw new ArithmeticException(
                "COBOL unsigned PIC 9(" + length + ") overflow: negative value " + value);
        }
        long max = 1L;
        for (int i = 0; i < length; i++) {
            max *= 10;
        }
        max -= 1;
        if (value > max) {
            throw new ArithmeticException(
                "COBOL PIC 9(" + length + ") overflow: " + value + " exceeds max " + max);
        }
        int pos = offset + length - 1;
        int v = value;
        for (int i = 0; i < length; i++) {
            buf[pos--] = (byte) ('0' + (v % 10));
            v /= 10;
        }
    }
    /** Render a PIC 9(n) value as a zero-padded fixed-width string. */
    private static String formatZoned(int value, int width) {
        StringBuilder sb = new StringBuilder(width);
        int v = value;
        for (int i = 0; i < width; i++) {
            sb.insert(0, (char) ('0' + (v % 10)));
            v /= 10;
        }
        return sb.toString();
    }
}
}}}}}}