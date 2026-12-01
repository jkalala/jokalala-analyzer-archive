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

public class CustMoveCorresponding {
/**
    public static final class CustInRec {
        private final byte[] buffer = new byte[26];
        public final CobolInteger custId = new CobolInteger(buffer, 0, 4);
        public final CobolString custName = new CobolString(buffer, 4, 20);
        public final CobolString custStatus = new CobolString(buffer, 24, 2);
    }
    public static final class CustOutRec {
    public static void main(String[] args) {
        CustInRec custInRec = new CustInRec();
        CustOutRec custOutRec = new CustOutRec();

        // Standalone working-storage field (assumed PIC X(4)).
        CobolString custInternal = new CobolString(4);

        // MOVE 4021 TO CUST-ID OF CUST-IN-REC
        custInRec.custId.set(4021);

        // MOVE "KALALA" TO CUST-NAME OF CUST-IN-REC
        custInRec.custName.set("KALALA");

        // MOVE "SEC1" TO CUST-INTERNAL
        custInternal.set("SEC1");

        // MOVE CORRESPONDING CUST-IN-REC TO CUST-OUT-REC
        // Corresponding items: CUST-ID, CUST-NAME, CUST-STATUS.
        // CUST-INTERNAL is not a member of either record, so it is not moved.
        custOutRec.custId.set(custInRec.custId.get());
        custOutRec.custName.set(custInRec.custName.get());
        custOutRec.custStatus.set(custInRec.custStatus.get());

        // DISPLAY CUST-ID OF CUST-OUT-REC "|["
        //         CUST-NAME OF CUST-OUT-REC "]|"
        //         CUST-STATUS
        System.out.println(
                custOutRec.custId
                + "|["
                + custOutRec.custName
                + "]|"
                + custOutRec.custStatus);
    }
}

public class L1Cob06 {
/**
    public static final class CustInRec {
        private final byte[] buffer = new byte[20];
        public final CobolInteger custId = new CobolInteger(buffer, 12, 5);
        public final CobolString custName = new CobolString(buffer, 0, 12);
        public final CobolString custInternal = new CobolString(buffer, 15, 4);
        public CustInRec() {
            // COBOL WORKING-STORAGE initializes alphanumeric fields to spaces
            // and numeric fields to zeros.
            custId.set(0);
            custName.clear();
            custInternal.clear();
        }
    }
    public static final class CustOutRec {
        public final CobolString custStatus = new CobolString(buffer, 17, 3);
        public CustOutRec() {
            // COBOL WORKING-STORAGE initialization:
            //   CUST-NAME   -> spaces
            //   CUST-ID     -> zeros
            //   CUST-STATUS -> VALUE "NEW"
            custName.clear();
            custId.set(0);
            custStatus.set("NEW");
        }
    public static void main(String[] args) {
        CustInRec custInRec = new CustInRec();
        CustOutRec custOutRec = new CustOutRec();

        // PROCEDURE DIVISION is empty in the source program.
        // No statements to translate. Records are instantiated so that
        // WORKING-STORAGE initialization semantics (spaces / zeros / VALUE
        // clauses) are observable if this class is later extended.
        //
        // Reference the locals so the compiler does not flag them as unused;
        // this also documents that the records exist with their initial state.
        if (custInRec.custId.get() != 0) {
            throw new IllegalStateException("CUST-IN-REC.CUST-ID not initialized to zero");
        }
        if (!"NEW".equals(custOutRec.custStatus.get())) {
            throw new IllegalStateException("CUST-OUT-REC.CUST-STATUS not initialized to NEW");
        }
    }
}
}}