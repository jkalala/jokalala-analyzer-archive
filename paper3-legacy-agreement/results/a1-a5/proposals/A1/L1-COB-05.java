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

public class AlterDispatch {
/** Enumerates the possible GO TO targets that ALTER can install. */
    private enum DispatchTarget {
        PATH_A,
        PATH_B
    }
    private final byte[] buffer = new byte[7];
    private final CobolInteger wsStep = new CobolInteger(buffer, 0, 2);
    private final CobolInteger wsAcc = new CobolInteger(buffer, 2, 5);
    /**
    private DispatchTarget dispatchTarget = DispatchTarget.PATH_A;
    public static void main(String[] args) {
        new AlterDispatch().run();
    }
    private void run() {
        // PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
        // Loop variable is the actual COBOL variable wsStep.
        for (wsStep.set(1); wsStep.get() <= 4; wsStep.increment(1)) {
            dispatchGate();

            // IF WS-STEP = 2 THEN ALTER DISPATCH-GATE TO PROCEED TO PATH-B
            if (wsStep.get() == 2) {
                dispatchTarget = DispatchTarget.PATH_B;
            }
        }

        System.out.println("FINAL-ACC|" + wsAcc);

        // GO TO PATH-A.  (unconditional transfer out of the loop body)
        pathA();
    }
    private void dispatchGate() {
        switch (dispatchTarget) {
            case PATH_A:
                pathA();
                break;
            case PATH_B:
                pathB();
                break;
            default:
                throw new IllegalStateException(
                    "Unreachable dispatch target: " + dispatchTarget);
        }
    }
    /** PATH-A paragraph. */
    private void pathA() {
        wsAcc.set(wsAcc.get() + 10);
        System.out.println("STEP-" + wsStep + "|A|" + wsAcc);
        dispatchExit();
    }
    /** PATH-B paragraph. */
    private void pathB() {
        wsAcc.set(wsAcc.get() + 100);
        System.out.println("STEP-" + wsStep + "|B|" + wsAcc);
        dispatchExit();
    }
    /** DISPATCH-EXIT paragraph (EXIT). */
    private void dispatchExit() {
        // EXIT is a no-op; control returns to the caller (the PERFORM).
    }
}

public class L1Cob05 {
private static final class WorkingStorage {
        private final byte[] buffer = new byte[7];
        public final CobolInteger wsStep = new CobolInteger(buffer, 0, 2);
        public final CobolInteger wsAcc = new CobolInteger(buffer, 2, 5);
        WorkingStorage() {
            // VALUE clauses: initialize both fields to 0
            wsStep.set(0);
            wsAcc.set(0);
        }
    }
    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();

        // PROCEDURE DIVISION is empty in the source program.
        // No executable statements to translate. The program initializes
        // WS-STEP and WS-ACC to 0 and terminates normally (implicit STOP RUN).
        return;
    }
}