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
/** Working-storage: WS-STEP PIC 9(2). */
    private static final class WsStep {
        private final byte[] buffer = new byte[5];
        public final CobolInteger wsStep = new CobolInteger(buffer, 0, 2);
    }
    /** Working-storage: WS-ACC PIC 9(5). */
    private static final class WsAcc {
        public final CobolInteger wsAcc = new CobolInteger(buffer, 0, 5);
    /**
    private enum DispatchTarget {
        PATH_A,
        PATH_B
    public static void main(String[] args) {
        WsStep wsStep = new WsStep();
        WsAcc wsAcc = new WsAcc();

        // COBOL numeric fields default to zero on first use.
        wsStep.wsStep.set(0);
        wsAcc.wsAcc.set(0);

        // ALTER state: DISPATCH-GATE initially falls through to PATH-A.
        DispatchTarget dispatchGateTarget = DispatchTarget.PATH_A;

        // PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
        for (wsStep.wsStep.set(1); wsStep.wsStep.get() <= 4; wsStep.wsStep.increment(1)) {

            // PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
            // Modeled as: dispatch to the current ALTER target, then fall
            // through to DISPATCH-EXIT (which is a no-op EXIT).
            switch (dispatchGateTarget) {
                case PATH_A -> {
                    // PATH-A paragraph body
                    wsAcc.wsAcc.set(wsAcc.wsAcc.get() + 10);
                    System.out.println("STEP-" + wsStep.wsStep + "|A|" + wsAcc.wsAcc);
                    // GO TO DISPATCH-EXIT — falls out of switch to exit
                }
                case PATH_B -> {
                    // PATH-B paragraph body
                    wsAcc.wsAcc.set(wsAcc.wsAcc.get() + 100);
                    System.out.println("STEP-" + wsStep.wsStep + "|B|" + wsAcc.wsAcc);
                    // GO TO DISPATCH-EXIT — falls out of switch to exit
                }
            }
            // DISPATCH-EXIT: EXIT (no-op)

            // IF WS-STEP = 2 THEN ALTER DISPATCH-GATE TO PROCEED TO PATH-B
            if (wsStep.wsStep.get() == 2) {
                dispatchGateTarget = DispatchTarget.PATH_B;
            }
        }

        System.out.println("FINAL-ACC|" + wsAcc.wsAcc);

        // GO TO PATH-A — after the PERFORM loop, control transfers to PATH-A.
        // In the original program this executes PATH-A once more, then
        // GO TO DISPATCH-EXIT, then falls off the end of the program.
        // Modeled here as a direct invocation of the PATH-A body.
        wsAcc.wsAcc.set(wsAcc.wsAcc.get() + 10);
        System.out.println("STEP-" + wsStep.wsStep + "|A|" + wsAcc.wsAcc);
        // GO TO DISPATCH-EXIT → EXIT → end of program.
    }
}

public class L1Cob05 {
/**
    public static final class WsStep {
        private final byte[] buffer = new byte[5];
        public final CobolInteger wsStep = new CobolInteger(buffer, 0, 2);
        public WsStep() {
            // COBOL VALUE 0 initializer
            wsStep.set(0);
        }
    }
    public static final class WsAcc {
        public final CobolInteger wsAcc = new CobolInteger(buffer, 0, 5);
        public WsAcc() {
            // COBOL VALUE 0 initializer
            wsAcc.set(0);
        }
    public static void main(String[] args) {
        // Instantiate working-storage records (VALUE clauses applied in ctors).
        WsStep wsStep = new WsStep();
        WsAcc wsAcc = new WsAcc();

        // PROCEDURE DIVISION is empty in the supplied source — no statements
        // to translate. STOP RUN is implicit at end of main().
        Objects.requireNonNull(wsStep);
        Objects.requireNonNull(wsAcc);
    }
}
}}}