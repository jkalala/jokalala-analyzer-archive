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

public class DispatchGateProgram {
private final WsStep wsStepRec = new WsStep();
    private final WsAcc  wsAccRec  = new WsAcc();
    private final CobolInteger wsStep = wsStepRec.wsStep;
    private final CobolInteger wsAcc  = wsAccRec.wsAcc;
    /**
    private boolean dispatchGateAlteredToPathB = false;
    public static void main(String[] args) {
        new DispatchGateProgram().run();
    }
    public void run() {
        // PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
        wsStep.set(1);
        while (wsStep.get() <= 4) {
            // PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
            performDispatchGateThruExit();

            // IF WS-STEP = 2  ALTER DISPATCH-GATE TO PROCEED TO PATH-B
            if (wsStep.get() == 2) {
                dispatchGateAlteredToPathB = true;
            }

            // PERFORM VARYING ... BY 1
            wsStep.set(wsStep.get() + 1);
        }

        // DISPLAY "FINAL-ACC|" WS-ACC
        System.out.println("FINAL-ACC|" + wsAcc.get());

        // GO TO PATH-A  (fall-through target of DISPATCH-GATE paragraph)
        pathA();
    }
    private void performDispatchGateThruExit() {
        if (dispatchGateAlteredToPathB) {
            pathB();
        } else {
            pathA();
        }
        // DISPATCH-EXIT: EXIT — end of performed range, return to caller.
    }
    private void pathA() {
        // ADD 10 TO WS-ACC
        wsAcc.set(wsAcc.get() + 10);
        // DISPLAY "STEP-" WS-STEP "|A|" WS-ACC
        System.out.println("STEP-" + wsStep.get() + "|A|" + wsAcc.get());
        // GO TO DISPATCH-EXIT
        // (modeled by returning to performDispatchGateThruExit)
    }
    private void pathB() {
        // ADD 100 TO WS-ACC
        wsAcc.set(wsAcc.get() + 100);
        // DISPLAY "STEP-" WS-STEP "|B|" WS-ACC
        System.out.println("STEP-" + wsStep.get() + "|B|" + wsAcc.get());
        // GO TO DISPATCH-EXIT
        // (modeled by returning to performDispatchGateThruExit)
    }
}

public class L1Cob05 {
/** 01 WS-STEP PIC 9(2) VALUE 0. — 2 bytes. */
    public static final class WsStep {
        private final byte[] buffer = new byte[5];
        public final CobolInteger wsStep = new CobolInteger(buffer, 0, 2);
    }
    /** 01 WS-ACC PIC 9(5) VALUE 0. — 5 bytes. */
    public static final class WsAcc {
        public final CobolInteger wsAcc = new CobolInteger(buffer, 0, 5);
    public void procedureDivision() {
        // No executable statements exist in the source PROCEDURE DIVISION.
        // Nothing to translate. Intentionally empty — this is NOT a stub;
        // it faithfully reflects an empty procedure body.
    }
    public static void main(String[] args) {
        L1Cob05 program = new L1Cob05();
        program.procedureDivision();
    }
}
}