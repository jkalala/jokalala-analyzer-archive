import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob05 {
private static int wsStep = 0;
    private static int wsAcc = 0;
    public static void main(String[] args) {
        // PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
        // Loop variable is the actual COBOL variable wsStep.
        for (wsStep = 1; wsStep <= 4; wsStep = incrementStep(wsStep)) {

            // PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
            performDispatchGate();

            // IF WS-STEP = 2 ... ALTER DISPATCH-GATE TO PROCEED TO PATH-B
            if (wsStep == 2) {
                dispatchTarget = DispatchTarget.PATH_B;
            }
        }

        // DISPLAY "FINAL-ACC|" WS-ACC
        System.out.println("FINAL-ACC|" + formatAcc(wsAcc));
    }
    /**
    private void run() {
        // No executable statements in the PROCEDURE DIVISION.
    }
    public int getWsStep() {
        return wsStep;
    }
    public void setWsStep(int wsStep) {
        // PIC 9(2): 0..99, unsigned. Overflow must fail loudly.
        if (wsStep < 0 || wsStep > 99) {
            throw new ArithmeticException(
                "COBOL PIC 9(2) overflow: value " + wsStep + " outside [0, 99]");
        }
        this.wsStep = wsStep;
    }
    public int getWsAcc() {
        return wsAcc;
    }
    public void setWsAcc(int wsAcc) {
        // PIC 9(5): 0..99999, unsigned. Overflow must fail loudly.
        if (wsAcc < 0 || wsAcc > 99999) {
            throw new ArithmeticException(
                "COBOL PIC 9(5) overflow: value " + wsAcc + " outside [0, 99999]");
        }
        this.wsAcc = wsAcc;
    }
    /** Enumerates the possible GO TO targets that ALTER can select. */
    private enum DispatchTarget {
        PATH_A,
        PATH_B
    }
    private static final int WS_STEP_MAX = 99;
    private static final int WS_ACC_MAX = 99999;
    private static DispatchTarget dispatchTarget = DispatchTarget.PATH_A;
    private static void performDispatchGate() {
        switch (dispatchTarget) {
            case PATH_A:
                pathA();
                break;
            case PATH_B:
                pathB();
                break;
            default:
                throw new IllegalStateException("Unreachable dispatch target");
        }
        // DISPATCH-EXIT: EXIT — no-op; control returns to caller.
    }
    /** PATH-A paragraph: ADD 10 TO WS-ACC; DISPLAY; GO TO DISPATCH-EXIT. */
    private static void pathA() {
        wsAcc = addAcc(wsAcc, 10);
        System.out.println("STEP-" + formatStep(wsStep) + "|A|" + formatAcc(wsAcc));
        // GO TO DISPATCH-EXIT — handled by returning to performDispatchGate.
    }
    /** PATH-B paragraph: ADD 100 TO WS-ACC; DISPLAY; GO TO DISPATCH-EXIT. */
    private static void pathB() {
        wsAcc = addAcc(wsAcc, 100);
        System.out.println("STEP-" + formatStep(wsStep) + "|B|" + formatAcc(wsAcc));
        // GO TO DISPATCH-EXIT — handled by returning to performDispatchGate.
    }
    /** Increment WS-STEP by 1, enforcing PIC 9(2) overflow (ArithmeticException). */
    private static int incrementStep(int current) {
        int next = current + 1;
        if (next < 0 || next > WS_STEP_MAX) {
            throw new ArithmeticException(
                "COBOL PIC 9(2) overflow on WS-STEP: " + next + " exceeds " + WS_STEP_MAX);
        }
        return next;
    }
    /** ADD n TO WS-ACC, enforcing PIC 9(5) overflow (ArithmeticException). */
    private static int addAcc(int current, int delta) {
        int next = current + delta;
        if (next < 0 || next > WS_ACC_MAX) {
            throw new ArithmeticException(
                "COBOL PIC 9(5) overflow on WS-ACC: " + next + " exceeds " + WS_ACC_MAX);
        }
        return next;
    }
    /** Render WS-STEP as a zero-padded 2-digit DISPLAY field. */
    private static String formatStep(int value) {
        return String.format("%02d", value);
    }
    /** Render WS-ACC as a zero-padded 5-digit DISPLAY field. */
    private static String formatAcc(int value) {
        return String.format("%05d", value);
    }
}