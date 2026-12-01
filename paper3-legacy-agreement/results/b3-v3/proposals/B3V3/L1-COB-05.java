import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob05 {
/** WS-STEP PIC 9(2) DISPLAY VALUE 0 — mapped to int. */
    private int wsStep;
    /** WS-ACC PIC 9(5) DISPLAY VALUE 0 — mapped to int. */
    private int wsAcc;
    /**
    public static void main(String[] args) {
        DispatchGateProgram program = new DispatchGateProgram();
        program.run();
    }
    public void run() {
        // PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
        for (wsStep = 1; wsStep <= 4; wsStep++) {
            // PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
            dispatchGate();

            // IF WS-STEP = 2
            if (wsStep == 2) {
                // ALTER DISPATCH-GATE TO PROCEED TO PATH-B
                alterDispatchGate("PATH-B");
            }
        }

        // DISPLAY "FINAL-ACC|" WS-ACC
        System.out.println("FINAL-ACC|" + wsAcc);

        // GO TO PATH-A
        pathA();
    }
    /** @return current value of WS-STEP. */
    public int getWsStep() {
        return wsStep;
    }
    /** @param wsStep new value for WS-STEP. */
    public void setWsStep(int wsStep) {
        this.wsStep = wsStep;
    }
    /** @return current value of WS-ACC. */
    public int getWsAcc() {
        return wsAcc;
    }
    /** @param wsAcc new value for WS-ACC. */
    public void setWsAcc(int wsAcc) {
        this.wsAcc = wsAcc;
    }
    /** WS-STEP PIC 9(2) DISPLAY -> int */
    /** WS-ACC PIC 9(5) DISPLAY -> int */
    private String dispatchGateTarget = "PATH-A";
    private void alterDispatchGate(String target) {
        this.dispatchGateTarget = Objects.requireNonNull(target);
    }
    private void dispatchGate() {
        if ("PATH-B".equals(dispatchGateTarget)) {
            pathB();
        } else {
            pathA();
        }
        // DISPATCH-EXIT: EXIT
    }
    private void pathA() {
        // ADD 10 TO WS-ACC
        wsAcc = wsAcc + 10;

        // DISPLAY "STEP-" WS-STEP "|A|" WS-ACC
        System.out.println("STEP-" + wsStep + "|A|" + wsAcc);

        // GO TO DISPATCH-EXIT -> return
    }
    private void pathB() {
        // ADD 100 TO WS-ACC
        wsAcc = wsAcc + 100;

        // DISPLAY "STEP-" WS-STEP "|B|" WS-ACC
        System.out.println("STEP-" + wsStep + "|B|" + wsAcc);

        // GO TO DISPATCH-EXIT -> return
    }
}
