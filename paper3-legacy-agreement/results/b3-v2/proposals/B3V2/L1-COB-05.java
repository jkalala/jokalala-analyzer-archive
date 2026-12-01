import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob05 {
private int wsStep = 0;
    private int wsAcc = 0;
    public static void main(String[] args) {
        L1Cob05 program = new L1Cob05();
        program.run();
    }
    /**
    private void run() {
        // PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
        for (wsStep = 1; wsStep <= 4; wsStep++) {
            // PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
            dispatchGate();

            // IF WS-STEP = 2 THEN ALTER DISPATCH-GATE TO PROCEED TO PATH-B
            if (wsStep == 2) {
                dispatchGateTarget = GateTarget.PATH_B;
            }
        }

        // DISPLAY "FINAL-ACC|" WS-ACC
        System.out.println("FINAL-ACC|" + wsAcc);

        // GO TO PATH-A (fall-through entry into the paragraph chain)
        pathA();
    }
    private enum GateTarget { PATH_A, PATH_B }
    private GateTarget dispatchGateTarget = GateTarget.PATH_A;
    private void dispatchGate() {
        switch (dispatchGateTarget) {
            case PATH_A:
                pathA();
                break;
            case PATH_B:
                pathB();
                break;
            default:
                throw new IllegalStateException("Unreachable gate target");
        }
    }
    private void pathA() {
        // ADD 10 TO WS-ACC
        wsAcc = wsAcc + 10;
        // DISPLAY "STEP-" WS-STEP "|A|" WS-ACC
        System.out.println("STEP-" + wsStep + "|A|" + wsAcc);
        // GO TO DISPATCH-EXIT
        dispatchExit();
    }
    private void pathB() {
        // ADD 100 TO WS-ACC
        wsAcc = wsAcc + 100;
        // DISPLAY "STEP-" WS-STEP "|B|" WS-ACC
        System.out.println("STEP-" + wsStep + "|B|" + wsAcc);
        // GO TO DISPATCH-EXIT
        dispatchExit();
    }
    private void dispatchExit() {
        // EXIT
        // No-op: paragraph exit marker. Control returns to caller.
    }
}
*/

}