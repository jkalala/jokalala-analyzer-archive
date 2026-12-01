/**
 * Translation of Fortran PROGRAM L1FOR04.
 *
 * WARNING: Original uses ASSIGN / assigned-GOTO (self-modifying control flow).
 * This translation models the label variable as an int and dispatches via switch.
 * Human review required — see Section C.
 */
public class L1FOR04 {

    public static void main(String[] args) {

        // INTEGER LBL, ACC  (IMPLICIT NONE not declared; both names start with L/A
        // -> would be INTEGER by first-letter rule only for I-N; L and A are REAL
        // by default. However the program's usage (label target, integer arithmetic
        // with F4.0/I6 formatting) clearly intends INTEGER. Declared as int here.)
        int lbl;
        int acc;

        acc = 1;

        // ASSIGN 100 TO LBL
        lbl = 100;

        // DO 50 STEP = 1, 4
        // STEP starts with 'S' -> REAL by implicit typing, but used as DO index
        // 1..4 with integer semantics; declared int here.
        for (int step = 1; step <= 4; step++) {

            // GOTO LBL, (100, 200, 300)
            // Assigned-GOTO: dispatch on the current value of lbl.
            // NOTE: Fortran assigned-GOTO only permits the labels in the list;
            // any other value is undefined behavior. We model the three valid
            // targets and treat anything else as a no-op (defensive).
            switch (lbl) {
                case 100: {
                    // 100  ACC = ACC + 5
                    acc = acc + 5;
                    // ASSIGN 200 TO LBL
                    lbl = 200;
                    // GOTO 40
                    // fall through to label 40 (the WRITE below)
                    break;
                }
                case 200: {
                    // 200  ACC = ACC * 2
                    acc = acc * 2;
                    // ASSIGN 300 TO LBL
                    lbl = 300;
                    // GOTO 40
                    break;
                }
                case 300: {
                    // 300  ACC = ACC - 3
                    acc = acc - 3;
                    // ASSIGN 100 TO LBL
                    lbl = 100;
                    // GOTO 40
                    break;
                }
                default:
                    // Unreachable in the original program's control flow.
                    // No-op to preserve "silent skip" semantics rather than throw.
                    break;
            }

            // 40  WRITE(*,'(F4.0,1X,I6)') STEP, ACC
            // Fortran formatted output: F4.0 for STEP, one space, I6 for ACC.
            // Java equivalent using String.format to approximate the field widths.
            System.out.println(String.format("%4.0f %6d", (double) step, acc));

            // 50 CONTINUE  -> loop end (handled by for-loop)
        }
    }
}