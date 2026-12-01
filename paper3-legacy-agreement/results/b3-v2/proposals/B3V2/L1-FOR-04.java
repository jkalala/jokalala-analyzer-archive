public class L1FOR04 {

    public static void main(String[] args) {
        // INTEGER LBL, ACC
        int lbl;
        int acc;

        acc = 1;

        // ASSIGN 100 TO LBL
        // Assigned GOTO modeled as an integer label-dispatch variable.
        // See Section C: this is a best-effort approximation requiring manual review.
        lbl = 100;

        // DO 50 STEP = 1, 4
        // Fortran DO loop; STEP is the loop variable (name preserved).
        // After the loop, STEP would be end + step (5) in typical Fortran
        // implementations; not relied upon here.
        for (int step = 1; step <= 4; step++) {

            // GOTO LBL, (100, 200, 300)
            // Assigned GOTO: dispatch on the current label value.
            // Out-of-range / unmatched values fall through (no default action),
            // mirroring the silent-skip semantics of the computed-GOTO family.
            switch (lbl) {
                case 100:
                    // 100    ACC = ACC + 5
                    acc = acc + 5;
                    // ASSIGN 200 TO LBL
                    lbl = 200;
                    // GOTO 40
                    // Falls through to the WRITE below (label 40).
                    break;
                case 200:
                    // 200    ACC = ACC * 2
                    acc = acc * 2;
                    // ASSIGN 300 TO LBL
                    lbl = 300;
                    // GOTO 40
                    break;
                case 300:
                    // 300    ACC = ACC - 3
                    acc = acc - 3;
                    // ASSIGN 100 TO LBL
                    lbl = 100;
                    // GOTO 40
                    break;
                // no default: intentional — unmatched label values skip the dispatch
            }

            // 40    WRITE(*,'(F4.0,1X,I6)') STEP, ACC
            // Format F4.0,1X,I6 approximated with String.format.
            // See Section C for formatting differences vs. Fortran list/format output.
            System.out.println(String.format("%4.0f %6d", (float) step, acc));

            // 50 CONTINUE
            // CONTINUE is a no-op label target; discarded.
        }
    }
}
