public class L1FOR03 {

    public static void main(String[] args) {
        // DIMENSION X(5) — Fortran REAL array, 1-based indexing.
        // Java float[] is 0-based; index i-1 corresponds to Fortran X(i).
        float[] x = { -3.5f, 0.0f, 4.2f, -0.0001f, 0.0001f };

        // DO 40 I = 1, 5  — inclusive bounds, step 1.
        // Fortran I runs 1..5; Java loop variable i runs 1..5 to keep the
        // printed index identical to the Fortran output.
        for (int i = 1; i <= 5; i++) {
            float xi = x[i - 1];

            // Arithmetic IF: IF (X(I)) 10, 20, 30
            //   xi < 0  -> label 10 (NEG)
            //   xi == 0 -> label 20 (ZERO)
            //   xi > 0  -> label 30 (POS)
            if (xi < 0.0f) {
                // 10  WRITE(*,'(I1,A)') I, '|NEG'
                System.out.println(i + "|NEG");
            } else if (xi == 0.0f) {
                // 20  WRITE(*,'(I1,A)') I, '|ZERO'
                System.out.println(i + "|ZERO");
            } else {
                // 30  WRITE(*,'(I1,A)') I, '|POS'
                System.out.println(i + "|POS");
            }
            // The GOTO 40 after labels 10 and 20, and the fall-through from
            // label 30, all converge on the loop's CONTINUE (label 40).
            // In Java this is simply the end of the loop body.
        }
    }
}