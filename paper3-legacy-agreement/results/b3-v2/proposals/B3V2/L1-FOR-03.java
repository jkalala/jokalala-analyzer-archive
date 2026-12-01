public class L1FOR03 {

    public static void main(String[] args) {
        // DIMENSION X(5) — Fortran REAL array (1-based) mapped to float[5] (0-based)
        float[] x = new float[5];

        // DATA X / -3.5, 0.0, 4.2, -0.0001, 0.0001 /
        x[0] = -3.5f;
        x[1] = 0.0f;
        x[2] = 4.2f;
        x[3] = -0.0001f;
        x[4] = 0.0001f;

        // DO 40 I = 1, 5  — Fortran 1-based loop index preserved as i = 1..5
        for (int i = 1; i <= 5; i++) {

            // IF (X(I)) 10, 20, 30  — arithmetic IF
            // Fortran X(I) is 1-based; Java array is 0-based -> x[i - 1]
            float xv = x[i - 1];

            if (xv < 0.0f) {
                // 10  WRITE(*,'(I1,A)') I, '|NEG'
                System.out.println(i + "|NEG");
                // GOTO 40 — continue to next iteration
                continue;
            } else if (xv == 0.0f) {
                // 20  WRITE(*,'(I1,A)') I, '|ZERO'
                System.out.println(i + "|ZERO");
                // GOTO 40 — continue to next iteration
                continue;
            } else {
                // 30  WRITE(*,'(I1,A)') I, '|POS'
                System.out.println(i + "|POS");
                // falls through to 40 CONTINUE
            }

            // 40 CONTINUE — no-op label target; discarded (loop increment handles it)
        }
    }
}
