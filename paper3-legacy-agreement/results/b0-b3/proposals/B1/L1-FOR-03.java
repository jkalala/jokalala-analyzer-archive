public class L1FOR03 {

    public static void main(String[] args) {
        // DIMENSION X(5) / DATA X / -3.5, 0.0, 4.2, -0.0001, 0.0001 /
        // Fortran REAL -> Java float (see Section C for precision note).
        float[] x = { -3.5f, 0.0f, 4.2f, -0.0001f, 0.0001f };

        // DO 40 I = 1, 5  ->  for (i = 1; i <= 5; i++)
        for (int i = 1; i <= 5; i++) {
            // Arithmetic IF: IF (X(I)) 10, 20, 30
            //   < 0 -> label 10 (NEG)
            //   == 0 -> label 20 (ZERO)
            //   > 0 -> label 30 (POS)
            float v = x[i - 1]; // Fortran 1-based index -> Java 0-based
            if (v < 0.0f) {
                // label 10
                // WRITE(*,'(I1,A)') I, '|NEG'
                System.out.println(i + "|NEG");
                // GOTO 40 -> continue to next iteration
            } else if (v == 0.0f) {
                // label 20
                System.out.println(i + "|ZERO");
                // GOTO 40 -> continue to next iteration
            } else {
                // label 30
                System.out.println(i + "|POS");
                // falls through to label 40 CONTINUE
            }
            // label 40 CONTINUE -> loop increment (no-op in Java)
        }
    }
}