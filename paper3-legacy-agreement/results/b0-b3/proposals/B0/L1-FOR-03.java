public class L1FOR03 {

    public static void main(String[] args) {
        // DIMENSION X(5)
        double[] X = { -3.5, 0.0, 4.2, -0.0001, 0.0001 };

        // DO 40 I = 1, 5
        for (int I = 1; I <= 5; I++) {
            // IF (X(I)) 10, 20, 30
            double value = X[I - 1];
            if (value < 0.0) {
                // 10 WRITE(*,'(I1,A)') I, '|NEG'
                System.out.println(I + "|NEG");
                // GOTO 40
                continue;
            } else if (value == 0.0) {
                // 20 WRITE(*,'(I1,A)') I, '|ZERO'
                System.out.println(I + "|ZERO");
                // GOTO 40
                continue;
            } else {
                // 30 WRITE(*,'(I1,A)') I, '|POS'
                System.out.println(I + "|POS");
            }
            // 40 CONTINUE
        }
    }
}