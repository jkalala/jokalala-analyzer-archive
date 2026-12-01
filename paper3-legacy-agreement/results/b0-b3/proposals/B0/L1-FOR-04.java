public class L1FOR04 {

    public static void main(String[] args) {
        // PROGRAM L1FOR04
        int LBL;
        int ACC;
        ACC = 1;
        // ASSIGN 100 TO LBL
        LBL = 100;
        // DO 50 STEP = 1, 4
        for (int STEP = 1; STEP <= 4; STEP++) {
            // GOTO LBL, (100, 200, 300)
            // Computed GOTO: branch to the label matching LBL; fall through if no match
            boolean matched = false;
            if (LBL == 100) {
                // 100    ACC = ACC + 5
                ACC = ACC + 5;
                // ASSIGN 200 TO LBL
                LBL = 200;
                // GOTO 40
                matched = true;
            } else if (LBL == 200) {
                // 200    ACC = ACC * 2
                ACC = ACC * 2;
                // ASSIGN 300 TO LBL
                LBL = 300;
                // GOTO 40
                matched = true;
            } else if (LBL == 300) {
                // 300    ACC = ACC - 3
                ACC = ACC - 3;
                // ASSIGN 100 TO LBL
                LBL = 100;
                matched = true;
            }
            // 40    WRITE(*,'(F4.0,1X,I6)') STEP, ACC
            // F4.0 formats STEP as a fixed-point number with 0 decimals, width 4
            // 1X is a single space, I6 formats ACC as an integer width 6
            System.out.println(String.format("%4.0f %6d", (double) STEP, ACC));
            // 50 CONTINUE
        }
    }
}