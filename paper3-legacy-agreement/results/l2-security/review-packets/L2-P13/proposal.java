public class L2SEC04 {

    public static void main(String[] args) {
        // WORKING-STORAGE SECTION
        long wsBalance = 1000000000L;   // 01 WS-BALANCE PIC 9(12) VALUE 1000000000
        long wsLimit   = 3000000000L;   // 01 WS-LIMIT   PIC 9(12) VALUE 3000000000
        String wsFlag;                  // 01 WS-FLAG    PIC X(5)

        // MAIN-PARA
        if (wsBalance > wsLimit) {
            wsFlag = "OVER";
        } else {
            wsFlag = "UNDER";
        }

        // DISPLAY "BAL|" WS-BALANCE "|LIM|" WS-LIMIT "|" WS-FLAG
        System.out.println("BAL|" + wsBalance + "|LIM|" + wsLimit + "|" + wsFlag);

        // STOP RUN
        System.exit(0);
    }
}