import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob03 {
private int wsIdx = 0;
    private int wsSum = 0;
    private int wsItemCount = 0;
    private final int[] wsItems = new int[10];
    public static void main(String[] args) {
        L1Cob03 program = new L1Cob03();
        program.run();
    }
    private void run() {
        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 5
        //     COMPUTE WS-ITEMS(WS-IDX) = WS-IDX * 100
        // END-PERFORM
        for (wsIdx = 1; wsIdx <= 5; wsIdx++) {
            wsItems[wsIdx - 1] = wsIdx * 100;
        }

        performSumItems();
        System.out.println("COUNT-5|" + wsSum);

        // MOVE 3 TO WS-ITEM-COUNT
        wsItemCount = 3;
        performSumItems();
        System.out.println("COUNT-3|" + wsSum);

        // MOVE 6 TO WS-ITEM-COUNT
        wsItemCount = 6;
        // MOVE 999 TO WS-ITEMS(6)
        wsItems[6 - 1] = 999;
        performSumItems();
        System.out.println("COUNT-6|" + wsSum);

        // MOVE 0 TO WS-SUM
        wsSum = 0;
        // PERFORM VARYING WS-IDX FROM 1 BY 1
        //     UNTIL WS-IDX > WS-ITEM-COUNT
        //     ADD WS-ITEMS(WS-IDX) TO WS-SUM
        // END-PERFORM
        for (wsIdx = 1; wsIdx <= wsItemCount; wsIdx++) {
            wsSum = wsSum + wsItems[wsIdx - 1];
        }
    }
    /**
    private int getWsItems(int cobolIndex) {
        if (cobolIndex < 1 || cobolIndex > wsItemCount) {
            throw new ArrayIndexOutOfBoundsException(String.format(
                "COBOL 1-based index %d out of ODO bounds [1, %d] " +
                "(WS-ITEM-COUNT current value: %d).",
                cobolIndex, wsItemCount, wsItemCount));
        }
        return wsItems[cobolIndex - 1];
    }
    private void setWsItems(int cobolIndex, int value) {
        if (cobolIndex < 1 || cobolIndex > wsItemCount) {
            throw new ArrayIndexOutOfBoundsException(String.format(
                "COBOL 1-based index %d out of ODO bounds [1, %d] " +
                "(WS-ITEM-COUNT current value: %d).",
                cobolIndex, wsItemCount, wsItemCount));
        }
        if (value < 0 || value > 9999) {
            throw new ArithmeticException(
                "COBOL PIC 9(4) overflow: value " + value + " outside [0, 9999]");
        }
        wsItems[cobolIndex - 1] = value;
    }
    private void performSumItems() {
        wsSum = 0;
        for (wsIdx = 1; wsIdx <= wsItemCount; wsIdx++) {
            wsSum = wsSum + wsItems[wsIdx - 1];
        }
    }
}
*/

}