public class L1Cob03 {

    // 01  WS-IDX              PIC 9(2) VALUE 0.
    private static int wsIdx = 0;

    // 01  WS-SUM              PIC 9(6) VALUE 0.
    private static int wsSum = 0;

    // 01  WS-DYNAMIC-REC.
    //     05 WS-ITEM-COUNT    PIC 9(2) VALUE 5.
    private static int wsItemCount = 5;

    //     05 WS-ITEMS         PIC 9(4) OCCURS 1 TO 10 TIMES
    //                         DEPENDING ON WS-ITEM-COUNT.
    // OCCURS 1 TO 10 TIMES DEPENDING ON WS-ITEM-COUNT -> backing array of max size 10,
    // effective length governed by wsItemCount. COBOL indices are 1-based; we keep
    // 1-based access via helper methods to preserve source semantics.
    private static final int WS_ITEMS_MAX = 10;
    private static final int[] wsItems = new int[WS_ITEMS_MAX + 1]; // index 0 unused (1-based)

    // 1-based accessor mirroring COBOL WS-ITEMS(idx)
    private static int getItem(int idx) {
        return wsItems[idx];
    }

    private static void setItem(int idx, int value) {
        wsItems[idx] = value;
    }

    public static void main(String[] args) {
        mainPara();
    }

    // MAIN-PARA.
    private static void mainPara() {
        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 5
        //     COMPUTE WS-ITEMS(WS-IDX) = WS-IDX * 100
        // END-PERFORM
        for (wsIdx = 1; wsIdx <= 5; wsIdx++) {
            setItem(wsIdx, wsIdx * 100);
        }

        // PERFORM SUM-ITEMS
        sumItems();
        // DISPLAY "COUNT-5|" WS-SUM
        System.out.println("COUNT-5|" + wsSum);

        // MOVE 3 TO WS-ITEM-COUNT
        wsItemCount = 3;
        // PERFORM SUM-ITEMS
        sumItems();
        // DISPLAY "COUNT-3|" WS-SUM
        System.out.println("COUNT-3|" + wsSum);

        // MOVE 6 TO WS-ITEM-COUNT
        wsItemCount = 6;
        // MOVE 999 TO WS-ITEMS(6)
        setItem(6, 999);
        // PERFORM SUM-ITEMS
        sumItems();
        // DISPLAY "COUNT-6|" WS-SUM
        System.out.println("COUNT-6|" + wsSum);

        // STOP RUN.
        // (returning from main terminates the program)
    }

    // SUM-ITEMS.
    private static void sumItems() {
        // MOVE 0 TO WS-SUM
        wsSum = 0;
        // PERFORM VARYING WS-IDX FROM 1 BY 1
        //     UNTIL WS-IDX > WS-ITEM-COUNT
        //     ADD WS-ITEMS(WS-IDX) TO WS-SUM
        // END-PERFORM
        for (wsIdx = 1; wsIdx <= wsItemCount; wsIdx++) {
            wsSum += getItem(wsIdx);
        }
    }
}