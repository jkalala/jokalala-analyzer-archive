public class L1Cob03 {

    // ------------------------------------------------------------------
    // WS-IDX  (PIC 9(2), DISPLAY) — standalone 01-level record
    // ------------------------------------------------------------------
    static final class WsIdx {
        private final byte[] buffer = new byte[2];
        public final CobolInteger wsIdx = new CobolInteger(buffer, 0, 2);
    }

    // ------------------------------------------------------------------
    // WS-SUM  (PIC 9(6), DISPLAY) — standalone 01-level record
    // ------------------------------------------------------------------
    static final class WsSum {
        private final byte[] buffer = new byte[6];
        public final CobolInteger wsSum = new CobolInteger(buffer, 0, 6);
    }

    // ------------------------------------------------------------------
    // WS-DYNAMIC-REC — group with ODO table
    //   WS-ITEM-COUNT  PIC 9(2)  @ offset 0
    //   WS-ITEMS       PIC 9(4) COMP, OCCURS 1 TO 10 DEPENDING ON WS-ITEM-COUNT
    //                  element size = 2 bytes (COMP / binary short), base offset 2
    // ------------------------------------------------------------------
    static final class WsDynamicRec {
        private final byte[] buffer = new byte[22];

        public final CobolInteger wsItemCount = new CobolInteger(buffer, 0, 2);

        public final CobolTable<WsItemsElement> wsItems = new CobolTable<>(
                1, 10, wsItemCount,
                index -> new WsItemsElement(buffer, 2 + (index - 1) * 2));

        public static final class WsItemsElement {
            private final byte[] buffer;
            private final int baseOffset;

            WsItemsElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            // PIC 9(4) COMP → 2-byte binary (short)
            public final CobolBinary wsItems = new CobolBinary(buffer, baseOffset, 2);
        }
    }

    // ------------------------------------------------------------------
    // MAIN-PARA
    // ------------------------------------------------------------------
    public static void main(String[] args) {
        WsIdx wsIdx = new WsIdx();
        WsSum wsSum = new WsSum();
        WsDynamicRec wsDynamicRec = new WsDynamicRec();

        // Initial VALUE clauses
        wsIdx.wsIdx.set(0);
        wsSum.wsSum.set(0);
        wsDynamicRec.wsItemCount.set(5);

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 5
        //   COMPUTE WS-ITEMS(WS-IDX) = WS-IDX * 100
        for (wsIdx.wsIdx.set(1);
             wsIdx.wsIdx.get() <= 5;
             wsIdx.wsIdx.increment(1)) {
            int idx = wsIdx.wsIdx.get();
            int value = idx * 100;
            wsDynamicRec.wsItems.get(idx).wsItems.set(value);
        }

        // PERFORM SUM-ITEMS
        sumItems(wsIdx, wsSum, wsDynamicRec);
        System.out.println("COUNT-5|" + wsSum.wsSum.get());

        // MOVE 3 TO WS-ITEM-COUNT
        wsDynamicRec.wsItemCount.set(3);
        sumItems(wsIdx, wsSum, wsDynamicRec);
        System.out.println("COUNT-3|" + wsSum.wsSum.get());

        // MOVE 6 TO WS-ITEM-COUNT
        wsDynamicRec.wsItemCount.set(6);
        // MOVE 999 TO WS-ITEMS(6)
        wsDynamicRec.wsItems.get(6).wsItems.set(999);
        sumItems(wsIdx, wsSum, wsDynamicRec);
        System.out.println("COUNT-6|" + wsSum.wsSum.get());

        // STOP RUN → end of main
    }

    // ------------------------------------------------------------------
    // SUM-ITEMS
    //   MOVE 0 TO WS-SUM
    //   PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > WS-ITEM-COUNT
    //       ADD WS-ITEMS(WS-IDX) TO WS-SUM
    // ------------------------------------------------------------------
    private static void sumItems(WsIdx wsIdx, WsSum wsSum, WsDynamicRec wsDynamicRec) {
        wsSum.wsSum.set(0);
        for (wsIdx.wsIdx.set(1);
             wsIdx.wsIdx.get() <= wsDynamicRec.wsItemCount.get();
             wsIdx.wsIdx.increment(1)) {
            int idx = wsIdx.wsIdx.get();
            int item = wsDynamicRec.wsItems.get(idx).wsItems.get();
            wsSum.wsSum.set(wsSum.wsSum.get() + item);
        }
    }
}