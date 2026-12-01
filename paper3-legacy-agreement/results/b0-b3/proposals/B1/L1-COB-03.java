public class L1Cob03 {

    /** 01 WS-DYNAMIC-REC — shared buffer for the ODO group. */
    private static final class WsDynamicRec {
        // WS-ITEM-COUNT PIC 9(2) = 2 bytes; WS-ITEMS PIC 9(4) x 10 = 40 bytes.
        private final byte[] buffer = new byte[42];

        public final CobolInteger wsItemCount = new CobolInteger(buffer, 0, 2);

        public static final class WsItem {
            private final byte[] buffer;
            private final int baseOffset;

            WsItem(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            public final CobolInteger value = new CobolInteger(buffer, baseOffset, 4);
        }

        public final CobolTable<WsItem> wsItems = new CobolTable<>(1, 10, wsItemCount,
            index -> new WsItem(buffer, 2 + (index - 1) * 4));
    }

    // 01 WS-IDX PIC 9(2) VALUE 0.
    private static final CobolInteger wsIdx = new CobolInteger(0, 2);
    // 01 WS-SUM PIC 9(6) VALUE 0.
    private static final CobolInteger wsSum = new CobolInteger(0, 6);

    private static final WsDynamicRec wsDynamicRec = new WsDynamicRec();

    public static void main(String[] args) {
        // 05 WS-ITEM-COUNT PIC 9(2) VALUE 5.
        wsDynamicRec.wsItemCount.set(5);

        // MAIN-PARA
        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 5
        //     COMPUTE WS-ITEMS(WS-IDX) = WS-IDX * 100
        for (wsIdx.set(1); wsIdx.get() <= 5; wsIdx.increment(1)) {
            int idx = wsIdx.get();
            wsDynamicRec.wsItems.get(idx).value.set(idx * 100);
        }

        sumItems();
        System.out.println("COUNT-5|" + wsSum);

        wsDynamicRec.wsItemCount.set(3);
        sumItems();
        System.out.println("COUNT-3|" + wsSum);

        wsDynamicRec.wsItemCount.set(6);
        wsDynamicRec.wsItems.get(6).value.set(999);
        sumItems();
        System.out.println("COUNT-6|" + wsSum);
    }

    // SUM-ITEMS
    private static void sumItems() {
        wsSum.set(0);
        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > WS-ITEM-COUNT
        for (wsIdx.set(1); wsIdx.get() <= wsDynamicRec.wsItemCount.get(); wsIdx.increment(1)) {
            wsSum.set(wsSum.get() + wsDynamicRec.wsItems.get(wsIdx.get()).value.get());
        }
    }
}