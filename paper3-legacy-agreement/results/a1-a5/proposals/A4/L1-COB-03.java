import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob03 {
private int wsIdx = 0;
    private int wsSum = 0;
        private final WsItemCount wsItemCount = new WsItemCount();
    private static final int WS_ITEMS_MIN = 1;
    private static final int WS_ITEMS_MAX = 10;
        private final int[] wsItems = new int[MAX_OCCURS];
    /**
    private short getWsItems(int cobolIndex) {
        if (cobolIndex < WS_ITEMS_MIN || cobolIndex > WS_ITEMS_MAX) {
            throw new ArrayIndexOutOfBoundsException(String.format(
                "COBOL 1-based index %d out of table bounds [%d, %d] "
                    + "(ODO control variable WS-ITEM-COUNT current value: %d).",
                cobolIndex, WS_ITEMS_MIN, WS_ITEMS_MAX, wsItemCount));
        }
        return wsItems[cobolIndex - 1];
    }
    private void setWsItems(int cobolIndex, short value) {
        if (cobolIndex < WS_ITEMS_MIN || cobolIndex > WS_ITEMS_MAX) {
            throw new ArrayIndexOutOfBoundsException(String.format(
                "COBOL 1-based index %d out of table bounds [%d, %d] "
                    + "(ODO control variable WS-ITEM-COUNT current value: %d).",
                cobolIndex, WS_ITEMS_MIN, WS_ITEMS_MAX, wsItemCount));
        }
        wsItems[cobolIndex - 1] = value;
    }
    /** Logical size of the ODO table, driven by WS-ITEM-COUNT. */
    private int wsItemsLogicalSize() {
        return wsItemCount;
    }
    public static void main(String[] args) {
        WsIdx wsIdx = new WsIdx();
        WsSum wsSum = new WsSum();
        WsDynamicRec wsDynamicRec = new WsDynamicRec();

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 5
        //     COMPUTE WS-ITEMS(WS-IDX) = WS-IDX * 100
        // END-PERFORM
        for (wsIdx.set(1); wsIdx.get() <= 5; wsIdx.increment(1)) {
            wsDynamicRec.setItem(wsIdx.get(), wsIdx.get() * 100);
        }

        // PERFORM SUM-ITEMS
        sumItems(wsDynamicRec, wsSum);
        // DISPLAY "COUNT-5|" WS-SUM
        System.out.println("COUNT-5|" + wsSum);

        // MOVE 3 TO WS-ITEM-COUNT
        wsDynamicRec.wsItemCount.set(3);
        // PERFORM SUM-ITEMS
        sumItems(wsDynamicRec, wsSum);
        // DISPLAY "COUNT-3|" WS-SUM
        System.out.println("COUNT-3|" + wsSum);

        // MOVE 6 TO WS-ITEM-COUNT
        wsDynamicRec.wsItemCount.set(6);
        // MOVE 999 TO WS-ITEMS(6)
        wsDynamicRec.setItem(6, 999);
        // PERFORM SUM-ITEMS
        sumItems(wsDynamicRec, wsSum);
        // DISPLAY "COUNT-6|" WS-SUM
        System.out.println("COUNT-6|" + wsSum);

        // MOVE 0 TO WS-SUM
        wsSum.set(0);
        // PERFORM VARYING WS-IDX FROM 1 BY 1
        //     UNTIL WS-IDX > WS-ITEM-COUNT
        //     ADD WS-ITEMS(WS-IDX) TO WS-SUM
        // END-PERFORM
        for (wsIdx.set(1); wsIdx.get() <= wsDynamicRec.logicalSize(); wsIdx.increment(1)) {
            wsSum.add(wsDynamicRec.getItem(wsIdx.get()));
        }
    }
    /** WS-IDX PIC 9(2) — display numeric, 2 digits. */
    private static final class WsIdx {
            private int value;
            void set(int v) {
                if (v < 0 || v > 99) {
                    throw new ArithmeticException(
                        "COBOL PIC 9(2) overflow: " + v + " exceeds 2-digit max 99");
                }
                this.value = v;
            }
            int get() {
                return value;
            }
        void increment(int step) {
            set(value + step);
        }
            @Override
            public String toString() {
                return String.format("%02d", value);
            }
    }
    /** WS-SUM PIC 9(6) — display numeric, 6 digits. */
    private static final class WsSum {
        void add(int v) {
            set(value + v);
        }
    private static final class WsDynamicRec {
        private static final int MIN_OCCURS = 1;
        private static final int MAX_OCCURS = 10;
        /** WS-ITEM-COUNT PIC 9(2). */
        private static final class WsItemCount {
        int logicalSize() {
            return wsItemCount.get();
        }
        /** 1-based COBOL element access with ODO bounds verification. */
        int getItem(int cobolIndex) {
            if (cobolIndex < MIN_OCCURS || cobolIndex > MAX_OCCURS) {
                throw new ArrayIndexOutOfBoundsException(String.format(
                    "COBOL 1-based index %d out of table bounds [%d, %d] " +
                    "(ODO control variable WS-ITEM-COUNT current value: %d). " +
                    "Check loop termination condition or ODO variable mutation.",
                    cobolIndex, MIN_OCCURS, MAX_OCCURS, wsItemCount.get()));
            }
            return wsItems[cobolIndex - 1];
        }
        /** 1-based COBOL element assignment with ODO bounds verification. */
        void setItem(int cobolIndex, int value) {
            if (cobolIndex < MIN_OCCURS || cobolIndex > MAX_OCCURS) {
                throw new ArrayIndexOutOfBoundsException(String.format(
                    "COBOL 1-based index %d out of table bounds [%d, %d] " +
                    "(ODO control variable WS-ITEM-COUNT current value: %d). " +
                    "Check loop termination condition or ODO variable mutation.",
                    cobolIndex, MIN_OCCURS, MAX_OCCURS, wsItemCount.get()));
            }
            if (value < 0 || value > 9999) {
                throw new ArithmeticException(
                    "COBOL PIC 9(4) COMP overflow: " + value + " exceeds 4-digit max 9999");
            }
            wsItems[cobolIndex - 1] = value;
        }
    private static void sumItems(WsDynamicRec wsDynamicRec, WsSum wsSum) {
        wsSum.set(0);
        WsIdx wsIdx = new WsIdx();
        for (wsIdx.set(1); wsIdx.get() <= wsDynamicRec.logicalSize(); wsIdx.increment(1)) {
            wsSum.add(wsDynamicRec.getItem(wsIdx.get()));
        }
    }
}
}}}