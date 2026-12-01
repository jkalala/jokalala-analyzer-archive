import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public class L1Cob03 {
/** WS-IDX PIC 9(2) DISPLAY -> int. */
    private int wsIdx;
    /** WS-SUM PIC 9(6) DISPLAY -> int. */
    private int wsSum;
    /** WS-DYNAMIC-REC.WS-ITEM-COUNT PIC 9(2) DISPLAY -> int. */
    private int wsItemCount;
    /**
    private final List<Short> wsItems = new ArrayList<>(10);
    public L1Cob03() {
        // Initialize the ODO table to the current WS-ITEM-COUNT so that
        // 1-based COBOL indexing is valid from program start.
        syncItemsToCount();
    }
    private boolean syncItemsToCount() {
        int target = wsItemCount;
        if (target < 1 || target > 10) {
            target = Math.max(1, Math.min(10, target));
        }
        while (wsItems.size() < target) {
            wsItems.add(0);
        }
        while (wsItems.size() > target) {
            wsItems.remove(wsItems.size() - 1);
        }
        return target == wsItemCount;
    }
    /** 88-level style predicate: WS-ITEM-COUNT is within ODO bounds. */
    public boolean isItemCountInRange() {
        return wsItemCount >= 1 && wsItemCount <= 10;
    }
    /** Accessor for WS-IDX. */
    public int getWsIdx() {
        return wsIdx;
    }
    /** Mutator for WS-IDX (PIC 9(2) truncation to two digits). */
    public void setWsIdx(int value) {
        this.wsIdx = Math.floorMod(value, 100);
    }
    /** Accessor for WS-SUM. */
    public int getWsSum() {
        return wsSum;
    }
    /** Mutator for WS-SUM (PIC 9(6) truncation to six digits). */
    public void setWsSum(int value) {
        this.wsSum = Math.floorMod(value, 1_000_000);
    }
    /** Accessor for WS-ITEM-COUNT. */
    public int getWsItemCount() {
        return wsItemCount;
    }
    public void setWsItemCount(int value) {
        this.wsItemCount = Math.floorMod(value, 100);
        syncItemsToCount();
    }
    /** Accessor for WS-ITEMS (defensive copy). */
    public List<Integer> getWsItems() {
        return new ArrayList<>(wsItems);
    }
    public int getWsItem(int k) {
        Objects.checkIndex(k - 1, wsItems.size());
        return wsItems.get(k - 1);
    }
    public void setWsItem(int k, int value) {
        Objects.checkIndex(k - 1, wsItems.size());
        wsItems.set(k - 1, Math.floorMod(value, 10_000));
    }
    public static void main(String[] args) {
        WsDynamicRecProgram program = new WsDynamicRecProgram();
        program.run();
    }
    public WsDynamicRecProgram() {
        for (int i = 0; i < 10; i++) {
            wsItems.add((short) 0);
        }
    }
    private void run() {
        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 5
        //     COMPUTE WS-ITEMS(WS-IDX) = WS-IDX * 100
        // END-PERFORM
        for (wsIdx = 1; wsIdx <= 5; wsIdx++) {
            int computed = wsIdx * 100;
            wsItems.set(wsIdx - 1, (short) computed);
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
        wsItems.set(6 - 1, (short) 999);

        // PERFORM SUM-ITEMS
        sumItems();

        // DISPLAY "COUNT-6|" WS-SUM
        System.out.println("COUNT-6|" + wsSum);
    }
    private void sumItems() {
        // MOVE 0 TO WS-SUM
        wsSum = 0;

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > WS-ITEM-COUNT
        //     ADD WS-ITEMS(WS-IDX) TO WS-SUM
        // END-PERFORM
        for (wsIdx = 1; wsIdx <= wsItemCount; wsIdx++) {
            wsSum += wsItems.get(wsIdx - 1);
        }
    }
}
