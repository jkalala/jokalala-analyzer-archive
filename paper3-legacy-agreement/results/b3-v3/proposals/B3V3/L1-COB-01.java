import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

public class L1Cob01 {
private int wsIdx;
    private BigDecimal wsAmt = BigDecimal.ZERO;
    private BigDecimal wsRate = BigDecimal.ZERO;
    private BigDecimal wsTaxRound = BigDecimal.ZERO;
    private BigDecimal wsTaxTrunc = BigDecimal.ZERO;
    private int wsOutRound;
    private int wsOutTrunc;
    private final List<BigDecimal> wsTestTable = new ArrayList<>();
    private final List<BigDecimal> wsInputAmt = new ArrayList<>(10);
    public L1Cob01() {
        // Initialize the shared buffer with the VALUE clauses of the FILLER entries.
        wsTestTable.add(new BigDecimal("100.00"));
        wsTestTable.add(new BigDecimal("10.06"));
        wsTestTable.add(new BigDecimal("10.18"));
        wsTestTable.add(new BigDecimal("-10.06"));
        wsTestTable.add(new BigDecimal("-10.18"));
        wsTestTable.add(new BigDecimal("0.00"));
        wsTestTable.add(new BigDecimal("0.06"));
        wsTestTable.add(new BigDecimal("999999.99"));
        wsTestTable.add(new BigDecimal("-999999.99"));
        wsTestTable.add(new BigDecimal("33.33"));
    }
    public List<BigDecimal> getWsTestTable() {
        return wsTestTable;
    }
    public List<BigDecimal> getWsInputAmt() {
        return wsInputAmt;
    }
    public int getWsIdx() {
        return wsIdx;
    }
    public void setWsIdx(int wsIdx) {
        this.wsIdx = wsIdx;
    }
    public BigDecimal getWsAmt() {
        return wsAmt;
    }
    public void setWsAmt(BigDecimal wsAmt) {
        this.wsAmt = Objects.requireNonNull(wsAmt, "wsAmt");
    }
    public BigDecimal getWsRate() {
        return wsRate;
    }
    public void setWsRate(BigDecimal wsRate) {
        this.wsRate = Objects.requireNonNull(wsRate, "wsRate");
    }
    public BigDecimal getWsTaxRound() {
        return wsTaxRound;
    }
    public void setWsTaxRound(BigDecimal wsTaxRound) {
        this.wsTaxRound = Objects.requireNonNull(wsTaxRound, "wsTaxRound");
    }
    public BigDecimal getWsTaxTrunc() {
        return wsTaxTrunc;
    }
    public void setWsTaxTrunc(BigDecimal wsTaxTrunc) {
        this.wsTaxTrunc = Objects.requireNonNull(wsTaxTrunc, "wsTaxTrunc");
    }
    public int getWsOutRound() {
        return wsOutRound;
    }
    public void setWsOutRound(int wsOutRound) {
        this.wsOutRound = wsOutRound;
    }
    public int getWsOutTrunc() {
        return wsOutTrunc;
    }
    public void setWsOutTrunc(int wsOutTrunc) {
        this.wsOutTrunc = wsOutTrunc;
    }
    /**
    public void procedureDivision() {
        // No COBOL statements were present in the PROCEDURE DIVISION of the source.
    }
    public static void main(String[] args) {
        L1Cob01 program = new L1Cob01();
        program.procedureDivision();
    }
    /** WS-IDX PIC 9(2) DISPLAY -> int */
    /** WS-AMT PIC S9(7)V99 COMP-3 -> BigDecimal */
    /** WS-RATE PIC S9(1)V9(4) COMP-3 -> BigDecimal */
    /** WS-TAX-ROUND PIC S9(7)V99 COMP-3 -> BigDecimal */
    /** WS-TAX-TRUNC PIC S9(7)V99 COMP-3 -> BigDecimal */
    /** WS-OUT-ROUND PIC -ZZZZZZ9.99 DISPLAY -> int (see gap note) */
    /** WS-OUT-TRUNC PIC -ZZZZZZ9.99 DISPLAY -> int (see gap note) */
    public void mainPara() {
        for (wsIdx = 1; wsIdx <= 10; wsIdx++) {
            // MOVE WS-INPUT-AMT(WS-IDX) TO WS-AMT  (COBOL index is 1-based)
            wsAmt = wsInputAmt.get(wsIdx - 1);

            // COMPUTE WS-TAX-ROUND ROUNDED = WS-AMT * WS-RATE
            wsTaxRound = wsAmt.multiply(wsRate)
                    .setScale(2, RoundingMode.HALF_EVEN);

            // COMPUTE WS-TAX-TRUNC = WS-AMT * WS-RATE  (no ROUNDED -> truncate)
            wsTaxTrunc = wsAmt.multiply(wsRate)
                    .setScale(2, RoundingMode.DOWN);

            // MOVE WS-TAX-ROUND TO WS-OUT-ROUND
            wsOutRound = wsTaxRound.intValue();

            // MOVE WS-TAX-TRUNC TO WS-OUT-TRUNC
            wsOutTrunc = wsTaxTrunc.intValue();

            // DISPLAY WS-IDX "|" WS-OUT-ROUND "|" WS-OUT-TRUNC
            System.out.println(wsIdx + "|" + wsOutRound + "|" + wsOutTrunc);
        }
    }
}
