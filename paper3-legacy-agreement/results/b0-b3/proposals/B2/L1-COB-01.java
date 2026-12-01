import java.math.BigDecimal;
import java.math.RoundingMode;

public class L1Cob01 {

    // ------------------------------------------------------------------
    // Working-Storage: one shared buffer per 01-level item.
    // WS-TEST-TABLE and its REDEFINES overlay share a single 50-byte buffer.
    // ------------------------------------------------------------------
    private static final class WorkingStorage {
        // 01 WS-IDX PIC 9(2)
        private final byte[] idxBuf = new byte[2];
        final CobolInteger wsIdx = new CobolInteger(idxBuf, 0, 2);

        // 01 WS-AMT PIC S9(7)V99 COMP-3  (5 packed bytes)
        private final byte[] amtBuf = new byte[5];
        final CobolDecimal wsAmt = new CobolDecimal(amtBuf, 0, 5, 2, true, true);

        // 01 WS-RATE PIC S9(1)V9(4) COMP-3  (3 packed bytes)
        private final byte[] rateBuf = new byte[3];
        final CobolDecimal wsRate = new CobolDecimal(rateBuf, 0, 3, 4, true, true);

        // 01 WS-TAX-ROUND PIC S9(7)V99 COMP-3
        private final byte[] taxRoundBuf = new byte[5];
        final CobolDecimal wsTaxRound = new CobolDecimal(taxRoundBuf, 0, 5, 2, true, true);

        // 01 WS-TAX-TRUNC PIC S9(7)V99 COMP-3
        private final byte[] taxTruncBuf = new byte[5];
        final CobolDecimal wsTaxTrunc = new CobolDecimal(taxTruncBuf, 0, 5, 2, true, true);

        // 01 WS-OUT-ROUND PIC -ZZZZZZ9.99  (edited display, 12 chars)
        // NOTE: edited PIC is not a numeric field; modeled as a fixed-width
        // display string. See Migration Notes.
        private final byte[] outRoundBuf = new byte[12];
        final CobolString wsOutRound = new CobolString(outRoundBuf, 0, 12);

        // 01 WS-OUT-TRUNC PIC -ZZZZZZ9.99
        private final byte[] outTruncBuf = new byte[12];
        final CobolString wsOutTrunc = new CobolString(outTruncBuf, 0, 12);

        // 01 WS-TEST-TABLE (50 bytes) + REDEFINES FILLER (same 50 bytes)
        private final byte[] testTableBuf = new byte[50];

        // WS-TEST-TABLE elementary FILLERs (COMP-3, 5 bytes each)
        final CobolDecimal[] testTable = new CobolDecimal[] {
            new CobolDecimal(testTableBuf,  0, 5, 2, true, true),
            new CobolDecimal(testTableBuf,  5, 5, 2, true, true),
            new CobolDecimal(testTableBuf, 10, 5, 2, true, true),
            new CobolDecimal(testTableBuf, 15, 5, 2, true, true),
            new CobolDecimal(testTableBuf, 20, 5, 2, true, true),
            new CobolDecimal(testTableBuf, 25, 5, 2, true, true),
            new CobolDecimal(testTableBuf, 30, 5, 2, true, true),
            new CobolDecimal(testTableBuf, 35, 5, 2, true, true),
            new CobolDecimal(testTableBuf, 40, 5, 2, true, true),
            new CobolDecimal(testTableBuf, 45, 5, 2, true, true)
        };

        // REDEFINES overlay: WS-INPUT-AMT OCCURS 10 TIMES — same buffer.
        final CobolTable<WsInputAmtElement> wsInputAmt =
            new CobolTable<>(10, 10, null,
                index -> new WsInputAmtElement(testTableBuf, (index - 1) * 5));

        static final class WsInputAmtElement {
            private final byte[] buffer;
            private final int baseOffset;

            WsInputAmtElement(byte[] buffer, int baseOffset) {
                this.buffer = buffer;
                this.baseOffset = baseOffset;
            }

            final CobolDecimal wsInputAmt =
                new CobolDecimal(buffer, baseOffset, 5, 2, true, true);
        }

        // Initialize VALUE clauses (COBOL initial state).
        void initialize() {
            wsIdx.set(0);
            wsAmt.set(BigDecimal.ZERO);
            wsRate.set(new BigDecimal("0.0825"));
            wsTaxRound.set(BigDecimal.ZERO);
            wsTaxTrunc.set(BigDecimal.ZERO);
            wsOutRound.clear();
            wsOutTrunc.clear();

            // WS-TEST-TABLE VALUE clauses (also visible via WS-INPUT-AMT overlay)
            testTable[0].set(new BigDecimal("100.00"));
            testTable[1].set(new BigDecimal("10.06"));
            testTable[2].set(new BigDecimal("10.18"));
            testTable[3].set(new BigDecimal("-10.06"));
            testTable[4].set(new BigDecimal("-10.18"));
            testTable[5].set(new BigDecimal("0.00"));
            testTable[6].set(new BigDecimal("0.06"));
            testTable[7].set(new BigDecimal("999999.99"));
            testTable[8].set(new BigDecimal("-999999.99"));
            testTable[9].set(new BigDecimal("33.33"));
        }
    }

    // ------------------------------------------------------------------
    // Edited-picture formatter for PIC -ZZZZZZ9.99
    //   - leading zeros suppressed to spaces (Z)
    //   - one explicit 9 before decimal point
    //   - sign: '-' for negative, space for non-negative
    //   - decimal point '.' and two trailing 9s
    //   - total width 12: [sign][6 Z][9][.][9][9]
    // ------------------------------------------------------------------
    private static String formatEdited(BigDecimal value) {
        BigDecimal scaled = value.setScale(2, RoundingMode.HALF_EVEN);
        boolean negative = scaled.signum() < 0;
        BigDecimal abs = scaled.abs();

        // Integer part, zero-padded to 7 digits (6 Z + 1 nine).
        String intPart = abs.toBigInteger().toString();
        if (intPart.length() > 7) {
            // COBOL would size-error; we surface loudly.
            throw new ArithmeticException(
                "Edited PIC -ZZZZZZ9.99 overflow: integer part '" + intPart
                    + "' exceeds 7 digits");
        }
        StringBuilder intPadded = new StringBuilder(7);
        for (int i = intPart.length(); i < 7; i++) intPadded.append('0');
        intPadded.append(intPart);

        // Suppress leading zeros in the 6 Z positions to spaces.
        char[] intChars = intPadded.toString().toCharArray();
        for (int i = 0; i < 6; i++) {
            if (intChars[i] == '0') {
                intChars[i] = ' ';
            } else {
                break;
            }
        }

        // Fractional part (2 digits).
        String frac = abs.remainder(BigDecimal.ONE)
                         .setScale(2, RoundingMode.HALF_EVEN)
                         .toPlainString().substring(2);

        StringBuilder out = new StringBuilder(12);
        out.append(negative ? '-' : ' ');
        out.append(intChars);
        out.append('.');
        out.append(frac);
        return out.toString();
    }

    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();
        ws.initialize();

        // PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 10
        for (ws.wsIdx.set(1); ws.wsIdx.get() <= 10; ws.wsIdx.increment(1)) {
            int idx = ws.wsIdx.get();

            // MOVE WS-INPUT-AMT(WS-IDX) TO WS-AMT
            BigDecimal inputAmt = ws.wsInputAmt.get(idx).wsInputAmt.get();
            ws.wsAmt.set(inputAmt);

            // COMPUTE WS-TAX-ROUND ROUNDED = WS-AMT * WS-RATE
            BigDecimal product = ws.wsAmt.get().multiply(ws.wsRate.get());
            ws.wsTaxRound.set(product.setScale(2, RoundingMode.HALF_EVEN));

            // COMPUTE WS-TAX-TRUNC = WS-AMT * WS-RATE
            // COBOL default for COMPUTE without ROUNDED is truncation toward zero.
            ws.wsTaxTrunc.set(product.setScale(2, RoundingMode.DOWN));

            // MOVE WS-TAX-ROUND TO WS-OUT-ROUND (edited PIC formatting)
            ws.wsOutRound.set(formatEdited(ws.wsTaxRound.get()));

            // MOVE WS-TAX-TRUNC TO WS-OUT-TRUNC
            ws.wsOutTrunc.set(formatEdited(ws.wsTaxTrunc.get()));

            // DISPLAY WS-IDX "|" WS-OUT-ROUND "|" WS-OUT-TRUNC
            System.out.println(
                ws.wsIdx + "|" + ws.wsOutRound.get() + "|" + ws.wsOutTrunc.get());
        }
        // STOP RUN → end of main
    }
}