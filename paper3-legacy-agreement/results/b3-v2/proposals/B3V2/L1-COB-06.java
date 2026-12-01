import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob06 {
/** CUST-IN-REC: 19 bytes — CUST-ID 9(5) @0, CUST-NAME X(10) @5, CUST-INTERNAL X(4) @15. */
    static final class CustInRec {
        private final byte[] buffer = new byte[20];
        final int custId = 0;                 // PIC 9(5) @ offset 0, length 5
        final String custName = "";           // PIC X(10) @ offset 5, length 10
        final String custInternal = "";       // PIC X(4) @ offset 15, length 4

        CustInRec() {
            // COBOL WORKING-STORAGE initializes numeric fields to zero and
            // alphanumeric fields to spaces.
            this.custId = 0;
            this.custName = "          ";     // 10 spaces
            this.custInternal = "    ";       // 4 spaces
        }
    }
    /** CUST-OUT-REC: 20 bytes — CUST-NAME X(12) @0, CUST-ID 9(5) @12, CUST-STATUS X(3) @17. */
    static final class CustOutRec {
        final String custName;                // PIC X(12) @ offset 0, length 12
        final int custId;                     // PIC 9(5) @ offset 12, length 5
        final String custStatus;              // PIC X(3) @ offset 17, length 3, VALUE "NEW"

        CustOutRec() {
            this.custName = "            ";   // 12 spaces
            this.custId = 0;
            this.custStatus = "NEW";          // VALUE clause
        }
    public static void main(String[] args) {
        // MAIN-PARA
        CustInRec custInRec = new CustInRec(
            Integer.parseInt(fixedNumeric(4021, 5)),
            fixedWidth("KALALA", 10),
            fixedWidth("SEC1", 4)
        );

        // MOVE CORRESPONDING CUST-IN-REC TO CUST-OUT-REC
        // Only matching elementary names are moved: CUST-ID and CUST-NAME.
        // CUST-INTERNAL has no counterpart in CUST-OUT-REC; CUST-STATUS is not
        // populated by the CORRESPONDING move (remains spaces).
        CustOutRec custOutRec = new CustOutRec(
            fixedWidth(custInRec.custName, 12),
            Integer.parseInt(fixedNumeric(custInRec.custId, 5)),
            fixedWidth("", 3)
        );

        // DISPLAY CUST-ID OF CUST-OUT-REC "|["
        //         CUST-NAME OF CUST-OUT-REC "]|"
        //         CUST-STATUS
        System.out.println(
            fixedNumeric(custOutRec.custId, 5)
            + "|["
            + custOutRec.custName
            + "]|"
            + custOutRec.custStatus
        );
    }
    /** CUST-IN-REC: 19 bytes — CUST-ID @0(5), CUST-NAME @5(10), CUST-INTERNAL @15(4). */
        CustInRec(int custId, String custName, String custInternal) {
            this.custId = custId;
            this.custName = custName;
            this.custInternal = custInternal;
        }
    /** CUST-OUT-REC: 20 bytes — CUST-NAME @0(12), CUST-ID @12(5), CUST-STATUS @17(3). */
        CustOutRec(String custName, int custId, String custStatus) {
            this.custName = custName;
            this.custId = custId;
            this.custStatus = custStatus;
        }
    /** Fixed-width COBOL PIC X(n) semantics: truncate to width, right-pad with spaces. */
    private static String fixedWidth(String value, int width) {
        String v = value == null ? "" : value;
        if (v.length() > width) {
            return v.substring(0, width);
        }
        StringBuilder sb = new StringBuilder(v);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }
    /** Fixed-width COBOL PIC 9(n) semantics: zero-pad to width, reject overflow. */
    private static String fixedNumeric(int value, int width) {
        if (value < 0) {
            throw new ArithmeticException("COBOL unsigned PIC 9(" + width + ") overflow: negative value " + value);
        }
        String digits = Integer.toString(value);
        if (digits.length() > width) {
            throw new ArithmeticException(
                "COBOL PIC 9(" + width + ") overflow: " + digits.length() + " digits exceed width " + width);
        }
        StringBuilder sb = new StringBuilder();
        for (int i = digits.length(); i < width; i++) {
            sb.append('0');
        }
        sb.append(digits);
        return sb.toString();
    }
}
}
