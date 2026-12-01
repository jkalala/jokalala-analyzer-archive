import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob06 {
/** Working-storage record CUST-IN-REC (19 bytes in COBOL). */
    public static final class CustInRec {
        public int custId;          // PIC 9(5) DISPLAY
        public String custName;     // PIC X(10) DISPLAY
        public String custInternal; // PIC X(4)  DISPLAY

        public CustInRec() {
            this.custName = "          "; // 10 spaces
            this.custInternal = "    ";   // 4 spaces
        }
        public String custName;     // PIC X(12) DISPLAY
        public int custId;          // PIC 9(5)  DISPLAY
        public String custStatus;   // PIC X(3)  DISPLAY

        public CustOutRec() {
            this.custName = "            "; // 12 spaces
            this.custStatus = "   ";        // 3 spaces
        }
        public String custInternal = "    ";
        public CustInRec() {
        }
    }
    /** Working-storage record CUST-OUT-REC (20 bytes in COBOL). */
    public static final class CustOutRec {
        public String custStatus = "NEW";
        public CustOutRec() {
        }
    private final CustInRec custInRec = new CustInRec();
    private final CustOutRec custOutRec = new CustOutRec();
    public CustInRec getCustInRec() {
        return custInRec;
    }
    public CustOutRec getCustOutRec() {
        return custOutRec;
    }
    /**
    public static void main(String[] args) {
        CustInRec custInRec = new CustInRec();
        CustOutRec custOutRec = new CustOutRec();

        // MOVE 4021 TO CUST-ID OF CUST-IN-REC
        custInRec.custId = 4021;

        // MOVE "KALALA" TO CUST-NAME OF CUST-IN-REC
        // PIC X(10): "KALALA" -> "KALALA    " (right-padded with spaces)
        custInRec.custName = fixedWidth("KALALA", 10);

        // MOVE "SEC1" TO CUST-INTERNAL
        custInRec.custInternal = fixedWidth("SEC1", 4);

        // MOVE CORRESPONDING CUST-IN-REC TO CUST-OUT-REC
        moveCorresponding(custInRec, custOutRec);

        // DISPLAY CUST-ID OF CUST-OUT-REC "|["
        //         CUST-NAME OF CUST-OUT-REC "]|"
        //         CUST-STATUS
        //
        // COBOL DISPLAY of a numeric PIC 9(5) field emits the 5-digit
        // zero-padded representation. CUST-STATUS is uninitialized in
        // COBOL (spaces in WORKING-STORAGE); we emit its 3-space value.
        String custIdDisplay = String.format("%05d", custOutRec.custId);

        System.out.println(
                custIdDisplay
                + "|["
                + custOutRec.custName
                + "]|"
                + custOutRec.custStatus);
    }
    /** CUST-IN-REC: 19 bytes total. */
    /** CUST-OUT-REC: 20 bytes total. */
    private static String fixedWidth(String value, int width) {
        String v = (value == null) ? "" : value;
        if (v.length() >= width) {
            return v.substring(0, width);
        }
        StringBuilder sb = new StringBuilder(width);
        sb.append(v);
        while (sb.length() < width) {
            sb.append(' ');
        }
        return sb.toString();
    }
    private static void moveCorresponding(CustInRec in, CustOutRec out) {
        // CUST-ID: PIC 9(5) -> PIC 9(5)  (numeric move, value preserved)
        out.custId = in.custId;

        // CUST-NAME: PIC X(10) -> PIC X(12)
        // COBOL alphanumeric move: left-justify, pad with spaces on the right.
        out.custName = fixedWidth(in.custName, 12);
    }
}
}