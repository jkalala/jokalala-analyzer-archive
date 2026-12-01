import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L1Cob06 {
private int custIdIn;
    private String custNameIn = "";
    private String custInternal = "";
    private String custNameOut = "";
    private int custIdOut;
    private String custStatus = "NEW";
    public int getCustIdIn() {
        return custIdIn;
    }
    public void setCustIdIn(int custIdIn) {
        this.custIdIn = custIdIn;
    }
    public String getCustNameIn() {
        return custNameIn;
    }
    public void setCustNameIn(String custNameIn) {
        this.custNameIn = padOrTruncate(custNameIn, 10);
    }
    public String getCustInternal() {
        return custInternal;
    }
    public void setCustInternal(String custInternal) {
        this.custInternal = padOrTruncate(custInternal, 4);
    }
    public String getCustNameOut() {
        return custNameOut;
    }
    public void setCustNameOut(String custNameOut) {
        this.custNameOut = padOrTruncate(custNameOut, 12);
    }
    public int getCustIdOut() {
        return custIdOut;
    }
    public void setCustIdOut(int custIdOut) {
        this.custIdOut = custIdOut;
    }
    public String getCustStatus() {
        return custStatus;
    }
    public void setCustStatus(String custStatus) {
        this.custStatus = padOrTruncate(custStatus, 3);
    }
    /**
    private static String padOrTruncate(String value, int width) {
        String v = Objects.requireNonNullElse(value, "");
        if (v.length() > width) {
            return v.substring(0, width);
        }
        if (v.length() < width) {
            StringBuilder sb = new StringBuilder(v);
            while (sb.length() < width) {
                sb.append(' ');
            }
            return sb.toString();
        }
        return v;
    }
    public static void main(String[] args) {
        CustInRec custInRec = new CustInRec();
        CustOutRec custOutRec = new CustOutRec();

        // MOVE 4021 TO CUST-ID OF CUST-IN-REC
        custInRec.custId = 4021;

        // MOVE "KALALA" TO CUST-NAME OF CUST-IN-REC
        custInRec.custName = moveAlphanumeric("KALALA", 10);

        // MOVE "SEC1" TO CUST-INTERNAL
        custInRec.custInternal = moveAlphanumeric("SEC1", 4);

        // MOVE CORRESPONDING CUST-IN-REC TO CUST-OUT-REC
        // Only matching subordinate names are moved: CUST-ID and CUST-NAME.
        // CUST-INTERNAL and CUST-STATUS have no counterpart and are not moved.
        custOutRec.custId = custInRec.custId;
        custOutRec.custName = moveAlphanumeric(custInRec.custName, 12);

        // DISPLAY CUST-ID OF CUST-OUT-REC "|[" CUST-NAME OF CUST-OUT-REC "]|" CUST-STATUS
        System.out.println(
                formatPic9_5(custOutRec.custId)
                        + "|["
                        + custOutRec.custName
                        + "]|"
                        + custOutRec.custStatus);
    }
    /** CUST-IN-REC: 19 bytes. CUST-ID @0 len 5, CUST-NAME @5 len 10, CUST-INTERNAL @15 len 4. */
    static final class CustInRec {
        int custId;          // PIC 9(5) DISPLAY
        String custName;     // PIC X(10) DISPLAY
        String custInternal; // PIC X(4)  DISPLAY
        CustInRec() {
            this.custId = 0;
            this.custName = spaces(10);
            this.custInternal = spaces(4);
        }
    }
    /** CUST-OUT-REC: 20 bytes. CUST-NAME @0 len 12, CUST-ID @12 len 5, CUST-STATUS @17 len 3. */
    static final class CustOutRec {
        String custName;   // PIC X(12) DISPLAY
        int custId;        // PIC 9(5)  DISPLAY
        String custStatus; // PIC X(3)  DISPLAY
        CustOutRec() {
            this.custName = spaces(12);
            this.custId = 0;
            this.custStatus = spaces(3);
        }
    private static String spaces(int n) {
        StringBuilder sb = new StringBuilder(n);
        for (int i = 0; i < n; i++) {
            sb.append(' ');
        }
        return sb.toString();
    }
    /** COBOL alphanumeric MOVE: left-justify, truncate to width, space-pad. */
    private static String moveAlphanumeric(String value, int width) {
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
    /** COBOL numeric DISPLAY of PIC 9(5): zero-padded to 5 digits. */
    private static String formatPic9_5(int value) {
        String digits = Integer.toString(Math.abs(value));
        if (digits.length() > 5) {
            digits = digits.substring(digits.length() - 5);
        }
        StringBuilder sb = new StringBuilder(5);
        for (int i = digits.length(); i < 5; i++) {
            sb.append('0');
        }
        sb.append(digits);
        return sb.toString();
    }
}
}
