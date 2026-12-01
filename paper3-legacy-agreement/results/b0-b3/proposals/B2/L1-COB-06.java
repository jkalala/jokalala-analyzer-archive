/**
 * Translation of COBOL program L1-COB-06.
 *
 * NOTE: The COPY member CUSTREC was not supplied in the source. The record
 * layouts below (CUST-IN-REC, CUST-OUT-REC) are RECONSTRUCTED from the field
 * references in PROCEDURE DIVISION (CUST-ID, CUST-NAME, CUST-STATUS,
 * CUST-INTERNAL). Field offsets, widths, and PIC clauses are ASSUMED and
 * MUST be reconciled against the actual CUSTREC copybook before use.
 * See Section C for the full list of assumptions.
 */
public class L1Cob06 {

    // ------------------------------------------------------------------
    // ASSUMED CUSTREC layout (see Section C — requires manual review):
    //   01 CUST-IN-REC.
    //      05 CUST-ID       PIC 9(4).        offset 0,  len 4
    //      05 CUST-NAME     PIC X(20).       offset 4,  len 20
    //      05 CUST-STATUS   PIC X(2).        offset 24, len 2
    //      05 CUST-INTERNAL PIC X(4).        offset 26, len 4
    //   Total = 30 bytes
    //   01 CUST-OUT-REC.  (same layout, 30 bytes)
    // ------------------------------------------------------------------

    /** 01 CUST-IN-REC — shared buffer + flyweight views. */
    public static final class CustInRec {
        static final int SIZE = 30;
        private final byte[] buffer = new byte[SIZE];

        public final CobolInteger custId       = new CobolInteger(buffer, 0, 4);
        public final CobolString  custName     = new CobolString(buffer, 4, 20);
        public final CobolString  custStatus   = new CobolString(buffer, 24, 2);
        public final CobolString  custInternal = new CobolString(buffer, 26, 4);

        byte[] rawBuffer() { return buffer; }
    }

    /** 01 CUST-OUT-REC — shared buffer + flyweight views. */
    public static final class CustOutRec {
        static final int SIZE = 30;
        private final byte[] buffer = new byte[SIZE];

        public final CobolInteger custId       = new CobolInteger(buffer, 0, 4);
        public final CobolString  custName     = new CobolString(buffer, 4, 20);
        public final CobolString  custStatus   = new CobolString(buffer, 24, 2);
        public final CobolString  custInternal = new CobolString(buffer, 26, 4);

        byte[] rawBuffer() { return buffer; }
    }

    public static void main(String[] args) {
        CustInRec  custInRec  = new CustInRec();
        CustOutRec custOutRec = new CustOutRec();

        // MOVE 4021 TO CUST-ID OF CUST-IN-REC
        custInRec.custId.set(4021);

        // MOVE "KALALA" TO CUST-NAME OF CUST-IN-REC
        custInRec.custName.set("KALALA");

        // MOVE "SEC1" TO CUST-INTERNAL
        // (unqualified — resolves to CUST-IN-REC.CUST-INTERNAL per COBOL
        //  qualification rules; CUST-OUT-REC.CUST-INTERNAL is not yet set)
        custInRec.custInternal.set("SEC1");

        // MOVE CORRESPONDING CUST-IN-REC TO CUST-OUT-REC
        // CORRESPONDING copies only matching elementary names, in target order.
        // CUST-STATUS is not set in CUST-IN-REC, so it is NOT copied
        // (CORRESPONDING does not touch unmatched target fields).
        custOutRec.custId.set(custInRec.custId.get());
        custOutRec.custName.set(custInRec.custName.get());
        custOutRec.custInternal.set(custInRec.custInternal.get());
        // custOutRec.custStatus intentionally left at initial (spaces)

        // DISPLAY CUST-ID OF CUST-OUT-REC "|["
        //         CUST-NAME OF CUST-OUT-REC "]|"
        //         CUST-STATUS
        // CUST-STATUS is unqualified — resolves to CUST-OUT-REC.CUST-STATUS
        // (the only CUST-STATUS in scope at this point in the paragraph).
        System.out.println(
                custOutRec.custId
                + "|["
                + custOutRec.custName
                + "]|"
                + custOutRec.custStatus);

        // STOP RUN
        return;
    }
}