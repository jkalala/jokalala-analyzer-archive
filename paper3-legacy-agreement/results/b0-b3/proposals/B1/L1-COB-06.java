public class L1Cob06 {

    /**
     * Layout for CUSTREC copybook.
     *
     * Assumed copybook layout (COPY CUSTREC was not supplied — see Section C):
     *
     *   01 CUST-IN-REC.
     *      05 CUST-ID        PIC 9(4).
     *      05 CUST-NAME      PIC X(20).
     *      05 CUST-INTERNAL  PIC X(4).
     *   01 CUST-OUT-REC.
     *      05 CUST-ID        PIC 9(4).
     *      05 CUST-NAME      PIC X(20).
     *      05 CUST-STATUS    PIC X(1).
     *
     * CUST-STATUS is assumed to be a field of CUST-OUT-REC that is NOT
     * populated by MOVE CORRESPONDING (no matching name in CUST-IN-REC),
     * so it retains its initial (space) value.
     */
    public static final class CustInRec {
        private final byte[] buffer = new byte[28];
        public final CobolInteger custId = new CobolInteger(buffer, 0, 4);
        public final CobolString custName = new CobolString(buffer, 4, 20);
        public final CobolString custInternal = new CobolString(buffer, 24, 4);

        public CustInRec() {
            custName.clear();
            custInternal.clear();
        }
    }

    public static final class CustOutRec {
        private final byte[] buffer = new byte[25];
        public final CobolInteger custId = new CobolInteger(buffer, 0, 4);
        public final CobolString custName = new CobolString(buffer, 4, 20);
        public final CobolString custStatus = new CobolString(buffer, 24, 1);

        public CustOutRec() {
            custName.clear();
            custStatus.clear();
        }
    }

    public static void main(String[] args) {
        CustInRec custInRec = new CustInRec();
        CustOutRec custOutRec = new CustOutRec();

        // MOVE 4021 TO CUST-ID OF CUST-IN-REC
        custInRec.custId.set(4021);

        // MOVE "KALALA" TO CUST-NAME OF CUST-IN-REC
        custInRec.custName.set("KALALA");

        // MOVE "SEC1" TO CUST-INTERNAL
        custInRec.custInternal.set("SEC1");

        // MOVE CORRESPONDING CUST-IN-REC TO CUST-OUT-REC
        // Only fields with matching names are moved: CUST-ID, CUST-NAME.
        // CUST-INTERNAL has no counterpart in CUST-OUT-REC and is not moved.
        // CUST-STATUS has no counterpart in CUST-IN-REC and is left untouched.
        custOutRec.custId.set(custInRec.custId.get());
        custOutRec.custName.set(custInRec.custName.get());

        // DISPLAY CUST-ID OF CUST-OUT-REC "|["
        //         CUST-NAME OF CUST-OUT-REC "]|"
        //         CUST-STATUS
        System.out.println(
                custOutRec.custId
                + "|["
                + custOutRec.custName
                + "]|"
                + custOutRec.custStatus);
    }
}