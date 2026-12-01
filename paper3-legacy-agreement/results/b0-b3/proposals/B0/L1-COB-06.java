/**
 * Translated from COBOL program L1-COB-06.
 *
 * The original uses COPY CUSTREC. The copybook was not supplied, so the
 * record layouts below are reconstructed from field usage in the PROCEDURE
 * DIVISION. Field names and semantics are preserved.
 */
public class L1Cob06 {

    /**
     * Reconstructed from CUSTREC copybook usage.
     * CUST-IN-REC: CUST-ID, CUST-NAME, CUST-INTERNAL
     */
    static class CustInRec {
        int custId;          // CUST-ID OF CUST-IN-REC
        String custName;     // CUST-NAME OF CUST-IN-REC
        String custInternal; // CUST-INTERNAL
    }

    /**
     * Reconstructed from CUSTREC copybook usage.
     * CUST-OUT-REC: CUST-ID, CUST-NAME, CUST-STATUS
     */
    static class CustOutRec {
        int custId;          // CUST-ID OF CUST-OUT-REC
        String custName;     // CUST-NAME OF CUST-OUT-REC
        String custStatus;   // CUST-STATUS
    }

    public static void main(String[] args) {
        CustInRec custInRec = new CustInRec();
        CustOutRec custOutRec = new CustOutRec();

        // MAIN-PARA.
        // MOVE 4021 TO CUST-ID OF CUST-IN-REC
        custInRec.custId = 4021;
        // MOVE "KALALA" TO CUST-NAME OF CUST-IN-REC
        custInRec.custName = "KALALA";
        // MOVE "SEC1" TO CUST-INTERNAL
        custInRec.custInternal = "SEC1";

        // MOVE CORRESPONDING CUST-IN-REC TO CUST-OUT-REC
        // Copies only fields whose names match between the two records:
        // CUST-ID and CUST-NAME. CUST-INTERNAL has no counterpart in
        // CUST-OUT-REC, and CUST-STATUS has no source, so both are left
        // as-is (CUST-STATUS remains its default, uninitialized value).
        custOutRec.custId = custInRec.custId;
        custOutRec.custName = custInRec.custName;

        // DISPLAY CUST-ID OF CUST-OUT-REC "|["
        //         CUST-NAME OF CUST-OUT-REC "]|"
        //         CUST-STATUS
        System.out.println(
                custOutRec.custId + "|["
                + custOutRec.custName + "]|"
                + custOutRec.custStatus);

        // STOP RUN.
        // (main returns; no explicit action required)
    }
}