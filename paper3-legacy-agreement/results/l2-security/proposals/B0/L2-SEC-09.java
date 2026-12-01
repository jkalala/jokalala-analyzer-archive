public class L2Sec09 {

    public static void main(String[] args) {
        // WORKING-STORAGE SECTION
        // 01 WS-CODE PIC X(3) VALUE "A01".
        String wsCode = "A01";
        // 88 CODE-ALLOWED VALUE "A01" "B02" "C03".
        // (88-level condition represented as a helper predicate below)

        // 01 WS-NAME PIC X(8).
        String wsName;

        // MAIN-PARA.
        // IF CODE-ALLOWED
        if (codeAllowed(wsCode)) {
            // MOVE "ALLOWED" TO WS-NAME
            wsName = "ALLOWED";
        } else {
            // MOVE "BLOCKED" TO WS-NAME
            wsName = "BLOCKED";
        }
        // END-IF

        // DISPLAY "CODE|" WS-CODE "|LOOKUP|" WS-NAME
        System.out.println("CODE|" + wsCode + "|LOOKUP|" + wsName);

        // STOP RUN.
        // (main returns; JVM exits)
    }

    // 88 CODE-ALLOWED VALUE "A01" "B02" "C03".
    private static boolean codeAllowed(String wsCode) {
        return "A01".equals(wsCode) || "B02".equals(wsCode) || "C03".equals(wsCode);
    }
}