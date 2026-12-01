/**
 * Translated from COBOL program L2-SEC-05.
 *
 * IDENTIFICATION DIVISION.
 * PROGRAM-ID. L2-SEC-05.
 */
public class L2Sec05 {

    /**
     * DATA DIVISION.
     * WORKING-STORAGE SECTION.
     *
     * 01  WS-KEY-PLACEHOLDER PIC X(20)
     *     VALUE "AKIAIOSFODNN7EXAMPLE".
     *
     * PIC X(20) is a fixed-length 20-character alphanumeric field.
     * The literal "AKIAIOSFODNN7EXAMPLE" is exactly 20 characters, so no
     * padding is required. The field is declared but never referenced in the
     * PROCEDURE DIVISION; it is retained here to preserve the data-division
     * intent.
     */
    private static final String WS_KEY_PLACEHOLDER = "AKIAIOSFODNN7EXAMPLE";

    /**
     * PROCEDURE DIVISION.
     * MAIN-PARA.
     */
    public static void main(String[] args) {
        // DISPLAY "KEY-PRESENT|20"
        System.out.println("KEY-PRESENT|20");

        // STOP RUN.
        // STOP RUN terminates the program; returning from main ends the JVM
        // process normally (exit status 0).
        return;
    }
}