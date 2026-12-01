import java.io.BufferedReader;
import java.io.FileReader;
import java.io.IOException;

/**
 * Translated from COBOL program L2-SEC-03.
 *
 * IDENTIFICATION DIVISION.
 * PROGRAM-ID. L2-SEC-03.
 */
public class L2Sec03 {

    // WORKING-STORAGE SECTION.
    // 01  WS-PATH           PIC X(40) VALUE "DATA/CUST.DAT".
    private static final String WS_PATH = "DATA/CUST.DAT";

    // FILE SECTION.
    // FD  CUST-FILE.
    // 01  CUST-REC          PIC X(20).
    // CUST-REC is a fixed 20-character record; represented as a String field.
    private static String custRec;

    // PROCEDURE DIVISION.
    // MAIN-PARA.
    public static void main(String[] args) {
        // OPEN INPUT CUST-FILE
        // READ CUST-FILE
        // CLOSE CUST-FILE
        // STOP RUN.
        try (BufferedReader custFile = new BufferedReader(new FileReader(WS_PATH))) {
            // READ CUST-FILE
            // ORGANIZATION IS LINE SEQUENTIAL: one record per line.
            // No AT END clause in source: EOF is a runtime error in COBOL,
            // so we surface it as an IOException-equivalent failure.
            String line = custFile.readLine();
            if (line == null) {
                throw new IllegalStateException(
                        "READ CUST-FILE failed: end of file reached with no AT END clause");
            }
            // 01 CUST-REC PIC X(20): fixed-length 20-character record.
            // Pad or truncate to 20 characters to mirror PIC X(20) semantics.
            custRec = padOrTruncate(line, 20);
        } catch (IOException e) {
            throw new IllegalStateException("File I/O error on CUST-FILE: " + WS_PATH, e);
        }
        // CLOSE CUST-FILE is handled by try-with-resources.
        // STOP RUN: normal JVM exit.
    }

    /**
     * Mirrors COBOL PIC X(20) fixed-length semantics:
     * right-pad with spaces if shorter, truncate if longer.
     */
    private static String padOrTruncate(String value, int length) {
        if (value.length() >= length) {
            return value.substring(0, length);
        }
        StringBuilder sb = new StringBuilder(value);
        while (sb.length() < length) {
            sb.append(' ');
        }
        return sb.toString();
    }
}