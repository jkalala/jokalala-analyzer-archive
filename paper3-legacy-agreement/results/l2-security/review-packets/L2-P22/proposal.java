import java.io.BufferedReader;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

public class L2Sec03 {
/** WS-PATH PIC X(40) VALUE "DATA/CUST.DAT". */
    private String wsPath = "DATA/CUST.DAT";
    /** CUST-REC PIC X(20) — one record of the LINE SEQUENTIAL CUST-FILE. */
    private String custRec = "";
    /** Fixed width of CUST-REC in characters. */
    private static final int CUST_REC_WIDTH = 20;
    /**
    public void openCustFile() throws IOException {
        Path path = Paths.get(wsPath.trim());
        try (BufferedReader reader = Files.newBufferedReader(path, StandardCharsets.US_ASCII)) {
            String line;
            while ((line = reader.readLine()) != null) {
                custRec = padOrTruncate(line, CUST_REC_WIDTH);
                // No processing logic present in the original PROCEDURE DIVISION.
            }
        }
    }
    /** Enforces PIC X(n) fixed-width semantics: truncate or right-pad with spaces. */
    private static String padOrTruncate(String value, int width) {
        if (value == null) {
            return " ".repeat(width);
        }
        if (value.length() >= width) {
            return value.substring(0, width);
        }
        return value + " ".repeat(width - value.length());
    }
    public static void main(String[] args) {
        L2Sec03 program = new L2Sec03();
        // PROCEDURE DIVISION is empty — no statements to execute.
        // STOP RUN is implicit at end of main.
    }
    /** Logical name of the COBOL FD, retained for traceability. */
    private static final String CUST_FILE = "CUST-FILE";
    public String mainPara(InputStream custFileStream) throws IOException {
        Objects.requireNonNull(custFileStream, "custFileStream for " + CUST_FILE);

        // OPEN INPUT CUST-FILE
        //   COBOL OPEN INPUT positions the file at the first record and
        //   makes it available for READ. In Java this is the act of
        //   constructing the reader over the supplied stream.
        BufferedReader custFileReader =
                new BufferedReader(new InputStreamReader(custFileStream, StandardCharsets.US_ASCII));

        String custFileRecord = null;
        try {
            // READ CUST-FILE
            //   COBOL READ advances to the next record and populates the
            //   FD record area. A null return here corresponds to the
            //   COBOL AT END condition (file status "10").
            custFileRecord = custFileReader.readLine();
        } finally {
            // CLOSE CUST-FILE
            //   COBOL CLOSE releases the file. The reader is closed in a
            //   finally block so the resource is released even if READ
            //   throws, mirroring COBOL's requirement that CLOSE follow
            //   OPEN regardless of intervening errors.
            custFileReader.close();
        }

        return custFileRecord;
    }
}