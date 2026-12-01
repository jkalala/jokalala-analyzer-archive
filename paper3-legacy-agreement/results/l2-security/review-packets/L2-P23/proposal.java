import java.io.BufferedReader;
import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.io.FileReader;
import java.math.BigDecimal;
import java.math.MathContext;
import java.math.RoundingMode;
import java.util.Objects;

final class CobolPackedDecimal {
    private CobolPackedDecimal() {}

    static boolean isNegativeSignNibble(int nibble) {
        return nibble == 0x0D || nibble == 0x0B;
    }

    static boolean isPositiveSignNibble(int nibble) {
        return nibble == 0x0C || nibble == 0x0F || nibble == 0x0A || nibble == 0x0E;
    }

    static void validateSignNibble(int nibble) {
        if (!isPositiveSignNibble(nibble) && !isNegativeSignNibble(nibble)) {
            throw new IllegalArgumentException(
                "Invalid COMP-3 sign nibble: 0x" + Integer.toHexString(nibble));
        }
    }
}

class CobolComp3Reader {
  private CobolComp3Reader() {}

    /**
     * Unpack COMP-3 bytes to BigDecimal (big-endian nibble order).
     * Sign nibbles: 0x0C/0x0F/0x0A/0x0E = positive, 0x0D/0x0B = negative.
     */
    public static java.math.BigDecimal unpack(byte[] buf, int offset, int length, int scale) {
        if (offset + length > buf.length) {
            throw new java.nio.BufferOverflowException();
        }
        long unscaled = 0;
        for (int i = offset; i < offset + length - 1; i++) {
            int b = buf[i] & 0xFF;
            unscaled = unscaled * 10 + ((b >> 4) & 0x0F);
            unscaled = unscaled * 10 + (b & 0x0F);
        }
        int lastByte = buf[offset + length - 1] & 0xFF;
        int signNibble = lastByte & 0x0F;
        CobolPackedDecimal.validateSignNibble(signNibble);
        unscaled = unscaled * 10 + ((lastByte >> 4) & 0x0F);
        boolean negative = CobolPackedDecimal.isNegativeSignNibble(signNibble);
        java.math.BigDecimal result = java.math.BigDecimal.valueOf(unscaled, scale);
        return negative ? result.negate() : result;
    }

    public static java.math.BigDecimal unpack(byte[] buf, int offset, int length) {
        return unpack(buf, offset, length, 0);
    }

    public static boolean readRecord(java.io.BufferedInputStream bis, byte[] buf) throws java.io.IOException {
        int totalRead = 0;
        while (totalRead < buf.length) {
            int n = bis.read(buf, totalRead, buf.length - totalRead);
            if (n == -1) return totalRead == 0;
            totalRead += n;
        }
        return true;
    }
}

public class MainPara {
/** Width of the CUST-FILE record in bytes. MUST be reconciled with the FD record layout. */
    private static final int CUST_RECORD_WIDTH = 80;
    /** Path to the CUST-FILE dataset. Externalized for deployment. */
    private static final String CUST_FILE_PATH = System.getProperty("cust.file.path", "CUST-FILE.dat");
    /**
    public static final class CustFileRecord {
        private final byte[] buffer = new byte[CUST_RECORD_WIDTH];
        public final CobolString custRecord = new CobolString(buffer, 0, CUST_RECORD_WIDTH);
        public byte[] rawBuffer() { return buffer; }
    }
    public static final class ReadResult {
        public final boolean atEnd;
        public final CustFileRecord record;
        private ReadResult(boolean atEnd, CustFileRecord record) {
            this.atEnd = atEnd;
            this.record = record;
        }
        static ReadResult record(CustFileRecord r) { return new ReadResult(false, r); }
        static ReadResult atEnd() { return new ReadResult(true, null); }
    public static CustFileRecord mainPara() throws IOException {
        CustFileRecord custFileRecord = new CustFileRecord();
        BufferedReader custFileReader = null;
        try {
            // OPEN INPUT CUST-FILE
            custFileReader = new BufferedReader(new FileReader(CUST_FILE_PATH));

            // READ CUST-FILE
            ReadResult readResult = readCustFile(custFileReader, custFileRecord);
            if (readResult.atEnd) {
                // COBOL READ without AT END clause: undefined behavior on EOF.
                // We surface this explicitly rather than silently continuing.
                return null;
            }

            return readResult.record;
        } finally {
            // CLOSE CUST-FILE
            if (custFileReader != null) {
                custFileReader.close();
            }
        }
    }
    private static ReadResult readCustFile(BufferedReader reader, CustFileRecord record) throws IOException {
        String line = reader.readLine();
        if (line == null) {
            return ReadResult.atEnd();
        }
        // CobolString.set truncates to width and space-pads shorter values.
        record.custRecord.set(line);
        return ReadResult.record(record);
    }
    public static void main(String[] args) throws IOException {
        CustFileRecord record = mainPara();
        if (record == null) {
            System.out.println("CUST-FILE: AT END on initial READ");
        } else {
            System.out.println(record.custRecord.get());
        }
    }
}

public class L2Sec03 {
/** Working-storage group: WS-PATH (PIC X(40)). */
    private static final class WorkingStorage {
        private final byte[] buffer = new byte[20];
        public final CobolString wsPath = new CobolString(buffer, 0, 40);
        WorkingStorage() {
            wsPath.set("DATA/CUST.DAT");
        }
    }
    /** FD CUST-FILE record: CUST-REC PIC X(20). */
    private static final class CustRecord {
        public final CobolString custRec = new CobolString(buffer, 0, 20);
    /**
    static void readCustFile(String path) throws IOException {
        Path p = Paths.get(path);
        if (!Files.exists(p)) {
            return;
        }
        try (BufferedReader reader = Files.newBufferedReader(p, StandardCharsets.US_ASCII)) {
            String line;
            while ((line = reader.readLine()) != null) {
                CustRecord rec = new CustRecord();
                rec.custRec.set(line);
                // No processing logic present in the source PROCEDURE DIVISION.
            }
        }
    }
    public static void main(String[] args) {
        WorkingStorage ws = new WorkingStorage();
        // PROCEDURE DIVISION is empty in the source program.
        // WS-PATH is initialized to "DATA/CUST.DAT" and CUST-FILE is declared,
        // but no OPEN/READ/CLOSE or other statements are present.
        return;
    }
}
}}