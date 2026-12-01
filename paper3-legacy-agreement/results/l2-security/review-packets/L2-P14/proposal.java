import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;

public class L2Sec01 {

    public static void main(String[] args) {
        // WORKING-STORAGE SECTION
        // 01  WS-ACCT-ID        PIC X(6) VALUE "A10001".
        String wsAcctId = "A10001";
        // 01  WS-SQL            PIC X(80).
        String wsSql = "";

        // PROCEDURE DIVISION
        // MAIN-PARA.
        //     MOVE SPACES TO WS-SQL
        wsSql = "";

        //     STRING "SELECT NAME FROM CUST WHERE ID='"
        //            DELIMITED SIZE
        //            WS-ACCT-ID DELIMITED SPACE
        //            "'" DELIMITED SIZE
        //            INTO WS-SQL
        //     END-STRING
        // DELIMITED SPACE trims trailing spaces from WS-ACCT-ID before concatenation.
        String wsAcctIdTrimmed = wsAcctId.replaceAll("\\s+$", "");
        wsSql = "SELECT NAME FROM CUST WHERE ID='" + wsAcctIdTrimmed + "'";

        //     EXEC SQL
        //          PREPARE L2STMT FROM :WS-SQL
        //     END-EXEC
        //     EXEC SQL
        //          EXECUTE L2STMT
        //     END-EXEC
        // The PREPARE/EXECUTE pair is mapped to a JDBC PreparedStatement
        // built from the assembled SQL text and executed against the database.
        try (Connection connection = DriverManager.getConnection(
                     System.getenv("DB_URL"),
                     System.getenv("DB_USER"),
                     System.getenv("DB_PASSWORD"));
             PreparedStatement l2stmt = connection.prepareStatement(wsSql)) {

            try (ResultSet resultSet = l2stmt.executeQuery()) {
                while (resultSet.next()) {
                    // Result rows are consumed; no output target was specified
                    // in the source, so the retrieved NAME value is read and discarded.
                    resultSet.getString("NAME");
                }
            }
        } catch (SQLException e) {
            // STOP RUN terminates the program; an unhandled SQL failure aborts execution.
            throw new RuntimeException("SQL execution failed for statement: " + wsSql, e);
        }

        //     STOP RUN.
        System.exit(0);
    }
}