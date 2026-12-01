       IDENTIFICATION DIVISION.
       PROGRAM-ID. L2-SEC-01.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-ACCT-ID        PIC X(6) VALUE "A10001".
       01  WS-SQL            PIC X(80).
       PROCEDURE DIVISION.
       MAIN-PARA.
           MOVE SPACES TO WS-SQL
           STRING "SELECT NAME FROM CUST WHERE ID='"
                  DELIMITED SIZE
                  WS-ACCT-ID DELIMITED SPACE
                  "'" DELIMITED SIZE
                  INTO WS-SQL
           END-STRING
           EXEC SQL
                PREPARE L2STMT FROM :WS-SQL
           END-EXEC
           EXEC SQL
                EXECUTE L2STMT
           END-EXEC
           STOP RUN.
