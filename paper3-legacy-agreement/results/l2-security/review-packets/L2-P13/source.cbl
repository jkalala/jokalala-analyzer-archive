       IDENTIFICATION DIVISION.
       PROGRAM-ID. L2-SEC-04.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-BALANCE        PIC 9(12) VALUE 1000000000.
       01  WS-LIMIT          PIC 9(12) VALUE 3000000000.
       01  WS-FLAG           PIC X(5).
       PROCEDURE DIVISION.
       MAIN-PARA.
           IF WS-BALANCE > WS-LIMIT
              MOVE "OVER" TO WS-FLAG
           ELSE
              MOVE "UNDER" TO WS-FLAG
           END-IF
           DISPLAY "BAL|" WS-BALANCE "|LIM|" WS-LIMIT
                   "|" WS-FLAG
           STOP RUN.
