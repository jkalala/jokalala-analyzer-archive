       IDENTIFICATION DIVISION.
       PROGRAM-ID. L2-SEC-09.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-CODE           PIC X(3) VALUE "A01".
           88  CODE-ALLOWED  VALUE "A01" "B02" "C03".
       01  WS-NAME           PIC X(8).
       PROCEDURE DIVISION.
       MAIN-PARA.
           IF CODE-ALLOWED
              MOVE "ALLOWED" TO WS-NAME
           ELSE
              MOVE "BLOCKED" TO WS-NAME
           END-IF
           DISPLAY "CODE|" WS-CODE "|LOOKUP|" WS-NAME
           STOP RUN.
