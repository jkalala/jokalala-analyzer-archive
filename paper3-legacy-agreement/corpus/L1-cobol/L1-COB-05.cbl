       IDENTIFICATION DIVISION.
       PROGRAM-ID. L1-COB-05.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-STEP             PIC 9(2) VALUE 0.
       01  WS-ACC              PIC 9(5) VALUE 0.
       PROCEDURE DIVISION.
       MAIN-PARA.
           PERFORM VARYING WS-STEP FROM 1 BY 1 UNTIL WS-STEP > 4
               PERFORM DISPATCH-GATE THRU DISPATCH-EXIT
               IF WS-STEP = 2
                   ALTER DISPATCH-GATE TO PROCEED TO PATH-B
               END-IF
           END-PERFORM
           DISPLAY "FINAL-ACC|" WS-ACC
           STOP RUN.
       DISPATCH-GATE.
           GO TO PATH-A.
       PATH-A.
           ADD 10 TO WS-ACC
           DISPLAY "STEP-" WS-STEP "|A|" WS-ACC
           GO TO DISPATCH-EXIT.
       PATH-B.
           ADD 100 TO WS-ACC
           DISPLAY "STEP-" WS-STEP "|B|" WS-ACC
           GO TO DISPATCH-EXIT.
       DISPATCH-EXIT.
           EXIT.
      * PERFORM THRU keeps ALTER inside the loop. A GO TO that leaves
      * a single-paragraph PERFORM does not return, so ALTER never runs.
