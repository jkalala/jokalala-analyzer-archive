       IDENTIFICATION DIVISION.
       PROGRAM-ID. L1-COB-03.
       DATA DIVISION.
       WORKING-STORAGE SECTION.
       01  WS-IDX              PIC 9(2) VALUE 0.
       01  WS-SUM              PIC 9(6) VALUE 0.
       01  WS-DYNAMIC-REC.
           05 WS-ITEM-COUNT    PIC 9(2) VALUE 5.
           05 WS-ITEMS         PIC 9(4) OCCURS 1 TO 10 TIMES
                               DEPENDING ON WS-ITEM-COUNT.
       PROCEDURE DIVISION.
       MAIN-PARA.
           PERFORM VARYING WS-IDX FROM 1 BY 1 UNTIL WS-IDX > 5
               COMPUTE WS-ITEMS(WS-IDX) = WS-IDX * 100
           END-PERFORM
           PERFORM SUM-ITEMS
           DISPLAY "COUNT-5|" WS-SUM
           MOVE 3 TO WS-ITEM-COUNT
           PERFORM SUM-ITEMS
           DISPLAY "COUNT-3|" WS-SUM
           MOVE 6 TO WS-ITEM-COUNT
           MOVE 999 TO WS-ITEMS(6)
           PERFORM SUM-ITEMS
           DISPLAY "COUNT-6|" WS-SUM
           STOP RUN.
       SUM-ITEMS.
           MOVE 0 TO WS-SUM
           PERFORM VARYING WS-IDX FROM 1 BY 1
               UNTIL WS-IDX > WS-ITEM-COUNT
               ADD WS-ITEMS(WS-IDX) TO WS-SUM
           END-PERFORM.
