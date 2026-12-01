      PROGRAM L1FOR04
      INTEGER LBL, ACC
      ACC = 1
      ASSIGN 100 TO LBL
      DO 50 STEP = 1, 4
         GOTO LBL, (100, 200, 300)
  100    ACC = ACC + 5
         ASSIGN 200 TO LBL
         GOTO 40
  200    ACC = ACC * 2
         ASSIGN 300 TO LBL
         GOTO 40
  300    ACC = ACC - 3
         ASSIGN 100 TO LBL
   40    WRITE(*,'(F4.0,1X,I6)') STEP, ACC
   50 CONTINUE
      END
