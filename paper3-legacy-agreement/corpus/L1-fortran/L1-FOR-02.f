      PROGRAM L1FOR02
      TOTAL = 0.0
      DO 10 K = 1, 7
         ITEM = K / 2
         VAL = K / 2.0
         TOTAL = TOTAL + ITEM + VAL
   10 CONTINUE
      WRITE(*,'(I4,1X,F8.3)') ITEM, TOTAL
      END
