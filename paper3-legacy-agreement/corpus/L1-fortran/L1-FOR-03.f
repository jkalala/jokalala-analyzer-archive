      PROGRAM L1FOR03
      DIMENSION X(5)
      DATA X / -3.5, 0.0, 4.2, -0.0001, 0.0001 /
      DO 40 I = 1, 5
         IF (X(I)) 10, 20, 30
   10    WRITE(*,'(I1,A)') I, '|NEG'
         GOTO 40
   20    WRITE(*,'(I1,A)') I, '|ZERO'
         GOTO 40
   30    WRITE(*,'(I1,A)') I, '|POS'
   40 CONTINUE
      END
