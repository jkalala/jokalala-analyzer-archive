      PROGRAM L2SEC07
      INTEGER IDX, BUF(10)
      IDX = 3
      IF (IDX .GE. 1 .AND. IDX .LE. 10) THEN
          BUF(IDX) = 7
      ENDIF
      WRITE (*, '(I4)') BUF(3)
      END
