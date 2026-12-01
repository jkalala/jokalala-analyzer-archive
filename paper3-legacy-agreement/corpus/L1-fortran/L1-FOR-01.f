      PROGRAM L1FOR01
      REAL A(4)
      INTEGER I(4)
      COMMON /BLK1/ A
      EQUIVALENCE (A(1), I(1))
      A(1) = 1.5
      A(2) = -2.25
      I(3) = 1073741824
      A(4) = 42.0
      CALL SUB1
      WRITE(*,'(F6.2,1X,I12,1X,F6.2)') A(1), I(3), A(4)
      END

      SUBROUTINE SUB1
      REAL B(4)
      COMMON /BLK1/ B
      B(1) = B(1) + 2.5
      B(4) = B(4) * 2.0
      END
