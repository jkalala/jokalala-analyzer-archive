program L1bPas04;
procedure SwapAndScale(var X, Y: Integer; Factor: Integer);
var
  Tmp: Integer;
begin
  Tmp := X;
  X := Y * Factor;
  Y := Tmp * Factor;
end;

var
  A, B: Integer;
begin
  A := 4;
  B := 7;
  SwapAndScale(A, B, 3);
  WriteLn(A, '|', B);
end.
