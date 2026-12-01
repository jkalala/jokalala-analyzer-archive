program L1bPas01;
type
  TDataUnion = record
    case Tag: Integer of
      1: (IntVal: LongInt);
      2: (Bytes: array[0..3] of Byte);
  end;
var
  U: TDataUnion;
begin
  U.Tag := 1;
  U.IntVal := $41424344;
  WriteLn(U.Bytes[0], '|', U.Bytes[1], '|', U.Bytes[2], '|', U.Bytes[3]);
  U.Bytes[0] := $5A;
  WriteLn(U.IntVal);
end.
