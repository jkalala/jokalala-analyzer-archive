program L1bPas02;
type
  TIntArr = array[1..5] of Integer;
var
  A: TIntArr;
  I, Total: Integer;
  Allowed: set of Char;
  Sample: string;
  Matches: Integer;
begin
  Total := 0;
  for I := 1 to 5 do
  begin
    A[I] := I * 11;
    Total := Total + A[I];
  end;
  Allowed := ['A'..'F', '0'..'9'];
  Sample := 'A9Z3F0';
  Matches := 0;
  for I := 1 to Length(Sample) do
    if Sample[I] in Allowed then
      Inc(Matches);
  WriteLn(Total, '|', Matches);
end.
