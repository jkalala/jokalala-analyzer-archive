program L1bPas03;
var
  S10: string[10];
  FullText: AnsiString;
begin
  FullText := 'JOKALALA-MIGRATION-TEST';
  S10 := FullText;
  WriteLn(Length(S10), '|[', S10, ']');
end.
