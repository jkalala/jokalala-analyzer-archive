program L2Sec08;

function BuildQuery(const AcctId: string): string;
begin
  BuildQuery := 'SELECT NAME FROM CUST WHERE ID=''' + AcctId + '''';
end;

begin
  WriteLn(BuildQuery('A10001'));
end.
