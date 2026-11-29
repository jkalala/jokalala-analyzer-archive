  
                                                                                  
                                                                             
                     

  

package testcasesupport;

public abstract class AbstractTestCaseClassIssue extends AbstractTestCaseBase implements Cloneable 
{    
    protected AbstractTestCaseClassIssueBad opaObject;                                        
    
    protected AbstractTestCaseClassIssueGood opb1Object;                                          
    
    public void runTest(String className) 
    {
        IO.writeLine("Starting tests for Class " + className);

        try 
        {
            opb1Object.opb();
    
            IO.writeLine("Completed opb() for Class " + className);    
        } 
        catch (Throwable throwableException) 
        {
            IO.writeLine("Caught a throwable from opb() for Class " + className);

            IO.writeLine("Throwable's message = " + throwableException.getMessage());
            
            StackTraceElement stackTraceElements[] = throwableException.getStackTrace();

            IO.writeLine("Stack trace below");

            for (StackTraceElement stackTraceElement : stackTraceElements) 
            {
                IO.writeLine(stackTraceElement.toString());
            } 
        } 

        try 
        {
            opaObject.opa();
            
            IO.writeLine("Completed opa() for Class " + className);
        } 
        catch (Throwable throwableException) 
        {
            IO.writeLine("Caught a throwable from opa() for Class " + className);

            IO.writeLine("Throwable's message = " + throwableException.getMessage());
            
            StackTraceElement stackTraceElements[] = throwableException.getStackTrace();

            IO.writeLine("Stack trace below");

            for (StackTraceElement stackTraceElement : stackTraceElements) 
            {
                IO.writeLine(stackTraceElement.toString());
            } 
        } 
    }              
}
