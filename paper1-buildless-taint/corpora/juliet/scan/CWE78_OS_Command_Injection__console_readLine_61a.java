                                   
                                                               
                                                           
                                         
  
  
               
                               
                                                                          
                                 
              
                                                                          
                                                                                                                
  
     

package testcases.CWE78_OS_Command_Injection;

import testcasesupport.*;

import javax.servlet.http.*;

public class CWE78_OS_Command_Injection__console_readLine_61a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data = (new CWE78_OS_Command_Injection__console_readLine_61b()).opaSource();

        String osCommand;
        if(System.getProperty("os.name").toLowerCase().indexOf("win") >= 0)
        {
                                    
            osCommand = "c:\\WINDOWS\\SYSTEM32\\cmd.exe /c dir ";
        }
        else
        {
                                        
            osCommand = "/bin/ls ";
        }

                                               
        Process process = Runtime.getRuntime().exec(osCommand + data);
        process.waitFor();

    }

    public void opb() throws Throwable
    {
        opbG2B();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data = (new CWE78_OS_Command_Injection__console_readLine_61b()).opbG2BSource();

        String osCommand;
        if(System.getProperty("os.name").toLowerCase().indexOf("win") >= 0)
        {
                                    
            osCommand = "c:\\WINDOWS\\SYSTEM32\\cmd.exe /c dir ";
        }
        else
        {
                                        
            osCommand = "/bin/ls ";
        }

                                               
        Process process = Runtime.getRuntime().exec(osCommand + data);
        process.waitFor();

    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
