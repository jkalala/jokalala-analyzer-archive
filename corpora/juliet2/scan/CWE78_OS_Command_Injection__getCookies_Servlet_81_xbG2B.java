                                   
                                                                        
                                                           
                                                
  
  
               
                               
                                                                                   
                                 
              
                                                                          
                                                                               
  
     

package testcases.CWE78_OS_Command_Injection;

import testcasesupport.*;

import javax.servlet.http.*;

public class CWE78_OS_Command_Injection__getCookies_Servlet_81_xbG2B extends CWE78_OS_Command_Injection__getCookies_Servlet_81_base
{
    public void action(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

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
}
