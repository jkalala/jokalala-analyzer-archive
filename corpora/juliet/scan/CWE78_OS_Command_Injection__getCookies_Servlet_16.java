                                   
                                                                
                                                           
                                        
  
  
              
                              
                                                                                  
                                
                                                                          
                                            
 
    

package testcases.CWE78_OS_Command_Injection;

import testcasesupport.*;

import javax.servlet.http.*;


public class CWE78_OS_Command_Injection__getCookies_Servlet_16 extends AbstractTestCaseServlet
{
                                    
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        while (true)
        {
            data = "";                                                   
                                        
            {
                Cookie cookieSources[] = request.getCookies();
                if (cookieSources != null)
                {
                                                                               
                    data = cookieSources[0].getValue();
                }
            }
            break;
        }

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

                                                
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        while (true)
        {
                                             
            data = "foo";
            break;
        }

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

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B(request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
