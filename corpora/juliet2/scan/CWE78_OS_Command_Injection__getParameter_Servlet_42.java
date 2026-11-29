                                   
                                                                  
                                                           
                                        
  
  
               
                               
                                                                                    
                                 
                                                                           
                                                                                         
  
     

package testcases.CWE78_OS_Command_Injection;

import testcasesupport.*;

import javax.servlet.http.*;


public class CWE78_OS_Command_Injection__getParameter_Servlet_42 extends AbstractTestCaseServlet
{
    private String opaSource(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                                                             
        data = request.getParameter("name");

        return data;
    }

                                   
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = opaSource(request, response);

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

    private String opbG2BSource(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                         
        data = "foo";

        return data;
    }

                                                
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = opbG2BSource(request, response);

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
