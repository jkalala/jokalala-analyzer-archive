                                   
                                                                 
                                                           
                                         
  
  
               
                               
                                                                                   
                                 
              
                                                                          
                                                                               
  
     

package testcases.CWE78_OS_Command_Injection;

import testcasesupport.*;

import javax.servlet.http.*;


public class CWE78_OS_Command_Injection__getCookies_Servlet_81a extends AbstractTestCaseServlet
{
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        data = "";                                                   

                                    
        {
            Cookie cookieSources[] = request.getCookies();
            if (cookieSources != null)
            {
                                                                           
                data = cookieSources[0].getValue();
            }
        }

        CWE78_OS_Command_Injection__getCookies_Servlet_81_base baseObject = new CWE78_OS_Command_Injection__getCookies_Servlet_81_xa();
        baseObject.action(data , request, response);
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B(request, response);
    }

                                                
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                         
        data = "foo";

        CWE78_OS_Command_Injection__getCookies_Servlet_81_base baseObject = new CWE78_OS_Command_Injection__getCookies_Servlet_81_xbG2B();
        baseObject.action(data , request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }

}
