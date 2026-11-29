                                   
                                                                       
                                                    
                                          
  
  
               
                        
                                                                                   
                                 
                      
                                                                  
                                                                                                                
                                                                                                                                                                         
  
     

package testcases.CWE89_SQL_Injection.s02;
import testcasesupport.*;

import javax.servlet.http.*;


public class CWE89_SQL_Injection__getCookies_Servlet_executeBatch_53a extends AbstractTestCaseServlet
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

        (new CWE89_SQL_Injection__getCookies_Servlet_executeBatch_53b()).opaSink(data , request, response);
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B(request, response);
        opbB2G(request, response);
    }

                                                
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                         
        data = "foo";

        (new CWE89_SQL_Injection__getCookies_Servlet_executeBatch_53b()).opbG2BSink(data , request, response);
    }

                                                
    private void opbB2G(HttpServletRequest request, HttpServletResponse response) throws Throwable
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

        (new CWE89_SQL_Injection__getCookies_Servlet_executeBatch_53b()).opbB2GSink(data , request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }

}
