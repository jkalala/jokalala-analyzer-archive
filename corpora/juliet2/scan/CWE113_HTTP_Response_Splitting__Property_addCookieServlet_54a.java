                                   
                                                                            
                                                               
                                          
  
  
               
                                   
                                                       
                                 
                          
                               
                                          
                                                                                                                                                                          
  
     

package testcases.CWE113_HTTP_Response_Splitting.s02;
import testcasesupport.*;

import javax.servlet.http.*;

public class CWE113_HTTP_Response_Splitting__Property_addCookieServlet_54a extends AbstractTestCaseServlet
{
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                           
                                                              
        data = System.getProperty("user.home");

        (new CWE113_HTTP_Response_Splitting__Property_addCookieServlet_54b()).opaSink(data , request, response);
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

        (new CWE113_HTTP_Response_Splitting__Property_addCookieServlet_54b()).opbG2BSink(data , request, response);
    }

                                                
    private void opbB2G(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                           
                                                              
        data = System.getProperty("user.home");

        (new CWE113_HTTP_Response_Splitting__Property_addCookieServlet_54b()).opbB2GSink(data , request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
