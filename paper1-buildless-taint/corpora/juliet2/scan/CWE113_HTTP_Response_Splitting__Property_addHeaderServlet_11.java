                                   
                                                                           
                                                               
                                         
  
  
              
                                  
                                                      
                                
                         
                              
                                         
                                                                                           
 
    

package testcases.CWE113_HTTP_Response_Splitting.s02;
import testcasesupport.*;

import javax.servlet.http.*;

import java.net.URLEncoder;

public class CWE113_HTTP_Response_Splitting__Property_addHeaderServlet_11 extends AbstractTestCaseServlet
{
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.staticReturnsTrue())
        {
                                               
                                                                  
            data = System.getProperty("user.home");
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if(IO.staticReturnsTrue())
        {
                                                              
            if (data != null)
            {
                response.addHeader("Location", "/author.jsp?lang=" + data);
            }
        }
    }

                                                                                                                     
    private void opbG2B1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.staticReturnsFalse())
        {
                                                                           
                                                                                           
            data = null;
        }
        else
        {

                                             
            data = "foo";

        }

        if (IO.staticReturnsTrue())
        {
                                                              
            if (data != null)
            {
                response.addHeader("Location", "/author.jsp?lang=" + data);
            }
        }
    }

                                                                                     
    private void opbG2B2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        if (IO.staticReturnsTrue())
        {
                                             
            data = "foo";
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (IO.staticReturnsTrue())
        {
                                                              
            if (data != null)
            {
                response.addHeader("Location", "/author.jsp?lang=" + data);
            }
        }
    }

                                                                                                                      
    private void opbB2G1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.staticReturnsTrue())
        {
                                               
                                                                  
            data = System.getProperty("user.home");
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (IO.staticReturnsFalse())
        {
                                                                              
            IO.writeLine("Benign, fixed string");
        }
        else
        {

                                                                            
            if (data != null)
            {
                data = URLEncoder.encode(data, "UTF-8");
                response.addHeader("Location", "/author.jsp?lang=" + data);
            }

        }
    }

                                                                                       
    private void opbB2G2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.staticReturnsTrue())
        {
                                               
                                                                  
            data = System.getProperty("user.home");
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (IO.staticReturnsTrue())
        {
                                                                            
            if (data != null)
            {
                data = URLEncoder.encode(data, "UTF-8");
                response.addHeader("Location", "/author.jsp?lang=" + data);
            }
        }
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B1(request, response);
        opbG2B2(request, response);
        opbB2G1(request, response);
        opbB2G2(request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
