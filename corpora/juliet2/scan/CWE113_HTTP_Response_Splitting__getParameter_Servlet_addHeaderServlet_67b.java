                                   
                                                                                        
                                                               
                                          
  
  
               
                                   
                                                                                    
                                 
                          
                               
                                          
                                                                                                                              
  
     

package testcases.CWE113_HTTP_Response_Splitting.s02;
import testcasesupport.*;

import javax.servlet.http.*;

import java.net.URLEncoder;

public class CWE113_HTTP_Response_Splitting__getParameter_Servlet_addHeaderServlet_67b
{
    public void opaSink(CWE113_HTTP_Response_Splitting__getParameter_Servlet_addHeaderServlet_67a.Container dataContainer , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = dataContainer.containerOne;

                                                          
        if (data != null)
        {
            response.addHeader("Location", "/author.jsp?lang=" + data);
        }

    }

                                                
    public void opbG2BSink(CWE113_HTTP_Response_Splitting__getParameter_Servlet_addHeaderServlet_67a.Container dataContainer , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = dataContainer.containerOne;

                                                          
        if (data != null)
        {
            response.addHeader("Location", "/author.jsp?lang=" + data);
        }

    }

                                                
    public void opbB2GSink(CWE113_HTTP_Response_Splitting__getParameter_Servlet_addHeaderServlet_67a.Container dataContainer , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = dataContainer.containerOne;

                                                                        
        if (data != null)
        {
            data = URLEncoder.encode(data, "UTF-8");
            response.addHeader("Location", "/author.jsp?lang=" + data);
        }

    }
}
