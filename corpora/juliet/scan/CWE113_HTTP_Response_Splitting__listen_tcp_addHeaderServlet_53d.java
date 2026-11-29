                                   
                                                                              
                                                               
                                          
  
  
               
                                   
                                                                   
                                 
                          
                               
                                          
                                                                                                                                                                         
  
     

package testcases.CWE113_HTTP_Response_Splitting.s02;
import testcasesupport.*;

import javax.servlet.http.*;

import java.net.URLEncoder;

public class CWE113_HTTP_Response_Splitting__listen_tcp_addHeaderServlet_53d
{
    public void opaSink(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

                                                          
        if (data != null)
        {
            response.addHeader("Location", "/author.jsp?lang=" + data);
        }

    }

                                                
    public void opbG2BSink(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

                                                          
        if (data != null)
        {
            response.addHeader("Location", "/author.jsp?lang=" + data);
        }

    }

                                                
    public void opbB2GSink(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

                                                                        
        if (data != null)
        {
            data = URLEncoder.encode(data, "UTF-8");
            response.addHeader("Location", "/author.jsp?lang=" + data);
        }

    }
}
