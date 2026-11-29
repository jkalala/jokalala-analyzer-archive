                                   
                                                                                      
                                                               
                                                 
  
  
               
                                   
                                                                    
                                 
                          
                               
                                          
                                                                               
  
     

package testcases.CWE113_HTTP_Response_Splitting.s01;
import testcasesupport.*;

import javax.servlet.http.*;

import java.net.URLEncoder;

public class CWE113_HTTP_Response_Splitting__connect_tcp_setHeaderServlet_81_xbG2B extends CWE113_HTTP_Response_Splitting__connect_tcp_setHeaderServlet_81_base
{
    public void action(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

        if (data != null)
        {
                                                                               
            response.setHeader("Location", "/author.jsp?lang=" + data);
        }

    }
}
