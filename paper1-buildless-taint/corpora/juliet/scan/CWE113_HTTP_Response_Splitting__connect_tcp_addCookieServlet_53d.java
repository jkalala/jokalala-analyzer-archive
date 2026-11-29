                                   
                                                                               
                                                               
                                          
  
  
               
                                   
                                                                    
                                 
                          
                               
                                          
                                                                                                                                                                         
  
     

package testcases.CWE113_HTTP_Response_Splitting.s01;
import testcasesupport.*;

import javax.servlet.http.*;

import java.net.URLEncoder;

public class CWE113_HTTP_Response_Splitting__connect_tcp_addCookieServlet_53d
{
    public void opaSink(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

        if (data != null)
        {
            Cookie cookieSink = new Cookie("lang", data);
                                                                                   
            response.addCookie(cookieSink);
        }

    }

                                                
    public void opbG2BSink(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

        if (data != null)
        {
            Cookie cookieSink = new Cookie("lang", data);
                                                                                   
            response.addCookie(cookieSink);
        }

    }

                                                
    public void opbB2GSink(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

        if (data != null)
        {
            Cookie cookieSink = new Cookie("lang", URLEncoder.encode(data, "UTF-8"));
                                                                            
            response.addCookie(cookieSink);
        }

    }
}
