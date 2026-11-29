                                   
                                                            
                                                              
                                         
  
  
               
                         
                                                                    
                                 
                                                                  
                                                                                                                                                
  
     

package testcases.CWE601_Open_Redirect;

import testcasesupport.*;

import javax.servlet.http.*;

import java.net.URI;
import java.net.URISyntaxException;

public class CWE601_Open_Redirect__Servlet_connect_tcp_68b
{
    public void opaSink(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = CWE601_Open_Redirect__Servlet_connect_tcp_68a.data;

        if (data != null)
        {
                                                                                       
                                                                    
               
            URI uri;
            try
            {
                uri = new URI(data);
            }
            catch (URISyntaxException exceptURISyntax)
            {
                response.getWriter().write("Invalid redirect URL");
                return;
            }
                                                                                                                                           
            response.sendRedirect(data);
            return;
        }

    }

                                                
    public void opbG2BSink(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = CWE601_Open_Redirect__Servlet_connect_tcp_68a.data;

        if (data != null)
        {
                                                                                       
                                                                    
               
            URI uri;
            try
            {
                uri = new URI(data);
            }
            catch (URISyntaxException exceptURISyntax)
            {
                response.getWriter().write("Invalid redirect URL");
                return;
            }
                                                                                                                                           
            response.sendRedirect(data);
            return;
        }

    }
}
