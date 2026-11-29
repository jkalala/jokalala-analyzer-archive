                                   
                                                          
                                                          
                                         
  
  
               
                                     
                                                                          
                                 
                                                                                                                                                                 
                                                                                                                                                
  
     

package testcases.CWE80_XSS.s01;
import testcasesupport.*;

import javax.servlet.http.*;

public class CWE80_XSS__CWE182_Servlet_URLConnection_68b
{
    public void opaSink(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = CWE80_XSS__CWE182_Servlet_URLConnection_68a.data;

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }

                                                
    public void opbG2BSink(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = CWE80_XSS__CWE182_Servlet_URLConnection_68a.data;

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }
}
