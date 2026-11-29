                                   
                                                       
                                                          
                                         
  
  
               
                                     
                                                                   
                                 
         
                                                                                                                                                                    
                                                                                                                              
  
     

package testcases.CWE80_XSS.s01;
import testcasesupport.*;

import javax.servlet.http.*;

public class CWE80_XSS__CWE182_Servlet_listen_tcp_67b
{
    public void opaSink(CWE80_XSS__CWE182_Servlet_listen_tcp_67a.Container dataContainer , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = dataContainer.containerOne;

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }

                                                
    public void opbG2BSink(CWE80_XSS__CWE182_Servlet_listen_tcp_67a.Container dataContainer , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = dataContainer.containerOne;

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }
}
