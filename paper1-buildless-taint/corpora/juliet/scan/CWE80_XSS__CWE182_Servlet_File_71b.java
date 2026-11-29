                                   
                                                 
                                                          
                                         
  
  
               
                                     
                                                          
                                 
         
                                                                                                                                                                    
                                                                                                                                              
  
     

package testcases.CWE80_XSS.s01;
import testcasesupport.*;

import javax.servlet.http.*;

public class CWE80_XSS__CWE182_Servlet_File_71b
{
    public void opaSink(Object dataObject , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = (String)dataObject;

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }

                                                
    public void opbG2BSink(Object dataObject , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = (String)dataObject;

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }
}
