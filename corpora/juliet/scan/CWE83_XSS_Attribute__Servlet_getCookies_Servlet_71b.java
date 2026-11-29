                                   
                                                                  
                                                             
                                         
  
  
               
                                                                                                                                                                                                                                                
                                                                                   
                                 
                        
                                        
                                                                                                                                              
  
     

package testcases.CWE83_XSS_Attribute;

import testcasesupport.*;

import javax.servlet.http.*;

public class CWE83_XSS_Attribute__Servlet_getCookies_Servlet_71b
{
    public void opaSink(Object dataObject , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = (String)dataObject;

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }

                                                
    public void opbG2BSink(Object dataObject , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = (String)dataObject;

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }
}
