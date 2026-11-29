                                   
                                                                      
                                                             
                                         
  
  
               
                                                                                                                                                                                                                                                
                                                                                                              
                                 
                        
                                        
                                                                                                                                
  
     

package testcases.CWE83_XSS_Attribute;

import testcasesupport.*;
import java.util.HashMap;

import javax.servlet.http.*;

public class CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_74b
{
    public void opaSink(HashMap<Integer,String> dataHashMap , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = dataHashMap.get(2);

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }

                                                
    public void opbG2BSink(HashMap<Integer,String> dataHashMap , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = dataHashMap.get(2);

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }
}
