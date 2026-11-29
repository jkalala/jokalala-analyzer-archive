                                   
                                                                   
                                                             
                                        
  
  
              
                                                                                                                                                                                                                                               
                                                                                   
                                
                                                  
                           
 
    

package testcases.CWE83_XSS_Attribute;

import testcasesupport.*;

import javax.servlet.http.*;


public class CWE83_XSS_Attribute__Servlet_getParameter_Servlet_01 extends AbstractTestCaseServlet
{
                                    
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                                                             
        data = request.getParameter("name");

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B(request, response);
    }

                                                 
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                         
        data = "foo";

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}

