                                   
                                                                 
                                                             
                                        
  
  
              
                                                                                                                                                                                                                                               
                                                                                  
                                
                                                  
                                                                                           
 
    

package testcases.CWE83_XSS_Attribute;

import testcasesupport.*;

import javax.servlet.http.*;


public class CWE83_XSS_Attribute__Servlet_getCookies_Servlet_11 extends AbstractTestCaseServlet
{
                                    
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.staticReturnsTrue())
        {
            data = "";                                                   
                                        
            {
                Cookie cookieSources[] = request.getCookies();
                if (cookieSources != null)
                {
                                                                               
                    data = cookieSources[0].getValue();
                }
            }
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }

                                                                                                               
    private void opbG2B1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.staticReturnsFalse())
        {
                                                                           
                                                                                           
            data = null;
        }
        else
        {

                                             
            data = "foo";

        }

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }

                                                                               
    private void opbG2B2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.staticReturnsTrue())
        {
                                             
            data = "foo";
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B1(request, response);
        opbG2B2(request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
