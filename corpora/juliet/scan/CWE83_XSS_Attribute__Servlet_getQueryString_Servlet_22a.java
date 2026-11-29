                                   
                                                                      
                                                             
                                         
  
  
               
                                                                                                                                                                                                                                                
                                                                                                              
                                 
                        
                                        
                                                                                                                                           
  
     

package testcases.CWE83_XSS_Attribute;

import testcasesupport.*;

import javax.servlet.http.*;

public class CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_22a extends AbstractTestCaseServlet
{
                                                                                             
                                                                                           
    public static boolean opaPublicStatic = false;

    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        opaPublicStatic = true;
        data = (new CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_22b()).opaSource(request, response);

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }

                                                                                                
                                                                                           
    public static boolean opbG2B1PublicStatic = false;
    public static boolean opbG2B2PublicStatic = false;

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B1(request, response);
        opbG2B2(request, response);
    }

                                                                                                         
    private void opbG2B1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        opbG2B1PublicStatic = false;
        data = (new CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_22b()).opbG2B1Source(request, response);

        if (data != null)
        {
                                                                                            
            response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
        }

    }

                                                                                                        
    private void opbG2B2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        opbG2B2PublicStatic = true;
        data = (new CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_22b()).opbG2B2Source(request, response);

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
