                                   
                                                                  
                                                             
                                         
  
  
               
                                                                                                                                                                                                                                                
                                                                                   
                                 
                        
                                        
                                                                                                                                              
  
     

package testcases.CWE83_XSS_Attribute;

import testcasesupport.*;

import javax.servlet.http.*;


public class CWE83_XSS_Attribute__Servlet_getCookies_Servlet_71a extends AbstractTestCaseServlet
{
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        data = "";                                                   

                                    
        {
            Cookie cookieSources[] = request.getCookies();
            if (cookieSources != null)
            {
                                                                           
                data = cookieSources[0].getValue();
            }
        }

        (new CWE83_XSS_Attribute__Servlet_getCookies_Servlet_71b()).opaSink((Object)data , request, response );
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B(request, response);
    }

                                                
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                         
        data = "foo";

        (new CWE83_XSS_Attribute__Servlet_getCookies_Servlet_71b()).opbG2BSink((Object)data , request, response );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args)
    throws ClassNotFoundException, InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
