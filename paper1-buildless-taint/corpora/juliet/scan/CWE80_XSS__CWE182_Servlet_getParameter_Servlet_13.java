                                   
                                                                
                                                          
                                        
  
  
              
                                    
                                                                                   
                                
                                                                                                                                                                
                                                                                            
 
    

package testcases.CWE80_XSS.s01;
import testcasesupport.*;

import javax.servlet.http.*;


public class CWE80_XSS__CWE182_Servlet_getParameter_Servlet_13 extends AbstractTestCaseServlet
{
                                    
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.STATIC_FINAL_FIVE == 5)
        {
                                                                                 
            data = request.getParameter("name");
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }

                                                                                                                
    private void opbG2B1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.STATIC_FINAL_FIVE != 5)
        {
                                                                           
                                                                                           
            data = null;
        }
        else
        {

                                             
            data = "foo";

        }

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }

                                                                               
    private void opbG2B2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (IO.STATIC_FINAL_FIVE == 5)
        {
                                             
            data = "foo";
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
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
