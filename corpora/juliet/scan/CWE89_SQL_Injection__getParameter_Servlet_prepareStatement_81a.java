                                   
                                                                             
                                                    
                                          
  
  
               
                        
                                                                                    
                                 
                          
                                                             
                                                                                                                         
                                                                               
  
     

package testcases.CWE89_SQL_Injection.s03;
import testcasesupport.*;

import javax.servlet.http.*;


public class CWE89_SQL_Injection__getParameter_Servlet_prepareStatement_81a extends AbstractTestCaseServlet
{
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                                                             
        data = request.getParameter("name");

        CWE89_SQL_Injection__getParameter_Servlet_prepareStatement_81_base baseObject = new CWE89_SQL_Injection__getParameter_Servlet_prepareStatement_81_xa();
        baseObject.action(data , request, response);
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B(request, response);
        opbB2G(request, response);
    }

                                                
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                         
        data = "foo";

        CWE89_SQL_Injection__getParameter_Servlet_prepareStatement_81_base baseObject = new CWE89_SQL_Injection__getParameter_Servlet_prepareStatement_81_xbG2B();
        baseObject.action(data , request, response);
    }

                                                
    private void opbB2G(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                                                             
        data = request.getParameter("name");

        CWE89_SQL_Injection__getParameter_Servlet_prepareStatement_81_base baseObject = new CWE89_SQL_Injection__getParameter_Servlet_prepareStatement_81_xbB2G();
        baseObject.action(data , request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
