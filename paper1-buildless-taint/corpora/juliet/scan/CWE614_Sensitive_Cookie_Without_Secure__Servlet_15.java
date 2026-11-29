                                   
                                                                 
                                                                                
                                      
  
  
              
                                          
        
                              
                                  
                                          
 
    

package testcases.CWE614_Sensitive_Cookie_Without_Secure;

import testcasesupport.*;

import javax.servlet.http.*;
import java.io.*;

public class CWE614_Sensitive_Cookie_Without_Secure__Servlet_15 extends AbstractTestCaseServlet
{
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        switch (7)
        {
        case 7:
            Cookie cookie = new Cookie("SecretMessage", "test");
            if (request.isSecure())
            {
                                               
                response.addCookie(cookie);
            }
            break;
        default:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
        }
    }

                                                
    private void opb1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        switch (8)
        {
        case 7:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
        default:
            Cookie cookie = new Cookie("SecretMessage", "Drink your Ovaltine");
            if (request.isSecure())
            {
                                                                 
                cookie.setSecure(true);
                response.addCookie(cookie);
            }
            break;
        }
    }

                                                    
    private void opb2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        switch (7)
        {
        case 7:
            Cookie cookie = new Cookie("SecretMessage", "Drink your Ovaltine");
            if (request.isSecure())
            {
                                                                 
                cookie.setSecure(true);
                response.addCookie(cookie);
            }
            break;
        default:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
        }
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opb1(request, response);
        opb2(request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
