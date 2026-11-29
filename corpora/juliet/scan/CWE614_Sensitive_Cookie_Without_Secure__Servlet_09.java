                                   
                                                                 
                                                                                
                                      
  
  
              
                                          
        
                              
                                  
                                                                                       
 
    

package testcases.CWE614_Sensitive_Cookie_Without_Secure;

import testcasesupport.*;

import javax.servlet.http.*;
import java.io.*;

public class CWE614_Sensitive_Cookie_Without_Secure__Servlet_09 extends AbstractTestCaseServlet
{
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        if (IO.STATIC_FINAL_TRUE)
        {
            Cookie cookie = new Cookie("SecretMessage", "test");
            if (request.isSecure())
            {
                                               
                response.addCookie(cookie);
            }
        }
    }

                                                                       
    private void opb1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        if (IO.STATIC_FINAL_FALSE)
        {
                                                                              
            IO.writeLine("Benign, fixed string");
        }
        else
        {

            Cookie cookie = new Cookie("SecretMessage", "Drink your Ovaltine");
            if (request.isSecure())
            {
                                                                 
                cookie.setSecure(true);
                response.addCookie(cookie);
            }

        }
    }

                                                         
    private void opb2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        if (IO.STATIC_FINAL_TRUE)
        {
            Cookie cookie = new Cookie("SecretMessage", "Drink your Ovaltine");
            if (request.isSecure())
            {
                                                                 
                cookie.setSecure(true);
                response.addCookie(cookie);
            }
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
