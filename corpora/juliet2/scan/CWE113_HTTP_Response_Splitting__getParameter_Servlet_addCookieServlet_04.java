                                   
                                                                                       
                                                               
                                         
  
  
              
                                  
                                                                                   
                                
                         
                              
                                         
                                                                                                 
 
    

package testcases.CWE113_HTTP_Response_Splitting.s02;
import testcasesupport.*;

import javax.servlet.http.*;


import java.net.URLEncoder;

public class CWE113_HTTP_Response_Splitting__getParameter_Servlet_addCookieServlet_04 extends AbstractTestCaseServlet
{
                                                                     
                                                                       
                          
       
    private static final boolean PRIVATE_STATIC_FINAL_TRUE = true;
    private static final boolean PRIVATE_STATIC_FINAL_FALSE = false;

    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (PRIVATE_STATIC_FINAL_TRUE)
        {
                                                                                 
            data = request.getParameter("name");
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (PRIVATE_STATIC_FINAL_TRUE)
        {
            if (data != null)
            {
                Cookie cookieSink = new Cookie("lang", data);
                                                                                       
                response.addCookie(cookieSink);
            }
        }
    }

                                                                                                                           
    private void opbG2B1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (PRIVATE_STATIC_FINAL_FALSE)
        {
                                                                           
                                                                                           
            data = null;
        }
        else
        {

                                             
            data = "foo";

        }

        if (PRIVATE_STATIC_FINAL_TRUE)
        {
            if (data != null)
            {
                Cookie cookieSink = new Cookie("lang", data);
                                                                                       
                response.addCookie(cookieSink);
            }
        }
    }

                                                                                     
    private void opbG2B2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (PRIVATE_STATIC_FINAL_TRUE)
        {
                                             
            data = "foo";
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (PRIVATE_STATIC_FINAL_TRUE)
        {
            if (data != null)
            {
                Cookie cookieSink = new Cookie("lang", data);
                                                                                       
                response.addCookie(cookieSink);
            }
        }
    }

                                                                                                                            
    private void opbB2G1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (PRIVATE_STATIC_FINAL_TRUE)
        {
                                                                                 
            data = request.getParameter("name");
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (PRIVATE_STATIC_FINAL_FALSE)
        {
                                                                              
            IO.writeLine("Benign, fixed string");
        }
        else
        {

            if (data != null)
            {
                Cookie cookieSink = new Cookie("lang", URLEncoder.encode(data, "UTF-8"));
                                                                                
                response.addCookie(cookieSink);
            }

        }
    }

                                                                                       
    private void opbB2G2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;
        if (PRIVATE_STATIC_FINAL_TRUE)
        {
                                                                                 
            data = request.getParameter("name");
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (PRIVATE_STATIC_FINAL_TRUE)
        {
            if (data != null)
            {
                Cookie cookieSink = new Cookie("lang", URLEncoder.encode(data, "UTF-8"));
                                                                                
                response.addCookie(cookieSink);
            }
        }
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B1(request, response);
        opbG2B2(request, response);
        opbB2G1(request, response);
        opbB2G2(request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
