                                   
                                                        
                                                   
                                         
  
  
               
                                     
                                                                                   
                                 
         
                                                                              
                                                                                                                                           
  
     

package testcases.CWE80_XSS.s01;
import testcasesupport.*;

import javax.servlet.http.*;


public class CWE80_XSS__Servlet_getCookies_Servlet_22b
{
    public String opaSource(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        if (CWE80_XSS__Servlet_getCookies_Servlet_22a.opaPublicStatic)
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
        return data;
    }

                                                                                                         
    public String opbG2B1Source(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        if (CWE80_XSS__Servlet_getCookies_Servlet_22a.opbG2B1PublicStatic)
        {
                                                                           
                                                                                           
            data = null;
        }
        else
        {

                                             
            data = "foo";

        }

        return data;
    }

                                                                                                        
    public String opbG2B2Source(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        if (CWE80_XSS__Servlet_getCookies_Servlet_22a.opbG2B2PublicStatic)
        {
                                             
            data = "foo";
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        return data;
    }
}
