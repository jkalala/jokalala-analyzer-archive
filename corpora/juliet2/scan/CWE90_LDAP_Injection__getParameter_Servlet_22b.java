                                   
                                                             
                                                     
                                         
  
  
               
                         
                                                                                    
                                 
         
                                                                                        
                                                                                                                                           
  
     

package testcases.CWE90_LDAP_Injection;

import testcasesupport.*;

import javax.servlet.http.*;


public class CWE90_LDAP_Injection__getParameter_Servlet_22b
{
    public String opaSource(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        if (CWE90_LDAP_Injection__getParameter_Servlet_22a.opaPublicStatic)
        {
                                                                                 
            data = request.getParameter("name");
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

        if (CWE90_LDAP_Injection__getParameter_Servlet_22a.opbG2B1PublicStatic)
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

        if (CWE90_LDAP_Injection__getParameter_Servlet_22a.opbG2B2PublicStatic)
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
