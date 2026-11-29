                                   
                                                                      
                                                             
                                         
  
  
               
                                                                                                                                                                                                                                                
                                                                                                              
                                 
                        
                                        
                                                                                                                                           
  
     

package testcases.CWE83_XSS_Attribute;

import testcasesupport.*;

import javax.servlet.http.*;

import java.util.StringTokenizer;

public class CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_22b
{
    public String opaSource(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        if (CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_22a.opaPublicStatic)
        {
            data = "";                                                        
                                                                                                          
            {
                StringTokenizer tokenizer = new StringTokenizer(request.getQueryString(), "&");
                while (tokenizer.hasMoreTokens())
                {
                    String token = tokenizer.nextToken();                                    
                    if(token.startsWith("id="))                                           
                    {
                        data = token.substring(3);                        
                        break;                      
                    }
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

        if (CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_22a.opbG2B1PublicStatic)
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

        if (CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_22a.opbG2B2PublicStatic)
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
