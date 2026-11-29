                                   
                                                                     
                                                             
                                        
  
  
              
                                                                                                                                                                                                                                               
                                                                                                             
                                
                                                  
                                          
 
    

package testcases.CWE83_XSS_Attribute;

import testcasesupport.*;

import javax.servlet.http.*;

import java.util.StringTokenizer;

public class CWE83_XSS_Attribute__Servlet_getQueryString_Servlet_17 extends AbstractTestCaseServlet
{
                                    
    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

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

        for (int i = 0; i < 1; i++)
        {
            if (data != null)
            {
                                                                                                
                response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
            }
        }
    }

                                                                                
                                                         
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                         
        data = "foo";

        for (int i = 0; i < 1; i++)
        {
            if (data != null)
            {
                                                                                                
                response.getWriter().println("<br>opa() - <img src=\"" + data + "\">");
            }
        }
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B(request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
