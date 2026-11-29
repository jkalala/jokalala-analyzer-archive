                                   
                                                                  
                                                          
                                        
  
  
               
                                     
                                                                                                              
                                 
                                                                                                                                                                 
                                                                                                      
  
     

package testcases.CWE80_XSS.s01;
import testcasesupport.*;

import javax.servlet.http.*;

import java.util.StringTokenizer;

public class CWE80_XSS__CWE182_Servlet_getQueryString_Servlet_41 extends AbstractTestCaseServlet
{
    private void opaSink(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }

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

        opaSink(data , request, response );
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B(request, response);
    }

    private void opbG2BSink(String data , HttpServletRequest request, HttpServletResponse response) throws Throwable
    {

        if (data != null)
        {
                                                                                                                                                                                                                         
            response.getWriter().println("<br>opa(): data = " + data.replaceAll("(<script>)", ""));
        }

    }

                                                
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                         
        data = "foo";

        opbG2BSink(data , request, response );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
