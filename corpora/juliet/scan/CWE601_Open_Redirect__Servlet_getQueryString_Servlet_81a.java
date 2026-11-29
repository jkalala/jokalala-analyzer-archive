                                   
                                                                       
                                                              
                                         
  
  
               
                         
                                                                                                              
                                 
         
                                                                     
                                                                               
  
     

package testcases.CWE601_Open_Redirect;

import testcasesupport.*;

import javax.servlet.http.*;

import java.util.StringTokenizer;

public class CWE601_Open_Redirect__Servlet_getQueryString_Servlet_81a extends AbstractTestCaseServlet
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

        CWE601_Open_Redirect__Servlet_getQueryString_Servlet_81_base baseObject = new CWE601_Open_Redirect__Servlet_getQueryString_Servlet_81_xa();
        baseObject.action(data , request, response);
    }

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B(request, response);
    }

                                                
    private void opbG2B(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

                                         
        data = "foo";

        CWE601_Open_Redirect__Servlet_getQueryString_Servlet_81_base baseObject = new CWE601_Open_Redirect__Servlet_getQueryString_Servlet_81_xbG2B();
        baseObject.action(data , request, response);
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }

}
