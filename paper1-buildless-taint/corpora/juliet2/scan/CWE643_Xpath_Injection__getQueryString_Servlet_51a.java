                                   
                                                                 
                                                       
                                          
  
  
               
                           
                                                                                                              
                                 
         
                                                        
                                                   
                                                                                                                               
  
     

package testcases.CWE643_Xpath_Injection;

import testcasesupport.*;

import javax.servlet.http.*;

import java.util.StringTokenizer;

public class CWE643_Xpath_Injection__getQueryString_Servlet_51a extends AbstractTestCaseServlet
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

        (new CWE643_Xpath_Injection__getQueryString_Servlet_51b()).opaSink(data , request, response );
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

        (new CWE643_Xpath_Injection__getQueryString_Servlet_51b()).opbG2BSink(data , request, response );
    }

                                                
    private void opbB2G(HttpServletRequest request, HttpServletResponse response) throws Throwable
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

        (new CWE643_Xpath_Injection__getQueryString_Servlet_51b()).opbB2GSink(data , request, response );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
