                                   
                                                              
                                                              
                                        
  
  
               
                         
                                                                                       
                                 
         
                                                                     
                                                                                                                      
  
     

package testcases.CWE601_Open_Redirect;

import testcasesupport.*;

import javax.servlet.http.*;

import java.util.Properties;

import java.io.FileInputStream;
import java.io.IOException;

import java.util.logging.Level;

import java.net.URI;
import java.net.URISyntaxException;

public class CWE601_Open_Redirect__Servlet_PropertiesFile_21 extends AbstractTestCaseServlet
{
                                                                                 
    private boolean opaPrivate = false;

    public void opa(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        opaPrivate = true;
        data = opa_source(request, response);

        if (data != null)
        {
                                                                                       
                                                                    
               
            URI uri;
            try
            {
                uri = new URI(data);
            }
            catch (URISyntaxException exceptURISyntax)
            {
                response.getWriter().write("Invalid redirect URL");
                return;
            }
                                                                                                                                           
            response.sendRedirect(data);
            return;
        }

    }

    private String opa_source(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        if (opaPrivate)
        {
            data = "";                      
                                       
            {
                Properties properties = new Properties();
                FileInputStream streamFileInput = null;
                try
                {
                    streamFileInput = new FileInputStream("../common/config.properties");
                    properties.load(streamFileInput);
                                                                           
                    data = properties.getProperty("data");
                }
                catch (IOException exceptIO)
                {
                    IO.logger.log(Level.WARNING, "Error with stream reading", exceptIO);
                }
                finally
                {
                                                     
                    try
                    {
                        if (streamFileInput != null)
                        {
                            streamFileInput.close();
                        }
                    }
                    catch (IOException exceptIO)
                    {
                        IO.logger.log(Level.WARNING, "Error closing FileInputStream", exceptIO);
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

                                                                                     
    private boolean opbG2B1_private = false;
    private boolean opbG2B2_private = false;

    public void opb(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        opbG2B1(request, response);
        opbG2B2(request, response);
    }

                                                                                                  
    private void opbG2B1(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        opbG2B1_private = false;
        data = opbG2B1_source(request, response);

        if (data != null)
        {
                                                                                       
                                                                    
               
            URI uri;
            try
            {
                uri = new URI(data);
            }
            catch (URISyntaxException exceptURISyntax)
            {
                response.getWriter().write("Invalid redirect URL");
                return;
            }
                                                                                                                                           
            response.sendRedirect(data);
            return;
        }

    }

    private String opbG2B1_source(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = null;

        if (opbG2B1_private)
        {
                                                                           
                                                                                           
            data = null;
        }
        else
        {

                                             
            data = "foo";

        }

        return data;
    }

                                                                                                        
    private void opbG2B2(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data;

        opbG2B2_private = true;
        data = opbG2B2_source(request, response);

        if (data != null)
        {
                                                                                       
                                                                    
               
            URI uri;
            try
            {
                uri = new URI(data);
            }
            catch (URISyntaxException exceptURISyntax)
            {
                response.getWriter().write("Invalid redirect URL");
                return;
            }
                                                                                                                                           
            response.sendRedirect(data);
            return;
        }

    }

    private String opbG2B2_source(HttpServletRequest request, HttpServletResponse response) throws Throwable
    {
        String data = null;

        if (opbG2B2_private)
        {
                                             
            data = "foo";
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        return data;
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }

}
