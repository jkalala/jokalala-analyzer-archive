                                   
                                                                          
                                                                  
                                         
  
  
              
                                     
                                                                                      
                                
               
                                                        
                                                
                                                                         
 
    

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;

import java.util.Properties;

import java.io.FileInputStream;
import java.io.IOException;

import java.util.logging.Level;

public class CWE134_Uncontrolled_Format_String__PropertiesFile_printf_10 extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data;
        if (IO.staticTrue)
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

        if (IO.staticTrue)
        {
            if (data != null)
            {
                                                                    
                System.out.printf(data);
            }
        }
    }

                                                                                                   
    private void opbG2B1() throws Throwable
    {
        String data;
        if (IO.staticFalse)
        {
                                                                           
                                                                                           
            data = null;
        }
        else
        {

                                             
            data = "foo";

        }

        if (IO.staticTrue)
        {
            if (data != null)
            {
                                                                    
                System.out.printf(data);
            }
        }
    }

                                                                                     
    private void opbG2B2() throws Throwable
    {
        String data;
        if (IO.staticTrue)
        {
                                             
            data = "foo";
        }
        else
        {
                                                                           
                                                                                           
            data = null;
        }

        if (IO.staticTrue)
        {
            if (data != null)
            {
                                                                    
                System.out.printf(data);
            }
        }
    }

                                                                                                    
    private void opbB2G1() throws Throwable
    {
        String data;
        if (IO.staticTrue)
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

        if (IO.staticFalse)
        {
                                                                              
            IO.writeLine("Benign, fixed string");
        }
        else
        {

            if (data != null)
            {
                                                               
                System.out.printf("%s%n", data);
            }

        }
    }

                                                                                       
    private void opbB2G2() throws Throwable
    {
        String data;
        if (IO.staticTrue)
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

        if (IO.staticTrue)
        {
            if (data != null)
            {
                                                               
                System.out.printf("%s%n", data);
            }
        }
    }

    public void opb() throws Throwable
    {
        opbG2B1();
        opbG2B2();
        opbB2G1();
        opbB2G2();
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
