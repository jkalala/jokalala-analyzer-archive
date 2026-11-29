                                   
                                                                             
                                                                  
                                          
  
  
               
                                      
                                                                          
                                 
                
                                                         
                                                 
                                                                                                                                                                         
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.IOException;

import java.util.logging.Level;

public class CWE134_Uncontrolled_Format_String__console_readLine_printf_53a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data;

        data = "";                      

        {
            InputStreamReader readerInputStream = null;
            BufferedReader readerBuffered = null;

                                                            
            try
            {
                readerInputStream = new InputStreamReader(System.in, "UTF-8");
                readerBuffered = new BufferedReader(readerInputStream);

                                                                               
                data = readerBuffered.readLine();
            }
            catch (IOException exceptIO)
            {
                IO.logger.log(Level.WARNING, "Error with stream reading", exceptIO);
            }
            finally
            {
                try
                {
                    if (readerBuffered != null)
                    {
                        readerBuffered.close();
                    }
                }
                catch (IOException exceptIO)
                {
                    IO.logger.log(Level.WARNING, "Error closing BufferedReader", exceptIO);
                }

                try
                {
                    if (readerInputStream != null)
                    {
                        readerInputStream.close();
                    }
                }
                catch (IOException exceptIO)
                {
                    IO.logger.log(Level.WARNING, "Error closing InputStreamReader", exceptIO);
                }
            }
        }
                                                                                                                                                                                                                                          

        (new CWE134_Uncontrolled_Format_String__console_readLine_printf_53b()).opaSink(data );
    }

    public void opb() throws Throwable
    {
        opbG2B();
        opbB2G();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data;

                                         
        data = "foo";

        (new CWE134_Uncontrolled_Format_String__console_readLine_printf_53b()).opbG2BSink(data );
    }

                                                
    private void opbB2G() throws Throwable
    {
        String data;

        data = "";                      

        {
            InputStreamReader readerInputStream = null;
            BufferedReader readerBuffered = null;

                                                            
            try
            {
                readerInputStream = new InputStreamReader(System.in, "UTF-8");
                readerBuffered = new BufferedReader(readerInputStream);

                                                                               
                data = readerBuffered.readLine();
            }
            catch (IOException exceptIO)
            {
                IO.logger.log(Level.WARNING, "Error with stream reading", exceptIO);
            }
            finally
            {
                try
                {
                    if (readerBuffered != null)
                    {
                        readerBuffered.close();
                    }
                }
                catch (IOException exceptIO)
                {
                    IO.logger.log(Level.WARNING, "Error closing BufferedReader", exceptIO);
                }

                try
                {
                    if (readerInputStream != null)
                    {
                        readerInputStream.close();
                    }
                }
                catch (IOException exceptIO)
                {
                    IO.logger.log(Level.WARNING, "Error closing InputStreamReader", exceptIO);
                }
            }
        }
                                                                                                                                                                                                                                          

        (new CWE134_Uncontrolled_Format_String__console_readLine_printf_53b()).opbB2GSink(data );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }

}
