                                   
                                                                  
                                                              
                                         
  
  
               
                                  
                                                                          
                                 
                  
                                             
                                                                                                                                              
  
     

package testcases.CWE36_Absolute_Path_Traversal;

import testcasesupport.*;

import java.io.*;
import javax.servlet.http.*;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.IOException;

import java.util.logging.Level;

public class CWE36_Absolute_Path_Traversal__console_readLine_71a extends AbstractTestCase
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
                                                                                                                                                                                                                                          

        (new CWE36_Absolute_Path_Traversal__console_readLine_71b()).opaSink((Object)data  );
    }

    public void opb() throws Throwable
    {
        opbG2B();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data;

                                         
        data = "foo";

        (new CWE36_Absolute_Path_Traversal__console_readLine_71b()).opbG2BSink((Object)data  );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args)
    throws ClassNotFoundException, InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
