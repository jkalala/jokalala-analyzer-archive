                                   
                                                                       
                                                                  
                                         
  
  
              
                                     
                                                                   
                                
               
                                                           
                                                          
                                                        
 
    

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.IOException;
import java.net.Socket;

import java.util.logging.Level;

public class CWE134_Uncontrolled_Format_String__connect_tcp_format_15 extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data;

        switch (6)
        {
        case 6:
            data = "";                      
                                                            
            {
                Socket socket = null;
                BufferedReader readerBuffered = null;
                InputStreamReader readerInputStream = null;
                try
                {
                                                                    
                    socket = new Socket("host.example.org", 39544);
                                                
                    readerInputStream = new InputStreamReader(socket.getInputStream(), "UTF-8");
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

                                                 
                    try
                    {
                        if (socket != null)
                        {
                            socket.close();
                        }
                    }
                    catch (IOException exceptIO)
                    {
                        IO.logger.log(Level.WARNING, "Error closing Socket", exceptIO);
                    }
                }
            }
            break;
        default:
                                                                           
                                                                                           
            data = null;
            break;
        }

        switch (7)
        {
        case 7:
            if (data != null)
            {
                                                                    
                System.out.format(data);
            }
            break;
        default:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
        }
    }

                                                                                           
    private void opbG2B1() throws Throwable
    {
        String data;

        switch (5)
        {
        case 6:
                                                                           
                                                                                           
            data = null;
            break;
        default:
                                             
            data = "foo";
            break;
        }

        switch (7)
        {
        case 7:
            if (data != null)
            {
                                                                    
                System.out.format(data);
            }
            break;
        default:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
        }
    }

                                                                                              
    private void opbG2B2() throws Throwable
    {
        String data;

        switch (6)
        {
        case 6:
                                             
            data = "foo";
            break;
        default:
                                                                           
                                                                                           
            data = null;
            break;
        }

        switch (7)
        {
        case 7:
            if (data != null)
            {
                                                                    
                System.out.format(data);
            }
            break;
        default:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
        }
    }

                                                                                            
    private void opbB2G1() throws Throwable
    {
        String data;

        switch (6)
        {
        case 6:
            data = "";                      
                                                            
            {
                Socket socket = null;
                BufferedReader readerBuffered = null;
                InputStreamReader readerInputStream = null;
                try
                {
                                                                    
                    socket = new Socket("host.example.org", 39544);
                                                
                    readerInputStream = new InputStreamReader(socket.getInputStream(), "UTF-8");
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

                                                 
                    try
                    {
                        if (socket != null)
                        {
                            socket.close();
                        }
                    }
                    catch (IOException exceptIO)
                    {
                        IO.logger.log(Level.WARNING, "Error closing Socket", exceptIO);
                    }
                }
            }
            break;
        default:
                                                                           
                                                                                           
            data = null;
            break;
        }

        switch (8)
        {
        case 7:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
        default:
            if (data != null)
            {
                                                               
                System.out.format("%s%n", data);
            }
            break;
        }
    }

                                                                                               
    private void opbB2G2() throws Throwable
    {
        String data;

        switch (6)
        {
        case 6:
            data = "";                      
                                                            
            {
                Socket socket = null;
                BufferedReader readerBuffered = null;
                InputStreamReader readerInputStream = null;
                try
                {
                                                                    
                    socket = new Socket("host.example.org", 39544);
                                                
                    readerInputStream = new InputStreamReader(socket.getInputStream(), "UTF-8");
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

                                                 
                    try
                    {
                        if (socket != null)
                        {
                            socket.close();
                        }
                    }
                    catch (IOException exceptIO)
                    {
                        IO.logger.log(Level.WARNING, "Error closing Socket", exceptIO);
                    }
                }
            }
            break;
        default:
                                                                           
                                                                                           
            data = null;
            break;
        }

        switch (7)
        {
        case 7:
            if (data != null)
            {
                                                               
                System.out.format("%s%n", data);
            }
            break;
        default:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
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
