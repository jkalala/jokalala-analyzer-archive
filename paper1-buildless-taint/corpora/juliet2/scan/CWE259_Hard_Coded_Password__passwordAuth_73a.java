                                   
                                                           
                                                           
                                         
  
  
               
                               
                                                              
                                                          
                      
                                                                 
                                                                                                                                   
  
     

package testcases.CWE259_Hard_Coded_Password;

import testcasesupport.*;
import java.util.LinkedList;

import java.util.logging.Level;
import java.io.*;

public class CWE259_Hard_Coded_Password__passwordAuth_73a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data;

                                                  
        data = "7e5tc4s3";

        LinkedList<String> dataLinkedList = new LinkedList<String>();
        dataLinkedList.add(0, data);
        dataLinkedList.add(1, data);
        dataLinkedList.add(2, data);
        (new CWE259_Hard_Coded_Password__passwordAuth_73b()).opaSink(dataLinkedList  );
    }

    public void opb() throws Throwable
    {
        opbG2B();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data;

        data = "";                

                                                              
        try
        {
            InputStreamReader readerInputStream = new InputStreamReader(System.in, "UTF-8");
            BufferedReader readerBuffered = new BufferedReader(readerInputStream);

                                                                           
            data = readerBuffered.readLine();
        }
        catch (IOException exceptIO)
        {
            IO.logger.log(Level.WARNING, "Error with stream reading", exceptIO);
        }

                                                                                                                                                                                                                                                              

        LinkedList<String> dataLinkedList = new LinkedList<String>();
        dataLinkedList.add(0, data);
        dataLinkedList.add(1, data);
        dataLinkedList.add(2, data);
        (new CWE259_Hard_Coded_Password__passwordAuth_73b()).opbG2BSink(dataLinkedList  );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }

}
