                                   
                                                           
                                                                         
                                          
  
  
               
                                                           
                                           
                                                          
         
                                 
                                   
                                                                                                                                                                          
  
     

package testcases.CWE319_Cleartext_Tx_Sensitive_Info;

import testcasesupport.*;

import java.io.*;

import java.net.PasswordAuthentication;

public class CWE319_Cleartext_Tx_Sensitive_Info__send_54a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data;

                                                               
        PasswordAuthentication credentials = new PasswordAuthentication("user", "AP@ssw0rd".toCharArray());

                                                                                                
                                 
        data = new String(credentials.getPassword());

        (new CWE319_Cleartext_Tx_Sensitive_Info__send_54b()).opaSink(data );
    }

    public void opb() throws Throwable
    {
        opbG2B();
        opbB2G();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data;

                                                              
        data = "Hello World";

        (new CWE319_Cleartext_Tx_Sensitive_Info__send_54b()).opbG2BSink(data );
    }

                                                
    private void opbB2G() throws Throwable
    {
        String data;

                                                               
        PasswordAuthentication credentials = new PasswordAuthentication("user", "AP@ssw0rd".toCharArray());

                                                                                                
                                 
        data = new String(credentials.getPassword());

        (new CWE319_Cleartext_Tx_Sensitive_Info__send_54b()).opbB2GSink(data );
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
