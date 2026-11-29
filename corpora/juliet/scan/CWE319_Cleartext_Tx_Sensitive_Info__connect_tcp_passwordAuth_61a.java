                                   
                                                                               
                                                                   
                                          
  
  
               
                                                           
                                                                        
                                                                                         
                      
                                                                         
                                                                 
                                                                                                                
  
     

package testcases.CWE319_Cleartext_Tx_Sensitive_Info;

import testcasesupport.*;

import java.net.PasswordAuthentication;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;

public class CWE319_Cleartext_Tx_Sensitive_Info__connect_tcp_passwordAuth_61a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String password = (new CWE319_Cleartext_Tx_Sensitive_Info__connect_tcp_passwordAuth_61b()).opaSource();

        if (password != null)
        {
                                                                                   
            PasswordAuthentication credentials = new PasswordAuthentication("user", password.toCharArray());
            IO.writeLine(credentials.toString());
        }

    }

    public void opb() throws Throwable
    {
        opbG2B();
        opbB2G();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String password = (new CWE319_Cleartext_Tx_Sensitive_Info__connect_tcp_passwordAuth_61b()).opbG2BSource();

        if (password != null)
        {
                                                                                   
            PasswordAuthentication credentials = new PasswordAuthentication("user", password.toCharArray());
            IO.writeLine(credentials.toString());
        }

    }

                                                
    private void opbB2G() throws Throwable
    {
        String password = (new CWE319_Cleartext_Tx_Sensitive_Info__connect_tcp_passwordAuth_61b()).opbB2GSource();

        if (password != null)
        {
                                                                                
            {
                Cipher aesCipher = Cipher.getInstance("AES");
                                                                              
                SecretKeySpec secretKeySpec = new SecretKeySpec("ABCDEFGHABCDEFGH".getBytes("UTF-8"), "AES");
                aesCipher.init(Cipher.DECRYPT_MODE, secretKeySpec);
                password = new String(aesCipher.doFinal(password.getBytes("UTF-8")), "UTF-8");
            }
            PasswordAuthentication credentials = new PasswordAuthentication("user", password.toCharArray());
            IO.writeLine(credentials.toString());
        }

    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
