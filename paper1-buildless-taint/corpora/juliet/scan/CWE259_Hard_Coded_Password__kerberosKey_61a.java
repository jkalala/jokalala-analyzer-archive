                                   
                                                          
                                                           
                                         
  
  
               
                               
                                                              
                                                          
                     
                                                      
                                                                                                                
  
     

package testcases.CWE259_Hard_Coded_Password;

import testcasesupport.*;

import java.util.logging.Level;
import java.io.*;

import javax.security.auth.kerberos.KerberosPrincipal;
import javax.security.auth.kerberos.KerberosKey;

public class CWE259_Hard_Coded_Password__kerberosKey_61a extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        String data = (new CWE259_Hard_Coded_Password__kerberosKey_61b()).opaSource();

        if (data != null)
        {
            KerberosPrincipal principal = new KerberosPrincipal("test");
                                                                        
            KerberosKey key = new KerberosKey(principal, data.toCharArray(), null);
            IO.writeLine(key.toString());
        }

    }

    public void opb() throws Throwable
    {
        opbG2B();
    }

                                                
    private void opbG2B() throws Throwable
    {
        String data = (new CWE259_Hard_Coded_Password__kerberosKey_61b()).opbG2BSource();

        if (data != null)
        {
            KerberosPrincipal principal = new KerberosPrincipal("test");
                                                                        
            KerberosKey key = new KerberosKey(principal, data.toCharArray(), null);
            IO.writeLine(key.toString());
        }

    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
