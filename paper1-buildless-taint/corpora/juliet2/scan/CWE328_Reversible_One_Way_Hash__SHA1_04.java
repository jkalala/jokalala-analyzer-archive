                                   
                                                      
                                                               
                                      
  
  
              
                                  
             
                     
                   
                                                                                                 
 
    

package testcases.CWE328_Reversible_One_Way_Hash;

import testcasesupport.*;

import java.security.MessageDigest;

public class CWE328_Reversible_One_Way_Hash__SHA1_04 extends AbstractTestCase
{
                                                                     
                                                                       
                          
       
    private static final boolean PRIVATE_STATIC_FINAL_TRUE = true;
    private static final boolean PRIVATE_STATIC_FINAL_FALSE = false;

    public void opa() throws Throwable
    {
        if (PRIVATE_STATIC_FINAL_TRUE)
        {
            String input = "Test Input";
                                                                       
            MessageDigest messageDigest = MessageDigest.getInstance("SHA1");
            byte[] hashValue = messageDigest.digest(input.getBytes("UTF-8"));                                                          
            IO.writeLine(IO.toHex(hashValue));
        }
    }

                                                                                 
    private void opb1() throws Throwable
    {
        if (PRIVATE_STATIC_FINAL_FALSE)
        {
                                                                              
            IO.writeLine("Benign, fixed string");
        }
        else
        {

            String input = "Test Input";

                                                                       
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-512");
            byte[] hashValue = messageDigest.digest(input.getBytes("UTF-8"));                                                          

            IO.writeLine(IO.toHex(hashValue));

        }
    }

                                                         
    private void opb2() throws Throwable
    {
        if (PRIVATE_STATIC_FINAL_TRUE)
        {
            String input = "Test Input";
                                                                       
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-512");
            byte[] hashValue = messageDigest.digest(input.getBytes("UTF-8"));                                                          
            IO.writeLine(IO.toHex(hashValue));
        }
    }

    public void opb() throws Throwable
    {
        opb1();
        opb2();
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
