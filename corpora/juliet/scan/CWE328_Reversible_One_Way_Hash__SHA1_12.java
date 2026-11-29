                                   
                                                      
                                                               
                                      
  
  
              
                                  
             
                     
                   
                                                                  
 
    

package testcases.CWE328_Reversible_One_Way_Hash;

import testcasesupport.*;

import java.security.MessageDigest;

public class CWE328_Reversible_One_Way_Hash__SHA1_12 extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        if (IO.staticReturnsTrueOrFalse())
        {
            String input = "Test Input";
                                                                       
            MessageDigest messageDigest = MessageDigest.getInstance("SHA1");
            byte[] hashValue = messageDigest.digest(input.getBytes("UTF-8"));                                                          
            IO.writeLine(IO.toHex(hashValue));
        }
        else
        {

            String input = "Test Input";

                                                                       
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-512");
            byte[] hashValue = messageDigest.digest(input.getBytes("UTF-8"));                                                          

            IO.writeLine(IO.toHex(hashValue));

        }
    }

                                                                         
    private void opb1() throws Throwable
    {
        if (IO.staticReturnsTrueOrFalse())
        {
            String input = "Test Input";
                                                                       
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-512");
            byte[] hashValue = messageDigest.digest(input.getBytes("UTF-8"));                                                          
            IO.writeLine(IO.toHex(hashValue));
        }
        else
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
    }

                                                                          
                                                                            
                                                                             
                                                                       
       
    public static void main(String[] args) throws ClassNotFoundException,
           InstantiationException, IllegalAccessException
    {
        mainFromParent(args);
    }
}
