                                   
                                                     
                                                               
                                      
  
  
              
                                  
            
                     
                  
                                          
 
    

package testcases.CWE328_Reversible_One_Way_Hash;

import testcasesupport.*;

import java.security.MessageDigest;

public class CWE328_Reversible_One_Way_Hash__MD5_15 extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        switch (7)
        {
        case 7:
            String input = "Test Input";
                                                                      
            MessageDigest messageDigest = MessageDigest.getInstance("MD5");
            byte[] hashValue = messageDigest.digest(input.getBytes("UTF-8"));                                                          
            IO.writeLine(IO.toHex(hashValue));
            break;
        default:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
        }
    }

                                                
    private void opb1() throws Throwable
    {
        switch (8)
        {
        case 7:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
        default:
            String input = "Test Input";
                                                                       
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-512");
            byte[] hashValue = messageDigest.digest(input.getBytes("UTF-8"));                                                          
            IO.writeLine(IO.toHex(hashValue));
            break;
        }
    }

                                                    
    private void opb2() throws Throwable
    {
        switch (7)
        {
        case 7:
            String input = "Test Input";
                                                                       
            MessageDigest messageDigest = MessageDigest.getInstance("SHA-512");
            byte[] hashValue = messageDigest.digest(input.getBytes("UTF-8"));                                                          
            IO.writeLine(IO.toHex(hashValue));
            break;
        default:
                                                                              
            IO.writeLine("Benign, fixed string");
            break;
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
