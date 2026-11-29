                                   
                                        
                                                 
                                      
  
  
              
                                             
             
                            
                        
                                                                                                      
 
    

package testcases.CWE338_Weak_PRNG;

import testcasesupport.*;

import java.security.SecureRandom;

import java.util.Random;

public class CWE338_Weak_PRNG__util_06 extends AbstractTestCase
{
                                                                       
                                                                      
             
       
    private static final int PRIVATE_STATIC_FINAL_FIVE = 5;

    public void opa() throws Throwable
    {
        if (PRIVATE_STATIC_FINAL_FIVE == 5)
        {
                                                                    
            Random random = new Random();
            IO.writeLine("" + random.nextInt());
        }
    }

                                                                                      
    private void opb1() throws Throwable
    {
        if (PRIVATE_STATIC_FINAL_FIVE != 5)
        {
                                                                              
            IO.writeLine("Benign, fixed string");
        }
        else
        {

                                                                                   
            SecureRandom secureRandom = new SecureRandom();

            IO.writeLine("" + secureRandom.nextDouble());

        }
    }

                                                         
    private void opb2() throws Throwable
    {
        if (PRIVATE_STATIC_FINAL_FIVE == 5)
        {
                                                                                   
            SecureRandom secureRandom = new SecureRandom();
            IO.writeLine("" + secureRandom.nextDouble());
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
