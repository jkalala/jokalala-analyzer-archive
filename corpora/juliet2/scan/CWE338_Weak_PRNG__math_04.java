                                   
                                        
                                                 
                                      
  
  
              
                                             
             
                            
                        
                                                                                                 
 
    

package testcases.CWE338_Weak_PRNG;

import testcasesupport.*;

import java.security.SecureRandom;

public class CWE338_Weak_PRNG__math_04 extends AbstractTestCase
{
                                                                     
                                                                       
                          
       
    private static final boolean PRIVATE_STATIC_FINAL_TRUE = true;
    private static final boolean PRIVATE_STATIC_FINAL_FALSE = false;

    public void opa() throws Throwable
    {
        if (PRIVATE_STATIC_FINAL_TRUE)
        {
                                                          
            IO.writeLine("" + Math.random());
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

                                                                                   
            SecureRandom secureRandom = new SecureRandom();

            IO.writeLine("" + secureRandom.nextDouble());

        }
    }

                                                         
    private void opb2() throws Throwable
    {
        if (PRIVATE_STATIC_FINAL_TRUE)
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
