                                   
                                        
                                                 
                                      
  
  
              
                                             
             
                            
                        
                                                                                            
 
    

package testcases.CWE338_Weak_PRNG;

import testcasesupport.*;

import java.security.SecureRandom;

public class CWE338_Weak_PRNG__math_13 extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        if (IO.STATIC_FINAL_FIVE == 5)
        {
                                                          
            IO.writeLine("" + Math.random());
        }
    }

                                                                            
    private void opb1() throws Throwable
    {
        if (IO.STATIC_FINAL_FIVE != 5)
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
        if (IO.STATIC_FINAL_FIVE == 5)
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
