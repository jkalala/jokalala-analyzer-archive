                                   
                                        
                                                 
                                      
  
  
              
                                             
             
                            
                        
                                                                                           
 
    

package testcases.CWE338_Weak_PRNG;

import testcasesupport.*;

import java.security.SecureRandom;

public class CWE338_Weak_PRNG__math_11 extends AbstractTestCase
{
    public void opa() throws Throwable
    {
        if (IO.staticReturnsTrue())
        {
                                                          
            IO.writeLine("" + Math.random());
        }
    }

                                                                           
    private void opb1() throws Throwable
    {
        if (IO.staticReturnsFalse())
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
        if (IO.staticReturnsTrue())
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
