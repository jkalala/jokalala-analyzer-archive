                                   
                                        
                                                 
                                      
  
  
              
                                             
             
                            
                        
                                                                                       
 
    

package testcases.CWE338_Weak_PRNG;

import testcasesupport.*;

import java.security.SecureRandom;

public class CWE338_Weak_PRNG__math_08 extends AbstractTestCase
{
                                                                
                                                            
                                                
       
    private boolean privateReturnsTrue()
    {
        return true;
    }

    private boolean privateReturnsFalse()
    {
        return false;
    }

    public void opa() throws Throwable
    {
        if (privateReturnsTrue())
        {
                                                          
            IO.writeLine("" + Math.random());
        }
    }

                                                                       
    private void opb1() throws Throwable
    {
        if (privateReturnsFalse())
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
        if (privateReturnsTrue())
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
