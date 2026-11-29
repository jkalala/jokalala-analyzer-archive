                                   
                                                                     
                                                                  
                                          
  
  
               
                                      
                                                
                                 
                
                                                         
                                                 
                                                                                                                                              
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;

public class CWE134_Uncontrolled_Format_String__database_printf_52c
{
    public void opaSink(String data ) throws Throwable
    {

        if (data != null)
        {
                                                                
            System.out.printf(data);
        }

    }

                                                
    public void opbG2BSink(String data ) throws Throwable
    {

        if (data != null)
        {
                                                                
            System.out.printf(data);
        }

    }

                                                
    public void opbB2GSink(String data ) throws Throwable
    {

        if (data != null)
        {
                                                           
            System.out.printf("%s%n", data);
        }

    }
}
