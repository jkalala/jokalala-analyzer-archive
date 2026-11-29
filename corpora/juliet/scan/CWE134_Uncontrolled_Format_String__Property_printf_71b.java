                                   
                                                                     
                                                                  
                                          
  
  
               
                                      
                                                       
                                 
                
                                                         
                                                 
                                                                                                                                              
  
     

package testcases.CWE134_Uncontrolled_Format_String.s01;
import testcasesupport.*;

public class CWE134_Uncontrolled_Format_String__Property_printf_71b
{
    public void opaSink(Object dataObject ) throws Throwable
    {
        String data = (String)dataObject;

        if (data != null)
        {
                                                                
            System.out.printf(data);
        }

    }

                                                
    public void opbG2BSink(Object dataObject ) throws Throwable
    {
        String data = (String)dataObject;

        if (data != null)
        {
                                                                
            System.out.printf(data);
        }

    }

                                                
    public void opbB2GSink(Object dataObject ) throws Throwable
    {
        String data = (String)dataObject;

        if (data != null)
        {
                                                           
            System.out.printf("%s%n", data);
        }

    }
}
